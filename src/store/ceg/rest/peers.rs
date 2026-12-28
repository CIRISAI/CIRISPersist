//! This device's own notes about others: who announced itself (`announced_peers`) and where a key can be reached
//! (`transport_destinations`). No statement says any of it. Each note is one fact, and each write one `change`.
//!
//! SQLite compares instants as text and gives notes with one instant in the order they were first written. So the text
//! is kept here as SQLite writes it, and each note has a place.
//!
//! **A route here is never a signed one.** The door for signed routes is "unsupported" in SQLite too, so only an older
//! store can have some. The mover of step 4 has to think of them: such a route is served to others, is not pruned, and
//! refuses what is not signed.
use ceg_store::log::Change;
use ceg_store::types::Space;
use ceg_store::Error as StoreError;
use chrono::{DateTime, Utc};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::federation::transport_admit::stored_binding_provenance;
use crate::federation::types::AnnouncedPeer;
use crate::federation::{Error, TransportDestination};
use crate::store::ceg::fold::{decode, encode, just_after};
use crate::store::ceg::keys::{hash, text, Places, LAST_PLACE};
use crate::store::ceg::{spaces, CegStore, Failed};

/// Where a space has the number of the note that was written last.
const LAST_NUMBER: &[u8] = &[1];

/// One line of `announced_peers`.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Peer {
    pub(super) key_id: String,
    pub(super) ed25519: String,
    pub(super) ml_dsa_65: Option<String>,
    pub(super) claimed_type: Option<String>,
    pub(super) first_seen: String,
    pub(super) last_seen: String,
    pub(super) announced: i64,
    pub(super) number: u64,
}

/// One line of `transport_destinations`, without a signature.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Route {
    pub(super) key_id: String,
    pub(super) kind: String,
    pub(super) destination: String,
    pub(super) asserted_at: String,
    pub(super) last_seen: Option<String>,
    pub(super) ed25519: Option<String>,
    pub(super) x25519: Option<String>,
    pub(super) provenance: String,
    pub(super) epoch: i64,
    pub(super) retired_at: Option<String>,
    /// Its place in the order of serving. Only signed routes are served, so no function that is written asks for it.
    admitted_at: String,
    number: u64,
}

/// What a prune asks of a note.
pub(super) trait Note: DeserializeOwned {
    const SPACE: Space;
    /// When it was last seen, if age may take it.
    fn last_seen(&self) -> Option<&str>;
    fn number(&self) -> u64;
}

impl Note for Peer {
    const SPACE: Space = spaces::PEERS;
    fn last_seen(&self) -> Option<&str> {
        Some(&self.last_seen)
    }
    fn number(&self) -> u64 {
        self.number
    }
}

impl Note for Route {
    const SPACE: Space = spaces::ROUTES;
    /// A route that was never seen is an assertion and has no age, and one that is retired keeps older ones out
    /// (`ObservationTable::keep_predicate`).
    fn last_seen(&self) -> Option<&str> {
        self.last_seen
            .as_deref()
            .filter(|_| self.retired_at.is_none())
    }
    fn number(&self) -> u64 {
        self.number
    }
}

fn strict(s: &str) -> Result<DateTime<Utc>, StoreError> {
    lenient(s).ok_or(StoreError::Invalid(
        "a note with an instant that cannot be read",
    ))
}

fn lenient(s: &str) -> Option<DateTime<Utc>> {
    Some(DateTime::parse_from_rfc3339(s).ok()?.to_utc())
}

impl Peer {
    pub(super) fn announced(self) -> Result<AnnouncedPeer, StoreError> {
        Ok(AnnouncedPeer {
            first_seen_at: strict(&self.first_seen)?,
            last_seen_at: strict(&self.last_seen)?,
            key_id: self.key_id,
            pubkey_ed25519_base64: self.ed25519,
            pubkey_ml_dsa_65_base64: self.ml_dsa_65,
            claimed_identity_type: self.claimed_type,
            announce_count: self.announced,
        })
    }
}

impl Route {
    pub(super) fn destination(self) -> Result<TransportDestination, Failed<Error>> {
        Ok(TransportDestination {
            asserted_at: strict(&self.asserted_at)?,
            last_seen_at: self.last_seen.as_deref().and_then(lenient),
            retired_at: self.retired_at.as_deref().map(strict).transpose()?,
            binding_provenance: stored_binding_provenance(Some(&self.provenance))?,
            epoch: self.epoch.unsigned_abs(),
            occurrence_key_id: self.key_id,
            transport_kind: self.kind,
            destination: self.destination,
            transport_ed25519_pubkey_base64: self.ed25519,
            transport_x25519_pubkey_base64: self.x25519,
        })
    }
}

/// The keys of the notes in a space that begin so.
fn keys(store: &CegStore, space: Space, beginning: &[u8]) -> Result<Vec<Vec<u8>>, StoreError> {
    let (mut all, mut from) = (vec![], beginning.to_vec());
    loop {
        let page = store.facts(space, &from, 1000)?;
        let Some(last) = page.last() else { break };
        from = just_after(last);
        let more = last.starts_with(beginning);
        // the two that are no note have a shorter key
        let notes = page
            .into_iter()
            .filter(|k| k.starts_with(beginning) && k.len() >= 32);
        all.extend(notes);
        if !more {
            break;
        }
    }
    Ok(all)
}

/// The notes in a space that begin so. One that is damaged is an error.
fn notes<T: Note>(store: &CegStore, beginning: &[u8]) -> Result<Vec<T>, StoreError> {
    let mut all = vec![];
    for key in keys(store, T::SPACE, beginning)? {
        // it may have been deleted since
        all.extend(
            store
                .fact(T::SPACE, &key)?
                .map(|f| decode(&f))
                .transpose()?,
        );
    }
    Ok(all)
}

fn next_number(store: &CegStore, space: Space) -> Result<u64, StoreError> {
    let last = store.fact(space, LAST_NUMBER)?;
    let last: u64 = last.map(|l| decode(&l)).transpose()?.unwrap_or(0);
    Ok(last + 1)
}

/// The peers that announced themselves and whose key is not held, the last one seen first.
pub(super) fn peers(store: &CegStore) -> Result<Vec<Peer>, StoreError> {
    let mut all: Vec<Peer> = vec![];
    for peer in notes::<Peer>(store, &[])? {
        let key = hash(&peer.key_id);
        // that there is a fact is the question, also where it is damaged
        if store
            .facts(spaces::KEYS, &key, 1)?
            .first()
            .is_none_or(|k| *k != key)
        {
            all.push(peer);
        }
    }
    all.sort_by(|a, b| (&b.last_seen, a.number).cmp(&(&a.last_seen, b.number)));
    Ok(all)
}

/// Note an announcement. A key that comes with another public key than before is refused. So a note that cannot be read is
/// an error here, and is not replaced.
pub(super) fn note_peer(store: &CegStore, new: Peer) -> Result<(), Failed<Error>> {
    let key = hash(&new.key_id);
    let old: Option<Peer> = store
        .fact(spaces::PEERS, &key)?
        .map(|f| decode(&f))
        .transpose()?;
    let first = old.is_none();
    let peer = match old {
        Some(old) if old.ed25519 != new.ed25519 => {
            return Err(Error::Conflict(format!(
                "announced peer {}: pubkey differs from the recorded announce \
                 (identity conflict, not a refresh)",
                new.key_id
            ))
            .into())
        }
        Some(old) => Peer {
            last_seen: new.last_seen,
            announced: old.announced + 1,
            ml_dsa_65: new.ml_dsa_65.or(old.ml_dsa_65),
            claimed_type: new.claimed_type.or(old.claimed_type),
            ..old
        },
        None => Peer {
            number: next_number(store, spaces::PEERS)?,
            ..new
        },
    };
    let (value, number) = (encode(&peer)?, encode(&peer.number)?);
    let mut changes = vec![put(spaces::PEERS, &key, &value)];
    if first {
        changes.push(put(spaces::PEERS, LAST_NUMBER, &number));
    }
    Ok(store.change(&changes)?)
}

fn put<'a>(space: Space, key: &'a [u8], value: &'a [u8]) -> Change<'a> {
    Change {
        space,
        key,
        value: Some(value),
    }
}

fn route_key(key_id: &str, kind: &str) -> Vec<u8> {
    [hash(key_id), hash(kind)].concat()
}

/// The routes that are not retired, of one key or of all, by key and kind.
pub(super) fn routes(store: &CegStore, key_id: Option<&str>) -> Result<Vec<Route>, StoreError> {
    let of = key_id.map(hash);
    let mut all: Vec<Route> = notes(store, of.as_ref().map_or(&[], |k| &k[..]))?;
    all.retain(|r| r.retired_at.is_none());
    all.sort_by(|a, b| (&a.key_id, &a.kind).cmp(&(&b.key_id, &b.kind)));
    Ok(all)
}

/// Note where a key can be reached. There is one route for a key and a kind, and a later one takes its place: one with a
/// higher epoch, or the same epoch and a later assertion. Any other changes nothing. A note that cannot be read is an
/// error and is not replaced, for its epoch keeps older ones out.
pub(super) fn note_route(
    store: &CegStore,
    d: &TransportDestination,
    epoch: i64,
) -> Result<(), StoreError> {
    let key = route_key(&d.occurrence_key_id, &d.transport_kind);
    let old: Option<Route> = store
        .fact(spaces::ROUTES, &key)?
        .map(|f| decode(&f))
        .transpose()?;
    let asserted_at = text(d.asserted_at);
    if let Some(old) = &old {
        if (epoch, &asserted_at) <= (old.epoch, &old.asserted_at) {
            return Ok(());
        }
    }
    let mut places = Places::of(store, spaces::ROUTES)?;
    let route = Route {
        key_id: d.occurrence_key_id.clone(),
        kind: d.transport_kind.clone(),
        destination: d.destination.clone(),
        asserted_at,
        last_seen: d.last_seen_at.map(text),
        ed25519: d.transport_ed25519_pubkey_base64.clone(),
        x25519: d.transport_x25519_pubkey_base64.clone(),
        provenance: d.binding_provenance.as_str().to_owned(),
        epoch,
        retired_at: d.retired_at.map(text),
        admitted_at: places.next(),
        number: match &old {
            Some(old) => old.number,
            None => next_number(store, spaces::ROUTES)?,
        },
    };
    let (value, place, number) = (
        encode(&route)?,
        encode(&route.admitted_at)?,
        encode(&route.number)?,
    );
    let mut changes = vec![
        put(spaces::ROUTES, &key, &value),
        put(spaces::ROUTES, LAST_PLACE, &place),
    ];
    if old.is_none() {
        changes.push(put(spaces::ROUTES, LAST_NUMBER, &number));
    }
    store.change(&changes)
}

/// Forget a route if it still leads there. Whether it did.
pub(super) fn forget_route(
    store: &CegStore,
    key_id: &str,
    kind: &str,
    destination: &str,
) -> Result<bool, StoreError> {
    let key = route_key(key_id, kind);
    let route: Option<Route> = store
        .fact(spaces::ROUTES, &key)?
        .map(|f| decode(&f))
        .transpose()?;
    let there = route.is_some_and(|r| r.destination == destination);
    if there {
        store.change(&[Change {
            space: spaces::ROUTES,
            key: &key,
            value: None,
        }])?;
    }
    Ok(there)
}

/// Forget the notes that were last seen before `cutoff`, the oldest first, at most so many. How many it were.
///
/// One that is damaged is passed over, with a warning: nobody can say how old it is, and it must not keep the others
/// from being pruned.
pub(super) fn prune<T: Note>(
    store: &CegStore,
    cutoff: DateTime<Utc>,
    limit: usize,
) -> Result<usize, StoreError> {
    let cutoff = text(cutoff);
    let mut old: Vec<(String, u64, Vec<u8>)> = vec![];
    for key in keys(store, T::SPACE, &[])? {
        let note: Option<T> = match store.fact(T::SPACE, &key) {
            Err(StoreError::Damaged { file, at }) => {
                tracing::warn!(%file, at, "ceg: a damaged note about a peer is not pruned");
                None
            }
            fact => fact?.map(|f| decode(&f)).transpose()?,
        };
        let Some(note) = note else { continue };
        if let Some(seen) = note.last_seen().filter(|seen| **seen < *cutoff) {
            old.push((seen.to_owned(), note.number(), key));
        }
    }
    old.sort();
    old.truncate(limit);
    let gone: Vec<_> = old
        .iter()
        .map(|(_, _, key)| Change {
            space: T::SPACE,
            key,
            value: None,
        })
        .collect();
    store.change(&gone)?;
    Ok(gone.len())
}
