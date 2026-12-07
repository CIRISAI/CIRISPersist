//! v62.0.3 (CC 2.6.1.10, CC 3.3.2) — **the self/family content-grant
//! cascade, restored on the statement layer** (`key_grant:content:v1`).
//!
//! A `self` or `family` row's disclosure is sealed at rest under a fresh
//! content DEK ([`crate::ask::disclosures::keep_set`]). At those scopes bytes
//! leave a node sealed under a DEK the recipient was granted, or not at all.
//! This module is what 0.5's `at_rest_cascade` did for them, with every
//! decision it made handed to the Kernel:
//!
//! - **Who the recipients are** ([`recipients`]): a person's live devices are
//!   the Kernel's `seat::person_keys` (read through
//!   [`crate::ask::seats::devices_of`], which also gives each device's
//!   content-KEM keys from its concluded `identity:occurrence` row); a
//!   family's are the live keys of every seated key of the family's
//!   concluded room ([`crate::ask::seats::concluded_room`]'s `keys_of`). A
//!   key whose occurrence row states no content-KEM keys is reported keyless
//!   and granted nothing (never a plaintext fallback).
//! - **Whether a grant is live** ([`fetch_sealed`]): the recipient is in that
//!   same Kernel-read set NOW. A device evicted or a member removed since is
//!   not, so it is served nothing new, whatever grant rows it once had.
//!
//! What persist keeps: the wraps (the at-rest grant table, one row per
//! recipient device), the envelope at its own address, and the relation
//! digest to envelope (`disclosure_seals`, V301). The rows themselves are
//! `key_grant:content:v1` statements the sealer signs
//! (`ask::produce::key_grant`, emitted by the Engine); an admitted one is
//! projected into the grant table ([`project_grant_statement`]).
//!
//! The walks:
//! - [`grant_row`]: after a row's disclosures are sealed, wrap each DEK to
//!   every recipient.
//! - [`regrant`]: after a cohort's recipients may have grown (a device added
//!   to a person, a member seated in a family), wrap every DEK this node
//!   self-retains for that cohort to each recipient that lacks a grant. The
//!   full enumeration, never the delta: a re-run adds nothing.
//! - [`fetch_sealed`] / [`keep_sealed`]: the sealed serve and its receiving
//!   half (the envelope and the recipient's own wrap; never plaintext).

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ciris_verify_core::cde::Value;
use sha2::{Digest, Sha256};

use crate::ask::audience::{may_receive, AudienceError, MayReceive};
use crate::ask::rows::{self, Loaded};
use crate::ask::seats::{self, AskError};
use crate::federation::at_rest_cascade as arc;
use crate::federation::blobs::{BlobBody, BlobError};
use crate::federation::edition2::names::RowId;
use crate::federation::erasable::{digest_of, DisclosureDigest};
use crate::federation::{BlobStorage, FederationDirectory};
use crate::present::Key;
use crate::present::PRow;

/// The dimension of a content grant row.
pub const CONTENT_GRANT_DIMENSION: &str = "key_grant:content:v1";

/// Errors of the content-grant walks.
#[derive(Debug, thiserror::Error)]
pub enum GrantError {
    /// A seat-lane read (the Kernel's answer) failed or did not answer.
    #[error("content grants: seat lane: {0}")]
    Seats(#[from] AskError),
    /// A held-row read failed.
    #[error("content grants: row read: {0}")]
    Rows(#[from] rows::Error),
    /// The audience read failed.
    #[error("content grants: audience: {0}")]
    Audience(#[from] AudienceError),
    /// The byte store failed.
    #[error("content grants: store: {0}")]
    Store(#[from] BlobError),
    /// A directory read or write failed.
    #[error("content grants: directory: {0}")]
    Directory(#[from] crate::federation::Error),
    /// Wrapping, opening or sealing failed.
    #[error("content grants: at rest: {0}")]
    AtRest(String),
}

fn at_rest(e: impl std::fmt::Display) -> GrantError {
    GrantError::AtRest(e.to_string())
}

/// Whose content a sealed row is: the cohort its grants go to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cohort {
    /// A `self` row: the person (the Kernel's `person_of_key` of the signer).
    Person(Key),
    /// A `family` row: the family's group id (its `family_id` member).
    Family(String),
}

impl Cohort {
    /// The `cohort_scope` a grant of this cohort carries.
    #[must_use]
    pub fn scope(&self) -> &'static str {
        match self {
            Cohort::Person(_) => "self",
            Cohort::Family(_) => "family",
        }
    }

    /// The content's owner, as a grant's `owner` member names it.
    #[must_use]
    pub fn owner(&self) -> &str {
        match self {
            Cohort::Person(k) | Cohort::Family(k) => k,
        }
    }
}

fn text_of<'a>(payload: &'a Value, name: &str) -> Option<&'a str> {
    payload.get_text(name).and_then(Value::as_text)
}

/// The cohort of a held row: `None` for a row at any other scope, or a
/// `self` row whose signer the Kernel places under no one person (an evicted
/// key, a key two persons claim).
///
/// # Errors
/// [`GrantError::Seats`].
pub async fn cohort_of<D>(dir: &D, row: &PRow) -> Result<Option<Cohort>, GrantError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(payload) = row.payload.as_ref() else {
        return Ok(None);
    };
    Ok(match text_of(payload, "cohort_scope") {
        Some("self") => seats::person_of_key(dir, &row.signer)
            .await?
            .map(Cohort::Person),
        Some("family") => text_of(payload, "family_id").map(|f| Cohort::Family(f.to_owned())),
        _ => None,
    })
}

/// One recipient device: its voice, its key and its content-KEM keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    /// v62.3.0 (CIRISPersist#1323) — the voice the key is of (the grant's
    /// `sub`): the person, or the seated key of a family.
    pub voice: Key,
    /// The device key (the grant's `recipient_key`).
    pub key: Key,
    /// The voice's roster row that seats the key (the grant cites it,
    /// [`seats::Device::roster_row`]); `None` for a seat of no roster.
    pub roster: Option<RowId>,
    /// `encryption_pubkeys.x25519` (32 bytes).
    pub x25519: Vec<u8>,
    /// `encryption_pubkeys.ml_kem_768` (1184 bytes).
    pub ml_kem_768: Vec<u8>,
}

/// A cohort's recipients, as the Kernel's seat lane reads them now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recipients {
    /// Live keys with content-KEM keys: each is wrapped to.
    pub granted: Vec<Recipient>,
    /// Live keys whose occurrence row states no content-KEM keys: granted
    /// nothing (fail-secure), reported.
    pub keyless: Vec<Key>,
}

impl Recipients {
    /// Is `key` a live recipient with keys?
    #[must_use]
    pub fn contains(&self, key: &str) -> bool {
        self.granted.iter().any(|r| r.key == key)
    }
}

fn sort_into(out: &mut Recipients, voice: &Key, key: &Key, device: Option<&seats::Device>) {
    if out.contains(key) || out.keyless.contains(key) {
        return;
    }
    match device.and_then(|d| Some((d.x25519.as_ref()?, d.ml_kem_768.as_ref()?))) {
        Some((x, m)) if !x.is_empty() && !m.is_empty() => out.granted.push(Recipient {
            voice: voice.clone(),
            key: key.clone(),
            roster: device.and_then(|d| d.roster_row),
            x25519: x.clone(),
            ml_kem_768: m.clone(),
        }),
        _ => out.keyless.push(key.clone()),
    }
}

/// **Who a cohort's content is wrapped to**, as the Kernel reads it now.
///
/// - a person: `devices_of(person, live)`, the Kernel's `seat::person_keys`;
/// - a family: per seated key of the family's concluded room, its live keys
///   (`ConcludedRoom::keys_of`: `seat::person_keys` for a person, its own key
///   for an agent or a node), each with the keys its concluded occurrence row
///   states (`devices_of` of the seated key).
///
/// # Errors
/// [`GrantError::Seats`] where the Kernel does not answer (a room not held,
/// rivals, a set that waits).
pub async fn recipients<D>(dir: &D, cohort: &Cohort) -> Result<Recipients, GrantError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Recipients::default();
    match cohort {
        Cohort::Person(p) => {
            for d in seats::devices_of(dir, p, false).await? {
                sort_into(&mut out, p, &d.key.clone(), Some(&d));
            }
        }
        Cohort::Family(f) => {
            let Some(gid) = seats::group_id32(f) else {
                return Ok(out);
            };
            let room = seats::concluded_room(dir, &gid).await?;
            for (seat, keys) in room.keys_of() {
                let devices = seats::devices_of(dir, seat, false).await?;
                for k in keys {
                    sort_into(&mut out, seat, k, devices.iter().find(|d| &d.key == k));
                }
            }
        }
    }
    Ok(out)
}

/// One grant this node wrote: what the Engine emits as a
/// `key_grant:content:v1` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewGrant {
    /// The sealed envelope's address.
    pub at_rest_sha256: [u8; 32],
    /// v62.3.0 (CIRISPersist#1323) — the voice the recipient key is of (the
    /// grant row's `sub`).
    pub voice: Key,
    /// The recipient device (the grant row's `recipient_key`).
    pub recipient: Key,
    /// The voice's roster row that seats the recipient (cited).
    pub roster: Option<RowId>,
    /// The `KeyGrantWrapV2` JSON.
    pub wrapped_dek: String,
    /// Whose content it is.
    pub cohort: Cohort,
}

/// What a walk did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GrantReport {
    /// Sealed envelopes this node self-retains that the walk visited.
    pub envelopes: usize,
    /// Grants written (each is a row the Engine emits).
    pub granted: Vec<NewGrant>,
    /// Live recipients with no content-KEM keys: granted nothing.
    pub keyless: Vec<Key>,
    /// Rows whose cohort the Kernel did not answer for, with why: skipped,
    /// left for the next walk.
    pub undecided: Vec<(RowId, String)>,
}

impl GrantReport {
    fn note_keyless(&mut self, r: &Recipients) {
        for k in &r.keyless {
            if !self.keyless.contains(k) {
                self.keyless.push(k.clone());
            }
        }
    }
}

/// The DEK of the envelope at `address`, when this node self-retains it.
async fn self_dek<D>(dir: &D, address: &[u8; 32]) -> Result<Option<[u8; arc::DEK_LEN]>, GrantError>
where
    D: BlobStorage + ?Sized,
{
    let Some((_, wrapped)) = dir
        .get_at_rest_grant(address, arc::PERSIST_SELF_RECIPIENT)
        .await?
    else {
        return Ok(None);
    };
    let master = dir.load_or_init_content_master().await?;
    Ok(Some(
        arc::unwrap_dek_for_persist(&master, &wrapped).map_err(at_rest)?,
    ))
}

async fn tombstoned<D>(dir: &D, sha: &[u8; 32]) -> Result<bool, GrantError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(dir
        .purge_tombstoned(
            crate::federation::steward_purge::PurgePlane::Blob.as_str(),
            &hex::encode(sha),
        )
        .await?
        .is_some())
}

/// Wrap `dek` to each recipient lacking a grant on `address`; record each.
async fn grant_envelope<D>(
    dir: &D,
    address: &[u8; 32],
    dek: &[u8; arc::DEK_LEN],
    cohort: &Cohort,
    to: &Recipients,
    report: &mut GrantReport,
) -> Result<(), GrantError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    for r in &to.granted {
        if dir.get_at_rest_grant(address, &r.key).await?.is_some() {
            continue;
        }
        let wrap = arc::wrap_dek_v2(&B64.encode(&r.x25519), &B64.encode(&r.ml_kem_768), dek)
            .map_err(at_rest)?;
        dir.put_at_rest_grant(
            address,
            &r.key,
            arc::WRAP_ALGORITHM_V2,
            &wrap,
            cohort.scope(),
        )
        .await?;
        report.granted.push(NewGrant {
            at_rest_sha256: *address,
            voice: r.voice.clone(),
            recipient: r.key.clone(),
            roster: r.roster,
            wrapped_dek: wrap,
            cohort: cohort.clone(),
        });
    }
    Ok(())
}

/// A row's seals: `(disclosure digest, sealed envelope address)`.
type Seals = Vec<([u8; 32], [u8; 32])>;

/// The seals recorded for each row, by row id.
async fn seals_by_row<D>(dir: &D) -> Result<BTreeMap<String, Seals>, GrantError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out: BTreeMap<String, Seals> = BTreeMap::new();
    for (digest, address, row) in dir.list_disclosure_seals().await? {
        out.entry(row).or_default().push((digest, address));
    }
    Ok(out)
}

/// Walk the seals of `rows` (all, when `None`), granting each DEK this node
/// self-retains to the current recipients of its row's cohort, where the
/// cohort is `only` (any, when `None`).
async fn walk<D>(
    dir: &D,
    rows_wanted: Option<&BTreeSet<String>>,
    only: Option<&Cohort>,
) -> Result<GrantReport, GrantError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut report = GrantReport::default();
    let mut recipients_of: BTreeMap<Cohort, Recipients> = BTreeMap::new();
    for (row_hex, seals) in seals_by_row(dir).await? {
        if rows_wanted.is_some_and(|w| !w.contains(&row_hex)) {
            continue;
        }
        let Some(row) = hex::decode(&row_hex)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .map(RowId)
        else {
            continue;
        };
        let Loaded::Row(p) = rows::load_row(dir, &row).await? else {
            continue;
        };
        let cohort = match cohort_of(dir, &p).await {
            Ok(Some(c)) => c,
            Ok(None) => continue,
            Err(e) => {
                report.undecided.push((row, e.to_string()));
                continue;
            }
        };
        if only.is_some_and(|o| o != &cohort) {
            continue;
        }
        if !recipients_of.contains_key(&cohort) {
            match recipients(dir, &cohort).await {
                Ok(r) => {
                    recipients_of.insert(cohort.clone(), r);
                }
                Err(e) => {
                    report.undecided.push((row, e.to_string()));
                    continue;
                }
            }
        }
        let to = &recipients_of[&cohort];
        report.note_keyless(to);
        if crate::ask::disclosures::admitted_withdrawal(dir, &row)
            .await
            .map_err(at_rest)?
            .is_some()
        {
            continue;
        }
        for (digest, address) in seals {
            if tombstoned(dir, &digest).await? || tombstoned(dir, &address).await? {
                continue;
            }
            let Some(dek) = self_dek(dir, &address).await? else {
                continue;
            };
            report.envelopes += 1;
            grant_envelope(dir, &address, &dek, &cohort, to, &mut report).await?;
        }
    }
    Ok(report)
}

/// **Grant a row's sealed disclosures** to its cohort's recipients: what a
/// seal is followed by.
///
/// # Errors
/// [`GrantError`].
pub async fn grant_row<D>(dir: &D, row: &RowId) -> Result<GrantReport, GrantError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let wanted = BTreeSet::from([row.hex()]);
    walk(dir, Some(&wanted), None).await
}

/// **Re-grant every sealed disclosure this node self-retains** for `cohort`
/// (every cohort when `None`) to the recipients the Kernel reads now: what a
/// device added to a person, or a member seated in a family, is followed by.
/// Idempotent: a recipient already holding a grant is skipped.
///
/// # Errors
/// [`GrantError`].
pub async fn regrant<D>(dir: &D, cohort: Option<&Cohort>) -> Result<GrantReport, GrantError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    walk(dir, None, cohort).await
}

/// One sealed disclosure as served: the envelope and the recipient's wrap
/// of its DEK. Never plaintext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedDisclosure {
    /// The digest of the disclosure's plain bytes (the row commits to it;
    /// the envelope's AAD).
    pub digest: DisclosureDigest,
    /// The sealed envelope ([`arc::AtRestEnvelope`] bytes).
    pub envelope: Vec<u8>,
    /// The wrap's algorithm.
    pub wrap_algorithm: String,
    /// The recipient's `KeyGrantWrapV2` JSON.
    pub wrapped_dek: String,
}

/// **The sealed disclosures of `row` for `peer`**: served only when the
/// Kernel places `peer` among the row cohort's live recipients now, and
/// only those this node holds a grant to `peer` for. `None` when there is
/// nothing to serve (not a sealed row, not a live recipient, no grant, an
/// admitted withdrawal, a tombstone).
///
/// # Errors
/// [`GrantError`].
pub async fn fetch_sealed<D>(
    dir: &D,
    peer: &Key,
    row: &RowId,
) -> Result<Option<Vec<SealedDisclosure>>, GrantError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(None);
    };
    let Some(cohort) = cohort_of(dir, &p).await? else {
        return Ok(None);
    };
    if !recipients(dir, &cohort).await?.contains(peer) {
        return Ok(None);
    }
    if crate::ask::disclosures::admitted_withdrawal(dir, row)
        .await
        .map_err(at_rest)?
        .is_some()
    {
        return Ok(None);
    }
    let row_hex = row.hex();
    let mut out = Vec::new();
    for (digest, address, r) in dir.list_disclosure_seals().await? {
        if r != row_hex || tombstoned(dir, &digest).await? || tombstoned(dir, &address).await? {
            continue;
        }
        let Some((alg, wrapped)) = dir.get_at_rest_grant(&address, peer).await? else {
            continue;
        };
        let Some(BlobBody::Inline(envelope)) = dir.get_blob(&address).await? else {
            continue;
        };
        out.push(SealedDisclosure {
            digest,
            envelope,
            wrap_algorithm: alg,
            wrapped_dek: wrapped,
        });
    }
    Ok((!out.is_empty()).then_some(out))
}

/// What [`keep_sealed`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeepSealed {
    /// The row is not held here (or is not a sealed row).
    NoRow,
    /// The presenter is not in the row's audience.
    NotInAudience,
    /// This node holds an admitted withdrawal of the row.
    Withdrawn,
    /// An item did not open to its digest with this node's content-KEM key,
    /// or the opened set does not open against the row: nothing kept.
    NotOpened(String),
    /// Kept: the digests newly held, and those a tombstone names (not kept).
    Kept {
        /// Newly held.
        stored: Vec<DisclosureDigest>,
        /// A tombstone stands: not kept.
        erased: Vec<DisclosureDigest>,
    },
}

/// **Keep sealed disclosures a peer served this node** for held row `row`,
/// `me` being this node's device key the wraps are addressed to: each wrap
/// is opened with this node's content-KEM private halves, the envelope
/// opened under the digest as AAD, the plain bytes hashed to the digest and
/// the set opened against the row (Verify). Then the envelope is held at its
/// own address, the recipient's grant recorded, and the DEK self-retained
/// under this node's content master ([`crate::ask::disclosures`] reads it
/// back like any sealed disclosure).
///
/// # Errors
/// [`GrantError`].
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn keep_sealed<D>(
    dir: &D,
    me: &Key,
    presenter: &Key,
    row: &RowId,
    items: &[SealedDisclosure],
) -> Result<KeepSealed, GrantError>
where
    D: crate::federation::blob_admit::BlobWriteStore,
{
    use crate::federation::blobs::StorageFloor;
    use crate::federation::types::cohort_scope::CryptoTier;

    let Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(KeepSealed::NoRow);
    };
    let Some(payload) = p.payload.as_ref() else {
        return Ok(KeepSealed::NoRow);
    };
    let scope = text_of(payload, "cohort_scope")
        .unwrap_or("community")
        .to_owned();
    let floor = StorageFloor::resolved(CryptoTier::InvisibleEncrypted);
    if floor.check_scope(&scope).is_err() {
        return Ok(KeepSealed::NoRow);
    }
    if may_receive(dir, row, presenter).await? != MayReceive::Yes {
        return Ok(KeepSealed::NotInAudience);
    }
    if crate::ask::disclosures::admitted_withdrawal(dir, row)
        .await
        .map_err(at_rest)?
        .is_some()
    {
        return Ok(KeepSealed::Withdrawn);
    }
    let private = dir.load_content_kem_private_halves().await?;
    let mut opened = Vec::with_capacity(items.len());
    for it in items {
        let dek = match arc::unwrap_dek_v2_json(&private, &it.wrapped_dek) {
            Ok(d) => d,
            Err(e) => return Ok(KeepSealed::NotOpened(format!("wrap: {e}"))),
        };
        let env = match arc::AtRestEnvelope::from_bytes(&it.envelope) {
            Ok(e) => e,
            Err(e) => return Ok(KeepSealed::NotOpened(format!("envelope: {e}"))),
        };
        let plain = match arc::open(&dek, &env, Some(&it.digest)) {
            Ok(b) => b,
            Err(e) => return Ok(KeepSealed::NotOpened(format!("open: {e}"))),
        };
        if digest_of(&plain) != it.digest {
            return Ok(KeepSealed::NotOpened("not the digest".into()));
        }
        opened.push((it, dek, plain));
    }
    let claims: Vec<Value> = opened
        .iter()
        .map(|(_, _, plain)| Value::Bytes(plain.clone()))
        .collect();
    if let Err(i) = ciris_verify_core::edition2::disclosure::open(payload, &claims) {
        return Ok(KeepSealed::NotOpened(
            crate::federation::edition2::door::invalid_label(&i),
        ));
    }
    let master = dir.load_or_init_content_master().await?;
    let (mut stored, mut erased) = (Vec::new(), Vec::new());
    for (it, dek, _) in opened {
        let address: [u8; 32] = Sha256::digest(&it.envelope).into();
        if tombstoned(dir, &it.digest).await? || tombstoned(dir, &address).await? {
            erased.push(it.digest);
            continue;
        }
        if !dir.has_blob(&address).await? {
            match crate::federation::blob_admit::store_blob_local_planned(
                dir,
                &address,
                BlobBody::Inline(it.envelope.clone()),
                None,
                &scope,
                floor,
                None,
                None,
                crate::ask::takedown::lifted_of(dir, &address).await?,
            )
            .await
            {
                Ok(()) => {}
                Err(BlobError::Purged { .. }) => {
                    erased.push(it.digest);
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
        }
        dir.put_at_rest_grant(&address, me, &it.wrap_algorithm, &it.wrapped_dek, &scope)
            .await?;
        let wrapped_self = arc::wrap_dek_for_persist(&master, &dek).map_err(at_rest)?;
        dir.put_disclosure_seal(&it.digest, &address, &row.hex(), &wrapped_self, &scope)
            .await?;
        stored.push(it.digest);
    }
    Ok(KeepSealed::Kept { stored, erased })
}

/// **Project an admitted `key_grant:content:v1` row** into the grant table:
/// the wrap it carries, addressed to its `recipient_key`, on its
/// `at_rest_sha256`, at its `cohort_scope`. The table is a union (first
/// write wins). Projecting a row authorizes nothing: [`fetch_sealed`] serves
/// only a live recipient as the Kernel reads it. `false` when `row` is no
/// content grant row, or (v62.3.0, CIRISPersist#1323) one that does not
/// conclude: an earlier-shape row with no `recipient_key` is not read, and a
/// row whose voice is not seated or whose key is not the voice's concludes
/// nothing ([`crate::ask::key_grants`]). A row whose reading waits on rows
/// not held yet is projected: the serve gate still decides.
///
/// # Errors
/// [`GrantError`].
pub async fn project_grant_row<D>(dir: &D, row: &RowId) -> Result<bool, GrantError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(false);
    };
    let Some(payload) = p.payload.as_ref() else {
        return Ok(false);
    };
    if text_of(payload, "dimension") != Some(CONTENT_GRANT_DIMENSION) {
        return Ok(false);
    }
    let sha = match payload.get_text("at_rest_sha256") {
        Some(Value::Array(a)) => a.get(1).and_then(Value::as_bytes),
        Some(Value::Bytes(b)) => Some(b.as_slice()),
        _ => None,
    };
    let Some(Ok(sha)) = sha.map(<[u8; 32]>::try_from) else {
        return Ok(false);
    };
    let (Some(alg), Some(Value::Bytes(wrapped)), Some(scope)) = (
        text_of(payload, "wrap_algorithm"),
        payload.get_text("wrapped_dek"),
        text_of(payload, "cohort_scope"),
    ) else {
        return Ok(false);
    };
    let Ok(wrapped) = std::str::from_utf8(wrapped) else {
        return Ok(false);
    };
    // v62.3.0 (CIRISPersist#1323) — the wrap is to `recipient_key`; a row
    // without one (the earlier shape) is not read, and a row the roster voids
    // (`ask::key_grants`) is not projected. A row whose reading WAITS on rows
    // not held yet is projected: nothing re-reads it later, and the table
    // authorizes nothing (`fetch_sealed` serves a wrap only to a key the
    // Kernel reads as a live recipient now).
    use crate::ask::key_grants::{grant_reading, GrantReading};
    let Some(key) = text_of(payload, "recipient_key") else {
        return Ok(false);
    };
    match grant_reading(dir, row).await {
        Ok(GrantReading::Concludes { .. }) | Err(AskError::Waiting { .. }) => {}
        Ok(_) => return Ok(false),
        Err(e) => return Err(e.into()),
    }
    dir.put_at_rest_grant(&sha, key, alg, wrapped, scope)
        .await?;
    Ok(true)
}

/// **The cohort whose recipients an admitted row may have changed**, by its
/// family: an `identity:occurrence` (a device added) or
/// `identity:occurrence_revocation` names its `identity_key_id`; a
/// `membership:*` stage row or a roster row of a family names its
/// `family_id`. `None` for any other row. A hint for which walk to run, never
/// an answer: [`regrant`] asks the Kernel who the recipients are.
#[must_use]
pub fn cohort_touched(row: &PRow) -> Option<Cohort> {
    let payload = row.payload.as_ref()?;
    if row.family == crate::federation::edition2::occurrence::OCCURRENCE_FAMILY
        || text_of(payload, "occurrence_key_id").is_some()
    {
        return text_of(payload, "identity_key_id").map(|i| Cohort::Person(i.to_owned()));
    }
    let family = text_of(payload, "family_id")?;
    let is_roster = text_of(payload, "dimension")
        .is_some_and(|d| d.starts_with("membership:") || d.starts_with("group:"))
        || row.family.starts_with("membership:")
        || row.family.starts_with("group:");
    is_roster.then(|| Cohort::Family(family.to_owned()))
}
