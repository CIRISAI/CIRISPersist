//! 63.3.0 (CC 3.4, "A node's refusal of a peer") — **the refusal door**: a
//! row from a peer this node refuses is not taken, with the text's two
//! exceptions.
//!
//! The text: "The node still takes every row of a room both are in, and the
//! rows it needs to read what it holds. A row is from the peer where its
//! signer is the peer, a device of theirs or a node they own, and never by
//! who carries it. A room both are in is one the node's person is seated in,
//! and the row's signer is seated at the head the row names. A row the node
//! needs is one of three kinds. The first is a row that a row the node holds
//! names. The second is a row that ends something the node holds: a
//! withdrawal, a revocation, an eviction, an erasure or a takedown. The third
//! is a key record, a roster row or an owner-binding of the peer or of a node
//! they own. A node whose owner is undecided is the peer's only while a held
//! binding names the peer as its owner, and its rows wait."
//!
//! Persist composes the answer from the Kernel's readings
//! ([`claims::refused_at`]) until the Kernel reads `refused_at` itself
//! (planned for Kernel 0.9.0). A refused row is refused and nothing of it is
//! kept; the refusal is the node's own record, never a verdict on the peer,
//! so a host MUST NOT relay its reason to the sender. A row whose signer
//! cannot be told yet waits: it is answered with the retryable
//! unknown-signer error and nothing is kept, so the sender offers it again.

use crate::ask::claims::{self, RefusedAt};
use crate::ask::rows;
use crate::ask::seats::{self, AskError};
use crate::federation::edition2::door::AdmittedRow;
use crate::federation::edition2::names::RowId;
use crate::federation::{Error, FederationDirectory};
use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;

/// The plane named on a refusal or a wait of this door.
const PLANE: &str = "edition2";

/// The family of every `config:{scope}` row: a refusal of one peer and the
/// legacy `config:admission` set alike. No such row about the node, and the
/// node refuses no one: the door's one cheap read for every other row.
const CONFIG: &str = "config:{scope}";

/// The row families a node takes from a refused peer because it needs them
/// to read what it holds (the text's third kind): a key record, a roster row
/// (a device's add to a person's list, a delegation) and an owner binding. A
/// key's own revocation, and a device's removal, end a held row and are taken
/// as endings (the second kind).
const NEEDED_FAMILIES: [&str; 5] = [
    "key:record",
    "identity:occurrence",
    "self:delegates_to",
    "self:delegates_to:agent_occurrence",
    "ownership:{relation}:{target_kind}:{version}",
];

/// A vote on a change of a list: a roster row where the list is the peer's
/// own (its `sub` is the peer, or the signer's own self).
const ROSTER_VOTE_FAMILY: &str = "objection:{state}";

/// The families whose row ends something it names (the text's second kind,
/// beside every `withdraws` / `recants`): a revocation and a takedown. An
/// erasure is a withdrawal; an eviction is a roster row.
const ENDING_FAMILIES: [&str; 4] = [
    "key:revocation",
    "revocation:{entity_type}:{reason}",
    "identity:occurrence_revocation",
    "takedown_notice:{basis}",
];

/// Whether the door still takes a refused peer's row.
enum Taken {
    /// One of the two exceptions holds.
    Yes,
    /// Neither does.
    No,
    /// It cannot be told yet: the rows the answer waits on.
    Waits(Vec<RowId>),
}

/// **Refuse a row from a peer this node refuses** (CC 3.4), between the
/// proof of the row and its keep. `row` is the admitted row; its `iss` is the
/// signer the door proved. `Ok(())` takes it.
///
/// # Errors
/// [`crate::federation::malformed_row::REFUSED_PEER`] for a refused row; the
/// retryable unknown-signer error naming what a row waits on; directory
/// failures.
pub(crate) async fn refuse_refused_peer<D>(dir: &D, row: &AdmittedRow) -> Result<(), Error>
where
    D: FederationDirectory + ?Sized,
{
    // A directory that cannot say who it is refuses no one: no refusal is
    // about it.
    let Some(me) = dir.node_key_id() else {
        return Ok(());
    };
    if row.iss == me {
        return Ok(());
    }
    if rows::rows_about_in_family(dir, &family_id(CONFIG), &me)
        .await
        .map_err(gather)?
        .is_empty()
    {
        return Ok(());
    }
    let (peer, waits) = match claims::refused_at(dir, &me, &row.iss).await {
        Ok(RefusedAt::No) => return Ok(()),
        Ok(RefusedAt::Refused { peer, .. }) => (Some(peer), Vec::new()),
        Ok(RefusedAt::Waiting(w)) => (None, w),
        Err(AskError::Waiting { lacks, .. }) => (None, lacks),
        Err(e) => return Err(ask(e)),
    };
    match taken_anyway(dir, &me, row, peer.as_deref())
        .await
        .map_err(ask)?
    {
        Taken::Yes => Ok(()),
        Taken::Waits(lacks) => Err(waiting(&lacks)),
        Taken::No => match peer {
            Some(_) => Err(Error::malformed_row(
                PLANE,
                crate::federation::malformed_row::REFUSED_PEER,
                "not taken by this node (CC 3.4)",
            )),
            None => Err(waiting(&waits)),
        },
    }
}

/// The two exceptions, for a row whose signer resolves to a refused peer (or
/// cannot be told yet).
async fn taken_anyway<D>(
    dir: &D,
    me: &str,
    row: &AdmittedRow,
    peer: Option<&str>,
) -> Result<Taken, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let pattern = crate::present::kind::registry_pattern(&row.family);
    // The third kind: a key record, a roster row or an owner binding. The
    // signer already resolves to the peer, so the row is the peer's own or
    // that of a node they own.
    if NEEDED_FAMILIES.contains(&pattern.as_str()) {
        return Ok(Taken::Yes);
    }
    if pattern == ROSTER_VOTE_FAMILY && (row.sub == row.iss || Some(row.sub.as_str()) == peer) {
        return Ok(Taken::Yes);
    }
    // The first kind: a row that a held row names.
    if !rows::rows_naming(dir, &row.row_id).await?.is_empty() {
        return Ok(Taken::Yes);
    }
    // The second kind: a row that ends something held.
    if ends_something_held(dir, row, &pattern).await? {
        return Ok(Taken::Yes);
    }
    // A room both are in.
    room_both_are_in(dir, me, row).await
}

/// Whether `row` ends a row (or a key record) this node holds.
async fn ends_something_held<D>(dir: &D, row: &AdmittedRow, pattern: &str) -> Result<bool, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let ending = matches!(row.row_type.as_str(), "withdraws" | "recants")
        || ENDING_FAMILIES.contains(&pattern);
    if !ending {
        return Ok(false);
    }
    for n in &row.names {
        if !dir
            .edition2_voices(&n.row)
            .await
            .map_err(|e| AskError::Directory(Box::new(e)))?
            .is_empty()
        {
            return Ok(true);
        }
    }
    // A key's revocation names no row: it ends the key whose record is held.
    if pattern == "key:revocation" {
        let held = dir
            .edition2_statements_about(
                crate::federation::edition2::emit::KEY_RECORD_FAMILY,
                &row.sub,
            )
            .await
            .map_err(|e| AskError::Directory(Box::new(e)))?;
        return Ok(!held.is_empty());
    }
    Ok(false)
}

/// A room both are in: the node's person (its owner, or the node itself) is
/// seated in the room the row names, and the row's signer is seated there.
///
/// Read at the room's concluded roster: CC 3.4 reads the signer's seat at the
/// head the row names, which the Kernel's 0.9.0 `refused_at` reads; until
/// then a row whose signer is seated now and whose node's person is seated
/// now is taken.
async fn room_both_are_in<D>(dir: &D, me: &str, row: &AdmittedRow) -> Result<Taken, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(room) = ["group", "community_id", "family_id"].iter().find_map(|m| {
        row.payload
            .get_text(m)
            .and_then(Value::as_text)
            .map(str::to_owned)
    }) else {
        return Ok(Taken::No);
    };
    let Some(gid) = seats::group_id32(&room) else {
        return Ok(Taken::No);
    };
    let cr = match seats::concluded_room(dir, &gid).await {
        Ok(c) => c,
        Err(AskError::Waiting { lacks, .. }) => return Ok(Taken::Waits(lacks)),
        Err(AskError::Undecided { .. } | AskError::UndecidedAt { .. }) => return Ok(Taken::No),
        Err(e) => return Err(e),
    };
    let seated = |k: &str| {
        cr.keys_of()
            .iter()
            .any(|(who, keys)| who == k || keys.contains(k))
    };
    if !seated(&row.iss) {
        return Ok(Taken::No);
    }
    if seated(me) {
        return Ok(Taken::Yes);
    }
    let owner = claims::refusals_in_force(dir, me).await?.owner;
    Ok(if owner.as_deref().is_some_and(seated) {
        Taken::Yes
    } else {
        Taken::No
    })
}

/// The retryable wait: nothing kept, the sender offers the row again.
fn waiting(lacks: &[RowId]) -> Error {
    let named = lacks.first().map_or_else(
        || "<refusal reading>".to_owned(),
        |r| format!("row:{}", r.hex()),
    );
    Error::unknown_signer(&named, PLANE)
}

fn gather(e: rows::Error) -> Error {
    ask(AskError::Gather(e))
}

/// A reading's failure, as the door's error.
fn ask(e: AskError) -> Error {
    match e {
        AskError::Directory(d) => *d,
        AskError::Gather(rows::Error::Directory(d)) => *d,
        AskError::Waiting { lacks, .. } => waiting(&lacks),
        e => Error::Backend(format!("refusal reading: {e}")),
    }
}
