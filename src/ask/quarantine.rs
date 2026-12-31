//! v63.7.0 (CIRISPersist#1369; CC 3.1.9.2) — **what a standing quarantine keeps
//! from going out.** A holder of `slash` quarantines a member in a room
//! ([`super::moderation::quarantine_withhold`]); while that stands, a node serves
//! no peer a row the member issued in that room, nor a blob only such rows name.
//! The node keeps what it holds, and the member's key record, roster rows and
//! every quarantine row still travel, so a release always arrives.
//!
//! The rule is the Kernel's (`quarantine::Reader`). This module finds the markers
//! about a row's issuer in the row's room, which is almost always none, and only
//! then gathers the room and asks. A marker that is not whole, or whose signer is
//! not shown to hold the duty, withholds nothing and makes no row wait.

use crate::ask::rows::{self, Loaded};
use crate::ask::seats::{self, AskError};
use crate::federation::edition2::names::RowId;
use crate::federation::FederationDirectory;
use crate::present::k5::quarantine::{Group, QuarantineRow, Reader, Withheld};
use crate::present::{Id, Key, PRow};
use ciris_verify_core::cde::Value;
use ciris_verify_core::namespace_match::family_id;
use sha2::{Digest as _, Sha256};
use std::sync::Arc;

impl QuarantineRow for PRow {
    /// The `iss` of the row's presenting voice, proven at the door: a person's
    /// device states the person.
    fn issuer(&self) -> &Key {
        self.voices.first().map_or(&self.signer, |v| &v.iss)
    }

    fn family_name(&self) -> Option<&str> {
        Some(&self.family)
    }
}

/// One held marker: its row, the key it is about, the room it is placed in.
#[derive(Clone, Debug)]
struct Marker {
    row: RowId,
    about: Key,
    room: String,
}

fn room_of(r: &PRow) -> Option<&str> {
    let p = r.payload.as_ref()?;
    p.get_text("community_id")
        .or_else(|| p.get_text("family_id"))
        .and_then(Value::as_text)
}

/// Every marker this node holds, kept until the store changes: a serve door asks
/// once per row and peer.
async fn markers<D>(dir: &D) -> Result<Arc<Vec<Marker>>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let key: [u8; 32] = Sha256::digest(b"ask::quarantine::markers").into();
    if let Some(kept) = rows::made_here::<Vec<Marker>>(&key) {
        return Ok(kept);
    }
    let mut out = Vec::new();
    for row in dir
        .edition2_rows_of_family(&family_id(seats::P_QUARANTINE))
        .await
        .map_err(|e| AskError::Directory(Box::new(e)))?
    {
        if let Loaded::Row(r) = rows::load_row(dir, &row).await? {
            if let Some(room) = room_of(&r) {
                out.push(Marker {
                    row,
                    about: r.sub.clone(),
                    room: room.to_owned(),
                });
            }
        }
    }
    let out = Arc::new(out);
    rows::make_here(key, &out);
    Ok(out)
}

/// **Does a standing quarantine withhold `row` from every peer?** The Kernel's
/// answer: `Free`, `Withheld` by the marker named, or `Waits` on what the row's
/// own placement needs.
///
/// # Errors
/// [`AskError`] for a storage failure.
pub async fn withheld<D>(dir: &D, row: &RowId) -> Result<Withheld<Id>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    rows::held(dir, Box::pin(withheld_read(dir, row))).await
}

async fn withheld_read<D>(dir: &D, row: &RowId) -> Result<Withheld<Id>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let all = markers(dir).await?;
    if all.is_empty() {
        return Ok(Withheld::Free);
    }
    let Loaded::Row(r) = rows::load_row(dir, row).await? else {
        return Ok(Withheld::Free);
    };
    let Some(room) = room_of(&r) else {
        return Ok(Withheld::Free);
    };
    let about: Vec<RowId> = all
        .iter()
        .filter(|m| m.about == *r.issuer() && m.room == room)
        .map(|m| m.row)
        .collect();
    if about.is_empty() {
        return Ok(Withheld::Free);
    }
    let Some(gid) = seats::group_id32(room) else {
        return Ok(Withheld::Free);
    };
    // The markers alone first, each by itself: one that cannot be read, a
    // stranger's among them, must neither withhold nor hide one that stands.
    let mut stands = Vec::new();
    let mut unread = false;
    let mut may_stand = None;
    for m in about {
        match super::moderation::lone_act_in_force(dir, &gid, &m).await {
            Ok(true) => stands.push(m),
            Ok(false) => {}
            Err(e) if super::key_grants::is_storage_failure(&e) => return Err(e),
            Err(AskError::UndecidedAt { what, row }) if what == seats::WHAT_UNREAD_ABOUT => {
                may_stand = Some(row);
            }
            Err(_) => unread = true,
        }
    }
    if let Some(w) = may_stand.filter(|_| stands.is_empty()) {
        return Ok(Withheld::Waits(w));
    }
    if stands.is_empty() {
        // Where the room itself cannot be read, no marker in it can be, one that stands among
        // them: the row waits for the room, as its placement does.
        if unread {
            if let Err(AskError::Waiting { lacks, .. }) = seats::concluded_room(dir, &gid).await {
                return Ok(Withheld::Waits(lacks.first().copied().unwrap_or(*row)));
            }
        }
        return Ok(Withheld::Free);
    }
    let mut seed = stands.clone();
    seed.push(*row);
    let cr = match seats::concluded_room_with(dir, &gid, seed).await {
        Ok(cr) => cr,
        Err(e) if super::key_grants::is_storage_failure(&e) => return Err(e),
        // A marker stands and the row's own past is not all here: which of the
        // free kinds it is cannot be told, so it is not served yet.
        Err(AskError::Waiting { lacks, .. }) => {
            return Ok(Withheld::Waits(lacks.first().copied().unwrap_or(*row)))
        }
        Err(_) => return Ok(Withheld::Waits(*row)),
    };
    let founding = cr.room();
    // The row and the markers asked about are placed in this one room.
    let placed = |_: &Id| Group::In(founding);
    Ok(cr.ask(|c, spec, law| Reader::new(c, law, spec, None).withheld(row, &placed)))
}
