//! The receive door for an ADDRESSED row (CC 5.4.6, CC 6.1.9): an owner
//! binding, an `identity:occurrence` or its `identity:occurrence_revocation`
//! at `cohort_scope: self` that names one contact in a signed `for_key_id`.
//! There is no `addressed` scope word: the Kernel places the row from its
//! `for_key_id` (`audience::place`), and the audience is the signer's self and
//! that contact. A node that is in neither refuses the row
//! (`federation_addressed_not_recipient`) and keeps nothing.
//!
//! "Self" here is what the seat lane reads: this node is the signer's, or its
//! one live owner is the signer or a key of the signer's person, or it shares
//! the signer's owner. The contact is the key named, or a node whose one live
//! owner is that contact or a key of the contact's person.
//!
//! A directory that holds no identity of its own ([`FederationDirectory::node_key_id`]
//! `None`) is no recipient: it refuses (fail closed).

use crate::ask::audience::{live_owner_of, OWNERSHIP_PREFIX};
use crate::federation::edition2::liveness::statement_parts;
use crate::federation::edition2::names::RowId;
use crate::federation::{malformed_row, Error, FederationDirectory};
use crate::present::Key;
use ciris_verify_core::namespace_match::family_id;
use std::collections::BTreeSet;

/// The plane the refusal names.
pub const PLANE: &str = "addressed";

fn addressed_families() -> [String; 3] {
    [
        family_id(OWNERSHIP_PREFIX),
        family_id("identity:occurrence"),
        family_id("identity:occurrence_revocation"),
    ]
}

/// Is `key` this person's, or the person's own identity? `person` is any of
/// the person's keys.
async fn of_one_person<D>(dir: &D, person: &Key, key: &Key) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    if person == key {
        return Ok(true);
    }
    let root = crate::ask::seats::person_of_key(dir, person, crate::ask::seats::Reader::Everyone)
        .await
        .map_err(|e| Error::Backend(format!("addressed: {e}")))?
        .unwrap_or_else(|| person.clone());
    let mut keys: BTreeSet<Key> = crate::ask::seats::person_keys(dir, &root)
        .await
        .map_err(|e| Error::Backend(format!("addressed: {e}")))?;
    keys.insert(root);
    Ok(keys.contains(key))
}

/// Is `me` in `who`'s self (the key itself, a node `who`'s person owns, or a
/// node that shares `who`'s owner)?
async fn in_selfs_of<D>(dir: &D, me: &Key, who: &Key) -> Result<bool, Error>
where
    D: FederationDirectory + ?Sized,
{
    if me == who {
        return Ok(true);
    }
    let owner_of = |k: &Key| {
        let k = k.clone();
        async move {
            live_owner_of(dir, &k)
                .await
                .map_err(|e| Error::Backend(format!("addressed: {e}")))
        }
    };
    let Some(mine) = owner_of(me).await? else {
        return Ok(false);
    };
    if of_one_person(dir, &mine, who).await? {
        return Ok(true);
    }
    // `who` is itself a node of the same self (the audience read's reading).
    let backend =
        |e: crate::ask::audience::AudienceError| Error::Backend(format!("addressed: {e}"));
    let person = crate::ask::audience::person_of_owner(dir, &mine)
        .await
        .map_err(backend)?;
    Ok(crate::ask::audience::self_nodes_of(dir, &person)
        .await
        .map_err(backend)?
        .contains(who))
}

/// Refuse a received addressed row this node is not a recipient of.
///
/// # Errors
/// [`malformed_row::FEDERATION_ADDRESSED_NOT_RECIPIENT`]; directory reads.
pub async fn refuse_not_recipient<D>(dir: &D, statement: &[u8]) -> Result<(), Error>
where
    D: FederationDirectory + ?Sized,
{
    let Some((family, _)) = crate::federation::edition2::emit::family_of_statement(statement)
    else {
        return Ok(());
    };
    if !addressed_families().contains(&family) {
        return Ok(());
    }
    let Some((protected, payload)) = statement_parts(statement) else {
        return Ok(());
    };
    let text = |k: &str| payload.get_text(k).and_then(|v| v.as_text());
    let (Some(contact), Some("self")) = (text("for_key_id"), text("cohort_scope")) else {
        return Ok(());
    };
    // v62.1.1 (CIRISPersist#1315) — a statement of a row this node ALREADY
    // holds a voice of. A voice is held only where this door passed it or
    // this node signed it, and every statement of one row carries the same
    // `author`, `for_key_id` and scope, so the row is one this node is party
    // to and the test below has nothing new to ask. It must not be asked
    // again: it reads this node's owner, and while that reading waits (for
    // any reason) it answers "no owner", which refused the author's statement
    // of a row whose further voice was already held, for good.
    if let Some(row) = RowId::of_statement(statement) {
        if !dir.edition2_voices(&row).await?.is_empty() {
            return Ok(());
        }
    }
    // A directory that cannot say who it is is neither the signer's node nor
    // the contact: it holds no addressed row (fail closed). Every engine knows
    // its node key at construction and the capsule proxy answers a sentinel
    // that matches nothing, so no real host reaches this arm.
    let Some(me) = dir.node_key_id() else {
        return Err(Error::malformed_row(
            PLANE,
            malformed_row::FEDERATION_ADDRESSED_NOT_RECIPIENT,
            "this node cannot say who it is, so it is no recipient (CC 6.1.9)",
        ));
    };
    let voice = protected
        .get_int(15)
        .and_then(|c| c.get_int(1))
        .and_then(|v| v.as_text())
        .map(str::to_owned);
    // A voice this node itself signed is a row it is party to (Server#921: a
    // node's own voice over an addressed owner binding names the owner as
    // `author`, and while the binding is held in one voice the node's owner
    // reading waits, so the owner test below could not pass it).
    if voice.as_deref() == Some(me.as_str()) {
        return Ok(());
    }
    let signer = text("author").map(str::to_owned).or(voice);
    let contact = contact.to_owned();
    let recipient = in_selfs_of(dir, &me, &contact).await?
        || match &signer {
            Some(s) => in_selfs_of(dir, &me, s).await?,
            None => false,
        };
    if recipient {
        return Ok(());
    }
    Err(Error::malformed_row(
        PLANE,
        malformed_row::FEDERATION_ADDRESSED_NOT_RECIPIENT,
        format!("{me} is neither the signer's nor {contact}'s (CC 6.1.9)"),
    ))
}

#[cfg(test)]
mod tests {
    use crate::federation::edition2::payloads::{is_addressed_family_id, ADDRESSED_FAMILIES};
    use crate::present::k5::audience::{FamilyPlacement, Placement, FAMILIES};

    /// The families whose withdrawal may carry `for_key_id`
    /// (`payloads::ADDRESSED_FAMILIES`) are the Kernel's: every family whose
    /// placement cell admits `addressed`, but `mls:welcome`, which names its
    /// recipient in `sub`. The three families this door governs are among
    /// them.
    #[test]
    fn the_addressed_families_are_the_placement_tables() {
        let mut table: Vec<&str> = FAMILIES
            .iter()
            .filter(|(_, cell)| {
                matches!(cell, FamilyPlacement::Allowed(a) if a.contains(&Placement::Addressed))
            })
            .map(|(family, _)| *family)
            .filter(|family| *family != "mls:welcome")
            .collect();
        table.sort_unstable();
        let mut ours = ADDRESSED_FAMILIES.to_vec();
        ours.sort_unstable();
        assert_eq!(ours, table);
        for family in super::addressed_families() {
            assert!(is_addressed_family_id(&family), "{family}");
        }
    }
}
