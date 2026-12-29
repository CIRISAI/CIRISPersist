//! Fold records and their reads, roster proposals.
#![allow(unused_variables)] // until the last "not yet" here has gone
use std::collections::BTreeSet;

use ceg_store::log::Change;
use ceg_store::Error as StoreError;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use super::held::Statements;
use super::{not_yet, spaces, CegBackend, CegStore};
use crate::ask::rows::decode_statement;
use crate::federation::edition2::fold::{FoldState, HeldReason, MAX_HELD_PAGE};
use crate::federation::edition2::halt::{FAMILY_LIFECYCLE, INVOCATION_FAMILIES};
use crate::federation::edition2::names::RowId;

/// What the fold said of a row, as it is kept: SQLite's line in `ceg_fold_state` and its lines in `ceg_fold_reads`.
/// It cannot be worked out from statements. `design/ceg-store/step2/KEYS.md`, section 4.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Fold {
    family: String,
    tier: String,
    replicated: bool,
    plane: String,
    slot: String,
    /// `None`: concluded.
    held: Option<Hold>,
    /// What the last evaluation read. No function that is written asks for it, and it could not be made again.
    reads: BTreeSet<String>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Hold {
    reason: String,
    detail: String,
    /// This device's clock when the row was first held for this reason, POSIX microseconds.
    since_us: i64,
}

impl Fold {
    fn state(self, row_id: RowId) -> FoldState {
        let held = self.held.map(|h| HeldReason {
            row_id,
            family: self.family.clone(),
            tier: self.tier.clone(),
            replicated: self.replicated,
            plane: self.plane.clone(),
            reason: h.reason,
            detail: h.detail,
            since_us: h.since_us,
        });
        FoldState {
            row_id,
            family: self.family,
            tier: self.tier,
            replicated: self.replicated,
            plane: self.plane,
            slot: self.slot,
            held,
        }
    }
}

/// The fold record of a row. **Where there is none, Persist takes a genesis bundle as concluded.**
fn fold_of(store: &CegStore, row: &RowId) -> Result<Option<Fold>, StoreError> {
    let fact = store.fact(spaces::FOLD, &row.0)?;
    fact.map(|f| decode(&f)).transpose()
}

fn state_of(store: &CegStore, row: &RowId) -> Result<Option<FoldState>, StoreError> {
    Ok(fold_of(store, row)?.map(|f| f.state(*row)))
}

/// The rows with a fold record in this slot that are held, or concluded, in order of their ids. It walks over all
/// records, and they are few: only genesis bundles and the accord's rows have one (`KEYS.md`, section 2).
/// The same. `None`: there is a record, it cannot be read, and the row is one **of an accord's own families**, so the answer is that there
/// is none. A question about an accord reads the records of all its halts, and with an error for one of them no later halt would be
/// taken in. For a row of any other family it is an error.
fn state_or_damaged(s: &Statements, row: &RowId) -> Result<Option<Option<FoldState>>, StoreError> {
    match state_of(s.store, row) {
        Err(e @ (StoreError::Damaged { .. } | StoreError::Io(_))) => {
            let statement = s.voice(row)?.and_then(|b| decode_statement(&b).ok());
            let family = statement.map(|st| st.family).unwrap_or_default();
            if family == FAMILY_LIFECYCLE || INVOCATION_FAMILIES.contains(&&family[..]) {
                Ok(None)
            } else {
                Err(e)
            }
        }
        state => state.map(Some),
    }
}

fn in_slot(store: &CegStore, slot: &str, held: bool) -> Result<Vec<RowId>, StoreError> {
    let (mut rows, mut from) = (vec![], vec![]);
    loop {
        let keys = store.facts(spaces::FOLD, &from, MAX_HELD_PAGE as usize)?;
        let Some(last) = keys.last() else {
            return Ok(rows);
        };
        from = just_after(last);
        for key in keys {
            let row = <[u8; 32]>::try_from(&key[..])
                .map(RowId)
                .map_err(|_| StoreError::Invalid("a fold record under no row"))?;
            // A damaged record says nothing of its slot, so it may be of this one: an error for every slot.
            let fold = fold_of(store, &row)?;
            rows.extend(
                fold.is_some_and(|f| f.slot == slot && f.held.is_some() == held)
                    .then_some(row),
            );
        }
    }
}

/// Is this row held with a reason, so that it concludes nothing? For `drop_held_row`.
pub(super) fn waits(store: &CegStore, row: &RowId) -> Result<bool, StoreError> {
    Ok(fold_of(store, row)?.is_some_and(|f| f.held.is_some()))
}

/// The change that deletes a row's fold record, for whoever drops the row. It does no harm if there is none.
pub(super) fn forget(row: &RowId) -> Change<'_> {
    Change {
        space: spaces::FOLD,
        key: &row.0,
        value: None,
    }
}

/// **For a write only:** the value that it is about to replace. One that is damaged is as good as none here, for the write is
/// what mends it. A read must never take this: it hands `Damaged` on, or a lost fact would read as "none".
///
/// What the write then does not know of the old value, and why that is safe:
///
/// | write | what is lost | why it is safe |
/// |---|---|---|
/// | a fold record | since when the row is held | the caller gives all else, and no rule reads that time |
/// | a key, a revocation | its place in the order of serving, or among those with one instant | the caller gives all else |
/// | the last place in that order | whether the clock went back since | no function reads the order yet |
/// | to which subject a revocation's id belongs | that the id was held | no door gives an id a second subject |
/// | an answer to a removal request | when it was first given | nobody reads that time |
pub(super) fn before<T>(found: Result<Option<T>, StoreError>) -> Result<Option<T>, StoreError> {
    match found {
        Err(StoreError::Damaged { .. }) => Ok(None),
        found => found,
    }
}

/// A fact as it is kept, in JSON.
pub(super) fn encode<T: Serialize>(fact: &T) -> Result<Vec<u8>, StoreError> {
    serde_json::to_vec(fact).map_err(|_| StoreError::Invalid("a fact that cannot be written"))
}

pub(super) fn decode<T: DeserializeOwned>(fact: &[u8]) -> Result<T, StoreError> {
    serde_json::from_slice(fact)
        .map_err(|_| StoreError::Invalid("a fact in a form this version does not know"))
}

/// The least key after this one.
pub(super) fn just_after(key: &[u8]) -> Vec<u8> {
    [key, &[0]].concat()
}

impl CegBackend {
    // FederationDirectory

    pub(crate) async fn put_fold_record(
        &self,
        rec: &crate::federation::edition2::fold::FoldRecord,
    ) -> Result<(), crate::federation::Error> {
        let rec = rec.clone();
        self.statements("put_fold_record", move |s| {
            // it looks before it writes, and who drops a held row asks this record first
            let _lock = s.lock();
            let there = before(fold_of(s.store, &rec.row_id))?;
            let old = there.as_ref().and_then(|f| f.held.as_ref());
            let held = rec.held.map(|(reason, detail)| Hold {
                since_us: match old {
                    Some(old) if old.reason == reason => old.since_us,
                    _ => crate::host::clock::now().timestamp_micros(),
                },
                reason,
                detail,
            });
            let now = Fold {
                family: rec.family,
                tier: rec.tier,
                replicated: rec.replicated,
                plane: rec.plane,
                slot: rec.slot,
                held,
                reads: rec.reads,
            };
            if there.as_ref() != Some(&now) {
                s.store.change(&[Change {
                    space: spaces::FOLD,
                    key: &rec.row_id.0,
                    value: Some(&encode(&now)?),
                }])?;
            }
            Ok(())
        })
        .await
    }

    pub(crate) async fn fold_held(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<crate::federation::edition2::fold::HeldReason>, crate::federation::Error>
    {
        let (row, absence) = (*row_id, self.absence());
        self.statements("fold_held", move |s| {
            let state = match state_or_damaged(&s, &row)? {
                Some(state) => state,
                None => {
                    absence.left_out("fold_held");
                    return Ok(None);
                }
            };
            if state.is_none() {
                absence.may_lack("fold_held");
            }
            Ok(state.and_then(|f| f.held))
        })
        .await
    }

    pub(crate) async fn fold_held_page(
        &self,
        after: Option<&crate::federation::edition2::names::RowId>,
        limit: u32,
    ) -> Result<Vec<crate::federation::edition2::fold::HeldReason>, crate::federation::Error> {
        let (after, absence) = (after.copied(), self.absence());
        self.store("fold_held_page", move |store| {
            // a page with rows in it can lack one too
            absence.may_lack("fold_held_page");
            let limit = limit.min(MAX_HELD_PAGE) as usize;
            let mut from = after.map_or_else(Vec::new, |a| just_after(&a.0));
            let mut page = vec![];
            // Concluded rows are walked over: few rows have a record, and most of those are held.
            while page.len() < limit {
                let keys = store.facts(spaces::FOLD, &from, MAX_HELD_PAGE as usize)?;
                let Some(last) = keys.last() else { break };
                from = just_after(last);
                for key in keys {
                    let row = <[u8; 32]>::try_from(&key[..])
                        .map(RowId)
                        .map_err(|_| StoreError::Invalid("a fold record under no row"))?;
                    page.extend(state_of(store, &row)?.and_then(|f| f.held));
                    if page.len() == limit {
                        break;
                    }
                }
            }
            Ok(page)
        })
        .await
    }

    pub(crate) async fn fold_dependents(
        &self,
        read_keys: &[String],
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        not_yet("fold_dependents")
    }

    pub(crate) async fn fold_state(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<crate::federation::edition2::fold::FoldState>, crate::federation::Error>
    {
        let (row, absence) = (*row_id, self.absence());
        self.statements("fold_state", move |s| {
            let state = match state_or_damaged(&s, &row)? {
                Some(state) => state,
                None => {
                    absence.left_out("fold_state");
                    return Ok(None);
                }
            };
            if state.is_none() {
                absence.may_lack("fold_state");
            }
            Ok(state)
        })
        .await
    }

    pub(crate) async fn put_fold_reason(
        &self,
        row_id: &crate::federation::edition2::names::RowId,
        held: Option<(String, String)>,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("put_fold_reason")
    }

    pub(crate) async fn fold_slot_rows(
        &self,
        slot: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        let slot = slot.to_owned();
        // its one caller, `fold::bytes_servable`, asks `fold_slot_held` next
        let absence = self.absence();
        self.store("fold_slot_rows", move |store| {
            absence.may_lack("fold_slot_rows");
            Ok(in_slot(store, &slot, false)?)
        })
        .await
    }

    pub(crate) async fn fold_slot_held(
        &self,
        slot: &str,
    ) -> Result<bool, crate::federation::Error> {
        let (slot, absence) = (slot.to_owned(), self.absence());
        self.store("fold_slot_held", move |store| {
            let held = !in_slot(store, &slot, true)?.is_empty();
            if !held {
                // on a "no" bytes are served
                absence.may_lack("fold_slot_held");
            }
            Ok(held)
        })
        .await
    }

    pub(crate) async fn fold_slot_all_rows(
        &self,
        slot: &str,
    ) -> Result<Vec<crate::federation::edition2::names::RowId>, crate::federation::Error> {
        not_yet("fold_slot_all_rows")
    }

    pub(crate) async fn fold_any_refolding(&self) -> Result<bool, crate::federation::Error> {
        not_yet("fold_any_refolding")
    }

    pub(crate) async fn note_accord_skip(
        &self,
        feed: &crate::federation::edition2::accord_rescan::FeedPosition,
        at_ms: i64,
    ) -> Result<(), crate::federation::Error> {
        not_yet("note_accord_skip")
    }

    pub(crate) async fn accord_skips(
        &self,
    ) -> Result<
        Vec<crate::federation::edition2::accord_rescan::AccordRescan>,
        crate::federation::Error,
    > {
        not_yet("accord_skips")
    }

    pub(crate) async fn clear_accord_skip(
        &self,
        plane: &str,
        peer: &str,
        from_position: &str,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("clear_accord_skip")
    }

    pub(crate) async fn unconclude_attestation(
        &self,
        attestation_id: &str,
    ) -> Result<bool, crate::federation::Error> {
        not_yet("unconclude_attestation")
    }

    pub(crate) async fn note_self_roster_proposal(
        &self,
        proposal_id: &str,
        identity_key_id: &str,
        received_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::federation::self_roster::SelfRosterReceipt, crate::federation::Error> {
        not_yet("note_self_roster_proposal")
    }

    pub(crate) async fn vote_window_first_held(
        &self,
        action_id: &str,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>, crate::federation::Error> {
        not_yet("vote_window_first_held")
    }

    pub(crate) async fn list_open_self_roster_proposals(
        &self,
        identity_key_id: Option<&str>,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        not_yet("list_open_self_roster_proposals")
    }

    pub(crate) async fn list_settled_self_roster_proposals(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        not_yet("list_settled_self_roster_proposals")
    }

    pub(crate) async fn settle_self_roster_proposal(
        &self,
        proposal_id: &str,
        outcome: &str,
        settled_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        not_yet("settle_self_roster_proposal")
    }

    pub(crate) async fn note_edition2_roster_proposal(
        &self,
        row_id_hex: &str,
        identity_key_id: &str,
        received_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<crate::federation::self_roster::SelfRosterReceipt, crate::federation::Error> {
        not_yet("note_edition2_roster_proposal")
    }

    pub(crate) async fn list_open_edition2_roster_proposals(
        &self,
        identity_key_id: Option<&str>,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        not_yet("list_open_edition2_roster_proposals")
    }

    pub(crate) async fn list_settled_edition2_roster_proposals(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        // Nobody can write a receipt here: `note_edition2_roster_proposal` and `store_edition2_occurrence` are not
        // written, and Persist calls neither. Who writes one of them writes this read with it, and so does the mover
        // of step 4, for an older store can have receipts (`KEYS.md`, section 5).
        Ok(vec![])
    }

    pub(crate) async fn edition2_roster_proposal(
        &self,
        row_id_hex: &str,
    ) -> Result<Option<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        not_yet("edition2_roster_proposal")
    }

    pub(crate) async fn settle_edition2_roster_proposal(
        &self,
        row_id_hex: &str,
        outcome: &str,
        settled_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        not_yet("settle_edition2_roster_proposal")
    }

    pub(crate) async fn cosign_receipt(
        &self,
        quorum_key: &str,
    ) -> Result<Option<crate::federation::cosign::CosignReceipt>, crate::federation::Error> {
        not_yet("cosign_receipt")
    }

    pub(crate) async fn list_open_cosign_receipts(
        &self,
    ) -> Result<Vec<crate::federation::cosign::CosignReceipt>, crate::federation::Error> {
        not_yet("list_open_cosign_receipts")
    }

    pub(crate) async fn settle_cosign_receipt(
        &self,
        quorum_key: &str,
        outcome: &str,
        settled_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        not_yet("settle_cosign_receipt")
    }

    pub(crate) async fn list_cosign_signatures(
        &self,
        quorum_key: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::Error> {
        not_yet("list_cosign_signatures")
    }

    pub(crate) async fn note_cosign_alias(
        &self,
        alias_attestation_id: &str,
        quorum_key: &str,
        held_attestation_id: &str,
    ) -> Result<(), crate::federation::Error> {
        not_yet("note_cosign_alias")
    }

    pub(crate) async fn list_cosign_aliases(
        &self,
        quorum_key: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::Error> {
        not_yet("list_cosign_aliases")
    }

    pub(crate) async fn cosign_alias(
        &self,
        attestation_id: &str,
    ) -> Result<Option<(String, String)>, crate::federation::Error> {
        not_yet("cosign_alias")
    }
}
