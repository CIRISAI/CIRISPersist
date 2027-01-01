//! Fold records and their reads, roster proposals.
#![allow(unused_variables)] // until the last "not yet" here has gone
use std::collections::BTreeSet;

use ceg_store::log::Change;
use ceg_store::Error as StoreError;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::held::Statements;
use super::{not_yet, spaces, CegBackend, CegStore};
use crate::ask::rows::decode_statement;
use crate::federation::edition2::fold::{FoldState, HeldReason, MAX_HELD_PAGE};
use crate::federation::edition2::halt::{
    FAMILY_CONSTITUTIONAL, FAMILY_LIFECYCLE, INVOCATION_FAMILIES,
};
use crate::federation::edition2::names::RowId;

/// What the fold said of a row, as it is kept: SQLite's line in `ceg_fold_state` and its lines in `ceg_fold_reads`.
/// It cannot be worked out from statements. `design/ceg-store/step2/KEYS.md`, section 4.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Fold {
    pub(super) family: String,
    pub(super) tier: String,
    pub(super) replicated: bool,
    pub(super) plane: String,
    pub(super) slot: String,
    /// `None`: concluded.
    pub(super) held: Option<Hold>,
    /// What the last evaluation read. No function that is written asks for it, and it could not be made again.
    pub(super) reads: BTreeSet<String>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Hold {
    pub(super) reason: String,
    pub(super) detail: String,
    /// This device's clock when the row was first held for this reason, POSIX microseconds.
    pub(super) since_us: i64,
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

/// The key of a feed's watermark: SHA-256 over its plane and its peer, each behind its length, so that no two feeds share one and no text of the
/// host's lies in the key. The position is not in it: SQLite keeps one watermark for a plane and a peer, and the first position stays.
pub(super) fn skip_key(plane: &str, peer: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in [plane, peer] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

fn skip_of(
    store: &CegStore,
    key: &[u8],
) -> Result<Option<crate::federation::edition2::accord_rescan::AccordRescan>, StoreError> {
    store
        .fact(spaces::ACCORD_RESCAN, key)?
        .map(|f| decode(&f))
        .transpose()
}

/// What this node first held of a proposal to change a roster, as SQLite's line in `ceg_roster_proposals` has it. The instants are SQLite's
/// spelling (`first_held_instant_text`): fixed width at microseconds, so that text orders as time does.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Proposal {
    pub(super) identity_key_id: String,
    pub(super) received_at: String,
    pub(super) settled_at: Option<String>,
    pub(super) outcome: Option<String>,
}

/// An instant of a receipt, as SQLite's `first_held_instant_text` spells it.
pub(super) fn proposal_time(t: chrono::DateTime<chrono::Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()
}

/// A row id in 64 lowercase hex digits. SQLite matches the text of `row_id` as it is, and the doors write it so.
fn row_of_hex(id: &str) -> Option<[u8; 32]> {
    let mut row = [0; 32];
    let lower = !id.bytes().any(|b| b.is_ascii_uppercase());
    (lower && hex::decode_to_slice(id, &mut row).is_ok()).then_some(row)
}

/// Receipts, each with its row id.
type Proposals = Vec<([u8; 32], Proposal)>;

/// Every receipt, and whether one was left out because its value is damaged (the read says so, by its own name).
fn proposals(store: &CegStore) -> Result<(Proposals, bool), StoreError> {
    let (mut all, mut from, mut damaged) = (vec![], vec![], false);
    loop {
        let keys = store.facts(spaces::ROSTER_PROPOSALS, &from, MAX_HELD_PAGE as usize)?;
        let Some(last) = keys.last() else {
            return Ok((all, damaged));
        };
        from = just_after(last);
        for key in keys {
            let row = <[u8; 32]>::try_from(&key[..])
                .map_err(|_| StoreError::Invalid("a roster receipt under no row"))?;
            match store.fact(spaces::ROSTER_PROPOSALS, &key) {
                Err(StoreError::Damaged { .. }) => damaged = true,
                fact => {
                    let held = fact?.map(|f| decode::<Proposal>(&f)).transpose()?;
                    all.extend(held.map(|p| (row, p)));
                }
            }
        }
    }
}

/// As SQLite's `SelfRosterRow::into_receipt` reads it, with an instant that does not read an error.
fn receipt(
    row: [u8; 32],
    p: Proposal,
) -> Result<crate::federation::self_roster::SelfRosterReceipt, crate::federation::Error> {
    let instant = |s: &str| {
        chrono::DateTime::parse_from_rfc3339(s)
            .map(|t| t.to_utc())
            .map_err(|_| {
                crate::federation::Error::Backend(format!("V199 instant {s:?} does not parse"))
            })
    };
    Ok(crate::federation::self_roster::SelfRosterReceipt {
        received_at: instant(&p.received_at)?,
        settled_at: p.settled_at.as_deref().map(instant).transpose()?,
        proposal_id: hex::encode(row),
        identity_key_id: p.identity_key_id,
        outcome: p.outcome,
    })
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
        let (rec, absence) = (rec.clone(), self.absence());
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
                // one that cannot be read was there
                let first = now.family == FAMILY_CONSTITUTIONAL
                    && matches!(s.store.fact(spaces::FOLD, &rec.row_id.0), Ok(None));
                s.store.change(&[Change {
                    space: spaces::FOLD,
                    key: &rec.row_id.0,
                    value: Some(&encode(&now)?),
                }])?;
                if first {
                    absence.halt_judged_first(rec.row_id.0);
                }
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

    /// The first skip of a feed stays, and a later one changes nothing. At the limit of feeds nothing is written, as in SQLite
    /// (`note_skip_sqlite`): the same count, the same warning, the same `Ok`.
    pub(crate) async fn note_accord_skip(
        &self,
        feed: &crate::federation::edition2::accord_rescan::FeedPosition,
        at_ms: i64,
    ) -> Result<(), crate::federation::Error> {
        use crate::federation::edition2::accord_rescan::{AccordRescan, MAX_ACCORD_RESCAN_FEEDS};
        let skip = AccordRescan {
            plane: feed.plane.clone(),
            peer: feed.peer.clone(),
            from_position: feed.position.clone(),
            skipped_at_ms: at_ms,
        };
        self.statements("note_accord_skip", move |s| {
            let _lock = s.lock();
            let held = s.store.facts(spaces::ACCORD_RESCAN, &[], usize::MAX)?.len();
            if held >= MAX_ACCORD_RESCAN_FEEDS {
                tracing::warn!(
                    plane = %skip.plane,
                    peer = %skip.peer,
                    "accord_rescan: the watermark table is full; this feed's skip is not recorded"
                );
                return Ok(());
            }
            let key = skip_key(&skip.plane, &skip.peer);
            // one that cannot be read is written over: it is what mends it
            if before(s.store.fact(spaces::ACCORD_RESCAN, &key))?.is_none() {
                s.store.change(&[Change {
                    space: spaces::ACCORD_RESCAN,
                    key: &key,
                    value: Some(&encode(&skip)?),
                }])?;
            }
            Ok(())
        })
        .await
    }

    /// Every watermark, in the order of `(plane, peer)` as SQLite gives it: by their bytes. The keys are hashes, so it is sorted here.
    pub(crate) async fn accord_skips(
        &self,
    ) -> Result<
        Vec<crate::federation::edition2::accord_rescan::AccordRescan>,
        crate::federation::Error,
    > {
        use crate::federation::edition2::accord_rescan::AccordRescan;
        let absence = self.absence();
        self.store("accord_skips", move |store| {
            absence.may_lack("accord_skips");
            let mut all: Vec<AccordRescan> = vec![];
            for key in store.facts(spaces::ACCORD_RESCAN, &[], usize::MAX)? {
                // a watermark whose value is damaged is left out, and that is told: its feed is not pulled again
                match store.fact(spaces::ACCORD_RESCAN, &key) {
                    Err(StoreError::Damaged { .. }) => absence.left_out("accord_skips"),
                    fact => all.extend(fact?.map(|f| decode(&f)).transpose()?),
                }
            }
            all.sort_by(|a, b| (&a.plane, &a.peer).cmp(&(&b.plane, &b.peer)));
            Ok(all)
        })
        .await
    }

    /// Clear one watermark when its first position matches: whether one was cleared.
    pub(crate) async fn clear_accord_skip(
        &self,
        plane: &str,
        peer: &str,
        from_position: &str,
    ) -> Result<bool, crate::federation::Error> {
        let key = skip_key(plane, peer);
        let from = from_position.to_owned();
        self.statements("clear_accord_skip", move |s| {
            let _lock = s.lock();
            let held = before(skip_of(s.store, &key))?;
            if held.is_none_or(|h| h.from_position != from) {
                return Ok(false);
            }
            s.store.change(&[Change {
                space: spaces::ACCORD_RESCAN,
                key: &key,
                value: None,
            }])?;
            Ok(true)
        })
        .await
    }

    pub(crate) async fn settle_self_roster_proposal(
        &self,
        proposal_id: &str,
        outcome: &str,
        settled_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        not_yet("settle_self_roster_proposal")
    }

    /// The receipts that nobody has settled, the first held first. Two of one instant stand by their row id.
    pub(crate) async fn list_open_edition2_roster_proposals(
        &self,
        identity_key_id: Option<&str>,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        let (identity, absence) = (identity_key_id.map(str::to_owned), self.absence());
        self.store("list_open_edition2_roster_proposals", move |store| {
            // a list with receipts in it can lack one too
            absence.may_lack("list_open_edition2_roster_proposals");
            let (all, damaged) = proposals(store)?;
            if damaged {
                absence.left_out("list_open_edition2_roster_proposals");
            }
            let mut open: Vec<_> = all
                .into_iter()
                .filter(|(_, p)| {
                    p.settled_at.is_none()
                        && identity.as_ref().is_none_or(|i| *i == p.identity_key_id)
                })
                .collect();
            // by the text, as SQLite does: `received_at`, then the row id, which is the same order as the bytes
            open.sort_by(|a, b| (&a.1.received_at, a.0).cmp(&(&b.1.received_at, b.0)));
            let all: Result<Vec<_>, _> = open.into_iter().map(|(row, p)| receipt(row, p)).collect();
            Ok(all?)
        })
        .await
    }

    /// The receipts of this identity that were settled, the first settled first.
    pub(crate) async fn list_settled_edition2_roster_proposals(
        &self,
        identity_key_id: &str,
    ) -> Result<Vec<crate::federation::self_roster::SelfRosterReceipt>, crate::federation::Error>
    {
        let (identity, absence) = (identity_key_id.to_owned(), self.absence());
        self.store("list_settled_edition2_roster_proposals", move |store| {
            absence.may_lack("list_settled_edition2_roster_proposals");
            let (all, damaged) = proposals(store)?;
            if damaged {
                absence.left_out("list_settled_edition2_roster_proposals");
            }
            let mut settled: Vec<_> = all
                .into_iter()
                .filter(|(_, p)| p.settled_at.is_some() && p.identity_key_id == identity)
                .collect();
            settled.sort_by(|a, b| (&a.1.settled_at, a.0).cmp(&(&b.1.settled_at, b.0)));
            let all: Result<Vec<_>, _> = settled
                .into_iter()
                .map(|(row, p)| receipt(row, p))
                .collect();
            Ok(all?)
        })
        .await
    }

    /// Write once: a receipt that is settled stays so, and a row that is not held changes nothing, as in SQLite.
    pub(crate) async fn settle_edition2_roster_proposal(
        &self,
        row_id_hex: &str,
        outcome: &str,
        settled_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), crate::federation::Error> {
        let (id, outcome, at) = (
            row_id_hex.to_owned(),
            outcome.to_owned(),
            proposal_time(settled_at),
        );
        self.statements("settle_edition2_roster_proposal", move |s| {
            let _lock = s.lock();
            let Some(row) = row_of_hex(&id) else {
                return Ok(());
            };
            let held = s.store.fact(spaces::ROSTER_PROPOSALS, &row);
            let held: Option<Proposal> =
                before(held.and_then(|f| f.map(|f| decode(&f)).transpose()))?;
            let Some(held) = held.filter(|p| p.settled_at.is_none()) else {
                return Ok(());
            };
            let now = Proposal {
                settled_at: Some(at),
                outcome: Some(outcome),
                ..held
            };
            s.store.change(&[Change {
                space: spaces::ROSTER_PROPOSALS,
                key: &row,
                value: Some(&encode(&now)?),
            }])?;
            Ok(())
        })
        .await
    }

    pub(crate) async fn list_open_cosign_receipts(
        &self,
    ) -> Result<Vec<crate::federation::cosign::CosignReceipt>, crate::federation::Error> {
        not_yet("list_open_cosign_receipts")
    }

    pub(crate) async fn list_cosign_signatures(
        &self,
        quorum_key: &str,
    ) -> Result<Vec<(String, String)>, crate::federation::Error> {
        not_yet("list_cosign_signatures")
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
