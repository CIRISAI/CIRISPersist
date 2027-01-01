//! What can be said of a held statement whose text is damaged, and of a halt that this node does not apply. The index
//! still knows such a statement: of which family it is, whether it acts on another row, at which address it is found.
//!
//! Nothing here decides or mends. It is what a host, or an agent, judges by ([`super::News`]).
use std::collections::{BTreeMap, BTreeSet};

use ceg_store::store::Text;
use ceg_store::types::Id;
use ceg_store::Error as StoreError;
use ciris_verify_core::namespace_match::family_id;

use super::held::Statements;
use super::rule::Keys;
use super::{spaces, CegBackend, Failed};
use crate::ask::rows::decode_statement;
use crate::federation::edition2::genesis::GENESIS_BUNDLE_TYP;
use crate::federation::edition2::halt::{HaltNotes, FAMILY_CONSTITUTIONAL};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::store::FILE_FAMILY;

/// **The families whose loss lets something through**, the gravest first: what a node goes on with that such a statement had
/// stopped. By the names in the registry. It sorts the news and decides nothing.
const LETS_THROUGH: &[(&str, &str)] = &[
    ("accord:invoke:constitutional:{halt_id}", "a halt"),
    ("accord:lifecycle:{kind}", "a halt confirmed, or ended"),
    ("key:revocation", "a key revoked"),
    ("identity:occurrence_revocation", "a device revoked"),
    ("revocation:{entity_type}:{reason}", "a revocation"),
    ("takedown_notice:{basis}", "a takedown"),
    ("membership:{stage}", "a removal from a room, among others"),
    ("retirement:{state}", "a retirement"),
    ("quarantine:{state}", "a quarantine"),
    ("moderation:{allegation_type}", "an act of moderation"),
    ("objection:{state}", "an objection"),
    ("consent:state:{stance}", "a consent ended, among others"),
];

/// The halts in a latch of a release before 63.9.0: from 63.8.0 on each that there was, and before that the one that stood.
#[derive(Default, serde::Deserialize)]
struct LatchBefore {
    halt: Option<HaltBefore>,
    #[serde(default)]
    halts: Vec<KeptBefore>,
}

#[derive(serde::Deserialize)]
struct KeptBefore {
    halt: HaltBefore,
}

#[derive(serde::Deserialize)]
struct HaltBefore {
    halt_row: Id,
}

/// A held statement that cannot be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DamagedStatement {
    /// The statement.
    pub statement: Id,
    /// Its row.
    pub row: Id,
    /// Its family, or the type of a signed object. `None`: of no family that this program knows.
    pub family: Option<String>,
    /// **It is of a family whose loss lets something through**: what it stopped.
    pub stopped: Option<&'static str>,
    /// It names another row as its target: it may withdraw or answer that one, and then what it withdrew stands again.
    pub acts_on_another: bool,
    /// Another voice of its row can be read, so the row is still there for every reader.
    pub row_can_be_read: bool,
}

/// A signed halt that this node holds, can read, and does not apply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HaltNotApplied {
    /// The accord it is about.
    pub accord: String,
    /// The halt's row.
    pub row: Id,
    /// Whether this node has a record that it once judged the halt valid. With it the halt is applied at the next question
    /// about the accord. Without it, either nobody that a held bundle seats has signed it, or the record was lost.
    pub judged: bool,
    /// What applies it, or why nothing does.
    pub applied_by: &'static str,
}

/// What applies a held halt whose signer has no seat in the bundle in force any more. Whether it is to be applied is not
/// this store's to say.
const APPLIED_BY: &str = "no door does: its signer holds no seat in force, and the record that it latched here is lost. \
                          It counts again once a bundle in force seats the signer";

impl CegBackend {
    /// The damaged statements that were met since the open or found by it, but for those that were mended or erased since.
    /// First those whose loss lets something through, the gravest before the others.
    ///
    /// It walks once over the index of each family, so ask it when the news tells of damaged statements, and not at
    /// every tick.
    ///
    /// # Errors
    /// The store's.
    pub async fn damaged_statements(&self) -> Result<Vec<DamagedStatement>, crate::store::Error> {
        let known = self.absence().damaged_statements();
        self.statements("damaged_statements", move |s| Ok(s.damaged(&known)?))
            .await
    }

    /// The signed halts that this node holds and that its latch has no record of, by accord and row.
    ///
    /// **Ask [`halt_in_force`](crate::federation::edition2::halt::halt_in_force) first**: it applies every held halt that it can
    /// judge, and what is left here is what it could not. A halt whose statement is damaged is not here but in
    /// [`CegBackend::damaged_statements`].
    ///
    /// # Errors
    /// The store's.
    pub async fn halts_not_applied(&self) -> Result<Vec<HaltNotApplied>, crate::store::Error> {
        self.statements("halts_not_applied", move |s| {
            let mut latches: BTreeMap<String, BTreeSet<Id>> = BTreeMap::new();
            let mut left = vec![];
            for (row, accord) in s.halts()? {
                let applied = match latches.entry(accord.clone()) {
                    std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                    std::collections::btree_map::Entry::Vacant(e) => {
                        e.insert(s.halts_of_the_latch(&accord)?)
                    }
                };
                if !applied.contains(&row.0) {
                    left.push(HaltNotApplied {
                        accord,
                        row: row.0,
                        // a record that cannot be read is there
                        judged: match s.store.fact(spaces::FOLD, &row.0) {
                            Err(StoreError::Damaged { .. }) => true,
                            fact => fact?.is_some(),
                        },
                        applied_by: APPLIED_BY,
                    });
                }
            }
            left.sort_by(|a, b| (&a.accord, a.row).cmp(&(&b.accord, b.row)));
            Ok::<_, Failed<crate::store::Error>>(left)
        })
        .await
    }
}

impl Statements<'_> {
    /// What the index still knows of these statements, those of them that are damaged.
    pub(super) fn damaged(&self, known: &[Id]) -> Result<Vec<DamagedStatement>, StoreError> {
        let mut left = BTreeMap::new();
        for id in known {
            let Some(voice) = self.store.statement(id)? else {
                continue;
            };
            if matches!(voice.text, Text::Damaged) {
                left.insert(*id, RowId(voice.held.row));
            }
        }
        if left.is_empty() {
            return Ok(vec![]);
        }
        let all: Vec<String> = crate::federation::namespace::matcher::families()
            .map(family_id)
            .collect();
        let mut families: BTreeMap<Id, String> = BTreeMap::new();
        let kinds = all.iter().map(|f| (f.as_str(), Keys::family(f)));
        for (name, key) in kinds.chain([(GENESIS_BUNDLE_TYP, Keys::typ(GENESIS_BUNDLE_TYP))]) {
            if families.len() == left.len() {
                break;
            }
            for held in self.store.under(&key, usize::MAX)? {
                if left.contains_key(&held.statement) {
                    families.insert(held.statement, name.to_owned());
                }
            }
        }
        let acts: BTreeSet<Id> = self
            .store
            .under(&Keys::targets(), usize::MAX)?
            .into_iter()
            .map(|held| held.statement)
            .collect();
        let grave = |family: &str| {
            LETS_THROUGH
                .iter()
                .position(|(name, _)| family_id(name) == family)
        };
        let mut damaged = vec![];
        for (statement, row) in left {
            let family = families.remove(&statement);
            let place = family.as_deref().and_then(grave);
            let it = DamagedStatement {
                statement,
                row: row.0,
                family,
                stopped: place.map(|p| LETS_THROUGH[p].1),
                acts_on_another: acts.contains(&statement),
                row_can_be_read: self.can_be_read(&row)?,
            };
            damaged.push((
                (place.unwrap_or(usize::MAX), !it.acts_on_another, statement),
                it,
            ));
        }
        damaged.sort_by_key(|(place, _)| *place);
        Ok(damaged.into_iter().map(|(_, it)| it).collect())
    }

    /// The held halts that can be read: row and accord.
    fn halts(&self) -> Result<Vec<(RowId, String)>, StoreError> {
        let mut halts = vec![];
        for row in self.list(&[Keys::family(FAMILY_CONSTITUTIONAL)])? {
            let statement = self.voice(&row)?.and_then(|b| decode_statement(&b).ok());
            halts.extend(statement.map(|st| (row, st.sub)));
        }
        Ok(halts)
    }

    /// The halts that the latch of this accord has a record of, whatever became of them. None where there is no latch, or one
    /// that cannot be read. It may be of a release before 63.9.0: then it is written anew at the next question, and its halts are not new.
    pub(super) fn halts_of_the_latch(&self, accord: &str) -> Result<BTreeSet<Id>, StoreError> {
        let latch = super::rest::latch_of(self.store, accord)?;
        let Some(json) = latch else {
            return Ok(BTreeSet::new());
        };
        if let Ok(notes) = serde_json::from_str::<HaltNotes>(&json) {
            return Ok(notes.latched.into_iter().map(|l| l.halt.0 .0).collect());
        }
        let before = serde_json::from_str::<LatchBefore>(&json).unwrap_or_default();
        let halts = before.halts.into_iter().map(|kept| kept.halt);
        Ok(halts.chain(before.halt).map(|h| h.halt_row).collect())
    }

    /// Can a voice of this row be read?
    fn can_be_read(&self, row: &RowId) -> Result<bool, StoreError> {
        Ok(self.voice(row)?.is_some())
    }

    /// **A row that may still need these bytes and cannot be read**: it is held, all its voices are damaged, and by the
    /// index or by this device's records it states their digest, or the stream or a manifest that they are a part of, or
    /// they came under it, or are sealed for it. For every reader such a row is gone, so whoever deletes bytes "that nothing names" has not seen
    /// it. `None`: there is none.
    pub(super) fn damaged_row_that_needs(&self, sha256: &Id) -> Result<Option<RowId>, StoreError> {
        let address = |sha: &[u8]| format!("sha256:{}", hex::encode(sha));
        let under = |space, sha: &Id| -> Result<Vec<Vec<u8>>, StoreError> {
            let mut keys = self.store.facts(space, sha, usize::MAX)?;
            keys.retain(|key| key.starts_with(sha));
            Ok(keys)
        };
        let mut rows: BTreeSet<RowId> = BTreeSet::new();
        let mut digests = vec![address(sha256)];
        for part in under(spaces::DAG_OF_CHUNK, sha256)? {
            digests.extend(part.get(32..64).map(address));
        }
        for digest in &digests {
            rows.extend(self.stating(digest)?);
        }
        for place in under(spaces::STREAM_OF_CHUNK, sha256)? {
            if let Some(stream) = self.store.fact(spaces::STREAM_OF_CHUNK, &place)? {
                let stream = String::from_utf8_lossy(&stream);
                rows.extend(self.at_address(FILE_FAMILY, &stream)?);
            }
        }
        for came in under(spaces::BLOBS_RECEIVED, sha256)? {
            rows.extend(
                came.get(32..)
                    .and_then(|row| Id::try_from(row).ok())
                    .map(RowId),
            );
        }
        // a sealed copy of hidden words lies at an address of its own, and its seal says for which row it was made
        for seal in under(spaces::SEAL_AT, sha256)? {
            if let Some(row) = self.store.fact(spaces::SEAL_AT, &seal)? {
                let row = hex::decode(row).ok().and_then(|row| Id::try_from(row).ok());
                rows.extend(row.map(RowId));
            }
        }
        for row in rows {
            let held = self.store.voices(&row.0)?.iter().any(|v| !v.erased);
            if held && !self.can_be_read(&row)? {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }
}
