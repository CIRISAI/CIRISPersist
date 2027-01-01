//! **The upkeep that a host asks for now and then** (`MaintenanceService::maintain`): the room of erased statements and of facts that were
//! replaced is given back to the disk. Nothing else gives it back.
//!
//! - **The rule of when is SQLite's**: where a quarter or more is dead. Of the facts at least the size of one segment too, for each step
//!   writes needed facts again.
//! - **A call looks at [`LOOKS`] segments of statements at most** and the next one goes on behind them, for each look reads a segment while
//!   changes wait. Where nothing was erased since the last round there is no look. `vacuum_substrate` looks at all.
//! - **The last segment of statements is never tidied**, for it is written to. So a store with less than one segment, 64 MB, does not get
//!   smaller by this.
//! - **Without the room to write anew what is needed it is skipped**, by SQLite's word for it, `free_space_low`, and that is no error.
//! - Damage stops the tidying of a segment by the store's own rule. The others go on, and the news name it (`News::unfinished`).
//!
//! No takedown and no withdrawal is carried out here: the host has doors of their own for those.
use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use ceg_store::log::Usage;
use ceg_store::Error as StoreError;

use super::{CegBackend, CegStore, Failed};
use crate::maintenance::{ArchiveReport, ArchiveWindow, Error, MaintenanceReport, VacuumReport};

const LOOKS: usize = 4;
/// What has to stay free behind it.
const MARGIN: u64 = 1 << 20;
/// The name in `News::unfinished`.
const TIDYING: &str = "giving back the room of what was erased";
const LOW: &str = "free_space_low";
/// The place of the facts among what could not be tidied. No segment of statements has this number.
const FACTS: u32 = 0;

/// Where the upkeep of this open store is.
#[derive(Default)]
pub(super) struct Upkeep(Mutex<State>);

#[derive(Default)]
struct State {
    /// The next segment of statements to look at, and how many erasures there were when this round began.
    round: Option<(u32, u64)>,
    /// How many rounds came to their end, for a test.
    #[cfg(test)]
    rounds: usize,
    /// How many there were when the last whole round began. `None`: there was none since the open.
    looked_for: Option<u64>,
    /// How many changes of facts there were at the last look.
    facts_at: Option<u64>,
    /// What could not be tidied, by segment.
    failed: BTreeMap<u32, String>,
}

#[derive(Default)]
struct Did {
    tidied: bool,
    skipped: Option<&'static str>,
    needed: u64,
    free: Option<u64>,
}

impl Did {
    /// Is there room for so many bytes? Where the system does not say, it is tried.
    fn has_room(&mut self, store: &CegStore, bytes: u64) -> Result<bool, StoreError> {
        let free = store.free_space()?;
        let needed = bytes + MARGIN;
        if needed >= self.needed {
            (self.needed, self.free) = (needed, free);
        }
        if free.is_some_and(|free| free < needed) {
            self.skipped = Some(LOW);
            return Ok(false);
        }
        Ok(true)
    }
}

fn is_worth_it(u: &Usage) -> bool {
    let dead = u.whole.saturating_sub(u.live);
    dead > 0 && dead * 4 >= u.whole
}

/// One that ends all of it, or `None` and it is noted for this place: the others go on.
fn stops(failed: &mut BTreeMap<u32, String>, place: u32, e: StoreError) -> Result<(), StoreError> {
    match e {
        StoreError::Damaged { .. } => {
            failed.insert(place, e.to_string());
            Ok(())
        }
        e => Err(e),
    }
}

impl State {
    fn statements(&mut self, store: &CegStore, all: bool, did: &mut Did) -> Result<(), StoreError> {
        let erasures = store.erasures();
        if self.round.is_none() && self.looked_for == Some(erasures) && !all {
            return Ok(());
        }
        let (mut at, began) = self.round.filter(|_| !all).unwrap_or((1, erasures));
        let mut looks = 0;
        while at < store.segments() {
            if looks == LOOKS && !all {
                self.round = Some((at, began));
                return Ok(());
            }
            looks += 1;
            self.failed.remove(&at);
            match store.usage(at) {
                Err(e) => stops(&mut self.failed, at, e)?,
                Ok(u) if is_worth_it(&u) => {
                    if !did.has_room(store, u.live)? {
                        self.round = Some((at, began));
                        return Ok(());
                    }
                    match store.tidy(at) {
                        Ok(tidied) => did.tidied |= tidied,
                        Err(e) => stops(&mut self.failed, at, e)?,
                    }
                }
                Ok(_) => {}
            }
            at += 1;
        }
        (self.round, self.looked_for) = (None, Some(began));
        #[cfg(test)]
        {
            self.rounds += 1;
        }
        Ok(())
    }

    fn facts(&mut self, store: &CegStore, did: &mut Did) -> Result<(), StoreError> {
        let changes = store.changes();
        if self.facts_at == Some(changes) {
            return Ok(());
        }
        let segment = u64::from(super::log_settings().facts);
        let is_worth_it = |u: &Usage| is_worth_it(u) && u.whole.saturating_sub(u.live) >= segment;
        let mut u = store.usage_facts()?;
        // each step deals with one segment, so more steps than there were segments would go round
        for step in 1..=u.whole / segment + 1 {
            if !is_worth_it(&u) {
                break;
            }
            // what is needed of one segment, and the index
            if !did.has_room(store, 2 * segment)? {
                return Ok(());
            }
            match store.tidy_facts(false) {
                Ok(true) => did.tidied = true,
                Ok(false) => break,
                Err(e) => {
                    stops(&mut self.failed, FACTS, e)?;
                    self.facts_at = Some(changes);
                    return Ok(());
                }
            }
            if step % 4 == 0 {
                u = store.usage_facts()?;
            }
        }
        self.failed.remove(&FACTS);
        self.facts_at = Some(changes);
        Ok(())
    }
}

impl Upkeep {
    fn run(&self, store: &CegStore, all: bool) -> Result<Did, StoreError> {
        // one at a time
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let mut did = Did::default();
        let done = state
            .facts(store, &mut did)
            .and_then(|()| state.statements(store, all, &mut did));
        match done {
            // somebody took the room meanwhile
            Err(StoreError::Full) => did.skipped = Some(LOW),
            done => done?,
        }
        let first = state.failed.values().next().cloned();
        store
            .absence()
            .unfinished(TIDYING, state.failed.len() as u64, first);
        Ok(did)
    }
}

/// The kinds that [`CegBackend::archive_expired`] looks at, none of them gone.
fn nothing_archived() -> std::collections::HashMap<String, usize> {
    let mut kinds = std::collections::HashMap::from([("federation_keys_expired".to_owned(), 0)]);
    if cfg!(feature = "secrets") {
        kinds.insert("secrets_access_log".to_owned(), 0);
    }
    kinds
}

impl CegBackend {
    async fn give_back_room(&self, all: bool) -> Result<VacuumReport, Error> {
        let started = crate::host::clock::monotonic_now();
        let open = std::sync::Arc::clone(&self.open);
        let go = move |s: super::held::Statements| open.waits.go_now(&s, open.pieces.as_deref());
        let gone: Result<(), crate::federation::BlobError> = self.statements("maintain", go).await;
        gone.map_err(|e| Error::Backend(e.to_string()))?;
        let open = std::sync::Arc::clone(&self.open);
        let did = self
            .store("maintain", move |store| {
                Ok::<_, Failed<Error>>(open.upkeep.run(store, all)?)
            })
            .await?;
        let elapsed_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        Ok(VacuumReport {
            skipped_reason: did.skipped.map(str::to_owned),
            space_needed_bytes: did.needed,
            space_free_bytes: did.free,
            ..VacuumReport::without_wal("ceg", elapsed_ms, did.tidied, false, "")
        })
    }

    /// Give back the room of all that was erased or replaced, whichever segment it is in, where a quarter of it is dead. In the report:
    /// `vacuumed` says that something was written anew. There is no log beside the store, so all `wal_` fields are empty, and no
    /// statistics.
    pub(crate) async fn vacuum_substrate(&self) -> Result<VacuumReport, Error> {
        self.give_back_room(true).await
    }

    /// As SQLite: a key that ended 180 days ago or earlier is no longer known by its line in the read model. Its signed record stays. Who
    /// looked at a secret is forgotten after 30 days, and with it the name that the caller gave. A time that is asked for counts for both. The
    /// other two kinds, telemetry and incidents, this store does not keep, so they are not in the report.
    pub(crate) async fn archive_expired(
        &self,
        window: ArchiveWindow,
    ) -> Result<ArchiveReport, Error> {
        let now = crate::host::clock::now();
        let before = |days: i64| {
            let seconds = match window {
                ArchiveWindow::SubstrateDefault => days * 86_400,
                ArchiveWindow::Custom { seconds } => i64::try_from(seconds).unwrap_or(i64::MAX),
            };
            chrono::Duration::try_seconds(seconds).and_then(|d| now.checked_sub_signed(d))
        };
        #[cfg_attr(not(feature = "secrets"), allow(unused_mut))]
        let mut per_module = nothing_archived();
        #[cfg(feature = "secrets")]
        if let Some(before) = before(30) {
            let mut looks = 0;
            loop {
                let work = move |s: super::held::Statements| {
                    let (store, _alone) = (s.store, s.lock());
                    let dropped = super::tables::secrets::drop_old_looks(store, before)?;
                    Ok::<_, Failed<Error>>(dropped)
                };
                let (gone, more) = self.statements("archive_expired", work).await?;
                looks += gone;
                if !more {
                    break;
                }
            }
            per_module.insert("secrets_access_log".to_owned(), looks);
        }
        let gone = match before(180) {
            Some(before) => {
                let work = move |s: super::held::Statements| {
                    Ok::<_, Failed<Error>>(super::keys::delete_expired(&s, before)?)
                };
                self.statements("archive_expired", work).await?
            }
            None => 0,
        };
        per_module.insert("federation_keys_expired".to_owned(), gone);
        Ok(ArchiveReport {
            total_removed: per_module.values().sum(),
            per_module,
        })
    }

    /// Both, within the bounds that the head of this file names.
    pub(crate) async fn maintain(&self) -> Result<MaintenanceReport, Error> {
        let started_at = crate::host::clock::now();
        let started = crate::host::clock::monotonic_now();
        let archive = self.archive_expired(ArchiveWindow::SubstrateDefault).await;
        // on a full disk the first of the two cannot delete either, and the second says so
        let archive = match archive {
            Err(Error::Backend(why)) if why.contains(&StoreError::Full.to_string()) => {
                ArchiveReport {
                    per_module: nothing_archived(),
                    total_removed: 0,
                }
            }
            archive => archive?,
        };
        let vacuum = self.give_back_room(false).await?;
        let footprint = self.footprint::<Error>("maintain").await?;
        Ok(MaintenanceReport {
            vacuum,
            archive,
            started_at,
            elapsed_ms: u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX),
            footprint,
        })
    }
}

#[cfg(test)]
pub(super) use tests::small_segments;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::federation::edition2::projection::{
        KeyProjection, ProjectionSet, RevocationProjection,
    };
    use crate::federation::FederationDirectory as _;
    use crate::store::ceg::{held::New, spaces};
    use ceg_store::log::Change;
    use ceg_store::sim::SimFiles;
    use ceg_store::store::Text;

    fn id(kind: u8, n: u32) -> [u8; 32] {
        let mut id = [kind; 32];
        id[..4].copy_from_slice(&n.to_be_bytes());
        id
    }

    /// The variable is the whole process's, and `cargo test` runs these tests beside each other: one that wants the sizes of a node waits for
    /// those that want small ones.
    static SIZES: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

    pub(in crate::store::ceg) async fn small_segments() -> tokio::sync::RwLockReadGuard<'static, ()>
    {
        let sizes = SIZES.read().await;
        std::env::set_var("CIRIS_CEG_SEGMENTS", "65536,16384");
        sizes
    }

    async fn a_nodes_segments() -> tokio::sync::RwLockWriteGuard<'static, ()> {
        let sizes = SIZES.write().await;
        std::env::remove_var("CIRIS_CEG_SEGMENTS");
        sizes
    }

    async fn work<T: Send + 'static>(
        ceg: &CegBackend,
        work: impl FnOnce(&CegStore) -> Result<T, StoreError> + Send + 'static,
    ) -> T {
        let done = ceg.store("test", move |s| Ok::<_, Failed<Error>>(work(s)?));
        done.await.unwrap()
    }

    /// `rows` statements of a thousand bytes, and as many facts of a hundred.
    async fn fill(ceg: &CegBackend, rows: std::ops::Range<u32>) {
        let put = ceg.statements("test", move |s| {
            for part in rows.collect::<Vec<_>>().chunks(100) {
                let texts: Vec<_> = part.iter().map(|n| [&id(3, *n)[..]; 32].concat()).collect();
                let ids: Vec<_> = part.iter().map(|n| (id(1, *n), id(2, *n))).collect();
                let new: Vec<New> = (ids.iter().zip(&texts))
                    .map(|((statement, row), bytes)| New {
                        statement: *statement,
                        row: *row,
                        bytes,
                    })
                    .collect();
                s.put(&mut s.lock(), &new)?;
            }
            Ok::<_, Failed<Error>>(())
        });
        put.await.unwrap();
    }

    async fn write_facts(ceg: &CegBackend, times: u8) {
        for t in 0..times {
            work(ceg, move |store| {
                for n in 0..300 {
                    store.change(&[Change {
                        space: spaces::DEVICE,
                        key: &id(4, n),
                        value: Some(&[t; 100]),
                    }])?;
                }
                Ok(())
            })
            .await;
        }
    }

    async fn erase(ceg: &CegBackend, rows: std::ops::Range<u32>) {
        work(ceg, move |store| {
            for n in rows {
                assert_eq!(store.erase(&id(2, n))?, 1);
            }
            Ok(())
        })
        .await;
    }

    async fn bytes(ceg: &CegBackend) -> u64 {
        ceg.footprint::<Error>("test").await.unwrap().total_bytes
    }

    /// All that was not erased is there, and what was is not.
    async fn is_whole(ceg: &CegBackend, erased: std::ops::Range<u32>, all: u32) {
        work(ceg, move |store| {
            for n in 0..all {
                let voice = store.statement(&id(1, n))?.expect("held").text;
                let whole = Text::Whole([&id(3, n)[..]; 32].concat());
                assert_eq!(voice == whole, !erased.contains(&n), "{n}");
            }
            Ok(())
        })
        .await;
    }

    /// 2,000 rows of which 1,500 are erased, and facts that were replaced ten times: the folder loses more than half, whatever is needed is
    /// there, and when all is done a call does nothing.
    #[tokio::test]
    async fn the_room_of_what_was_erased_is_given_back() {
        let _sizes = small_segments().await;
        let folder = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        fill(&ceg, 0..2000).await;
        write_facts(&ceg, 10).await;
        erase(&ceg, 0..1500).await;
        work(&ceg, |store| store.flush()).await;
        let before = bytes(&ceg).await;
        let mut calls = 0;
        loop {
            let said = ceg.maintain().await.unwrap();
            assert_eq!(
                (said.vacuum.dialect.as_str(), &said.vacuum.skipped_reason),
                ("ceg", &None)
            );
            assert_eq!(said.footprint.total_bytes, bytes(&ceg).await);
            if !said.vacuum.vacuumed {
                break;
            }
            calls += 1;
            assert!(calls < 40, "it comes to an end");
        }
        // the hundred rows of one put have a segment of their own, and fifteen of the twenty are dead
        assert_eq!(calls, 15_usize.div_ceil(LOOKS));
        let after = bytes(&ceg).await;
        println!("GIVEN BACK: {before} -> {after} in {calls} calls");
        assert!(after + 1_500_000 < before, "{before} -> {after}");
        is_whole(&ceg, 0..1500, 2000).await;
        // a second round, for nobody knew at the open whether something was erased, and then none
        for _ in 0..20 {
            assert!(!ceg.maintain().await.unwrap().vacuum.vacuumed);
        }
        let ended = |ceg: &CegBackend| {
            let state = ceg.open.upkeep.0.lock().unwrap();
            (state.round, state.looked_for)
        };
        assert_eq!(ended(&ceg), (None, Some(1500)));
        // nothing was erased since, so no round begins
        ceg.maintain().await.unwrap();
        assert!(ceg.open.upkeep.0.lock().unwrap().rounds == 1);
        assert!(ceg.news().is_well());
        drop(ceg);
        let ceg = CegBackend::open_anew(folder.path()).await.unwrap();
        is_whole(&ceg, 0..1500, 2000).await;
        // one erasure is not worth a new segment
        erase(&ceg, 1600..1601).await;
        for _ in 0..20 {
            assert!(!ceg.maintain().await.unwrap().vacuum.vacuumed);
        }
        assert_eq!(ended(&ceg), (None, Some(1)));
    }

    /// With segments as they are for a node, a small store has one, and that is never tidied.
    #[tokio::test]
    async fn a_store_of_one_segment_gets_no_smaller() {
        let _sizes = a_nodes_segments().await;
        let folder = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        fill(&ceg, 0..500).await;
        erase(&ceg, 0..500).await;
        work(&ceg, |store| store.flush()).await;
        let before = bytes(&ceg).await;
        assert!(!ceg.vacuum_substrate().await.unwrap().vacuumed);
        assert_eq!(bytes(&ceg).await, before);
    }

    /// A damaged segment stays as it is and is told of, and the others are tidied. When it is asked again it is still told of.
    #[tokio::test]
    async fn damage_stops_one_segment_and_no_other() {
        let _sizes = small_segments().await;
        let folder = tempfile::tempdir().unwrap();
        {
            let ceg = CegBackend::open(folder.path()).await.unwrap();
            fill(&ceg, 0..600).await;
            erase(&ceg, 0..400).await;
        }
        let bad = folder.path().join("log-00000002");
        let mut text = std::fs::read(&bad).unwrap();
        let middle = text.len() / 2;
        text[middle..middle + 2000]
            .iter_mut()
            .for_each(|b| *b ^= 0x55);
        std::fs::write(&bad, &text).unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        let before = bytes(&ceg).await;
        assert!(ceg.vacuum_substrate().await.unwrap().vacuumed);
        assert!(bytes(&ceg).await + 200_000 < before);
        assert_eq!(std::fs::read(&bad).unwrap().len(), text.len());
        for _ in 0..5 {
            ceg.maintain().await.expect("no error at each tick");
            let news = ceg.news().unfinished;
            assert!(
                matches!(&news[..], [u] if u.work == TIDYING && u.left == 1),
                "{news:?}"
            );
        }
    }

    /// No free byte: no error, and it says why nothing was done. With room again it is done.
    #[tokio::test]
    async fn a_full_disk_is_no_error() {
        let _sizes = small_segments().await;
        let files = SimFiles::new().deletes_are_safe();
        let ceg = CegBackend::open_on(&files).unwrap();
        fill(&ceg, 0..600).await;
        write_facts(&ceg, 5).await;
        erase(&ceg, 0..400).await;
        work(&ceg, |store| store.flush()).await;
        files.set_free(Some(0));
        for _ in 0..3 {
            let said = ceg.maintain().await.unwrap().vacuum;
            assert_eq!(said.skipped_reason.as_deref(), Some(LOW));
            assert!(!said.vacuumed && said.space_needed_bytes > 0);
            assert_eq!(said.space_free_bytes, Some(0));
        }
        assert!(
            !ceg.open.store.is_stopped(),
            "it has not stopped the writes"
        );
        files.set_free(None);
        let said = ceg.maintain().await.unwrap().vacuum;
        assert!(said.vacuumed && said.skipped_reason.is_none());
        is_whole(&ceg, 0..400, 600).await;
    }

    fn key(n: u8, until: Option<i64>) -> KeyProjection {
        let day = |d| crate::host::clock::now() - chrono::Duration::days(d);
        KeyProjection {
            key_id: format!("key-{n}"),
            pubkey_ed25519_base64: "A".repeat(44),
            pubkey_ml_dsa_65_base64: "B".repeat(2604),
            identity_type: "agent".into(),
            valid_from: day(900),
            valid_until: until.map(day),
            registration_envelope: serde_json::Value::Null,
            original_content_hash: "cd".repeat(32),
            scrub_signature_classical: String::new(),
            scrub_key_id: format!("key-{n}"),
            scrub_timestamp: day(900),
            persist_row_hash: hex::encode([n; 32]),
            attestation_evidence: serde_json::Value::Null,
            record_row_id: [n; 32],
            kid: [n; 32],
        }
    }

    /// Keys that ended long ago, lately, not yet and never: the same go as on SQLite, by its own time and by one that is asked for.
    #[tokio::test]
    async fn the_same_keys_expire_as_on_sqlite() {
        use crate::maintenance::sqlite::SqliteMaintenanceBackend;
        use crate::maintenance::MaintenanceService as _;
        let sqlite = crate::store::SqliteBackend::open_in_memory().await.unwrap();
        crate::store::Backend::run_migrations(&sqlite)
            .await
            .unwrap();
        let theirs = SqliteMaintenanceBackend::new(sqlite.conn_handle());
        let folder = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        let ended = [None, Some(-30), Some(1), Some(179), Some(181), Some(700)];
        let keys = (0..).zip(ended).map(|(n, until)| key(n, until)).collect();
        let set = ProjectionSet {
            keys,
            ..Default::default()
        };
        sqlite.upsert_edition2_key_projection(&set).await.unwrap();
        ceg.upsert_edition2_key_projection(&set).await.unwrap();
        let there = async |d: &dyn crate::federation::FederationDirectory| {
            let mut there = vec![];
            for n in 0..6 {
                let key = d.lookup_public_key(&format!("key-{n}")).await.unwrap();
                there.push(key.is_some());
            }
            there
        };
        for (window, left) in [
            (ArchiveWindow::SubstrateDefault, 4),
            (ArchiveWindow::SubstrateDefault, 4),
            (ArchiveWindow::Custom { seconds: 0 }, 2),
        ] {
            let old = theirs.archive_expired(window).await.unwrap();
            let new = ceg.archive_expired(window).await.unwrap();
            let name = "federation_keys_expired";
            assert_eq!(old.per_module[name], new.per_module[name]);
            assert_eq!(there(&sqlite).await, there(&ceg).await);
            assert_eq!(there(&ceg).await.iter().filter(|t| **t).count(), left);
        }
    }

    /// A key that ended long ago and that a line which stays names is kept, and the others go: whoever signed a revocation or noted a contradiction, and whoever
    /// signed the line of such a key. On SQLite one of them failed the upkeep for all, at every call.
    #[tokio::test]
    async fn an_ended_key_that_something_names_stays_on_both() {
        use crate::federation::attestation_admit::{
            plan_hard_case_row, AttestationStore as _, HardCaseAttester, PlanInstants,
        };
        use crate::maintenance::sqlite::SqliteMaintenanceBackend;
        use crate::maintenance::MaintenanceService as _;
        let sqlite = crate::store::SqliteBackend::open_in_memory().await.unwrap();
        crate::store::Backend::run_migrations(&sqlite)
            .await
            .unwrap();
        let theirs = SqliteMaintenanceBackend::new(sqlite.conn_handle());
        let ceg = CegBackend::open_in_memory().await.unwrap();
        // 0 notes a contradiction and has its line from 1. 2 is a stranger's, 3 has its line from 4. 5 has revoked 6. 7 is good and has its line from 8.
        let (stay, go) = ([0, 1, 5, 7, 8], [2, 3, 4, 6]);
        let mut keys: Vec<KeyProjection> = (0..9).map(|n| key(n, Some(700))).collect();
        for (of, by) in [(0, 1), (3, 4), (7, 8)] {
            keys[of].scrub_key_id = format!("key-{by}");
        }
        keys[7].valid_until = None;
        let then = keys[5].scrub_timestamp;
        let revoked = RevocationProjection {
            revocation_id: "9a".repeat(32),
            revoked_key_id: "key-6".into(),
            revoking_key_id: "key-5".into(),
            reason: None,
            revoked_at: then,
            effective_at: then,
            revoked_after: None,
            revocation_envelope: serde_json::json!({}),
            original_content_hash: "cd".repeat(32),
            scrub_signature_classical: String::new(),
            scrub_key_id: "key-5".into(),
            scrub_timestamp: then,
            persist_row_hash: "9b".repeat(32),
            revoked_key_sha256_ed25519_raw: "ab".repeat(32),
        };
        let set = ProjectionSet {
            keys,
            revocations: vec![revoked],
        };
        sqlite.upsert_edition2_key_projection(&set).await.unwrap();
        ceg.upsert_edition2_key_projection(&set).await.unwrap();
        let planned = || {
            let now = crate::host::clock::now();
            let event = crate::federation::HardCaseEvent {
                event_id: "event".into(),
                kind: "contradiction".into(),
                target_key_id: None,
                subject_key_id: None,
                detail: serde_json::json!({}),
                emitted_at: now,
                emitter_key_id: String::new(),
            };
            let by = HardCaseAttester {
                key_id: "key-0".into(),
                identity_type: "substrate_persist".into(),
            };
            let at = PlanInstants {
                fold_at: now,
                received_at: now,
            };
            plan_hard_case_row(&event, &by, at).unwrap()
        };
        sqlite.store_planned_hard_case(planned()).await.unwrap();
        ceg.store_planned_hard_case(planned()).await.unwrap();
        for again in [false, true] {
            let old = theirs
                .archive_expired(ArchiveWindow::SubstrateDefault)
                .await;
            let new = ceg.archive_expired(ArchiveWindow::SubstrateDefault).await;
            let name = "federation_keys_expired";
            let gone = usize::from(!again) * go.len();
            assert_eq!(old.unwrap().per_module[name], gone);
            assert_eq!(new.unwrap().per_module[name], gone);
            for n in stay.into_iter().chain(go) {
                let id = format!("key-{n}");
                let there = [
                    sqlite.lookup_public_key(&id).await.unwrap().is_some(),
                    ceg.lookup_public_key(&id).await.unwrap().is_some(),
                ];
                assert_eq!(there, [stay.contains(&n); 2], "{id}");
            }
        }
    }

    /// A row number that lies anywhere, as a hash does.
    fn anywhere(kind: u8, n: u32) -> [u8; 32] {
        use sha2::Digest as _;
        sha2::Sha256::digest([&[kind][..], &n.to_be_bytes()].concat()).into()
    }

    const ROW: usize = 3000;

    /// One row after the other until `end`, a millisecond between them: how long each took.
    async fn puts_beside<F: std::future::Future<Output = ()>>(
        name: &str,
        put: impl Fn(u32) -> F,
        next: &mut u32,
        work: impl std::future::Future<Output = ()> + Send + 'static,
    ) {
        let began = std::time::Instant::now();
        let work = tokio::spawn(work);
        let mut took = vec![];
        while !work.is_finished() {
            let one = std::time::Instant::now();
            put(*next).await;
            took.push(one.elapsed().as_secs_f64() * 1000.0);
            *next += 1;
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        work.await.unwrap();
        took.sort_by(f64::total_cmp);
        println!(
            "WAITS {name}: {:.0} ms in all, {} puts, half under {:.1} ms, longest three {:.1?} ms",
            began.elapsed().as_secs_f64() * 1000.0,
            took.len(),
            took[took.len() / 2],
            &took[took.len().saturating_sub(3)..]
        );
    }

    fn rows_to_measure() -> u32 {
        let asked = std::env::var("CIRIS_CEG_MEASURE_ROWS").ok();
        asked.map_or(1_000_000, |n| n.parse().unwrap())
    }

    async fn nothing() {
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    }

    /// How long a put waits beside the upkeep. Measured by hand, in a release build, on a disk:
    /// `cargo test --release --lib --features ... how_long_a_put_waits -- --ignored --nocapture`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    #[ignore = "a measurement: some GB and minutes"]
    async fn how_long_a_put_waits() {
        let _sizes = a_nodes_segments().await;
        let rows = rows_to_measure();
        let folder = tempfile::tempdir().unwrap();
        let ceg = std::sync::Arc::new(CegBackend::open(folder.path()).await.unwrap());
        let put = |ceg: &std::sync::Arc<CegBackend>, rows: std::ops::Range<u32>| {
            let ceg = std::sync::Arc::clone(ceg);
            async move {
                let put = ceg.statements("test", move |s| {
                    let new: Vec<_> = (rows)
                        .map(|n| (anywhere(1, n), anywhere(2, n), vec![n as u8; ROW]))
                        .collect();
                    let new: Vec<New> = (new.iter())
                        .map(|(statement, row, bytes)| New {
                            statement: *statement,
                            row: *row,
                            bytes,
                        })
                        .collect();
                    s.put(&mut s.lock(), &new)?;
                    Ok::<_, Failed<Error>>(())
                });
                put.await.unwrap();
            }
        };
        for from in (0..rows).step_by(500) {
            put(&ceg, from..(from + 500).min(rows)).await;
        }
        // facts of a device, one for each ten rows, a third of them written twice
        for part in [0..rows / 10, 0..rows / 30] {
            work(&ceg, move |store| {
                for from in part.clone().step_by(500) {
                    let keys: Vec<_> = (from..from + 500).map(|n| anywhere(4, n)).collect();
                    let changes: Vec<_> = (keys.iter())
                        .map(|key| Change {
                            space: spaces::DEVICE,
                            key,
                            value: Some(&[7; 200]),
                        })
                        .collect();
                    store.change(&changes)?;
                }
                Ok(())
            })
            .await;
        }
        // one of three in what the first calls look at
        work(&ceg, move |store| {
            for n in (0..rows.min(200_000)).step_by(3) {
                assert_eq!(store.erase(&anywhere(2, n))?, 1);
            }
            store.flush()
        })
        .await;
        println!("WAITS {rows} rows, {} bytes", bytes(&ceg).await);
        let mut next = rows;
        let one = |n: u32| put(&ceg, n..n + 1);
        puts_beside("ceg, nothing beside", one, &mut next, nothing()).await;
        for _ in 0..3 {
            let of = std::sync::Arc::clone(&ceg);
            let upkeep = async move {
                let said = of.maintain().await.unwrap().vacuum;
                println!("WAITS maintain: {} ms, {}", said.elapsed_ms, said.vacuumed);
            };
            puts_beside("ceg, maintain()", one, &mut next, upkeep).await;
        }
        // its parts, each alone
        for part in ["usage", "tidy", "usage_facts", "tidy_facts", "flush"] {
            let of = std::sync::Arc::clone(&ceg);
            let alone = async move {
                work(&of, move |store| {
                    match part {
                        "usage" => drop(store.usage(store.segments() - 1)?),
                        "tidy" => {
                            let mut last = store.segments();
                            while last > 1 && !store.tidy(last - 1)? {
                                last -= 1;
                            }
                        }
                        "usage_facts" => drop(store.usage_facts()?),
                        "tidy_facts" => drop(store.tidy_facts(false)?),
                        _ => store.flush()?,
                    }
                    Ok(())
                })
                .await;
            };
            puts_beside(part, one, &mut next, alone).await;
        }
    }

    /// The same beside SQLite's own compaction, of as many rows of the table that has the most.
    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    #[ignore = "a measurement: some GB and minutes"]
    async fn how_long_a_put_waits_on_sqlite() {
        use crate::maintenance::sqlite::SqliteMaintenanceBackend;
        use crate::maintenance::MaintenanceService as _;
        let rows = rows_to_measure();
        let folder = tempfile::tempdir().unwrap();
        let sqlite = crate::store::SqliteBackend::open(folder.path().join("db").to_string_lossy())
            .await
            .unwrap();
        crate::store::Backend::run_migrations(&sqlite)
            .await
            .unwrap();
        let conn = sqlite.conn_handle();
        let put = |rows: std::ops::Range<u32>| {
            let conn = conn.lock();
            conn.execute_batch("BEGIN IMMEDIATE").unwrap();
            for n in rows {
                let id = hex::encode(anywhere(1, n));
                let envelope = format!(r#"{{"dimension":"measured","a":"{}"}}"#, "x".repeat(ROW));
                conn.prepare_cached(
                    "INSERT INTO federation_attestations (attestation_id, attesting_key_id, \
                     attested_key_id, attestation_type, asserted_at, attestation_envelope, \
                     original_content_hash, scrub_signature_classical, scrub_key_id, \
                     scrub_timestamp, persist_row_hash, admitted_at) \
                     VALUES (?1, ?2, ?2, 'measured', ?3, ?4, ?5, 'c2lnbmVk', ?2, ?3, ?1, ?3)",
                )
                .unwrap()
                .execute(rusqlite::params![
                    id,
                    format!("key-{}", n % 100),
                    "2026-01-01T00:00:00Z",
                    envelope,
                    &anywhere(2, n)[..]
                ])
                .unwrap();
            }
            conn.execute_batch("COMMIT").unwrap();
        };
        conn.lock()
            .execute_batch("PRAGMA foreign_keys = OFF")
            .unwrap();
        for from in (0..rows).step_by(500) {
            put(from..(from + 500).min(rows));
        }
        let gone = (0..rows).step_by(3).collect::<Vec<_>>();
        for part in gone.chunks(500) {
            let conn = conn.lock();
            conn.execute_batch("BEGIN IMMEDIATE").unwrap();
            for n in part {
                conn.prepare_cached(
                    "DELETE FROM federation_attestations WHERE attestation_id = ?1",
                )
                .unwrap()
                .execute([hex::encode(anywhere(1, *n))])
                .unwrap();
            }
            conn.execute_batch("COMMIT").unwrap();
        }
        let maintenance = SqliteMaintenanceBackend::new(conn.clone());
        println!(
            "WAITS {rows} rows, {} bytes",
            maintenance.footprint(false).total_bytes
        );
        let mut next = rows;
        let one = |n: u32| {
            put(n..n + 1);
            std::future::ready(())
        };
        puts_beside("sqlite, nothing beside", one, &mut next, nothing()).await;
        let upkeep = async move {
            let said = maintenance.maintain().await.unwrap().vacuum;
            println!("WAITS maintain: {} ms, {}", said.elapsed_ms, said.vacuumed);
        };
        puts_beside("sqlite, maintain()", one, &mut next, upkeep).await;
    }
}
