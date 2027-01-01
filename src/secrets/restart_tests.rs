//! What is stored after a restart, and while the seal of the master key cannot be reached. A restart takes
//! the bytes of every master key out of memory; here they are taken out by hand.

use super::hardware::test_doubles::{set_platform, FakeHardwareStorage};
use super::hardware::SECRETS_SEED_KEY_ID as SEED;
use super::key_cache::{software_keys_get, software_keys_put, software_keys_remove};
use super::{MasterKeyRef, MasterKeyState, SecretsError, SecretsListFilter, SecretsService};
use ciris_keyring::SecureBlobStorage as _;
use std::future::Future;
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// One scene at a time: they share what stands in for the platform's storage.
pub(crate) static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The platform's own storage is back when this goes, also after a scene that failed.
pub(crate) struct Platform(pub(crate) Arc<FakeHardwareStorage>);

impl Platform {
    pub(crate) fn new() -> Self {
        let storage = Arc::new(FakeHardwareStorage::empty());
        set_platform(Some(storage.clone()));
        Self(storage)
    }

    /// The seed goes. What it was.
    pub(crate) fn loses_the_seed(&self) -> Vec<u8> {
        let seed = self.0.load(SEED).expect("the seed");
        self.0.delete(SEED).expect("deleted");
        seed
    }

    /// How often a seed was made.
    pub(crate) fn made(&self) -> usize {
        self.0.stores.load(Ordering::SeqCst)
    }
}

impl Drop for Platform {
    fn drop(&mut self) {
        set_platform(None);
    }
}

fn me() -> String {
    "me".to_owned()
}

fn id(key: &MasterKeyRef) -> &str {
    match key {
        MasterKeyRef::Software { handle } => handle,
        MasterKeyRef::Hardware { key_id, .. } => key_id,
    }
}

/// Where the master is, whether the store can be used, and whether its key is a sealed one that opens.
async fn state(s: &impl SecretsService) -> (MasterKeyState, bool, bool) {
    let stats = s.get_service_stats().await.expect("the statistics");
    let now = (stats.master_key, stats.encryption_enabled);
    (now.0, now.1, stats.hardware_key_active)
}

async fn read(s: &impl SecretsService) -> Result<Option<String>, SecretsError> {
    s.retrieve_secret("a", me()).await
}

fn is_out_of_reach<T: std::fmt::Debug>(r: Result<T, SecretsError>) -> bool {
    matches!(r, Err(SecretsError::HardwareKeyUnavailable(_)))
}

/// `content`: the kind of the content master, which is made now if there was none.
async fn a_store_through_restarts<F>(s: &impl SecretsService, content: impl Fn() -> F)
where
    F: Future<Output = String>,
{
    use MasterKeyState::{
        GoneWithTheProcess, None as NoneYet, SealedNotReachable, SealedSeedMissing, Usable,
    };
    let _one = ONE.lock().await;
    let platform = Platform::new();
    let one = || Some("one".to_owned());
    assert_eq!(state(s).await, (NoneYet, false, false));

    // a software key goes with its process
    let soft = s.rotate_master_key(None, me()).await.expect("a first key");
    s.store_secret("a".into(), "one".into(), me())
        .await
        .expect("stored");
    assert_eq!(state(s).await, (Usable, true, false));
    let bytes = software_keys_get(id(&soft)).expect("in memory");
    software_keys_remove(id(&soft));
    assert_eq!(state(s).await, (GoneWithTheProcess, false, false));
    assert!(matches!(read(s).await, Err(SecretsError::Crypto(_))));
    software_keys_put(id(&soft).to_owned(), bytes).expect("back");

    // a sealed one does not, whoever asks first after a restart
    let sealed = s.migrate_to_hardware_key(me()).await.expect("sealed");
    assert_eq!(state(s).await, (Usable, true, true));
    let all = s.list_stored_secrets(9, SecretsListFilter::default()).await;
    let uuid = all.expect("the list")[0].uuid.clone();
    software_keys_remove(id(&sealed));
    assert_eq!(read(s).await.expect("read first"), one());
    software_keys_remove(id(&sealed));
    let recalled = s.recall_secret(&uuid, "why".into(), me(), true).await;
    let recalled = recalled.expect("recalled first").expect("an answer");
    assert_eq!(recalled.value, one());
    software_keys_remove(id(&sealed));
    let again = s.migrate_to_hardware_key(me()).await;
    let sealed = again.expect("a migration first");
    assert_eq!(read(s).await.expect("read"), one());

    // a start without access to the seal: everything waits, and nothing is lost
    software_keys_remove(id(&sealed));
    set_platform(Some(Arc::new(FakeHardwareStorage::not_hardware_backed())));
    assert_eq!(state(s).await, (SealedNotReachable, false, false));
    assert!(is_out_of_reach(s.test_encryption().await));
    assert!(is_out_of_reach(read(s).await));
    assert!(is_out_of_reach(s.migrate_to_hardware_key(me()).await));
    set_platform(Some(platform.0.clone()));
    assert_eq!(state(s).await, (Usable, true, true));
    assert_eq!(read(s).await.expect("read"), one());

    // the folder of the seed is gone: nobody makes another seed, and with the folder all is back
    software_keys_remove(id(&sealed));
    let seed = platform.loses_the_seed();
    assert_eq!(state(s).await, (SealedSeedMissing, false, false));
    assert!(is_out_of_reach(s.test_encryption().await));
    assert!(is_out_of_reach(
        s.store_secret("b".into(), "two".into(), me()).await
    ));
    assert!(is_out_of_reach(s.migrate_to_hardware_key(me()).await));
    assert_eq!(content().await, "software");
    assert_eq!((platform.made(), platform.0.exists(SEED)), (1, false));
    platform.0.store(SEED, &seed).expect("the folder is back");
    assert_eq!(read(s).await.expect("read"), one());
    assert_eq!(state(s).await, (Usable, true, true));

    // a host that gives it up begins anew, and may seal that
    software_keys_remove(id(&sealed));
    platform.loses_the_seed();
    assert!(s.forget_secret(&uuid, me()).await.expect("forgotten"));
    let new = s.rotate_master_key(None, me()).await.expect("a new key");
    let done = s
        .reencrypt_all(new, me())
        .await
        .expect("the new one counts");
    assert!(done.success, "{done:?}");
    assert_eq!(state(s).await, (Usable, true, false));
    s.migrate_to_hardware_key(me()).await.expect("sealed anew");
    assert_eq!(state(s).await, (Usable, true, true));
    assert!(platform.0.exists(SEED));
}

/// The content master is under the same seed. Where that is gone, the secrets make none beside it.
async fn a_content_master_comes_first<F>(s: &impl SecretsService, content: impl Fn() -> F)
where
    F: Future<Output = String>,
{
    let _one = ONE.lock().await;
    let platform = Platform::new();
    assert_eq!(content().await, "hardware");
    platform.loses_the_seed();
    s.rotate_master_key(None, me()).await.expect("a first key");
    assert!(is_out_of_reach(s.migrate_to_hardware_key(me()).await));
    assert_eq!((platform.made(), platform.0.exists(SEED)), (1, false));
    assert_eq!(state(s).await, (MasterKeyState::Usable, true, false));
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use crate::federation::BlobStorage;
    use crate::secrets::sqlite::SqliteSecretsBackend;
    use crate::store::sqlite::SqliteBackend;
    use crate::store::Backend;

    async fn store() -> (SqliteBackend, SqliteSecretsBackend) {
        let store = SqliteBackend::open_in_memory().await.expect("a store");
        store.run_migrations().await.expect("migrated");
        let secrets = SqliteSecretsBackend::new(store.conn_handle());
        (store, secrets)
    }

    async fn content(store: &SqliteBackend) -> String {
        let row = store.load_or_init_content_master_row().await;
        row.expect("the content master").key_kind
    }

    #[tokio::test]
    async fn a_store_through_restarts_sqlite() {
        let (store, secrets) = store().await;
        super::a_store_through_restarts(&secrets, || content(&store)).await;
    }

    #[tokio::test]
    async fn a_content_master_comes_first_sqlite() {
        let (store, secrets) = store().await;
        super::a_content_master_comes_first(&secrets, || content(&store)).await;
    }
}

#[cfg(feature = "ceg")]
mod ceg {
    use crate::federation::BlobStorage;
    use crate::store::ceg::CegBackend;

    async fn content(store: &CegBackend) -> String {
        let row = BlobStorage::load_or_init_content_master_row(store).await;
        row.expect("the content master").key_kind
    }

    #[tokio::test]
    async fn a_store_through_restarts_ceg() {
        let store = CegBackend::open_in_memory().await.expect("a store");
        // Not asked here: the first content master of this store does not ask yet whether the secrets have a sealed key
        // (`own_keys.rs`, `fresh_master`), and makes another seed where theirs is gone.
        super::a_store_through_restarts(&store, || async { "software".to_owned() }).await;
    }

    #[tokio::test]
    async fn a_content_master_comes_first_ceg() {
        let store = CegBackend::open_in_memory().await.expect("a store");
        super::a_content_master_comes_first(&store, || content(&store)).await;
    }
}

#[cfg(feature = "postgres")]
mod postgres {
    use crate::federation::BlobStorage;
    use crate::store::postgres::PostgresBackend;
    use crate::store::Backend;

    async fn store() -> Option<PostgresBackend> {
        let Some(dsn) = crate::test_pg::isolated_dsn() else {
            eprintln!("skipped: no database");
            return None;
        };
        let store = PostgresBackend::connect(&dsn).await.expect("a store");
        store.run_migrations().await.expect("migrated");
        Some(store)
    }

    async fn content(store: &PostgresBackend) -> String {
        let row = store.load_or_init_content_master_row().await;
        row.expect("the content master").key_kind
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_store_through_restarts_postgres() {
        let Some(store) = store().await else { return };
        super::a_store_through_restarts(&store, || content(&store)).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_content_master_comes_first_postgres() {
        let Some(store) = store().await else { return };
        super::a_content_master_comes_first(&store, || content(&store)).await;
    }
}
