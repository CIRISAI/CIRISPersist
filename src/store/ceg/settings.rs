//! What a host tells a backend and the backend keeps in memory: the same for every backend, and nothing of it is
//! in the store. These are written, not "not yet": most of them can give no error.
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use super::CegBackend;

/// As the SQLite backend has them, with the same values at the beginning.
pub(super) struct Settings {
    inline_bytes_cap: AtomicUsize,
    schema_resolver: RwLock<Arc<dyn crate::federation::SchemaResolver>>,
    node_key_id: RwLock<Option<String>>,
    withdraws_delegation_depth: AtomicUsize,
    admission_gate: RwLock<Option<crate::federation::AdmissionGate>>,
    self_key_id: RwLock<Option<String>>,
    /// The keys this device holds, its node's own among them. `None`: the host has not told them since the start.
    device_keys: RwLock<Option<Arc<BTreeSet<String>>>>,
    peer_write_quota: crate::federation::replication::admission::PeerWriteQuota,
    perceptual_hash_matcher: RwLock<Option<crate::federation::SharedMatcher>>,
    repo_stats_cache: Arc<crate::ceg::aggregates::repository::RepositoryStatsCache>,
    scoring_factors_cache: Arc<crate::ceg::aggregates::scoring::ScoringFactorsCache>,
    #[cfg(test)]
    test_hooks: crate::store::test_hooks::TestHooks,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            inline_bytes_cap: AtomicUsize::new(crate::federation::DEFAULT_INLINE_BYTES_CAP),
            schema_resolver: RwLock::new(Arc::new(crate::federation::NoOpSchemaResolver)),
            node_key_id: RwLock::default(),
            withdraws_delegation_depth: AtomicUsize::new(
                crate::federation::topology::DEFAULT_DELEGATION_DEPTH,
            ),
            admission_gate: RwLock::default(),
            self_key_id: RwLock::default(),
            device_keys: RwLock::default(),
            peer_write_quota: crate::federation::replication::admission::PeerWriteQuota::new(),
            perceptual_hash_matcher: RwLock::default(),
            repo_stats_cache: Arc::new(crate::cache::Cache::new()),
            scoring_factors_cache: Arc::new(crate::cache::Cache::new()),
            #[cfg(test)]
            test_hooks: Default::default(),
        }
    }
}

fn get<T: Clone>(of: &RwLock<T>) -> T {
    of.read().unwrap_or_else(PoisonError::into_inner).clone()
}

fn set<T>(of: &RwLock<T>, to: T) {
    *of.write().unwrap_or_else(PoisonError::into_inner) = to;
}

/// What a host sets, by the names the SQLite backend has.
impl CegBackend {
    /// Install the trust-weighted gate, or take it away.
    pub fn set_admission_gate(&self, gate: Option<crate::federation::AdmissionGate>) {
        set(&self.settings.admission_gate, gate);
    }

    /// The gate that is installed.
    pub fn admission_gate(&self) -> Option<crate::federation::AdmissionGate> {
        get(&self.settings.admission_gate)
    }

    /// This node's own key, as the host declares it.
    pub fn set_self_key_id(&self, key_id: Option<String>) {
        set(&self.settings.self_key_id, key_id);
    }

    /// The key that was declared, if one was.
    pub fn self_key_id(&self) -> Option<String> {
        get(&self.settings.self_key_id)
    }

    /// The keys this device holds, as `Engine::set_local_device_keys` was told, and the node's own.
    pub(crate) fn set_device_keys(&self, keys: BTreeSet<String>) {
        set(&self.settings.device_keys, Some(Arc::new(keys)));
    }

    pub(super) fn device_keys(&self) -> Option<Arc<BTreeSet<String>>> {
        get(&self.settings.device_keys)
    }

    /// Which federation key is this node.
    pub fn set_node_key_id(&self, key_id: impl Into<String>) {
        set(&self.settings.node_key_id, Some(key_id.into()));
    }

    /// How deep a proxy walk of a `withdraws` may go, at most the ceiling.
    pub fn set_withdraws_delegation_depth(&self, depth: usize) {
        let depth = crate::federation::effective_delegation_depth(Some(depth));
        self.settings
            .withdraws_delegation_depth
            .store(depth, Ordering::Relaxed);
    }

    /// The matcher asked about bytes that are written.
    pub fn set_perceptual_hash_matcher(&self, matcher: Option<crate::federation::SharedMatcher>) {
        set(&self.settings.perceptual_hash_matcher, matcher);
    }

    /// The resolver of an envelope's schema.
    pub fn set_schema_resolver(&self, resolver: Arc<dyn crate::federation::SchemaResolver>) {
        set(&self.settings.schema_resolver, resolver);
    }

    /// The most bytes a blob may have.
    pub fn set_inline_bytes_cap(&self, cap: usize) {
        self.settings.inline_bytes_cap.store(cap, Ordering::Relaxed);
    }

    /// Whether the minter's sentinel was repaired on this backend. Always: SQLite's migration V145 left rows with
    /// that sentinel, and no store of this kind was ever made by it.
    pub fn minter_sentinel_resolved(&self) -> bool {
        true
    }

    /// The cache of the repository's figures.
    pub fn repo_stats_cache(
        &self,
    ) -> &Arc<crate::ceg::aggregates::repository::RepositoryStatsCache> {
        &self.settings.repo_stats_cache
    }

    /// The cache of the scoring factors.
    pub fn scoring_factors_cache(
        &self,
    ) -> &Arc<crate::ceg::aggregates::scoring::ScoringFactorsCache> {
        &self.settings.scoring_factors_cache
    }
}

/// What the traits ask of them.
impl CegBackend {
    pub(crate) fn as_dyn_directory(&self) -> &dyn crate::federation::FederationDirectory {
        self
    }

    pub(crate) fn blackhole_rules_surface(&self) -> Option<&dyn crate::federation::BlackholeRules> {
        Some(self)
    }

    pub(crate) fn manifest_blobs_surface(
        &self,
    ) -> Option<&dyn crate::federation::blobs::ManifestBlobs> {
        Some(self)
    }

    pub(crate) fn edge_detection_surface(&self) -> Option<&dyn crate::derived::EdgeDetectionSink> {
        Some(self)
    }

    pub(crate) fn withdrawn_bytes_evictor(
        &self,
    ) -> Option<&dyn crate::federation::steward_purge::BytesEvictor> {
        Some(self)
    }

    pub(crate) fn withdraws_delegation_depth(&self) -> usize {
        self.settings
            .withdraws_delegation_depth
            .load(Ordering::Relaxed)
    }

    pub(crate) fn node_key_id(&self) -> Option<String> {
        get(&self.settings.node_key_id)
    }

    pub(crate) fn own_holder_key_id(&self) -> Option<String> {
        self.node_key_id()
    }

    pub(crate) fn peer_quota_observation(
        &self,
    ) -> Option<crate::federation::replication::admission::PeerQuotaObservation> {
        Some(self.settings.peer_write_quota.observe())
    }

    pub(crate) fn inline_bytes_cap(&self) -> usize {
        self.settings.inline_bytes_cap.load(Ordering::Relaxed)
    }

    pub(crate) fn perceptual_hash_matcher(&self) -> Option<crate::federation::SharedMatcher> {
        get(&self.settings.perceptual_hash_matcher)
    }

    pub(crate) fn admission_cx(&self) -> crate::federation::attestation_admit::AdmissionCx<'_> {
        crate::federation::attestation_admit::AdmissionCx {
            quota: &self.settings.peer_write_quota,
            admission_gate: self.admission_gate(),
            self_key_id: self.self_key_id(),
            schema_resolver: get(&self.settings.schema_resolver),
        }
    }

    /// The tombstones of bytes are always there, as in SQLite.
    pub(crate) fn tombstone_plane_present(&self) -> bool {
        true
    }

    #[cfg(test)]
    pub(crate) async fn pause_after_tombstone_precheck(&self) {
        self.settings
            .test_hooks
            .pause_if_armed(crate::store::test_hooks::BYTES_AFTER_TOMBSTONE_PRECHECK)
            .await;
    }

    pub(crate) fn blob_admission_gate(&self) -> Option<crate::federation::AdmissionGate> {
        self.admission_gate()
    }
}
