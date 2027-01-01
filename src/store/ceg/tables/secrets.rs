//! The secrets that an agent keeps, sealed ([`SecretsService`]).

use crate::pipeline::classify::Sensitivity;
use crate::secrets::types::{
    AccessLogEntry, DecapsulationContext, DetectedSecret, FilterConfig, FilterUpdateRequest,
    FilterUpdateResult, MasterKeyRef, RotationResult, SecretRecallResult, SecretReference,
    SecretsListFilter, SecretsServiceStats,
};
use crate::secrets::SecretsError;
use crate::secrets::SecretsService;
use crate::store::ceg::{not_yet, CegBackend};
use crate::ClaimResult;

impl SecretsService for CegBackend {
    async fn store_secret(
        &self,
        key: String,
        value: String,
        accessor: String,
    ) -> Result<(), SecretsError> {
        let _ = (key, value, accessor);
        not_yet("store_secret")
    }

    async fn retrieve_secret(
        &self,
        key: &str,
        accessor: String,
    ) -> Result<Option<String>, SecretsError> {
        let _ = (key, accessor);
        not_yet("retrieve_secret")
    }

    async fn recall_secret(
        &self,
        uuid: &str,
        purpose: String,
        accessor: String,
        decrypt: bool,
    ) -> Result<Option<SecretRecallResult>, SecretsError> {
        let _ = (uuid, purpose, accessor, decrypt);
        not_yet("recall_secret")
    }

    async fn list_stored_secrets(
        &self,
        limit: usize,
        filter: SecretsListFilter,
    ) -> Result<Vec<SecretReference>, SecretsError> {
        let _ = (limit, filter);
        not_yet("list_stored_secrets")
    }

    async fn forget_secret(&self, uuid: &str, accessor: String) -> Result<bool, SecretsError> {
        let _ = (uuid, accessor);
        not_yet("forget_secret")
    }

    async fn decapsulate_secrets_in_parameters(
        &self,
        action_type: &str,
        action_params: serde_json::Value,
        ctx: DecapsulationContext,
    ) -> Result<serde_json::Value, SecretsError> {
        let _ = (action_type, action_params, ctx);
        not_yet("decapsulate_secrets_in_parameters")
    }

    async fn encrypt(&self, plaintext: &str) -> Result<String, SecretsError> {
        let _ = plaintext;
        not_yet("encrypt")
    }

    async fn decrypt(&self, ciphertext: &str) -> Result<String, SecretsError> {
        let _ = ciphertext;
        not_yet("decrypt")
    }

    async fn get_filter_config(&self) -> Result<FilterConfig, SecretsError> {
        not_yet("get_filter_config")
    }

    async fn update_filter_config(
        &self,
        updates: FilterUpdateRequest,
        accessor: String,
    ) -> Result<FilterUpdateResult, SecretsError> {
        let _ = (updates, accessor);
        not_yet("update_filter_config")
    }

    async fn get_service_stats(&self) -> Result<SecretsServiceStats, SecretsError> {
        not_yet("get_service_stats")
    }

    async fn is_healthy(&self) -> Result<bool, SecretsError> {
        not_yet("is_healthy")
    }

    async fn get_access_logs(
        &self,
        secret_uuid: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AccessLogEntry>, SecretsError> {
        let _ = (secret_uuid, limit);
        not_yet("get_access_logs")
    }

    async fn reencrypt_all(
        &self,
        new_master_key_ref: MasterKeyRef,
        accessor: String,
    ) -> Result<RotationResult, SecretsError> {
        let _ = (new_master_key_ref, accessor);
        not_yet("reencrypt_all")
    }

    async fn rotate_master_key(
        &self,
        new_master: Option<Vec<u8>>,
        accessor: String,
    ) -> Result<MasterKeyRef, SecretsError> {
        let _ = (new_master, accessor);
        not_yet("rotate_master_key")
    }

    async fn test_encryption(&self) -> Result<bool, SecretsError> {
        not_yet("test_encryption")
    }

    async fn migrate_to_hardware_key(
        &self,
        accessor: String,
    ) -> Result<MasterKeyRef, SecretsError> {
        let _ = accessor;
        not_yet("migrate_to_hardware_key")
    }
}
