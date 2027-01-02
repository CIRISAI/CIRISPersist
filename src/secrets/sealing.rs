//! What a store of secrets does that touches no table: sealing and opening a text, which master key opens it and whether
//! that one is there, and the words and times as a row has them. The store on SQLite and the one on the CEG store both use
//! this, so what one has sealed the other opens. Every operation goes through [`super::crypto`].

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::types::{AccessOp, DetectedSecret, MasterKeyRef, MasterKeyState};
use super::{crypto, hardware, SecretsError};
use crate::pipeline::classify::Sensitivity;

/// Translate a Sensitivity enum into the lowercased token V010's
/// CHECK constraint accepts.
pub(crate) fn sensitivity_str(s: Sensitivity) -> &'static str {
    match s {
        Sensitivity::Low => "low",
        Sensitivity::Medium => "medium",
        Sensitivity::High => "high",
        Sensitivity::Critical => "critical",
    }
}

pub(crate) fn sensitivity_from_str(s: &str) -> Result<Sensitivity, SecretsError> {
    match s {
        "low" => Ok(Sensitivity::Low),
        "medium" => Ok(Sensitivity::Medium),
        "high" => Ok(Sensitivity::High),
        "critical" => Ok(Sensitivity::Critical),
        other => Err(SecretsError::Backend(format!(
            "unknown sensitivity_level: {other}"
        ))),
    }
}

pub(crate) fn access_op_str(op: AccessOp) -> &'static str {
    match op {
        AccessOp::Store => "store",
        AccessOp::Retrieve => "retrieve",
        AccessOp::Recall => "recall",
        AccessOp::Forget => "forget",
        AccessOp::Encrypt => "encrypt",
        AccessOp::Decrypt => "decrypt",
        AccessOp::Reencrypt => "reencrypt",
        AccessOp::Rotate => "rotate",
    }
}

pub(crate) fn access_op_from_str(s: &str) -> Result<AccessOp, SecretsError> {
    match s {
        "store" => Ok(AccessOp::Store),
        "retrieve" => Ok(AccessOp::Retrieve),
        "recall" => Ok(AccessOp::Recall),
        "forget" => Ok(AccessOp::Forget),
        "encrypt" => Ok(AccessOp::Encrypt),
        "decrypt" => Ok(AccessOp::Decrypt),
        "reencrypt" => Ok(AccessOp::Reencrypt),
        "rotate" => Ok(AccessOp::Rotate),
        other => Err(SecretsError::Backend(format!(
            "unknown access_log.operation: {other}"
        ))),
    }
}

/// Parse an RFC 3339 TEXT timestamp (with or without 'T'). Mirrors
/// the helper in `audit/sqlite.rs` and `incident/sqlite.rs`.
pub(crate) fn parse_datetime(s: &str) -> Result<DateTime<Utc>, SecretsError> {
    let normalized = if s.contains('T') {
        s.to_owned()
    } else {
        format!("{}+00:00", s.replacen(' ', "T", 1))
    };
    DateTime::parse_from_rfc3339(&normalized)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| SecretsError::Backend(format!("datetime parse: {e} (raw={s})")))
}

/// Format a UTC DateTime as RFC 3339 with microsecond precision.
pub(crate) fn fmt_datetime(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

/// Bookkeeping for one method call — composes the access_log row
/// that every impl must write before returning.
pub(crate) struct AuditRecord {
    pub(crate) secret_uuid: Option<Uuid>,
    pub(crate) accessor: String,
    pub(crate) operation: AccessOp,
    pub(crate) action_type: Option<String>,
    pub(crate) purpose: Option<String>,
    pub(crate) trace_id: Option<String>,
    pub(crate) thought_id: Option<String>,
}

impl AuditRecord {
    pub(crate) fn new(operation: AccessOp, accessor: impl Into<String>) -> Self {
        Self {
            secret_uuid: None,
            accessor: accessor.into(),
            operation,
            action_type: None,
            purpose: None,
            trace_id: None,
            thought_id: None,
        }
    }

    pub(crate) fn with_secret(mut self, uuid: Uuid) -> Self {
        self.secret_uuid = Some(uuid);
        self
    }

    pub(crate) fn with_purpose(mut self, p: impl Into<String>) -> Self {
        self.purpose = Some(p.into());
        self
    }
}

/// The record of the active master key.
pub(crate) struct ActiveRow {
    pub(crate) key_ref: String,
    pub(crate) kind: String,
}

/// The active master key with its bytes.
pub(crate) struct MasterKey {
    pub(crate) key_ref: String,
    pub(crate) bytes: Zeroizing<Vec<u8>>,
}

/// The active master key with its bytes.
///
/// v1.10.0 (#87) — a hardware-backed master key is deterministically re-derivable from its
/// TPM-sealed seed (HKDF over a stable seed + context). After a process restart the in-process
/// cache is empty; it is re-derived and put back rather than failing — this is what makes the
/// hardware migration durable across restarts. A *software* key has no such recovery path (its
/// bytes lived only in memory), so that case stays fatal.
pub(crate) fn opened(row: ActiveRow) -> Result<MasterKey, SecretsError> {
    let ActiveRow { key_ref, kind } = row;
    let bytes = hardware::master_bytes(&key_ref, Some(&kind))?.ok_or_else(|| {
        SecretsError::Crypto(format!(
            "active master key {key_ref} has no in-memory bytes — \
             restart cleared the in-process key store"
        ))
    })?;
    Ok(MasterKey {
        key_ref,
        bytes: Zeroizing::new(bytes),
    })
}

/// [`opened`], where there is one.
pub(crate) fn opened_active(row: Option<ActiveRow>) -> Result<MasterKey, SecretsError> {
    match row {
        Some(row) => opened(row),
        None => Err(SecretsError::Crypto(
            "no active master key. Initialize via rotate_master_key first.".into(),
        )),
    }
}

/// Where the active master key is, and whether it is a sealed one that opens.
pub(crate) fn state_of_active(
    row: Result<Option<ActiveRow>, SecretsError>,
) -> (MasterKeyState, bool) {
    match row {
        Ok(None) => (MasterKeyState::None, false),
        Ok(Some(row)) => {
            let kind = row.kind.clone();
            match opened(row) {
                Ok(_) => (MasterKeyState::Usable, kind == hardware::KIND),
                Err(e) => (hardware::state_of(&kind, &e), false),
            }
        }
        Err(_) => (MasterKeyState::Unknown, false),
    }
}

/// The bytes for a new master key: those that were given, or drawn ones.
pub(crate) fn new_master_bytes(given: Option<Vec<u8>>) -> Result<Vec<u8>, SecretsError> {
    match given {
        Some(b) => {
            if b.len() != crypto::KEY_LEN {
                return Err(SecretsError::InvalidArgument(format!(
                    "new_master must be {} bytes (got {})",
                    crypto::KEY_LEN,
                    b.len()
                )));
            }
            Ok(b)
        }
        None => Ok(Zeroizing::new(crypto::random_master_key()?).to_vec()),
    }
}

/// The id of a master key that a caller names.
pub(crate) fn key_ref_of(key: &MasterKeyRef) -> &str {
    match key {
        MasterKeyRef::Software { handle } => handle,
        MasterKeyRef::Hardware { key_id, .. } => key_id,
    }
}

/// The master key that a stored secret is under.
pub(crate) struct StoredUnder {
    pub(crate) key_ref: String,
    /// `None`: the store has no row of this key.
    pub(crate) kind: Option<String>,
}

impl StoredUnder {
    /// v63.12.0 — a sealed key opens here too. Until this release only
    /// the active one was opened, so after a restart the first secret
    /// that was asked for could not be read unless something else had asked before.
    pub(crate) fn master_bytes(&self) -> Result<Zeroizing<Vec<u8>>, SecretsError> {
        let key_ref = &self.key_ref;
        let bytes = hardware::master_bytes(key_ref, self.kind.as_deref())?;
        bytes.map(Zeroizing::new).ok_or_else(|| {
            SecretsError::Crypto(format!("master key {key_ref} unavailable in-process"))
        })
    }
}

/// A sealed text with what opens it beside the master key.
pub(crate) struct Sealed {
    pub(crate) ciphertext: Vec<u8>,
    pub(crate) salt: Vec<u8>,
    pub(crate) nonce: Vec<u8>,
}

impl Sealed {
    /// Seal a text under this master key, with a salt and a nonce of its own.
    pub(crate) fn new(master: &[u8], text: &[u8]) -> Result<Self, SecretsError> {
        let salt = crypto::random_salt()?;
        let nonce = crypto::random_nonce()?;
        let secret_key = Zeroizing::new(crypto::derive_secret_key(master, &salt)?);
        let ciphertext = crypto::encrypt(&secret_key[..], &nonce, text)?;
        Ok(Self {
            ciphertext,
            salt: salt.to_vec(),
            nonce: nonce.to_vec(),
        })
    }

    /// The key of this one text. It takes about 100 ms.
    pub(crate) fn key(
        &self,
        master: &[u8],
    ) -> Result<Zeroizing<[u8; crypto::KEY_LEN]>, SecretsError> {
        crypto::derive_secret_key(master, &self.salt).map(Zeroizing::new)
    }

    /// Open it with [`Self::key`].
    pub(crate) fn open(
        &self,
        key: &Zeroizing<[u8; crypto::KEY_LEN]>,
    ) -> Result<Vec<u8>, SecretsError> {
        crypto::decrypt(&key[..], &self.nonce, &self.ciphertext)
    }

    /// The text, for who does not give it out. It is wiped when it goes.
    pub(crate) fn text(&self, master: &[u8]) -> Result<Zeroizing<Vec<u8>>, SecretsError> {
        self.open(&self.key(master)?).map(Zeroizing::new)
    }

    /// The same text under another master key. `None`: it does not open under the old one.
    pub(crate) fn under_another(
        &self,
        old: &[u8],
        new: &[u8],
    ) -> Result<Option<Self>, SecretsError> {
        match self.text(old) {
            Ok(text) => Self::new(new, &text).map(Some),
            Err(_) => Ok(None),
        }
    }

    /// As one text for a caller who keeps it: salt(32) || nonce(12) || ct.
    pub(crate) fn packed(&self) -> String {
        BASE64.encode([&self.salt[..], &self.nonce, &self.ciphertext].concat())
    }

    /// Back from [`Self::packed`].
    pub(crate) fn unpacked(text: &str) -> Result<Self, SecretsError> {
        let raw = BASE64
            .decode(text.as_bytes())
            .map_err(|e| SecretsError::InvalidArgument(format!("base64 decode: {e}")))?;
        if raw.len() < crypto::SALT_LEN + crypto::NONCE_LEN {
            return Err(SecretsError::InvalidArgument(format!(
                "ciphertext too short: {} bytes",
                raw.len()
            )));
        }
        let (salt, rest) = raw.split_at(crypto::SALT_LEN);
        let (nonce, ciphertext) = rest.split_at(crypto::NONCE_LEN);
        Ok(Self {
            ciphertext: ciphertext.to_vec(),
            salt: salt.to_vec(),
            nonce: nonce.to_vec(),
        })
    }
}

/// By this a text is known again under the same master key.
pub(crate) fn content_hmac(master: &[u8], text: impl AsRef<[u8]>) -> Vec<u8> {
    crypto::hmac_sha256(master, text.as_ref()).to_vec()
}

/// What a detected secret has to have. Its id.
pub(crate) fn check_detected(payload: &DetectedSecret) -> Result<Uuid, SecretsError> {
    if payload.secret_uuid.is_empty() {
        return Err(SecretsError::InvalidArgument("secret_uuid required".into()));
    }
    let agent_uuid = Uuid::parse_str(&payload.secret_uuid).map_err(|e| {
        SecretsError::InvalidArgument(format!("secret_uuid is not a valid UUID: {e}"))
    })?;
    if payload.value.is_empty() {
        return Err(SecretsError::InvalidArgument("value required".into()));
    }
    if payload.detected_pattern.is_empty() {
        return Err(SecretsError::InvalidArgument(
            "detected_pattern required".into(),
        ));
    }
    if payload.description.is_empty() {
        return Err(SecretsError::InvalidArgument("description required".into()));
    }
    Ok(agent_uuid)
}
