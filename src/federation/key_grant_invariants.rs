//! CIRISPersist#848 (`FSD/BLOB_REPLICATION.md` §18) — **the
//! two-node witnesses, I59–I67.**
//!
//! "Two nodes" is two backends, each with its own signer and its own
//! content-KEM keyring, connected only by taking a statement from one and
//! handing it to the other's replicated statement door. No shared
//! directory: every node resolves every signer from its OWN key plane,
//! exactly as a peer would (CEG §0).
//!
//! Generic over the backend so the same drive runs on sqlite and postgres —
//! the `#[cfg(test)]` wrappers at the bottom instantiate two (or three)
//! in-memory sqlite backends, and two (or three) `test_pg::empty_dsn()`
//! databases when the postgres feature and a test cluster are present.
//!
//! v62.0.0 (wave E11) — **edition 2 throughout.** Keys are E0 `key:record`
//! statements named by kid; a community or family is its `group:roster`
//! voices (T1) and a removal its `membership:removal` voices; a key grant is
//! a `key_grant:{axis}` statement (T2) — the production emitters state it
//! since cut B — and it crosses to a peer as that statement, through
//! [`apply_replicated_statement`]; an owner binding is the owner's
//! `delegates_to` statement plus the node's own voice; a signed occurrence
//! is an O1 `identity:occurrence` bind (the identity authors it, the
//! occurrence key gives its own voice). Node/agent-signed rows are dated
//! now-relative (E0 v1.11).

/// The fixture and the exercises: [`Node`], the crossings
/// ([`carry_key_grant`](two_node::carry_key_grant),
/// [`carry_bytes`](two_node::carry_bytes)), and one `exercise_*` per
/// behavioural invariant.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub mod two_node {
    use crate::federation::attestation_apply::ReplicatedAttestationOutcome;
    use crate::federation::edition2::fixture_switch as e2;
    use crate::federation::edition2::ingest::{
        apply_replicated_statement, ReplicatedStatementOutcome, StatementOutcome,
    };
    use crate::federation::edition2::names::RowId;
    use crate::federation::tier_ingest::test_support as ts;
    use crate::federation::types::cohort_scope::{CryptoTier, COMMUNITY, SELF};
    use crate::federation::types::identity_type::USER;
    use crate::federation::{
        BlobBody, BlobError, BlobProvenance, BlobStorage, EncryptionPubkeys, Error,
        FederationDirectory,
    };
    use std::sync::Arc;

    /// One node: a backend, its signer, its derived federation key, and the
    /// content-KEM pubkeys its own keyring holds the private halves for.
    pub struct Node<'a, B> {
        /// The node's substrate.
        pub backend: &'a B,
        /// The node's hybrid signer (the minter / author on this node).
        pub signer: Arc<crate::signing::LocalSigner>,
        /// `signer.federation_id()` (v62.0.0: the identity-ref of the
        /// signer's composite key) — the node's occurrence key everywhere.
        pub key: String,
        /// This node's content-KEM identity: what a peer wraps to when it
        /// wraps to this node's occurrence, and what only this node can open.
        pub kem: EncryptionPubkeys,
    }

    /// v62.0.0 (E11-fix4) — the offset past the bound key's record start at
    /// which [`own_key`] dates the owner binding.
    pub const OWNER_BINDING_RECORD_OFFSET_MS: i64 = 1;

    /// v62.0.0 (E11-fix4) — **the instant an owner binding of `key_seed`'s
    /// key is dated at on `d`**: the key's record as `d` holds it
    /// (`lookup_public_key`, its `valid_from`, at whole ms) plus
    /// [`OWNER_BINDING_RECORD_OFFSET_MS`]. Inside the record by construction,
    /// whenever and however the record was put (a default node window, an
    /// engine's registration instant). Call after [`key_live`].
    ///
    /// # Panics
    /// `d` holds no record for the key.
    pub async fn owner_binding_instant(
        d: &dyn crate::federation::FederationDirectory,
        key_seed: &str,
    ) -> chrono::DateTime<chrono::Utc> {
        let k = e2::kid(&e2::seed_of(key_seed));
        let rec = d
            .lookup_public_key(&k)
            .await
            .unwrap_or_else(|e| panic!("{k}'s record: {e}"))
            .unwrap_or_else(|| panic!("{k} is held before it is owned"));
        let ms = rec.valid_from.timestamp_millis() + OWNER_BINDING_RECORD_OFFSET_MS;
        chrono::TimeZone::timestamp_millis_opt(&chrono::Utc, ms)
            .single()
            .expect("an instant inside the key's record")
    }

    /// v62.0.0 (E11) — POSIX ms of an instant (`e2::ms`).
    pub fn ms(at: chrono::DateTime<chrono::Utc>) -> u64 {
        e2::ms(at)
    }

    /// v62.0.0 (E11) — **statements cross to `to` as a peer delivers them**:
    /// each through the replicated statement door
    /// ([`apply_replicated_statement`]) under the row id its own bytes name.
    /// A statement that waits on another (a bind's author voice before the
    /// occurrence key's own; a voice before its key) is re-offered after the
    /// others, as a replication loop retries a held cursor; the last
    /// refusal of a statement that never lands is returned.
    ///
    /// # Errors
    /// The door's refusal of a statement that never landed.
    pub async fn deliver_statements<D: FederationDirectory + ?Sized>(
        to: &D,
        statements: &[Vec<u8>],
    ) -> Result<Vec<ReplicatedStatementOutcome>, Error> {
        let mut pending: Vec<&Vec<u8>> = statements.iter().collect();
        let mut out = Vec::with_capacity(statements.len());
        loop {
            let landed_before = out.len();
            let mut waiting = Vec::new();
            let mut last_err = None;
            for st in pending {
                let id = RowId::of_statement(st).ok_or_else(|| {
                    Error::InvalidArgument("key_grant_invariants: not a row statement".into())
                })?;
                match Box::pin(apply_replicated_statement(to, st, &id.0)).await {
                    Ok(o) => out.push(o),
                    Err(e) => {
                        waiting.push(st);
                        last_err = Some(e);
                    }
                }
            }
            if waiting.is_empty() {
                return Ok(out);
            }
            if out.len() == landed_before {
                // A pass that landed nothing: what still waits never will.
                return Err(last_err.expect("a waiting statement carries its refusal"));
            }
            pending = waiting;
        }
    }

    /// v62.0.0 (E11) — **the O1 `identity:occurrence` bind statements `dir`
    /// holds for `identity`**, as its signed listing serves them
    /// (`signed_envelope["ceg_statements"]`, every voice): what a peer
    /// pulls to learn the identity's occurrences.
    pub async fn bind_statements_for<D: FederationDirectory + ?Sized>(
        dir: &D,
        identity: &str,
    ) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for occ in dir
            .list_signed_identity_occurrences_for(identity)
            .await
            .expect("the signed occurrence listing")
        {
            if let Some(all) = occ
                .signed_envelope
                .get("ceg_statements")
                .and_then(serde_json::Value::as_array)
            {
                for h in all.iter().filter_map(serde_json::Value::as_str) {
                    out.push(hex::decode(h).expect("a statement is hex"));
                }
            }
        }
        out
    }

    /// The content-KEM pubkeys as an O1 bind's `encryption_pubkeys` member
    /// (`{x25519: bstr32, ml_kem_768: bstr1184}`).
    pub fn encryption_member(
        kem: &EncryptionPubkeys,
    ) -> (&'static str, ciris_verify_core::cde::Value) {
        use base64::Engine as _;
        use ciris_verify_core::cde::{self, Value};
        let b = |s: &str| {
            Value::Bytes(
                base64::engine::general_purpose::STANDARD
                    .decode(s)
                    .expect("a base64 KEM pubkey"),
            )
        };
        let mut m = vec![
            (Value::Text("ml_kem_768".into()), b(&kem.ml_kem_768_base64)),
            (Value::Text("x25519".into()), b(&kem.x25519_base64)),
        ];
        m.sort_by_key(|(k, _)| cde::encode(k));
        ("encryption_pubkeys", Value::Map(m))
    }

    /// v62.0.0 (GC8) — **a HELD key-grant row, as its reason token.** Asserts
    /// the row concludes nothing (no typed row under its id) and carries a
    /// registered `fold::reason`; answers it in the shape [`refusal_reason`]
    /// reads (`KeyGrantRefused { reason }`, or `SignerDoesNotActFor` for the
    /// self-scope leg), the detail marked `HELD`.
    pub async fn held_refusal<B>(to: &B, row_id: &RowId) -> Error
    where
        B: FederationDirectory + Sync + ?Sized,
    {
        use crate::federation::edition2::fold;
        assert!(
            to.get_attestation(&row_id.hex())
                .await
                .expect("read the typed table")
                .is_none(),
            "GC8: a held row concludes nothing: no typed row under {}",
            row_id.hex()
        );
        let held = fold::why_held(to, row_id)
            .await
            .expect("read the held reason")
            .unwrap_or_else(|| panic!("GC8: a Pending row {} has a held reason", row_id.hex()));
        let reason = fold::reason::registry()
            .into_iter()
            .find(|t| *t == held.reason)
            .unwrap_or_else(|| panic!("GC8: an unregistered held reason {:?}", held.reason));
        if reason == fold::reason::SIGNER_NOT_ACTING_FOR {
            return Error::SignerDoesNotActFor {
                attesting_key_id: String::new(),
                identity_key_id: String::new(),
                plane: crate::federation::key_grant::KEY_GRANT_PLANE,
                reason: crate::federation::SignerNotActingReason::NotBound,
            };
        }
        Error::KeyGrantRefused {
            reason,
            detail: format!("HELD (concludes nothing): {}", held.detail),
            attestation_reason: None,
        }
    }

    fn refusal_reason(e: &Error) -> &'static str {
        match e {
            Error::KeyGrantRefused { reason, .. } => reason,
            // v55.0.0 (#989) — the self-axis sealer leg's retryable refusal.
            Error::SignerDoesNotActFor {
                plane: crate::federation::key_grant::KEY_GRANT_PLANE,
                ..
            } => "signer_not_acting_for",
            other => panic!("expected a typed key-grant refusal, got {other:?}"),
        }
    }

    /// v62.0.0 (E11, round 3, fix2) — **a delivered row whose signer is no
    /// member is HELD by the write-scope gate**, the first fold gate that
    /// asks about the signer: `plan_put_attestation` runs
    /// `membership_acceptance::check_attestation_write_scope` (the cohort
    /// gate, at now) BEFORE `admission::check_reserved_prefix_admission`,
    /// which holds the key-grant rule (attestation_admit.rs). The rule's own
    /// verdict is pinned apart with [`rule_reason`].
    fn assert_held_by_write_scope(e: &Error, what: &str) {
        assert_eq!(
            refusal_reason(e),
            crate::federation::edition2::fold::reason::WRITE_SCOPE_REFUSED,
            "{what}: a non-member signer's row is held by the write-scope gate: {e}"
        );
    }

    /// v62.0.0 (E11) — a refusal's token: a malformed-row refusal's reason,
    /// else the error's kind.
    fn token_of(e: &Error) -> &'static str {
        match e {
            Error::MalformedRow { reason, .. } => reason,
            other => other.kind(),
        }
    }
}
