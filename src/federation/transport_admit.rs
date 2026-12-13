//! v61 (CIRISPersist#934, S4b) — **the transport-destination writes, decided
//! once.**
//!
//! `put_transport_destination` (the unsigned route-table put) and
//! `put_signed_transport_destination` (the signed record's admission) were
//! written twice, in `store/{sqlite,postgres}.rs`, with the same gates in the
//! same order. Each door is now one function here; a backend implements
//! [`TransportStore`]: the SQL, the serve position (V130) and the signed wire
//! index. The signed write's verdict against the held row
//! ([`held_destination_verdict`]) is shared: the executor reads the held row
//! and applies the verdict in its write.
//!
//! # Which instant each plan reads
//!
//! None: both writes are judged on the record's own `(epoch, asserted_at)`
//! against the held row's.

use super::self_at_login::{SignedTransportDestination, TransportDestination};
use super::{Error, FederationDirectory, TransportDestinationApplyOutcome as Outcome};

/// An unsigned route-table put the plan admitted, its epoch checked into the
/// stored width.
#[derive(Debug, Clone)]
pub(crate) struct PlannedDestination<'a> {
    /// The destination.
    pub(crate) destination: &'a TransportDestination,
    /// `epoch`, as stored.
    pub(crate) epoch_i64: i64,
}

/// A signed transport destination the plan admitted.
#[derive(Debug, Clone)]
pub(crate) struct PlannedSignedDestination<'a> {
    /// The admitted record.
    pub(crate) signed: &'a SignedTransportDestination,
    /// `signed_envelope`, JSON text.
    pub(crate) envelope_json: String,
    /// `signature`, JSON text.
    pub(crate) signature_json: String,
    /// `epoch`, as stored.
    pub(crate) epoch_i64: i64,
    /// The signed wire index key the record is indexed under.
    pub(crate) wire_index_key: String,
}

/// The row held under `(occurrence_key_id, transport_kind)`, as the signed
/// write found it.
#[derive(Debug, Clone)]
pub(crate) struct HeldDestination {
    /// The typed row (retired rows included: a tombstone keeps winning).
    pub(crate) destination: TransportDestination,
    /// Whether the held row is itself signed.
    pub(crate) signed: bool,
    /// The held row's signed envelope, JSON text.
    pub(crate) envelope: Option<String>,
}

/// What the signed write does against the held row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DestinationVerdict {
    /// Answer without writing.
    Answer(Outcome),
    /// Write; `fresh` when no row was held.
    Write {
        /// No row was held under the key.
        fresh: bool,
    },
}

/// **The signed write's verdict against the held row**, asked by the
/// executor between its read and its write.
///
/// - v21.4.0 (#515) — SIGNED WINS THE SHARED KEY: the monotonic-clock refusal
///   applies only against a held row that is itself signed; a signed write
///   always reclaims an unsigned row.
/// - v56.0.0 (#1077) — the transit KEX pair is envelope-only: an equal typed
///   projection is `Unchanged` only when the held envelope carries the same
///   pair; a same-clock re-sign that changes it is refused.
#[must_use]
pub(crate) fn held_destination_verdict(
    signed: &SignedTransportDestination,
    held: Option<&HeldDestination>,
) -> DestinationVerdict {
    let d = &signed.transport_destination;
    let Some(held) = held else {
        return DestinationVerdict::Write { fresh: true };
    };
    let ex = &held.destination;
    let same_pair = held
        .envelope
        .as_deref()
        .and_then(|e| serde_json::from_str::<serde_json::Value>(e).ok())
        .is_some_and(|stored| {
            super::self_at_login::same_envelope_key_members(&stored, &signed.signed_envelope)
        });
    if ex == d && held.signed && same_pair {
        return DestinationVerdict::Answer(Outcome::Unchanged);
    }
    if held.signed && (d.epoch, d.asserted_at) <= (ex.epoch, ex.asserted_at) {
        // v62.0.0 (wave GC8; CC 2.7.2) — one signer ordering its OWN rows:
        // the later signed `(epoch, asserted_at)` is the slot's state
        // whichever arrives first (an older row arriving second is answered
        // here; arriving first, it is overwritten), so the stored state is
        // already order-independent. Under a fold attempt the older row is
        // marked `destination_superseded` (kept, concluding nothing); this
        // earlier-form door answers `Refused` as before.
        super::edition2::fold::note(super::edition2::fold::reason::gc8::DESTINATION_SUPERSEDED);
        return DestinationVerdict::Answer(Outcome::Refused {
            reason: format!(
                "incoming (epoch {}, asserted_at {}) does not supersede stored SIGNED (epoch {}, \
                 asserted_at {})",
                d.epoch,
                d.asserted_at.to_rfc3339(),
                ex.epoch,
                ex.asserted_at.to_rfc3339()
            ),
        });
    }
    DestinationVerdict::Write { fresh: false }
}

/// **A stored row's `binding_provenance`, read back** — every backend's
/// transport row mapper asks this. An absent token (NULL, a pre-#413 row) is
/// the back-compat `Rooted`; v52.0.0 — a present token that is neither
/// `rooted` nor `advisory` refuses (malformed is a refusal, not absence).
/// The backend maps the refusal into its row decoder's error.
pub(crate) fn stored_binding_provenance(
    token: Option<&str>,
) -> Result<super::self_at_login::BindingProvenance, Error> {
    let provenance = super::self_at_login::BindingProvenance::from_token(token)?;
    Ok(provenance)
}

/// The transport executor. Storage only.
#[async_trait::async_trait]
pub(crate) trait TransportStore: FederationDirectory + Sized {
    /// The monotonic unsigned upsert (#443), which never demotes a signed
    /// row and on one advances only `last_seen_at` (#515, #541).
    async fn store_planned_destination(&self, planned: PlannedDestination<'_>)
        -> Result<(), Error>;
}

fn stored_epoch(epoch: u64) -> Result<i64, Error> {
    i64::try_from(epoch)
        .map_err(|_| Error::InvalidArgument("transport_destination epoch exceeds i64".into()))
}

/// The door: every backend's `put_transport_destination`.
pub(crate) async fn put_transport_destination_planned<D: TransportStore>(
    dir: &D,
    destination: &TransportDestination,
) -> Result<(), Error> {
    // v61 (CIRISPersist#1122) — an agent announces no route.
    super::transport_routes::check_route_key_not_agent(dir, destination).await?;
    let epoch_i64 = stored_epoch(destination.epoch)?;
    dir.store_planned_destination(PlannedDestination {
        destination,
        epoch_i64,
    })
    .await
}

#[cfg(test)]
mod verdict_witnesses {
    use super::*;
    use crate::federation::self_at_login::BindingProvenance;
    use crate::federation::types::RetiredPairSignature;
    use serde_json::json;

    fn route(epoch: u64, asserted_at: &str) -> TransportDestination {
        serde_json::from_value(json!({
            "occurrence_key_id": "ta-key",
            "transport_kind": "reticulum",
            "destination": "dest-1",
            "asserted_at": asserted_at,
            "epoch": epoch,
        }))
        .unwrap()
    }

    fn signed(d: TransportDestination, envelope: serde_json::Value) -> SignedTransportDestination {
        SignedTransportDestination {
            transport_destination: d,
            attesting_key_id: "ta-key".into(),
            signed_envelope: envelope,
            signature: RetiredPairSignature {
                ed25519_signature_base64: "AAAA".into(),
                mldsa65_signature_base64: None,
            },
        }
    }

    fn held(
        d: TransportDestination,
        is_signed: bool,
        envelope: Option<serde_json::Value>,
    ) -> HeldDestination {
        HeldDestination {
            destination: d,
            signed: is_signed,
            envelope: envelope.map(|e| e.to_string()),
        }
    }

    const T1: &str = "2026-06-01T00:00:00.000Z";
    const T2: &str = "2026-06-02T00:00:00.000Z";

    #[test]
    fn nothing_held_writes_fresh() {
        let s = signed(route(1, T1), json!({}));
        assert_eq!(
            held_destination_verdict(&s, None),
            DestinationVerdict::Write { fresh: true }
        );
    }

    #[test]
    fn the_same_signed_record_and_envelope_pair_is_unchanged() {
        let env = json!({ "transit_kex_pubkeys": "k1" });
        let s = signed(route(1, T1), env.clone());
        assert_eq!(
            held_destination_verdict(&s, Some(&held(route(1, T1), true, Some(env)))),
            DestinationVerdict::Answer(Outcome::Unchanged)
        );
    }

    #[test]
    fn an_equal_clock_re_sign_that_changes_the_key_pair_is_refused() {
        let s = signed(route(1, T1), json!({ "transit_kex_pubkeys": "k2" }));
        let h = held(
            route(1, T1),
            true,
            Some(json!({ "transit_kex_pubkeys": "k1" })),
        );
        assert!(matches!(
            held_destination_verdict(&s, Some(&h)),
            DestinationVerdict::Answer(Outcome::Refused { .. })
        ));
        // A held envelope that does not parse carries no pair: same-clock is refused too.
        let mut unparsed = held(route(1, T1), true, None);
        unparsed.envelope = Some("{not json".into());
        assert!(matches!(
            held_destination_verdict(&s, Some(&unparsed)),
            DestinationVerdict::Answer(Outcome::Refused { .. })
        ));
    }

    #[test]
    fn the_held_unsigned_row_is_never_unchanged_and_a_signed_write_reclaims_it() {
        let env = json!({});
        let s = signed(route(1, T1), env.clone());
        // Equal typed content, but the held row is not signed.
        assert_eq!(
            held_destination_verdict(&s, Some(&held(route(1, T1), false, Some(env.clone())))),
            DestinationVerdict::Write { fresh: false }
        );
        // An older signed record still reclaims an unsigned row.
        let older = signed(route(0, T1), env.clone());
        assert_eq!(
            held_destination_verdict(&older, Some(&held(route(1, T2), false, Some(env)))),
            DestinationVerdict::Write { fresh: false }
        );
    }

    #[test]
    fn against_a_signed_row_only_a_strictly_later_clock_writes() {
        let env = json!({});
        let stored = held(route(2, T2), true, Some(env.clone()));
        let refused = |d: TransportDestination| {
            matches!(
                held_destination_verdict(&signed(d, env.clone()), Some(&stored)),
                DestinationVerdict::Answer(Outcome::Refused { .. })
            )
        };
        assert!(
            refused(route(1, "2026-07-01T00:00:00.000Z")),
            "a lower epoch loses to a later instant"
        );
        assert!(
            refused(route(2, T1)),
            "an earlier instant at the same epoch"
        );
        let mut fork = route(2, T2);
        fork.destination = "dest-2".into();
        assert!(
            refused(fork),
            "the equal clock with other content is a fork"
        );
        assert!(
            !refused(route(3, T1)),
            "a higher epoch wins whatever the instant"
        );
        assert!(
            !refused(route(2, "2026-06-03T00:00:00.000Z")),
            "a later instant at the same epoch"
        );
    }

    #[test]
    fn a_stored_provenance_token_reads_back_and_an_unknown_one_refuses() {
        assert_eq!(
            stored_binding_provenance(None).unwrap(),
            BindingProvenance::Rooted
        );
        assert_eq!(
            stored_binding_provenance(Some("rooted")).unwrap(),
            BindingProvenance::Rooted
        );
        assert_eq!(
            stored_binding_provenance(Some("advisory")).unwrap(),
            BindingProvenance::Advisory
        );
        assert!(stored_binding_provenance(Some("trusted")).is_err());
    }

    #[test]
    fn an_epoch_is_stored_as_itself_and_one_past_the_stored_width_refuses() {
        assert_eq!(stored_epoch(0).unwrap(), 0);
        assert_eq!(stored_epoch(7).unwrap(), 7);
        assert_eq!(stored_epoch(i64::MAX as u64).unwrap(), i64::MAX);
        assert!(matches!(
            stored_epoch(i64::MAX as u64 + 1),
            Err(Error::InvalidArgument(_))
        ));
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod put_witnesses {
    use super::*;
    use crate::store::test_backend::test_backend;

    #[tokio::test(flavor = "multi_thread")]
    async fn a_put_stores_the_epoch_and_the_provenance_it_was_given() {
        let b = test_backend();
        let key = ed25519_dalek::SigningKey::from_bytes(&[6u8; 32]).verifying_key();
        b.add_public_key("tp-node", key);
        b.conn_handle()
            .lock()
            .execute(
                "UPDATE federation_keys SET identity_type = 'node' WHERE key_id = 'tp-node'",
                [],
            )
            .unwrap();
        let route: TransportDestination = serde_json::from_value(serde_json::json!({
            "occurrence_key_id": "tp-node",
            "transport_kind": "reticulum",
            "destination": "d1",
            "asserted_at": "2026-06-01T00:00:00.000Z",
            "epoch": 5,
            "binding_provenance": "advisory",
        }))
        .unwrap();
        put_transport_destination_planned(&b, &route).await.unwrap();
        let rows = b.list_all_transport_destinations_unfolded().await.unwrap();
        assert_eq!(rows.len(), 1, "the put landed");
        assert_eq!(rows[0].epoch, 5);
        assert_eq!(
            rows[0].binding_provenance,
            crate::federation::self_at_login::BindingProvenance::Advisory
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_put_at_an_agent_key_stores_nothing() {
        let b = test_backend();
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]).verifying_key();
        b.add_public_key("tp-agent", key);
        b.conn_handle()
            .lock()
            .execute(
                "UPDATE federation_keys SET identity_type = 'agent' WHERE key_id = 'tp-agent'",
                [],
            )
            .unwrap();
        let route: TransportDestination = serde_json::from_value(serde_json::json!({
            "occurrence_key_id": "tp-agent",
            "transport_kind": "reticulum",
            "destination": "d1",
            "asserted_at": "2026-06-01T00:00:00.000Z",
        }))
        .unwrap();
        assert!(put_transport_destination_planned(&b, &route).await.is_err());
        assert!(b
            .list_all_transport_destinations_unfolded()
            .await
            .unwrap()
            .is_empty());
    }
}
