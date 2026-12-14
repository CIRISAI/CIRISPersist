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
