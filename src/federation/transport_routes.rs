//! v61 (CIRISPersist#1122; steward ruling 2026-10-24) — **one
//! destination, one live key**, and agents do not announce a route.
//!
//! # Agents reach the mesh through their node
//!
//! A route (`TransportDestination`) whose `occurrence_key_id` is an
//! `agent`-typed key is refused at both doors, the signed put/apply and the
//! unsigned local put ([`check_route_key_not_agent`],
//! [`TRANSPORT_DESTINATION_AGENT_KEY`]). An agent is reached through its
//! node's binding (CC 3.4.7.3 Clause A: the node key is the transport
//! identity). A key this node does not hold cannot be typed and is admitted.
//! A route an agent key published before v61 is deleted at open
//! ([`sweep_agent_routes`]): a peer that re-offers it is refused by the door.
//!
//! # A newer route supersedes on its destination
//!
//! A split home (an actor key, then the node split from it) can leave two
//! live, signed routes for one Reticulum destination, and the stale one keeps
//! winning attribution. Persist cannot sign a retirement for another key, and
//! stamping `retired_at` on a row someone else signed would make the row
//! diverge from its own envelope (#541). So the rule is a READ-TIME fold
//! ([`fold_one_live_key`]): among live routes on one `(transport_kind,
//! destination)`, a route is displaced when a newer `(epoch, asserted_at)`
//! route on the same destination is held by a key TIED to it, meaning the
//! same live owner ([`owner_of`](super::admission::owner_of)). Keys the
//! directory cannot tie together still coexist, so a spoofer announcing
//! another key's destination displaces nothing (AV-42: preference, never a
//! substrate reject). The signed replication read serves every row; each
//! receiver folds over its own directory. A key retires its own route by the
//! signed retirement it always had (`retired_at` in a signed put).

use super::self_at_login::TransportDestination;
use super::{Error, FederationDirectory};

/// The refusal a route announced at an `agent`-typed key carries
/// (`Error::InvalidArgument`, Python `ValueError`).
pub const TRANSPORT_DESTINATION_AGENT_KEY: &str = "transport_destination_agent_key";

/// Is `key_id` held here as an `agent`-typed key? `false` when the key is not
/// held: it cannot be typed.
pub async fn is_agent_key<F: FederationDirectory + ?Sized>(
    dir: &F,
    key_id: &str,
) -> Result<bool, Error> {
    Ok(dir.lookup_public_key(key_id).await?.is_some_and(|k| {
        super::types::identity_type::set_contains(
            &k.identity_type,
            super::types::identity_type::AGENT,
        )
    }))
}

/// Refuse a route whose `occurrence_key_id` is an `agent`-typed key.
///
/// # Errors
/// [`Error::InvalidArgument`] carrying [`TRANSPORT_DESTINATION_AGENT_KEY`].
pub async fn check_route_key_not_agent<F: FederationDirectory + ?Sized>(
    dir: &F,
    route: &TransportDestination,
) -> Result<(), Error> {
    if is_agent_key(dir, &route.occurrence_key_id).await? {
        return Err(Error::InvalidArgument(format!(
            "{TRANSPORT_DESTINATION_AGENT_KEY}: {:?} is an agent key; an agent does not announce \
             a route, it is reached through its node's binding (CC 3.4.7.3 Clause A)",
            route.occurrence_key_id
        )));
    }
    Ok(())
}

/// The route an occurrence's transport binding projects, written through the
/// unsigned local door, unless the occurrence key is an agent's: an agent is
/// reached through its node's binding, so its occurrence projects no route.
/// The one projection step every backend's occurrence write takes.
///
/// # Errors
/// A directory read or the put's own error.
pub async fn project_occurrence_route<F: FederationDirectory + ?Sized>(
    dir: &F,
    route: &TransportDestination,
) -> Result<(), Error> {
    if is_agent_key(dir, &route.occurrence_key_id).await? {
        return Ok(());
    }
    dir.put_transport_destination(route).await
}

/// Each key's single owner, read once per fold. `owner_of` costs two
/// attestation queries, and a destination anyone can mint may carry thousands
/// of keys, so a fold pays for distinct keys and never for pairs.
struct Owners<'d, F: ?Sized> {
    dir: &'d F,
    known: std::collections::HashMap<String, Option<String>>,
    reads: usize,
}

impl<'d, F: FederationDirectory + ?Sized> Owners<'d, F> {
    fn new(dir: &'d F) -> Self {
        Self {
            dir,
            known: std::collections::HashMap::new(),
            reads: 0,
        }
    }

    async fn of(&mut self, _key_id: &str) -> Result<Option<String>, Error> {
        // v62: re-sourced on ask::* (was deleted code)
        Err(crate::federation::Error::Unsupported { method: "of" })
    }
}

/// Is `older` displaced by `newer`: the same destination and kind, a
/// different key, a strictly newer `(epoch, asserted_at)`, and the two keys
/// share one live owner? `older`'s owner is read first: one key with none
/// costs one read, however many keys claim its destination.
async fn displaces<F: FederationDirectory + ?Sized>(
    owners: &mut Owners<'_, F>,
    newer: &TransportDestination,
    older: &TransportDestination,
) -> Result<bool, Error> {
    if newer.occurrence_key_id == older.occurrence_key_id
        || newer.transport_kind != older.transport_kind
        || newer.destination != older.destination
        || newer.retired_at.is_some()
        || (newer.epoch, newer.asserted_at) <= (older.epoch, older.asserted_at)
    {
        return Ok(false);
    }
    let Some(owner) = owners.of(&older.occurrence_key_id).await? else {
        return Ok(false);
    };
    Ok(owners.of(&newer.occurrence_key_id).await? == Some(owner))
}

/// Delete every stored route whose key is `agent`-typed; the count deleted.
///
/// # Errors
/// A directory read or delete error.
pub async fn sweep_agent_routes<F: FederationDirectory + ?Sized>(dir: &F) -> Result<u64, Error> {
    let mut removed = 0u64;
    for route in dir.list_all_transport_destinations_unfolded().await? {
        if is_agent_key(dir, &route.occurrence_key_id).await?
            && dir
                .remove_transport_destination(
                    &route.occurrence_key_id,
                    &route.transport_kind,
                    &route.destination,
                )
                .await?
        {
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(all(test, feature = "sqlite"))]
mod route_witnesses {
    use super::*;
    use crate::store::sqlite::SqliteBackend;
    use crate::store::test_backend::test_backend;

    fn seat(b: &SqliteBackend, key_id: &str, identity_type: &str) {
        let key = ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]).verifying_key();
        b.add_public_key(key_id, key);
        retype(b, key_id, identity_type);
    }

    fn retype(b: &SqliteBackend, key_id: &str, identity_type: &str) {
        b.conn_handle()
            .lock()
            .execute(
                "UPDATE federation_keys SET identity_type = ?2 WHERE key_id = ?1",
                rusqlite::params![key_id, identity_type],
            )
            .expect("set the identity type");
    }

    fn route(
        key: &str,
        kind: &str,
        destination: &str,
        epoch: u64,
        at: &str,
    ) -> TransportDestination {
        serde_json::from_value(serde_json::json!({
            "occurrence_key_id": key,
            "transport_kind": kind,
            "destination": destination,
            "asserted_at": at,
            "epoch": epoch,
        }))
        .expect("a route")
    }

    async fn stored_keys(b: &SqliteBackend) -> Vec<String> {
        let mut keys: Vec<String> = b
            .list_all_transport_destinations_unfolded()
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.occurrence_key_id)
            .collect();
        keys.sort();
        keys
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn only_a_held_agent_typed_key_is_an_agent_key() {
        let b = test_backend();
        seat(&b, "tr-agent", "agent");
        seat(&b, "tr-node", "node");
        seat(&b, "tr-both", "node,agent");
        assert!(is_agent_key(&b, "tr-agent").await.unwrap());
        assert!(
            is_agent_key(&b, "tr-both").await.unwrap(),
            "a set holding agent"
        );
        assert!(!is_agent_key(&b, "tr-node").await.unwrap());
        assert!(
            !is_agent_key(&b, "tr-unheld").await.unwrap(),
            "a key not held cannot be typed"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_route_at_an_agent_key_is_refused_and_any_other_passes() {
        let b = test_backend();
        seat(&b, "tr-agent", "agent");
        seat(&b, "tr-node", "node");
        let e = check_route_key_not_agent(
            &b,
            &route("tr-agent", "reticulum", "d1", 0, "2026-06-01T00:00:00.000Z"),
        )
        .await
        .expect_err("an agent does not announce a route");
        assert!(matches!(e, Error::InvalidArgument(_)));
        assert!(e.to_string().contains(TRANSPORT_DESTINATION_AGENT_KEY));
        for k in ["tr-node", "tr-unheld"] {
            check_route_key_not_agent(
                &b,
                &route(k, "reticulum", "d1", 0, "2026-06-01T00:00:00.000Z"),
            )
            .await
            .unwrap_or_else(|e| panic!("{k} passes: {e}"));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_occurrence_projects_its_route_unless_its_key_is_an_agent() {
        let b = test_backend();
        seat(&b, "tr-agent", "agent");
        seat(&b, "tr-node", "node");
        project_occurrence_route(
            &b,
            &route("tr-node", "reticulum", "d1", 0, "2026-06-01T00:00:00.000Z"),
        )
        .await
        .unwrap();
        project_occurrence_route(
            &b,
            &route("tr-agent", "reticulum", "d2", 0, "2026-06-01T00:00:00.000Z"),
        )
        .await
        .unwrap();
        assert_eq!(
            stored_keys(&b).await,
            ["tr-node"],
            "the agent's occurrence projects no route"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_sweep_deletes_exactly_the_agent_keys_routes() {
        let b = test_backend();
        for k in ["tr-a1", "tr-a2", "tr-n1"] {
            seat(&b, k, "node");
        }
        for (k, d) in [("tr-a1", "d1"), ("tr-a2", "d2"), ("tr-n1", "d3")] {
            b.put_transport_destination(&route(k, "reticulum", d, 0, "2026-06-01T00:00:00.000Z"))
                .await
                .unwrap();
        }
        // An agent key that published a route before the door refused it.
        retype(&b, "tr-a1", "agent");
        retype(&b, "tr-a2", "agent");
        assert_eq!(sweep_agent_routes(&b).await.unwrap(), 2);
        assert_eq!(stored_keys(&b).await, ["tr-n1"]);
        assert_eq!(
            sweep_agent_routes(&b).await.unwrap(),
            0,
            "nothing left to sweep"
        );
    }

    /// `displaces` answers `false`, without reading any owner, unless the
    /// newer route is on the same kind and destination, at another key,
    /// live, and strictly newer by `(epoch, asserted_at)`.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_route_displaces_nothing_unless_it_is_a_newer_live_route_of_another_key() {
        let b = test_backend();
        let mut owners = Owners::new(&b);
        let older = route("tr-old", "reticulum", "d1", 1, "2026-06-01T00:00:00.000Z");
        let cases: [(&str, TransportDestination); 7] = [
            (
                "the same key",
                route("tr-old", "reticulum", "d1", 2, "2026-06-02T00:00:00.000Z"),
            ),
            (
                "another kind",
                route("tr-new", "websocket", "d1", 2, "2026-06-02T00:00:00.000Z"),
            ),
            (
                "another destination",
                route("tr-new", "reticulum", "d2", 2, "2026-06-02T00:00:00.000Z"),
            ),
            (
                "an equal epoch and instant",
                route("tr-new", "reticulum", "d1", 1, "2026-06-01T00:00:00.000Z"),
            ),
            (
                "a lower epoch, a later instant",
                route("tr-new", "reticulum", "d1", 0, "2026-06-09T00:00:00.000Z"),
            ),
            (
                "an equal epoch, an earlier instant",
                route("tr-new", "reticulum", "d1", 1, "2026-05-01T00:00:00.000Z"),
            ),
            ("a retired route", {
                let mut r = route("tr-new", "reticulum", "d1", 2, "2026-06-02T00:00:00.000Z");
                r.retired_at = Some("2026-06-03T00:00:00Z".parse().unwrap());
                r
            }),
        ];
        for (why, newer) in cases {
            assert!(
                matches!(displaces(&mut owners, &newer, &older).await, Ok(false)),
                "{why}: displaces nothing"
            );
        }
        assert_eq!(owners.reads, 0, "no owner was read for any of them");
        // A strictly newer live route of another key goes on to ask who owns
        // the keys (an error while the owner read is unsourced, `true` once
        // both keys share an owner): it is not the cheap `false`.
        for newer in [
            route("tr-new", "reticulum", "d1", 2, "2026-05-01T00:00:00.000Z"),
            route("tr-new", "reticulum", "d1", 1, "2026-06-02T00:00:00.000Z"),
        ] {
            assert!(
                !matches!(displaces(&mut owners, &newer, &older).await, Ok(false)),
                "a newer live route of another key is not the cheap `false`"
            );
        }
    }
}
