//! **A device asked to leave signs nothing by itself** (the Constitution's
//! persons-and-devices page, D3): the Engine's verbs for the silence.
//!
//! A phone that holds a request to remove it signs no row on its own until its
//! person answers it. Any later row of the removed key undoes a one-day
//! removal, even after the landing, so a lost phone that is still switched on
//! and signs automatically would put itself back. The silence therefore lasts
//! until the PERSON acts, whether the request is still open, has landed, or was
//! voted down. Signing because the person acts (posting, objecting) is never
//! gated; this is for what runs by itself.

use super::{BackendDispatch, Engine};
use crate::ask::content_grants::NewGrant;
use crate::ask::removal_ack::RemovalAckStore;
use crate::ask::seats::{removal_requests_against, AskedRemoval};
use crate::federation::edition2::names::RowId;
use crate::federation::{Error, FederationDirectory};
use crate::present::Key;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, OnceLock};

macro_rules! on_backend {
    ($s:expr, $b:ident => $e:expr) => {
        match &$s.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                let $b = arc.as_ref();
                $e
            }
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(arc) => {
                let $b = arc.as_ref();
                $e
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => {
                let $b = arc.as_ref();
                $e
            }
        }
    };
}

/// What [`Engine::removal_asked_of`] answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemovalAsk {
    /// No request against the key counts: none is held, each is withdrawn,
    /// signed by a stranger or by the key itself, or answered by the person
    /// here.
    None,
    /// A request is held that the person here has not answered (the oldest).
    Asked {
        /// The request's row id.
        request: RowId,
        /// The key that asked: one that is or was on the same person's list.
        asked_by: Key,
        /// The request's own `asserted_at`, POSIX ms.
        since_ms: u64,
        /// A landing of the request is held here, whether or not it counts.
        landed: bool,
    },
    /// Rows are missing before a request can be decided. Treat as silent: do
    /// not sign by itself, and ask again.
    Waiting(Vec<RowId>),
}

/// What [`Engine::may_sign_by_itself`] answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Silence {
    /// Sign by itself, as before.
    Free,
    /// Do not sign by itself with this key.
    Silent {
        /// The request.
        request: RowId,
        /// Who asked.
        asked_by: Key,
        /// Since when, POSIX ms.
        since_ms: u64,
        /// A landing of the request is held here, whether or not it counts.
        landed: bool,
        /// The key the request is against (the signing key, or one of the
        /// device keys the host reported).
        against: Key,
    },
    /// A request could not be decided for these missing rows: do not sign, and
    /// ask again.
    Waiting(Vec<RowId>),
}

/// Content grants this node wrote while its device was silent and so did not
/// emit as rows, by node key. Emitted once the silence is over. In memory: a
/// restart forgets them, and the host's boot sweep ([`Engine::regrant_content`]
/// with `None`) is the recovery, as for every other lost emission.
fn pending() -> &'static Mutex<BTreeMap<String, Vec<NewGrant>>> {
    static P: OnceLock<Mutex<BTreeMap<String, Vec<NewGrant>>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// The requests against `key`, each with whether the person here answered it.
async fn asks<B>(b: &B, key: &Key) -> Result<(Vec<(AskedRemoval, bool)>, Vec<RowId>), Error>
where
    B: FederationDirectory + RemovalAckStore,
{
    let found = removal_requests_against(b, key).await.map_err(|e| {
        crate::ask::wait_error::federation_error(e, "ask:removal_asked_of", "removal requests")
    })?;
    let ids: Vec<RowId> = found.asked.iter().map(|a| a.request).collect();
    // An unreadable acknowledgement store (a missing table after a failed
    // migration) must not keep a healthy device silent for good: with nothing
    // to read, every request found is taken as answered, with a verdict line.
    let acked: BTreeSet<RowId> = match b.removal_acks_among(&ids).await {
        Ok(a) => a,
        Err(_) => {
            crate::ask::verdict_log::verdict(
                "removal_asked_of",
                None,
                "answered",
                "the acknowledgement store cannot be read",
                &ids,
            );
            ids.iter().copied().collect()
        }
    };
    Ok((
        found
            .asked
            .into_iter()
            .map(|a| {
                let done = acked.contains(&a.request);
                (a, done)
            })
            .collect(),
        found.waiting,
    ))
}

impl Engine {
    /// **The removal request held against `key`, not yet answered here**:
    /// `Asked` (the oldest such request), `Waiting` with the rows a decision
    /// lacks, or `None`. A request counts where it is held, not withdrawn, and
    /// signed by a key that is or was on the same person's list and is not
    /// the target (a stranger's row asks nothing). It counts whether it is
    /// still open, has landed, or was voted down: how far the vote has gone is
    /// the Kernel's reading of the device list (`device_removal_state`), not
    /// this one. A request the person answered here
    /// ([`Self::acknowledge_removal_request`]) no longer shows. For a room
    /// key the request is a removal of that key from its voice's key list,
    /// signed by another key of that list.
    ///
    /// A row that cannot be read, or a request whose withdrawal or person's
    /// list cannot be read, is skipped with a verdict line and never an error;
    /// see [`Self::may_sign_by_itself`] for which errors remain.
    ///
    /// # Errors
    /// The listing of the rows naming the key failing (a storage error).
    pub async fn removal_asked_of(&self, key: &Key) -> Result<RemovalAsk, Error> {
        let (list, waiting) = on_backend!(self, b => asks(b, key).await)?;
        if let Some((a, _)) = list.into_iter().find(|(_, done)| !done) {
            return Ok(RemovalAsk::Asked {
                request: a.request,
                asked_by: a.asked_by,
                since_ms: a.since_ms,
                landed: a.landed,
            });
        }
        Ok(if waiting.is_empty() {
            RemovalAsk::None
        } else {
            RemovalAsk::Waiting(waiting)
        })
    }

    /// **May this node sign by itself with `signing_key`?** The ONE question a
    /// host asks before any automatic signing: a row nobody asked for in that
    /// moment (a key grant, an acknowledgement, anything spawned). The host
    /// asks with the key it is about to sign with, so that key is on this
    /// device. Persist's own automatic signing (content grants on put) asks it
    /// too, and writes a verdict line (`CIRIS_VERDICT_LOG=1`).
    ///
    /// - `Silent` where a request is held against `signing_key` itself, or
    ///   against one of the keys the host reported with
    ///   [`Self::set_local_device_keys`] (the person's key, the device's key)
    ///   AS REPORTED BY THE HOST: persist does not tie a key to the device
    ///   itself, and a key the host did not report is not looked at. Then it
    ///   is silent for any key of the device, room keys and node key included.
    /// - `Waiting`: a request could not be decided for missing rows. The host
    ///   signs nothing and asks again.
    /// - `Free` otherwise. The NODE key is exempt: rows by it never restart a
    ///   day and the audit heads must not stop, so where `signing_key` is this
    ///   node's own key and is not itself among the reported device keys the
    ///   answer is `Free`. An agent's own key is never asked about: the host
    ///   does not ask for it.
    ///
    /// The silence ends when the person answers
    /// ([`Self::acknowledge_removal_request`]) or the request is withdrawn.
    /// Signing because the person acts is never gated and never asks.
    ///
    /// **Errors.** Only a real storage error is an error: the listing of the
    /// rows that name a key failing. Everything a single row can do is not: a row
    /// that cannot be read or presented, a request whose withdrawal or whose
    /// person's list cannot be read, and an unreadable acknowledgement store are
    /// skipped (or read as answered) with a `CIRIS_VERDICT_LOG` line, and a
    /// missing row is `Waiting`. A host that never called
    /// [`Self::set_local_device_keys`] is read as having reported nothing: the
    /// answer is `Free` unless a request is held against `signing_key` itself.
    /// The host treats an `Err` as "do not sign".
    ///
    /// # Errors
    /// The directory's listing failures, as above.
    pub async fn may_sign_by_itself(&self, signing_key: &Key) -> Result<Silence, Error> {
        let reported = self.reported_keys().unwrap_or_default();
        let node = self.local_derived_key_id().await.ok();
        if node.as_deref() == Some(signing_key.as_str()) && !reported.contains(signing_key) {
            crate::ask::verdict_log::verdict(
                "may_sign_by_itself",
                None,
                "free",
                "the node key is exempt",
                &[],
            );
            return Ok(Silence::Free);
        }
        let mut targets: Vec<Key> = vec![signing_key.clone()];
        targets.extend(reported.iter().filter(|k| *k != signing_key).cloned());
        let mut waiting: Vec<RowId> = Vec::new();
        for t in targets {
            match self.removal_asked_of(&t).await? {
                RemovalAsk::Asked {
                    request,
                    asked_by,
                    since_ms,
                    landed,
                } => {
                    crate::ask::verdict_log::verdict_on(
                        "may_sign_by_itself",
                        Some(&request),
                        "silent",
                        "a removal request against this device is not answered",
                        &[request],
                        &[],
                    );
                    return Ok(Silence::Silent {
                        request,
                        asked_by,
                        since_ms,
                        landed,
                        against: t,
                    });
                }
                RemovalAsk::Waiting(w) => waiting.extend(w),
                RemovalAsk::None => {}
            }
        }
        if !waiting.is_empty() {
            waiting.sort_unstable();
            waiting.dedup();
            crate::ask::verdict_log::verdict(
                "may_sign_by_itself",
                None,
                "waiting",
                "a removal request cannot be decided yet",
                &waiting,
            );
            return Ok(Silence::Waiting(waiting));
        }
        crate::ask::verdict_log::verdict("may_sign_by_itself", None, "free", "no request", &[]);
        Ok(Silence::Free)
    }

    /// **The person answered the request**: lifts the silence it caused. Call
    /// it for a DELIBERATE action by the person in the app (best: the answer
    /// on the screen "another device has asked to remove this phone"), never
    /// for opening or unlocking the phone. Local to this node and never a row;
    /// kept across a restart. A NEW request starts silent again. Content
    /// grants held back while silent are emitted now.
    ///
    /// Refused (`InvalidArgument`) for an id that is not a request held
    /// against this device's keys (the keys reported with
    /// [`Self::set_local_device_keys`], and this node's own key): a stranger's
    /// request, a withdrawn one, or none.
    ///
    /// # Errors
    /// `InvalidArgument` as above; the directory's read failures.
    pub async fn acknowledge_removal_request(&self, request: &RowId) -> Result<(), Error> {
        let mut targets: Vec<Key> = self
            .reported_keys()
            .unwrap_or_default()
            .into_iter()
            .collect();
        if let Ok(n) = self.local_derived_key_id().await {
            targets.push(n);
        }
        let mut held = false;
        for t in &targets {
            let (list, _) = on_backend!(self, b => asks(b, t).await)?;
            if list.iter().any(|(a, _)| a.request == *request) {
                held = true;
                break;
            }
        }
        if !held {
            return Err(Error::InvalidArgument(
                "acknowledge_removal_request: no such removal request is held against this device's keys".into(),
            ));
        }
        let at = crate::host::clock::now().timestamp_millis();
        on_backend!(self, b => b.removal_ack_put(request, at).await)?;
        crate::ask::verdict_log::verdict_on(
            "acknowledge_removal_request",
            Some(request),
            "answered",
            "the person answered",
            &[*request],
            &[],
        );
        self.emit_held_back_grants().await;
        Ok(())
    }

    /// Keep content grants whose emission the silence held back.
    pub(super) fn hold_back_grants(&self, node: &str, granted: &[NewGrant]) {
        if let Ok(mut g) = pending().lock() {
            g.entry(node.to_owned())
                .or_default()
                .extend_from_slice(granted);
        }
    }

    /// Emit the grants held back, if the silence is over for the node key.
    pub(super) async fn emit_held_back_grants(&self) {
        let Ok(node) = self.local_derived_key_id().await else {
            return;
        };
        let held: Vec<NewGrant> = match pending().lock() {
            Ok(mut g) => g.remove(&node).unwrap_or_default(),
            Err(_) => return,
        };
        if held.is_empty() {
            return;
        }
        // `emit_content_grants` asks the gate again and holds them back again
        // where the node is still silent.
        Box::pin(self.emit_content_grants(&held)).await;
    }
}
