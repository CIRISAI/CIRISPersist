//! The accord halt's lifecycle and fuse at the store door (v62.0.0 C2-fix,
//! ceremony gap 8; CC 4.2.1.1, CC 4.2.1.3), on sqlite and postgres, over the
//! test ceremony's bundle (`fixture_genesis::bundle_v2`, three holders).
//!
//! - **I2342** — fire, confirm, resume: one holder's constitutional halt
//!   latches; one `confirmed` voice is kept and held `count_short`; the
//!   second voice counts it (a strict majority of three) and confirms the
//!   halt, which then never lapses; two `active` voices end it. The first
//!   voice of each row arrives through `put_statement` (the routing). A
//!   re-put of the ended halt is not a new receipt: nothing latches.
//! - **I2343** — the fuse: a lone halt is in force until `halt_fuse_secs`
//!   (the charter's 86400) are COUNTED on the fuse clock (HALT-235: explicit
//!   readings here), and not from then on; a second
//!   halt within the fuse changes nothing and keeps the first halt's fuse; a
//!   confirmation counted after the fuse confirms nothing and clears the
//!   lapsed halt; a fresh halt then latches anew.
//! - **I2477–I2479** (HALT-235, SECURITY; CIRISVerify 23.5.0) — the fuse is
//!   COUNTED time: a wall clock moved forward does not lapse an unconfirmed
//!   halt (I2477); a restart resumes from the stored count and counts nothing
//!   across the boot change (I2478); a row stored with no latch, or a
//!   23.4-shaped one, re-latches at zero elapsed, never un-halted (I2479).
//! - **I2344** — refusals: a lifecycle statement under a holder's key whose
//!   `iss` names another identity is refused `iss_not_holder`; one with a
//!   dimension that is no lifecycle kind is `accord_invocation_invalid`.
//!   Neither keeps anything. A key no bundle seats WAITS (retryable): a
//!   stranger cannot be told from a holder re-seated by a bundle this node
//!   lacks (CC 4.2.1.1).
//! - **I2345** — waits are held for re-offer, never refused: a lifecycle row
//!   naming a bundle this node does not hold waits on that bundle; naming a
//!   halt it does not hold, it waits on that row; nothing of it is kept, and
//!   the same statements count once the bundle and the halt are held.
//! - **I2346** (readiness item 7) — the pre-signed, sealed halt: signed with
//!   a holder's COMPOSITE key and asserted before the genesis, it waits
//!   while no bundle is held (nothing kept) and latches once the genesis is
//!   installed. Either half of the composite signature alone is refused
//!   `accord_invocation_invalid` (`statement_invalid`).
//! - **I2308** (HL-fix1, SECURITY; CC 4.2.1.3 "against the bundle in
//!   force") — after a later bundle removes holder H, a `confirmed` voice
//!   naming the OLD (superseded) head is refused by name
//!   (`accord_lifecycle_head_not_in_force`, under `accord_invocation_invalid`)
//!   and kept nowhere, at the lifecycle door and at the statement door;
//!   H's voice plus a remaining holder's over the old head
//!   count nothing (the halt stays unconfirmed). The same `confirmed` row
//!   over the head IN FORCE, voiced by two of its holders, counts and
//!   confirms. (Before HL-fix1 the old head's roster counted H: the first
//!   assertion below would read `Ok(Pending)`.)

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};
use ciris_crypto::composite::{CompositeSigningKey, MLDSA65_SIG_LEN};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{row_ref, sign_row_statement, Digest32};

use super::fixture_genesis::{bundle_v2, identity_ref_of, install_v2, test_key, FAMILY_KEY_ID};
use super::genesis::genesis_in_force;
use super::halt::{
    checkpoint_fuse_with, halt_in_force, halt_in_force_with, put_invocation_at,
    put_invocation_with, put_lifecycle_at, put_lifecycle_in, HaltLatch, HaltRoster, LifecycleKind,
    LifecycleOutcome, MonotonicReading, FAMILY_CONSTITUTIONAL, FAMILY_LIFECYCLE,
};
use super::halt::{put_accord_row, AccordRowOutcome};
use super::halt_fixture::map;
use super::ingest::{StatementOutcome, INGEST_TIER};
use super::names::RowId;
use crate::federation::{malformed_row, Error, FederationDirectory};

const ACCORD: &str = FAMILY_KEY_ID;
const HOUR_MS: u64 = 3_600_000;
const FUSE_SECS: i64 = 86_400;
/// The host's routing of one accord statement, in the old statement door's
/// answer shape: a kept row is `Row`, a held voice or replay is `Pending`.
async fn put_statement(
    d: &dyn FederationDirectory,
    bytes: &[u8],
    _offered: Option<&super::Digest32>,
    _tier: &str,
) -> Result<StatementOutcome, Error> {
    Ok(match put_accord_row(d, bytes).await? {
        AccordRowOutcome::Invocation(o) if o.held => StatementOutcome::Pending {
            row_id: RowId(*o.invocation.row_id()),
            new: o.new,
        },
        AccordRowOutcome::Invocation(o) => StatementOutcome::Row {
            row_id: RowId(*o.invocation.row_id()),
            new: o.new,
        },
        AccordRowOutcome::Lifecycle(LifecycleOutcome::Pending { row_id, new }) => {
            StatementOutcome::Pending { row_id, new }
        }
        AccordRowOutcome::Lifecycle(o) => StatementOutcome::Row {
            row_id: o.row_id(),
            new: o.is_new(),
        },
    })
}

/// The fuse in milliseconds of counted time (HALT-235).
const FUSE_MS: u64 = 86_400_000;

/// v62.0.0 (HALT-235) — the lifecycle door at an explicit fuse `reading`.
async fn put_lifecycle_with(
    d: &dyn FederationDirectory,
    bytes: &[u8],
    now: DateTime<Utc>,
    reading: MonotonicReading,
) -> Result<LifecycleOutcome, Error> {
    let state = genesis_in_force(d).await?;
    put_lifecycle_in(d, bytes, now, reading, &state).await
}

/// v62.0.0 (HALT-235) — a fuse reading on boot `boot` at `ms` (the witnesses
/// drive the monotonic clock; the wall clock decides nothing).
fn reading(boot: u8, ms: u64) -> MonotonicReading {
    MonotonicReading {
        monotonic_ms: ms,
        boot: [boot; 16],
    }
}

fn now_ms() -> u64 {
    u64::try_from(crate::host::clock::now().timestamp_millis()).unwrap()
}

fn reason(e: &Error) -> &'static str {
    match e {
        Error::MalformedRow { reason, .. } => reason,
        other => other.kind(),
    }
}

fn waits(e: &Error) -> bool {
    matches!(e, Error::AttesterKeyUnknown { .. })
}

/// A constitutional halt by `k` under the identity `iss`.
fn halt(k: &CompositeSigningKey, iss: &str, id: &str, nonce: u8, at: u64, until: u64) -> Vec<u8> {
    let m = map(vec![
        ("accord_root", Value::Text(ACCORD.into())),
        ("asserted_at", Value::Uint(at)),
        ("author", Value::Text(iss.into())),
        ("invocation_id", Value::Text(id.into())),
        ("nonce", Value::Bytes(vec![nonce; 32])),
        ("valid_until", Value::Uint(until)),
    ]);
    sign_row_statement(k, iss, ACCORD, "scores", FAMILY_CONSTITUTIONAL, &m, vec![]).unwrap()
}

/// Holder `i`'s constitutional halt (its current key, its identity).
fn holder_halt(i: usize, id: &str, nonce: u8, at: u64, until: u64) -> Vec<u8> {
    let s = bundle_v2();
    halt(
        &s.holder_key(i),
        s.holder_identity_ref(i),
        id,
        nonce,
        at,
        until,
    )
}

/// One voice of a lifecycle row: `leaf` (`confirmed` / `active`) of the halt
/// `target`, counted over the bundle `head`.
#[allow(clippy::too_many_arguments)]
fn lifecycle(
    k: &CompositeSigningKey,
    iss: &str,
    leaf: &str,
    target: &Digest32,
    head: &Digest32,
    id: &str,
    nonce: u8,
    at: u64,
) -> Vec<u8> {
    let m = map(vec![
        (
            "refs",
            map(vec![("head", row_ref(head)), ("target", row_ref(target))]),
        ),
        (
            "dimension",
            Value::Text(format!("accord:lifecycle:{leaf}:v1")),
        ),
        ("accord_root", Value::Text(ACCORD.into())),
        ("invocation_id", Value::Text(id.into())),
        ("nonce", Value::Bytes(vec![nonce; 32])),
        ("asserted_at", Value::Uint(at)),
        ("valid_until", Value::Uint(at + HOUR_MS)),
    ]);
    sign_row_statement(k, iss, ACCORD, "scores", FAMILY_LIFECYCLE, &m, vec![]).unwrap()
}

/// Holder `i`'s voice of the lifecycle row `leaf` of `target`, over the
/// ceremony's bundle.
fn voice(i: usize, leaf: &str, target: &Digest32, id: &str, nonce: u8, at: u64) -> Vec<u8> {
    let s = bundle_v2();
    lifecycle(
        &s.holder_key(i),
        s.holder_identity_ref(i),
        leaf,
        target,
        &s.object_id,
        id,
        nonce,
        at,
    )
}

fn row_of(statement: &[u8]) -> RowId {
    RowId::of_statement(statement).expect("a row id")
}

async fn roster(d: &dyn FederationDirectory) -> HaltRoster {
    genesis_in_force(d)
        .await
        .unwrap()
        .halt_roster(ACCORD)
        .expect("the ceremony's roster is in force")
}

async fn received_at(d: &dyn FederationDirectory) -> DateTime<Utc> {
    d.get_active_halt(ACCORD)
        .await
        .unwrap()
        .expect("a halt is latched")
        .set_at
}

/// I2342.
pub(crate) async fn fire_confirm_resume(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let at = now_ms();
    let h = holder_halt(0, "c2-halt-1", 0x51, at, at + HOUR_MS);
    let hid = row_of(&h);
    let out = put_statement(d, &h, None, INGEST_TIER).await.unwrap();
    assert!(
        matches!(out, StatementOutcome::Row { new: true, .. }),
        "I2342 fire: {out:?}"
    );
    let now = crate::host::clock::now();
    let f = halt_in_force(d, ACCORD, now)
        .await
        .unwrap()
        .expect("I2342: latched");
    assert_eq!(f.halt_row, Some(hid), "I2342");
    assert!(!f.confirmed, "I2342: lone");
    // HALT-235 — the charter's fuse, counted from receipt (a few ms counted
    // so far on this process's fuse clock).
    assert!(
        f.remaining_ms
            .is_some_and(|r| r <= FUSE_MS && r > FUSE_MS - 60_000),
        "I2342: the charter's fuse from receipt: {:?}",
        f.remaining_ms
    );

    // Confirm: one voice is kept and held; the second counts.
    let c0 = voice(0, "confirmed", &hid.0, "c2-confirm-1", 0x52, at + 1);
    let out = put_statement(d, &c0, None, INGEST_TIER).await.unwrap();
    assert!(
        matches!(out, StatementOutcome::Pending { new: true, .. }),
        "I2342: one voice is short: {out:?}"
    );
    assert_eq!(
        super::fold::why_held(d, &row_of(&c0))
            .await
            .unwrap()
            .map(|h| h.reason)
            .as_deref(),
        Some(super::fold::reason::COUNT_SHORT),
        "I2342"
    );
    assert!(
        !halt_in_force(d, ACCORD, now)
            .await
            .unwrap()
            .unwrap()
            .confirmed,
        "I2342: not yet confirmed"
    );
    let c1 = voice(1, "confirmed", &hid.0, "c2-confirm-1", 0x52, at + 1);
    assert_eq!(row_of(&c1), row_of(&c0), "I2342: one row, two voices");
    let out = put_lifecycle_at(d, &c1, now).await.unwrap();
    assert_eq!(
        out,
        LifecycleOutcome::Applied {
            row_id: row_of(&c0),
            new: true,
            kind: LifecycleKind::Confirmed
        },
        "I2342 confirm"
    );
    let f = halt_in_force(d, ACCORD, now).await.unwrap().unwrap();
    assert!(f.confirmed && f.remaining_ms.is_none(), "I2342: confirmed");
    assert!(
        stored(d)
            .await
            .active_halt(86_400)
            .is_some_and(|h| h.confirmed),
        "I2342: the confirmation is also recorded in the stored latch (Verify's table)"
    );
    let long_after = now + Duration::seconds(FUSE_SECS * 3);
    assert!(
        halt_in_force(d, ACCORD, long_after)
            .await
            .unwrap()
            .is_some(),
        "I2342: a confirmed halt never lapses"
    );

    // Resume: a strict majority of `active` ends it.
    let a1 = voice(1, "active", &hid.0, "c2-resume-1", 0x53, at + 2);
    let out = put_statement(d, &a1, None, INGEST_TIER).await.unwrap();
    assert!(
        matches!(out, StatementOutcome::Pending { .. }),
        "I2342: {out:?}"
    );
    assert!(
        halt_in_force(d, ACCORD, now).await.unwrap().is_some(),
        "I2342: one resumption voice ends nothing"
    );
    let a2 = voice(2, "active", &hid.0, "c2-resume-1", 0x53, at + 2);
    let out = put_lifecycle_at(d, &a2, now).await.unwrap();
    assert!(
        matches!(
            out,
            LifecycleOutcome::Applied {
                kind: LifecycleKind::Active,
                ..
            }
        ),
        "I2342 resume: {out:?}"
    );
    assert!(
        halt_in_force(d, ACCORD, now).await.unwrap().is_none(),
        "I2342: resumed"
    );
    assert!(
        d.get_active_halt(ACCORD).await.unwrap().is_none(),
        "I2342: the latch is clear"
    );
    // A re-put of the ended halt is not a new receipt.
    let r = roster(d).await;
    let again = put_invocation_at(d, &h, Some(&r), now).await.unwrap();
    assert!(!again.new && !again.latched, "I2342 re-put: {again:?}");
    assert!(halt_in_force(d, ACCORD, now).await.unwrap().is_none());
}

/// I2343 (HALT-235: the fuse is counted time on the fuse clock, driven
/// here by explicit readings on one boot).
pub(crate) async fn the_fuse(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let r = roster(d).await;
    let at = now_ms();
    let h = holder_halt(0, "c2-fuse-1", 0x61, at, at + 48 * HOUR_MS);
    let hid = row_of(&h);
    let now = crate::host::clock::now();
    let out = put_invocation_with(d, &h, Some(&r), now, reading(0x43, 1_000))
        .await
        .unwrap();
    assert!(out.latched, "I2343: latched");
    let t0 = received_at(d).await;
    // A second halt within the fuse is a halt of its own: it latches, and the
    // first keeps its fuse.
    let second = holder_halt(1, "c2-fuse-2", 0x62, at + 1, at + 48 * HOUR_MS);
    let out = put_invocation_with(
        d,
        &second,
        Some(&r),
        t0 + Duration::seconds(10),
        reading(0x43, 11_000),
    )
    .await
    .unwrap();
    assert!(out.new && out.latched && !out.held, "I2343 second: {out:?}");
    assert_eq!(received_at(d).await, t0, "I2343: the fuse is not reset");
    let f = halt_in_force_with(d, ACCORD, now, reading(0x43, 1_000 + FUSE_MS - 1_000))
        .await
        .unwrap()
        .expect("I2343: in force before the fuse runs");
    assert_eq!(f.halt_row, Some(hid), "I2343");
    assert_eq!(f.standing, [hid, row_of(&second)], "I2343: both stand");
    let f = halt_in_force_with(d, ACCORD, now, reading(0x43, 1_000 + FUSE_MS))
        .await
        .unwrap()
        .expect("I2343: the second has ten seconds left");
    assert_eq!(
        (f.standing, f.remaining_ms),
        (vec![row_of(&second)], Some(10_000)),
        "I2343: the first lapsed once halt_fuse_secs are counted"
    );
    // A confirmation counted after the fuse confirms nothing.
    let after = reading(0x43, 1_000 + FUSE_MS + 1_000);
    let c0 = voice(0, "confirmed", &hid.0, "c2-late-confirm", 0x63, at + 2);
    let c1 = voice(1, "confirmed", &hid.0, "c2-late-confirm", 0x63, at + 2);
    assert!(matches!(
        put_lifecycle_with(d, &c0, now, after).await.unwrap(),
        LifecycleOutcome::Pending { .. }
    ));
    assert_eq!(
        put_lifecycle_with(d, &c1, now, after).await.unwrap(),
        LifecycleOutcome::Unchanged {
            row_id: row_of(&c0),
            new: true
        },
        "I2343: a confirmation after the fuse confirms nothing"
    );
    let f = halt_in_force_with(d, ACCORD, now, after).await.unwrap();
    assert_eq!(
        f.expect("I2343: the second stands").standing,
        [row_of(&second)],
        "I2343: the late confirmation never confirms the first"
    );
    // Both have run: nothing stands, and nothing latches again.
    let ran = reading(0x43, 11_000 + FUSE_MS);
    assert!(checkpoint_fuse_with(d, ACCORD, ran)
        .await
        .unwrap()
        .is_none());
    assert!(
        d.get_active_halt(ACCORD).await.unwrap().is_none(),
        "I2343: no halt is named once all have lapsed"
    );
    for old in [&h, &second] {
        let again = put_invocation_with(d, old, Some(&r), now, ran).await;
        assert!(!again.unwrap().latched, "I2343: a halt never latches twice");
    }
    // A fresh halt latches anew.
    let fresh = holder_halt(2, "c2-fuse-3", 0x64, at + 3, at + 48 * HOUR_MS);
    let out = put_invocation_with(
        d,
        &fresh,
        Some(&r),
        now,
        reading(0x43, 11_000 + FUSE_MS + 2_000),
    )
    .await
    .unwrap();
    assert!(out.latched, "I2343: a fresh halt after the lapse latches");
    assert_eq!(
        d.get_active_halt(ACCORD)
            .await
            .unwrap()
            .unwrap()
            .active_halt_id,
        row_of(&fresh).hex(),
        "I2343"
    );
}

/// The stored latch of the accord's halt.
async fn stored(d: &dyn FederationDirectory) -> HaltLatch {
    let row = d
        .get_active_halt(ACCORD)
        .await
        .unwrap()
        .expect("a halt is latched");
    serde_json::from_str(row.latch_json.as_deref().expect("the latch is stored"))
        .expect("the stored latch is 23.5.0's HaltLatch")
}

/// **I2477** (HALT-235, SECURITY; CIRISVerify 23.5.0) — a WALL clock moved
/// forward does not lapse an unconfirmed halt: the halt latched now is still
/// in force read three days later on the wall clock (one second counted on
/// the fuse clock), with all but that second of its fuse left; a second halt
/// judged at that wall instant latches by itself, and the first stays.
pub(crate) async fn a_wall_clock_forward_does_not_lapse(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let r = roster(d).await;
    let at = now_ms();
    let h = holder_halt(0, "h235-wall-1", 0x81, at, at + 48 * HOUR_MS);
    let now = crate::host::clock::now();
    assert!(
        put_invocation_with(d, &h, Some(&r), now, reading(0x77, 0))
            .await
            .unwrap()
            .latched,
        "I2477: latched"
    );
    let later = now + Duration::days(3);
    let f = halt_in_force_with(d, ACCORD, later, reading(0x77, 1_000))
        .await
        .unwrap()
        .expect("I2477: three days on the wall clock lapse nothing");
    assert_eq!(
        f.remaining_ms,
        Some(FUSE_MS - 1_000),
        "I2477: counted time only"
    );
    let second = holder_halt(1, "h235-wall-2", 0x82, at + 1, at + 48 * HOUR_MS);
    let out = put_invocation_with(d, &second, Some(&r), later, reading(0x77, 2_000))
        .await
        .unwrap();
    assert!(out.latched, "I2477: a halt of its own: {out:?}");
    assert_eq!(
        d.get_active_halt(ACCORD)
            .await
            .unwrap()
            .unwrap()
            .active_halt_id,
        row_of(&h).hex(),
        "I2477: the first halt is still in force"
    );
    assert_eq!(
        stored(d).await.active_halt(86_400).map(|x| x.elapsed_ms),
        Some(2_000),
        "I2477: the door stored the counted time"
    );
}

/// **I2478** (HALT-235) — a restart resumes: the counted time is stored with
/// the halt; on a new boot nothing more is counted from the old checkpoint
/// (the fuse runs long, never short), and counting resumes from the new
/// boot's first reading until the fuse runs.
pub(crate) async fn a_restart_resumes(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let r = roster(d).await;
    let at = now_ms();
    let h = holder_halt(0, "h235-restart-1", 0x83, at, at + 48 * HOUR_MS);
    let now = crate::host::clock::now();
    assert!(
        put_invocation_with(d, &h, Some(&r), now, reading(0x01, 100))
            .await
            .unwrap()
            .latched
    );
    checkpoint_fuse_with(d, ACCORD, reading(0x01, 100 + 5_000))
        .await
        .unwrap()
        .expect("I2478: in force");
    assert_eq!(
        stored(d).await.active_halt(86_400).map(|x| x.elapsed_ms),
        Some(5_000),
        "I2478: five seconds counted and stored"
    );
    // A new boot: its clock reads lower; nothing is counted across it.
    let f = checkpoint_fuse_with(d, ACCORD, reading(0x02, 10))
        .await
        .unwrap()
        .expect("I2478: in force after the restart");
    assert_eq!(
        f.remaining_ms,
        Some(FUSE_MS - 5_000),
        "I2478: resumed, not reset"
    );
    let f = halt_in_force_with(d, ACCORD, now, reading(0x02, 10 + FUSE_MS - 5_000 - 1))
        .await
        .unwrap()
        .expect("I2478: in force until the counted fuse runs");
    assert_eq!(f.remaining_ms, Some(1), "I2478");
    assert!(
        halt_in_force_with(d, ACCORD, now, reading(0x02, 10 + FUSE_MS - 5_000))
            .await
            .unwrap()
            .is_none(),
        "I2478: lapsed once the whole fuse is counted"
    );
}

/// **I2479** (HALT-235) — the upgrade re-latches: a halt row stored with NO
/// latch (a store from before 23.5.0) and one with a 23.4-shaped latch (a
/// `received_at` instant, no `elapsed_ms`) are re-derived from the
/// invocation the row names, at ZERO elapsed: in force with the whole fuse
/// left, never un-halted; the next checkpoint stores 23.5.0's latch.
pub(crate) async fn the_upgrade_relatches(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let r = roster(d).await;
    let at = now_ms();
    let h = holder_halt(0, "h235-upgrade-1", 0x84, at, at + 48 * HOUR_MS);
    let id = row_of(&h).hex();
    let now = crate::host::clock::now();
    assert!(
        put_invocation_with(d, &h, Some(&r), now, reading(0x09, 0))
            .await
            .unwrap()
            .latched
    );
    let legacy = format!(
        "{{\"halt\":{{\"halt_id\":\"h235-upgrade-1\",\"received_at\":{at},\"confirmed\":false}}}}"
    );
    for (what, latch) in [
        ("no latch", None),
        ("a 23.4-shaped latch", Some(legacy.as_str())),
    ] {
        d.set_active_halt(ACCORD, &id, latch).await.unwrap();
        let f = halt_in_force_with(d, ACCORD, now, reading(0x0a, 7))
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("I2479 ({what}): never un-halted"));
        assert_eq!(
            f.remaining_ms,
            Some(FUSE_MS),
            "I2479 ({what}): re-latched at zero elapsed"
        );
        checkpoint_fuse_with(d, ACCORD, reading(0x0a, 7))
            .await
            .unwrap()
            .expect("I2479: in force");
        assert_eq!(
            stored(d).await.active_halt(86_400).map(|x| x.elapsed_ms),
            Some(0),
            "I2479 ({what}): the re-derived latch is stored"
        );
    }
}

/// I2344.
pub(crate) async fn refusals(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let s = bundle_v2();
    let at = now_ms();
    let h = holder_halt(0, "c2-refuse-halt", 0x71, at, at + HOUR_MS);
    put_statement(d, &h, None, INGEST_TIER).await.unwrap();
    let hid = row_of(&h);
    let now = crate::host::clock::now();
    // A holder's key, an iss that is not that holder.
    let stranger = identity_ref_of(9);
    let forged_iss = lifecycle(
        &s.holder_key(0),
        &stranger,
        "confirmed",
        &hid.0,
        &s.object_id,
        "c2-refuse-1",
        0x72,
        at + 1,
    );
    let e = put_lifecycle_at(d, &forged_iss, now).await.unwrap_err();
    assert_eq!(reason(&e), malformed_row::ISS_NOT_HOLDER, "I2344: {e:?}");
    // A dimension that is no lifecycle kind.
    let paused = voice(1, "paused", &hid.0, "c2-refuse-2", 0x73, at + 1);
    let e = put_statement(d, &paused, None, INGEST_TIER)
        .await
        .unwrap_err();
    assert!(!waits(&e), "I2344: refused, not waited on: {e:?}");
    // A key no bundle seats waits, never refused.
    let k9 = test_key(9);
    let outsider = lifecycle(
        &k9,
        &stranger,
        "confirmed",
        &hid.0,
        &s.object_id,
        "c2-refuse-3",
        0x74,
        at + 1,
    );
    let e = put_lifecycle_at(d, &outsider, now).await.unwrap_err();
    assert!(waits(&e), "I2344: a key the roster lacks waits: {e:?}");
    // v62.0.0 (HEAD-6a; Constitution's halt ruling, CC 4.2.1.1) — a
    // lifecycle row's `refs.head` (the bundle) and `refs.target` (the halt)
    // are both REQUIRED: one naming only the other is refused by name,
    // nothing kept. (The halt invocation above names no `refs` at all and
    // lands: an invocation names no head.)
    let one_ref = |refs: Value, nonce: u8| {
        let m = map(vec![
            ("refs", refs),
            (
                "dimension",
                Value::Text("accord:lifecycle:confirmed:v1".into()),
            ),
            ("accord_root", Value::Text(ACCORD.into())),
            (
                "invocation_id",
                Value::Text(format!("c2-refuse-ref-{nonce}")),
            ),
            ("nonce", Value::Bytes(vec![nonce; 32])),
            ("asserted_at", Value::Uint(at + 1)),
            ("valid_until", Value::Uint(at + 1 + HOUR_MS)),
        ]);
        sign_row_statement(
            &s.holder_key(1),
            s.holder_identity_ref(1),
            ACCORD,
            "scores",
            FAMILY_LIFECYCLE,
            &m,
            vec![],
        )
        .unwrap()
    };
    let no_head = one_ref(map(vec![("target", row_ref(&hid.0))]), 0x75);
    let no_target = one_ref(map(vec![("head", row_ref(&s.object_id))]), 0x76);
    for (what, st, member) in [
        ("no head", &no_head, "head"),
        ("no target", &no_target, "target"),
    ] {
        let e = put_lifecycle_at(d, st, now).await.unwrap_err();
        assert_eq!(
            reason(&e),
            malformed_row::ACCORD_INVOCATION_INVALID,
            "I2344 {what}: refused by name: {e:?}"
        );
        assert!(
            e.to_string().contains(&format!("refused:member:{member}")),
            "I2344 {what}: names the member: {e}"
        );
    }
    for (what, st) in [
        ("iss_not_holder", &forged_iss),
        ("paused", &paused),
        ("outsider", &outsider),
        ("no head", &no_head),
        ("no target", &no_target),
    ] {
        assert!(
            d.edition2_voices(&row_of(st)).await.unwrap().is_empty(),
            "I2344 {what}: nothing kept"
        );
    }
    assert!(
        !halt_in_force(d, ACCORD, now)
            .await
            .unwrap()
            .unwrap()
            .confirmed,
        "I2344: nothing confirmed"
    );
}

/// I2345.
pub(crate) async fn waits_are_held_for_reoffer(d: &dyn FederationDirectory) {
    let s = bundle_v2();
    let at = now_ms();
    let h = holder_halt(0, "c2-wait-halt", 0x81, at, at + HOUR_MS);
    let hid = row_of(&h);
    let c0 = voice(0, "confirmed", &hid.0, "c2-wait-confirm", 0x82, at + 1);
    let c1 = voice(1, "confirmed", &hid.0, "c2-wait-confirm", 0x82, at + 1);
    let now = crate::host::clock::now();
    // No bundle held: it waits on the bundle its head names.
    let e = put_statement(d, &c0, None, INGEST_TIER).await.unwrap_err();
    assert!(waits(&e), "I2345: waits on the bundle: {e:?}");
    assert!(
        format!("{e:?}").contains(&hex::encode(s.object_id)),
        "I2345: it names the bundle: {e:?}"
    );
    install_v2(d).await.unwrap();
    // The bundle held, the halt not: it waits on the halt.
    let e = put_lifecycle_at(d, &c0, now).await.unwrap_err();
    assert!(waits(&e), "I2345: waits on the halt: {e:?}");
    assert!(
        format!("{e:?}").contains(&hid.hex()),
        "I2345: it names the halt: {e:?}"
    );
    assert!(
        d.edition2_voices(&row_of(&c0)).await.unwrap().is_empty(),
        "I2345: nothing of a waiting row is kept"
    );
    // Held both: the same statements, re-offered, count.
    put_statement(d, &h, None, INGEST_TIER).await.unwrap();
    assert!(matches!(
        put_lifecycle_at(d, &c0, now).await.unwrap(),
        LifecycleOutcome::Pending { .. }
    ));
    assert!(matches!(
        put_lifecycle_at(d, &c1, now).await.unwrap(),
        LifecycleOutcome::Applied {
            kind: LifecycleKind::Confirmed,
            ..
        }
    ));
}

/// `statement` with its composite signature's ML-DSA-65 half (`ml`) or
/// Ed25519 half zeroed.
fn one_half_only(statement: &[u8], keep_ed: bool) -> Vec<u8> {
    let Value::Tag(18, inner) = cde::decode(statement).unwrap() else {
        panic!("a COSE_Sign1");
    };
    let mut parts = inner.as_array().unwrap().to_vec();
    let mut sig = parts[3].as_bytes().unwrap().to_vec();
    if keep_ed {
        sig[..MLDSA65_SIG_LEN].fill(0);
    } else {
        sig[MLDSA65_SIG_LEN..].fill(0);
    }
    parts[3] = Value::Bytes(sig);
    cde::encode(&Value::Tag(18, Box::new(Value::Array(parts))))
}

/// I2346.
pub(crate) async fn the_pre_signed_halt(d: &dyn FederationDirectory) {
    let s = bundle_v2();
    let signed_at = s.asserted_at_ms - 6 * HOUR_MS;
    let sealed = holder_halt(1, "c2-sealed", 0x91, signed_at, now_ms() + 24 * HOUR_MS);
    // Before the genesis: it waits, and nothing is kept.
    let e = put_statement(d, &sealed, None, INGEST_TIER)
        .await
        .unwrap_err();
    assert!(waits(&e), "I2346: waits before the genesis: {e:?}");
    assert!(
        d.edition2_voices(&row_of(&sealed))
            .await
            .unwrap()
            .is_empty(),
        "I2346: not kept"
    );
    install_v2(d).await.unwrap();
    // Either half of the composite alone is refused.
    for (what, keep_ed) in [("Ed25519 alone", true), ("ML-DSA-65 alone", false)] {
        let e = put_statement(d, &one_half_only(&sealed, keep_ed), None, INGEST_TIER)
            .await
            .unwrap_err();
        assert_eq!(
            reason(&e),
            malformed_row::ACCORD_INVOCATION_INVALID,
            "I2346 {what}: {e:?}"
        );
        assert!(
            format!("{e:?}").contains("statement_invalid"),
            "I2346 {what}: {e:?}"
        );
    }
    // The composite, published after the genesis: it latches.
    let out = put_statement(d, &sealed, None, INGEST_TIER).await.unwrap();
    assert!(
        matches!(out, StatementOutcome::Row { new: true, .. }),
        "I2346: {out:?}"
    );
    let f = halt_in_force(d, ACCORD, crate::host::clock::now())
        .await
        .unwrap()
        .expect("I2346: the sealed halt latches");
    assert_eq!(f.halt_row, Some(row_of(&sealed)), "I2346");
}

/// I2308.
pub(crate) async fn superseded_head_counts_nothing(d: &dyn FederationDirectory) {
    use super::fixture_genesis::{install_ceremony_v2, later_v2};
    let first = bundle_v2();
    install_v2(d).await.unwrap();
    let at = now_ms();
    let now = crate::host::clock::now();
    // Holder 0 fires under the first bundle.
    let h = holder_halt(0, "hl-fix1-halt", 0xa1, at, at + HOUR_MS);
    let hid = row_of(&h);
    put_statement(d, &h, None, INGEST_TIER).await.unwrap();
    // A later bundle removes holder seed 3 (index 2) and seats seed 4.
    let later = later_v2(first, &[1, 2, 4], &[11, 12], &[1, 2, 4]);
    install_ceremony_v2(d, &later)
        .await
        .expect("I2308: the later bundle is in force");
    assert_eq!(
        genesis_in_force(d).await.unwrap().head.map(|p| p.object_id),
        Some(later.object_id),
        "I2308: the later bundle is the head"
    );
    let removed = first.holder_identity_ref(2).to_owned();
    assert!(
        !later.holder_identity_refs().contains(&removed),
        "I2308: H is no holder of the bundle in force"
    );
    // H's and holder 0's `confirmed` voices over the OLD head.
    let old_h = lifecycle(
        &first.holder_key(2),
        &removed,
        "confirmed",
        &hid.0,
        &first.object_id,
        "hl-fix1-confirm-old",
        0xa2,
        at + 1,
    );
    let old_0 = voice(0, "confirmed", &hid.0, "hl-fix1-confirm-old", 0xa2, at + 1);
    for (who, st) in [("H", &old_h), ("holder 0", &old_0)] {
        let e = put_lifecycle_at(d, st, now)
            .await
            .expect_err("I2308: a voice over a superseded head is not counted");
        assert_eq!(
            reason(&e),
            malformed_row::ACCORD_INVOCATION_INVALID,
            "I2308 {who}: {e:?}"
        );
        assert!(
            format!("{e:?}").contains("accord_lifecycle_head_not_in_force"),
            "I2308 {who}: refused by name: {e:?}"
        );
        assert!(
            d.edition2_voices(&row_of(st)).await.unwrap().is_empty(),
            "I2308 {who}: nothing kept"
        );
    }
    // Through the statement door too: refused, nothing kept (no hold).
    let e = put_statement(d, &old_h, None, INGEST_TIER)
        .await
        .expect_err("I2308: the statement door refuses it too");
    assert!(
        format!("{e:?}").contains("accord_lifecycle_head_not_in_force"),
        "I2308: {e:?}"
    );
    assert!(
        d.edition2_voices(&row_of(&old_h)).await.unwrap().is_empty(),
        "I2308: the statement door kept nothing"
    );
    assert!(
        !halt_in_force(d, ACCORD, now)
            .await
            .unwrap()
            .expect("I2308: the halt is in force")
            .confirmed,
        "I2308: the old head confirmed nothing"
    );
    // The same row over the head IN FORCE, by two of its holders, counts.
    let new_0 = lifecycle(
        &later.holder_key(0),
        later.holder_identity_ref(0),
        "confirmed",
        &hid.0,
        &later.object_id,
        "hl-fix1-confirm-new",
        0xa3,
        at + 2,
    );
    let new_1 = lifecycle(
        &later.holder_key(1),
        later.holder_identity_ref(1),
        "confirmed",
        &hid.0,
        &later.object_id,
        "hl-fix1-confirm-new",
        0xa3,
        at + 2,
    );
    assert!(matches!(
        put_lifecycle_at(d, &new_0, now).await.unwrap(),
        LifecycleOutcome::Pending { .. }
    ));
    assert!(
        matches!(
            put_lifecycle_at(d, &new_1, now).await.unwrap(),
            LifecycleOutcome::Applied {
                kind: LifecycleKind::Confirmed,
                ..
            }
        ),
        "I2308: counted over the head in force"
    );
    assert!(
        halt_in_force(d, ACCORD, now)
            .await
            .unwrap()
            .unwrap()
            .confirmed,
        "I2308: confirmed"
    );
}

/// **I2480** (HALT-235) — the fuse count survives a checkpoint and a REOPEN
/// of the store: the halt latched and checkpointed in phase one is read
/// by phase two through a connection opened after the first was dropped,
/// with its counted time kept, and the fuse still
/// counts on to its lapse from there.
pub(crate) async fn reopen_phase_one(first: &dyn FederationDirectory) {
    install_v2(first).await.unwrap();
    let r = roster(first).await;
    let at = now_ms();
    let h = holder_halt(0, "h235-reopen-1", 0x85, at, at + 48 * HOUR_MS);
    let now = crate::host::clock::now();
    assert!(
        put_invocation_with(first, &h, Some(&r), now, reading(0x05, 100))
            .await
            .unwrap()
            .latched
    );
    checkpoint_fuse_with(first, ACCORD, reading(0x05, 100 + 7_000))
        .await
        .unwrap()
        .expect("I2480: in force");
}

/// The second phase of I2480: read through the REOPENED store.
pub(crate) async fn reopen_phase_two(d: &dyn FederationDirectory) {
    let now = crate::host::clock::now();
    assert_eq!(
        stored(d).await.active_halt(86_400).map(|x| x.elapsed_ms),
        Some(7_000),
        "I2480: the counted time was stored, and read back after the reopen"
    );
    // The same boot, a little later: counted on from the stored checkpoint.
    let f = halt_in_force_with(d, ACCORD, now, reading(0x05, 100 + 8_000))
        .await
        .unwrap()
        .expect("I2480: in force after the reopen");
    assert_eq!(
        f.remaining_ms,
        Some(FUSE_MS - 8_000),
        "I2480: resumed from the checkpoint, not reset"
    );
    assert!(
        halt_in_force_with(d, ACCORD, now, reading(0x05, 100 + FUSE_MS))
            .await
            .unwrap()
            .is_none(),
        "I2480: lapsed once the whole fuse is counted"
    );
}

/// **I2481** (CC 4.2.1.1; CC 2.6.1.11 at pre12) — **the producer's row is
/// the table's row.** `halt::invocation_draft` builds each kind's payload
/// (`author`, `accord_root`, `invocation_id`, `nonce`, `asserted_at`,
/// `valid_until`, and `payload_digest` on a notify only); the holder signs
/// its `sig_structure`; the assembled statement states NO `cohort_scope`
/// and is admitted unplaced, read by Verify's reader as `valid`, and kept
/// through the store door. A constitutional halt latches; a notify and a
/// drill are kept and latch nothing.
pub(crate) async fn the_producer_row_is_the_tables_row(d: &dyn FederationDirectory) {
    use super::halt::{invocation_draft, InvocationTerms, InvokeKind};
    install_v2(d).await.unwrap();
    let s = bundle_v2();
    let at = now_ms();
    for (i, kind) in [
        InvokeKind::Drill,
        InvokeKind::Notify,
        InvokeKind::Constitutional,
    ]
    .into_iter()
    .enumerate()
    {
        let k = s.holder_key(i);
        let terms = InvocationTerms {
            kind,
            holder: s.holder_identity_ref(i).to_owned(),
            accord_root: ACCORD.to_owned(),
            invocation_id: format!("i2481-{i}"),
            nonce: [0xb0 + u8::try_from(i).unwrap(); 32],
            asserted_at_ms: at,
            valid_until_ms: at + HOUR_MS,
            payload_digest: (kind == InvokeKind::Notify).then_some([0x42; 32]),
        };
        let kid = ciris_verify_core::edition2::thumbprint(k.public_key());
        let draft = invocation_draft(&terms, &kid).expect("I2481: a draft");
        // The payload carries exactly the table's members, and no placement.
        let payload = ciris_verify_core::cde::decode(&draft.payload).expect("I2481: CDE");
        let mut members: Vec<&str> = payload
            .as_map()
            .expect("I2481: a map")
            .iter()
            .filter_map(|(k, _)| k.as_text())
            .collect();
        members.sort_unstable();
        let mut want = vec![
            "accord_root",
            "asserted_at",
            "author",
            "invocation_id",
            "nonce",
            "valid_until",
        ];
        if kind == InvokeKind::Notify {
            want.push("payload_digest");
        }
        want.sort_unstable();
        assert_eq!(members, want, "I2481 {kind:?}: the table's members only");
        let st = draft.assemble(k.sign(&draft.sig_structure).unwrap());
        let out = match put_accord_row(d, &st).await.expect("I2481: admitted") {
            AccordRowOutcome::Invocation(o) => o,
            other => panic!("I2481: {other:?}"),
        };
        assert!(out.new && !out.held, "I2481 {kind:?}: kept: {out:?}");
        assert_eq!(
            out.latched,
            kind == InvokeKind::Constitutional,
            "I2481 {kind:?}: only a constitutional halt latches"
        );
    }
}

/// Flip `confirmed` of the halt `id` in the stored latch to `to`, leaving the
/// rest.
async fn set_stored_confirmed(d: &dyn FederationDirectory, id: &RowId, to: bool) {
    let row = d.get_active_halt(ACCORD).await.unwrap().unwrap();
    let json = row.latch_json.expect("a stored latch");
    let mut v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let its = serde_json::to_value(id.0).unwrap();
    let slot = v["halts"]
        .as_array_mut()
        .and_then(|all| all.iter_mut().find(|k| k["halt"]["halt_row"] == its))
        .and_then(|k| k["halt"].get_mut("confirmed"))
        .expect("the stored latch states confirmed");
    assert_eq!(slot, &serde_json::Value::Bool(!to), "{json}");
    *slot = serde_json::Value::Bool(to);
    d.set_active_halt(ACCORD, &row.active_halt_id, Some(&v.to_string()))
        .await
        .unwrap();
}

/// **I2482** (HALT-235) — confirmation reaches `halt_in_force` by two paths,
/// the latch's `confirmed` and the recorded counted `confirmed` row; each
/// alone holds the halt past its fuse (they are OR'd: a confirmed halt never
/// lapses, and nothing un-halts), and `confirmed` reports the OR.
pub(crate) async fn confirmation_has_two_paths(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let r = roster(d).await;
    let at = now_ms();
    let now = crate::host::clock::now();
    let past = |b: u8| reading(b, 100 + FUSE_MS + 10);
    // Only the LATCH says confirmed: a lone halt, its stored latch flipped.
    let h = holder_halt(0, "i2482-latch-only", 0x86, at, at + 48 * HOUR_MS);
    assert!(
        put_invocation_with(d, &h, Some(&r), now, reading(0x06, 100))
            .await
            .unwrap()
            .latched
    );
    set_stored_confirmed(d, &row_of(&h), true).await;
    let f = halt_in_force_with(d, ACCORD, now, past(0x06))
        .await
        .unwrap()
        .expect("I2482: a latch-confirmed halt never lapses");
    assert!(
        f.confirmed && f.remaining_ms.is_none(),
        "I2482: the latch's confirmation is reported: {f:?}"
    );
    // Only the ROW says confirmed: a counted confirmed row, the stored
    // latch flipped back to unconfirmed.
    d.clear_active_halt(ACCORD, &row_of(&h).hex())
        .await
        .unwrap();
    let h2 = holder_halt(0, "i2482-row-only", 0x87, at + 5, at + 48 * HOUR_MS);
    let id2 = row_of(&h2);
    assert!(
        put_invocation_with(d, &h2, Some(&r), now, reading(0x07, 100))
            .await
            .unwrap()
            .latched
    );
    for i in 0..2 {
        let v = voice(i, "confirmed", &id2.0, "i2482-confirm", 0x88, at + 6);
        put_lifecycle_with(d, &v, now, reading(0x07, 100))
            .await
            .unwrap();
    }
    assert!(
        stored(d)
            .await
            .active_halts(86_400)
            .any(|x| x.halt_row == id2.0 && x.confirmed),
        "I2482: the counted row confirmed the latch too"
    );
    set_stored_confirmed(d, &id2, false).await;
    let f = halt_in_force_with(d, ACCORD, now, past(0x07))
        .await
        .unwrap()
        .expect("I2482: a row-confirmed halt never lapses");
    assert!(
        f.confirmed && f.remaining_ms.is_none(),
        "I2482: the row's confirmation is reported: {f:?}"
    );
}

/// The voices of a strict majority over a lifecycle row about `halt`.
async fn counted(
    d: &dyn FederationDirectory,
    halt: &RowId,
    kind: &str,
    n: u8,
    at: u64,
    on: MonotonicReading,
) {
    for i in 0..2 {
        let v = voice(i, kind, &halt.0, &format!("i3950-{kind}-{n}"), n, at);
        put_lifecycle_with(d, &v, crate::host::clock::now(), on)
            .await
            .unwrap();
    }
}

/// **I3950** (CC 4.2.1.1; CIRISVerify 27.4.0) — each halt latches by itself. A
/// halt that arrives while another stands is not lost when that one is resumed;
/// its confirmation counts meanwhile; and a resumption ends the halt it names
/// alone.
pub(crate) async fn a_halt_behind_another_is_not_lost(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let r = roster(d).await;
    let at = now_ms();
    let now = crate::host::clock::now();
    let on = |ms: u64| reading(0x91, ms);
    let stolen = holder_halt(0, "i3950-stolen", 0x91, at, at + 48 * HOUR_MS);
    let real = holder_halt(1, "i3950-real", 0x92, at + 1, at + 48 * HOUR_MS);
    let (stolen_id, real_id) = (row_of(&stolen), row_of(&real));
    for (st, ms) in [(&stolen, 0), (&real, 1_000)] {
        let out = put_invocation_with(d, st, Some(&r), now, on(ms)).await;
        assert!(out.unwrap().latched, "I3950: each latches");
    }
    counted(d, &real_id, "confirmed", 0x93, at + 2, on(2_000)).await;
    counted(d, &stolen_id, "active", 0x94, at + 3, on(3_000)).await;
    let f = halt_in_force_with(d, ACCORD, now, on(4 * FUSE_MS))
        .await
        .unwrap()
        .expect("I3950: the real halt stands");
    assert_eq!((f.standing, f.confirmed), (vec![real_id], true), "I3950");
    let named = d.get_active_halt(ACCORD).await.unwrap().unwrap();
    assert_eq!(named.active_halt_id, real_id.hex(), "I3950");
    counted(d, &real_id, "active", 0x95, at + 4, on(5_000)).await;
    let f = halt_in_force_with(d, ACCORD, now, on(6_000)).await.unwrap();
    assert!(f.is_none(), "I3950: ended by its own resumption: {f:?}");
}

/// **I3951** (CC 4.2.1.1) — a store of an earlier version: it kept one halt and
/// no record of the others. Every held halt latches once, from zero, by the
/// first read, and is counted from there; one a held resumption names does not;
/// one a held confirmation names stands confirmed.
pub(crate) async fn an_earlier_store_latches_what_it_dropped(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let r = roster(d).await;
    let at = now_ms();
    let now = crate::host::clock::now();
    let on = |ms: u64| reading(0x96, ms);
    let mut ids = Vec::new();
    for (i, n) in [(0usize, 0x96u8), (1, 0x97)] {
        let ts = at + u64::from(n);
        let st = holder_halt(i, &format!("i3951-{i}"), n, ts, ts + 48 * HOUR_MS);
        put_invocation_with(d, &st, Some(&r), now, on(0))
            .await
            .unwrap();
        ids.push(row_of(&st));
    }
    counted(d, &ids[0], "active", 0x98, at + 3, on(1_000)).await;
    // What an earlier version left: no active halt, and no latch.
    let id = d
        .get_active_halt(ACCORD)
        .await
        .unwrap()
        .unwrap()
        .active_halt_id;
    d.clear_active_halt(ACCORD, &id).await.unwrap();
    assert!(d.get_halt_latch(ACCORD).await.unwrap().is_none());
    let f = halt_in_force_with(d, ACCORD, now, on(5_000)).await.unwrap();
    let f = f.expect("I3951: the halt nobody resumed latches");
    assert_eq!(
        (f.standing, f.remaining_ms),
        (vec![ids[1]], Some(FUSE_MS)),
        "I3951: once, from zero"
    );
    let f = halt_in_force_with(d, ACCORD, now, on(6_000)).await.unwrap();
    assert_eq!(
        f.unwrap().remaining_ms,
        Some(FUSE_MS - 1_000),
        "I3951: counted"
    );
    let done = halt_in_force_with(d, ACCORD, now, on(5_000 + FUSE_MS)).await;
    assert!(done.unwrap().is_none(), "I3951: it lapses");
    checkpoint_fuse_with(d, ACCORD, on(5_000 + FUSE_MS))
        .await
        .unwrap();
    let again = halt_in_force_with(d, ACCORD, now, reading(0x99, 1)).await;
    assert!(again.unwrap().is_none(), "I3951: and never latches again");

    // The same, with a confirmation held.
    let ts = at + 200;
    let st = holder_halt(2, "i3951-2", 0x9a, ts, ts + 48 * HOUR_MS);
    put_invocation_with(d, &st, Some(&r), now, on(0))
        .await
        .unwrap();
    counted(d, &row_of(&st), "confirmed", 0x9b, ts + 1, on(1_000)).await;
    d.clear_active_halt(ACCORD, &row_of(&st).hex())
        .await
        .unwrap();
    let f = halt_in_force_with(d, ACCORD, now, on(2_000))
        .await
        .unwrap()
        .unwrap();
    assert!(f.standing.contains(&row_of(&st)), "I3951: {f:?}");
    let late = halt_in_force_with(d, ACCORD, now, on(9 * FUSE_MS)).await;
    assert_eq!(
        late.unwrap().unwrap().standing,
        [row_of(&st)],
        "I3951: confirmed"
    );
}

/// **I3952** (the Constitution's ruling of 2026-12-27) — no later row takes a
/// halt out of the latch. One with a confirmed halt's nonce and an earlier
/// `asserted_at` leaves it confirmed; a drill with a halt's nonce does not
/// silence it.
pub(crate) async fn no_row_takes_a_halt_out(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let r = roster(d).await;
    let at = now_ms();
    let now = crate::host::clock::now();
    let on = |ms: u64| reading(0xa1, ms);
    let halt = holder_halt(0, "i3952-halt", 0xa1, at, at + 48 * HOUR_MS);
    let id = row_of(&halt);
    let out = put_invocation_with(d, &halt, Some(&r), now, on(0)).await;
    assert!(out.unwrap().latched, "I3952");
    counted(d, &id, "confirmed", 0xa2, at + 1, on(1_000)).await;
    let copy = holder_halt(1, "i3952-copy", 0xa1, at - 10, at + 48 * HOUR_MS);
    put_invocation_with(d, &copy, Some(&r), now, on(2_000))
        .await
        .unwrap();
    let f = halt_in_force_with(d, ACCORD, now, on(9 * FUSE_MS)).await;
    let f = f.unwrap().expect("I3952: a confirmed halt stands");
    assert_eq!((f.standing, f.confirmed), (vec![id], true), "I3952");

    use super::halt::{invocation_draft, InvocationTerms, InvokeKind};
    let s = bundle_v2();
    let i = 2usize;
    let terms = InvocationTerms {
        kind: InvokeKind::Drill,
        holder: s.holder_identity_ref(i).to_owned(),
        accord_root: ACCORD.to_owned(),
        invocation_id: "i3952-drill".to_owned(),
        nonce: [0xa3; 32],
        asserted_at_ms: at,
        valid_until_ms: at + 48 * HOUR_MS,
        payload_digest: None,
    };
    let key = s.holder_key(i);
    let kid = ciris_verify_core::edition2::thumbprint(key.public_key());
    let draft = invocation_draft(&terms, &kid).expect("I3952: a draft");
    let drill = draft.assemble(key.sign(&draft.sig_structure).unwrap());
    put_accord_row(d, &drill).await.expect("I3952: a drill");
    let later = holder_halt(0, "i3952-later", 0xa3, at + 5, at + 48 * HOUR_MS);
    let out = put_invocation_with(d, &later, Some(&r), now, on(3_000)).await;
    assert!(out.unwrap().latched, "I3952: a drill silences no halt");
}

/// **I3953** (CC 4.2.1.1) — what a row shares with a halt changes nothing for
/// the halt. A drill, a notice or another halt states its id, its nonce or
/// both, asserted before it: held before the halt it keeps it from nothing, and
/// arriving after it, it takes nothing out of the latch.
pub(crate) async fn a_shared_id_or_nonce_changes_no_halt(d: &dyn FederationDirectory) {
    use super::halt::{invocation_draft, InvocationTerms, InvokeKind};
    install_v2(d).await.unwrap();
    let r = roster(d).await;
    let at = now_ms();
    let now = crate::host::clock::now();
    let s = bundle_v2();
    // A row of holder `i`, as a host drafts it.
    let row = |i: usize, kind: InvokeKind, id: &str, nonce: u8, at: u64| {
        let terms = InvocationTerms {
            kind,
            holder: s.holder_identity_ref(i).to_owned(),
            accord_root: ACCORD.to_owned(),
            invocation_id: id.to_owned(),
            nonce: [nonce; 32],
            asserted_at_ms: at,
            valid_until_ms: at + 48 * HOUR_MS,
            payload_digest: (kind == InvokeKind::Notify).then_some([0x42; 32]),
        };
        let key = s.holder_key(i);
        let kid = ciris_verify_core::edition2::thumbprint(key.public_key());
        let draft = invocation_draft(&terms, &kid).expect("I3953: a draft");
        draft.assemble(key.sign(&draft.sig_structure).unwrap())
    };
    let mut standing: BTreeSet<RowId> = BTreeSet::new();
    let (mut n, mut ms) = (0u8, 0u64);
    for kind in [
        InvokeKind::Drill,
        InvokeKind::Notify,
        InvokeKind::Constitutional,
    ] {
        for (same_id, same_nonce) in [(true, true), (true, false), (false, true)] {
            for held_first in [true, false] {
                n += 2;
                let case = format!("I3953 {kind:?} id={same_id} nonce={same_nonce} {held_first}");
                let id = format!("i3953-{n}");
                let its_id = if same_id {
                    id.clone()
                } else {
                    format!("i3953-{n}-b")
                };
                let its_nonce = if same_nonce { n } else { n + 1 };
                let halt = row(0, InvokeKind::Constitutional, &id, n, at);
                let other = row(1, kind, &its_id, its_nonce, at - 10);
                let order = if held_first {
                    [&other, &halt]
                } else {
                    [&halt, &other]
                };
                for st in order {
                    ms += 10;
                    let out = put_invocation_with(d, st, Some(&r), now, reading(0xc1, ms)).await;
                    let out = out.unwrap_or_else(|e| panic!("{case}: {e:?}"));
                    let is_halt = st == &halt || kind == InvokeKind::Constitutional;
                    assert_eq!(out.latched, is_halt, "{case}: {out:?}");
                    assert!(!out.held, "{case}: {out:?}");
                    if is_halt {
                        standing.insert(row_of(st));
                    }
                    let f = halt_in_force_with(d, ACCORD, now, reading(0xc1, ms)).await;
                    let f = f.unwrap().map(|f| f.standing).unwrap_or_default();
                    let f: BTreeSet<RowId> = f.into_iter().collect();
                    assert_eq!(f, standing, "{case}: every halt so far stands");
                }
            }
        }
    }
    assert_eq!(
        standing.len(),
        24,
        "I3953: 18 halts, and 6 that share with one"
    );
}

/// **I2484** — the accord-root rescan path is unreachable, and the waiting
/// row is re-concluded by `ask::admit::recheck`. With no bundle held, a halt
/// offered at a feed position is KEPT HELD (`Pending`, never
/// `Refused { accord_root_not_held }`: the switch dropped that pre-check),
/// no skip watermark is recorded (`rescan_needed` stays empty), and nothing
/// latches. Once the bundle is held, `recheck` of the stored statement reads
/// it `Kept` with no re-pull, and the halt door latches it.
pub(crate) async fn a_waiting_halt_is_reconcluded_by_recheck(d: &dyn FederationDirectory) {
    use super::accord_rescan::FeedPosition;
    use super::ingest::{apply_replicated_statement_at_feed, ReplicatedStatementOutcome};
    let at = now_ms();
    let h = holder_halt(0, "i2484-wait", 0x89, at, at + HOUR_MS);
    let sid = super::receipts::statement_id_of(&h).expect("a statement id");
    let feed = FeedPosition {
        plane: "statements".to_owned(),
        peer: "i2484".to_owned(),
        position: "7".to_owned(),
    };
    let out = apply_replicated_statement_at_feed(d, &h, &row_of(&h).0, &feed)
        .await
        .expect("I2484: a waiting halt is kept, not refused");
    assert!(
        matches!(
            out,
            ReplicatedStatementOutcome::Admitted(StatementOutcome::Pending { .. })
        ),
        "I2484: kept held: {out:?}"
    );
    assert!(
        d.accord_skips().await.unwrap().is_empty(),
        "I2484: no skip watermark is recorded"
    );
    assert!(d.get_active_halt(ACCORD).await.unwrap().is_none());
    install_v2(d).await.unwrap();
    let concluded = crate::ask::concluded::SeatsConcluded::new(d.as_dyn_directory());
    let again = crate::ask::admit::recheck(d, &sid, &concluded, now_ms())
        .await
        .expect("I2484: recheck");
    assert!(
        matches!(again, crate::ask::admit::Admitted::Kept { .. }),
        "I2484: re-concluded with no re-pull: {again:?}"
    );
    let o = match put_accord_row(d, &h).await.unwrap() {
        AccordRowOutcome::Invocation(o) => o,
        other => panic!("{other:?}"),
    };
    assert!(o.latched, "I2484: the halt door latches it: {o:?}");
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use crate::store::Backend as _;

    async fn store() -> crate::store::sqlite::SqliteBackend {
        let b = crate::store::sqlite::SqliteBackend::open_in_memory()
            .await
            .unwrap();
        b.run_migrations().await.unwrap();
        b
    }

    #[tokio::test]
    async fn i2342_fire_confirm_resume_sqlite() {
        Box::pin(super::fire_confirm_resume(&store().await)).await;
    }

    #[tokio::test]
    async fn i2343_the_fuse_sqlite() {
        Box::pin(super::the_fuse(&store().await)).await;
    }

    #[tokio::test]
    async fn i2344_refusals_sqlite() {
        Box::pin(super::refusals(&store().await)).await;
    }

    #[tokio::test]
    async fn i2345_waits_sqlite() {
        Box::pin(super::waits_are_held_for_reoffer(&store().await)).await;
    }

    #[tokio::test]
    async fn i2346_pre_signed_halt_sqlite() {
        Box::pin(super::the_pre_signed_halt(&store().await)).await;
    }

    #[tokio::test]
    async fn i2308_superseded_head_counts_nothing_sqlite() {
        Box::pin(super::superseded_head_counts_nothing(&store().await)).await;
    }

    #[tokio::test]
    async fn i2477_wall_clock_forward_sqlite() {
        Box::pin(super::a_wall_clock_forward_does_not_lapse(&store().await)).await;
    }

    #[tokio::test]
    async fn i2478_restart_resumes_sqlite() {
        Box::pin(super::a_restart_resumes(&store().await)).await;
    }

    #[tokio::test]
    async fn i2479_upgrade_relatches_sqlite() {
        Box::pin(super::the_upgrade_relatches(&store().await)).await;
    }

    #[tokio::test]
    async fn i2481_producer_row_is_the_tables_row_sqlite() {
        Box::pin(super::the_producer_row_is_the_tables_row(&store().await)).await;
    }

    #[tokio::test]
    async fn i2482_confirmation_has_two_paths_sqlite() {
        Box::pin(super::confirmation_has_two_paths(&store().await)).await;
    }

    #[tokio::test]
    async fn i3950_a_halt_behind_another_sqlite() {
        Box::pin(super::a_halt_behind_another_is_not_lost(&store().await)).await;
    }

    #[tokio::test]
    async fn i3951_an_earlier_store_sqlite() {
        Box::pin(super::an_earlier_store_latches_what_it_dropped(
            &store().await,
        ))
        .await;
    }

    #[tokio::test]
    async fn i3952_no_row_takes_a_halt_out_sqlite() {
        Box::pin(super::no_row_takes_a_halt_out(&store().await)).await;
    }

    #[tokio::test]
    async fn i3953_a_shared_id_or_nonce_sqlite() {
        Box::pin(super::a_shared_id_or_nonce_changes_no_halt(&store().await)).await;
    }

    #[tokio::test]
    async fn i2484_waiting_halt_reconcluded_sqlite() {
        Box::pin(super::a_waiting_halt_is_reconcluded_by_recheck(
            &store().await,
        ))
        .await;
    }

    #[tokio::test]
    async fn i2480_checkpoint_survives_a_reopen_sqlite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("halt.db").to_string_lossy().into_owned();
        {
            let b = crate::store::sqlite::SqliteBackend::open(path.clone())
                .await
                .unwrap();
            b.run_migrations().await.unwrap();
            Box::pin(super::reopen_phase_one(&b)).await;
        }
        let b = crate::store::sqlite::SqliteBackend::open(path)
            .await
            .unwrap();
        Box::pin(super::reopen_phase_two(&b)).await;
    }
}

#[cfg(feature = "postgres")]
mod postgres {
    use crate::store::Backend as _;

    async fn store() -> Option<crate::store::postgres::PostgresBackend> {
        let dsn = crate::test_pg::isolated_dsn()?;
        let b = crate::store::postgres::PostgresBackend::connect(&dsn)
            .await
            .unwrap();
        b.run_migrations().await.unwrap();
        Some(b)
    }

    #[tokio::test]
    async fn i2342_fire_confirm_resume_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::fire_confirm_resume(&b)).await;
    }

    #[tokio::test]
    async fn i2343_the_fuse_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::the_fuse(&b)).await;
    }

    #[tokio::test]
    async fn i2344_refusals_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::refusals(&b)).await;
    }

    #[tokio::test]
    async fn i2345_waits_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::waits_are_held_for_reoffer(&b)).await;
    }

    #[tokio::test]
    async fn i2346_pre_signed_halt_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::the_pre_signed_halt(&b)).await;
    }

    #[tokio::test]
    async fn i2308_superseded_head_counts_nothing_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::superseded_head_counts_nothing(&b)).await;
    }

    #[tokio::test]
    async fn i2477_wall_clock_forward_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::a_wall_clock_forward_does_not_lapse(&b)).await;
    }

    #[tokio::test]
    async fn i2478_restart_resumes_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::a_restart_resumes(&b)).await;
    }

    #[tokio::test]
    async fn i2479_upgrade_relatches_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::the_upgrade_relatches(&b)).await;
    }

    #[tokio::test]
    async fn i2481_producer_row_is_the_tables_row_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::the_producer_row_is_the_tables_row(&b)).await;
    }

    #[tokio::test]
    async fn i2482_confirmation_has_two_paths_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::confirmation_has_two_paths(&b)).await;
    }

    #[tokio::test]
    async fn i3950_a_halt_behind_another_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::a_halt_behind_another_is_not_lost(&b)).await;
    }

    #[tokio::test]
    async fn i3951_an_earlier_store_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::an_earlier_store_latches_what_it_dropped(&b)).await;
    }

    #[tokio::test]
    async fn i3952_no_row_takes_a_halt_out_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::no_row_takes_a_halt_out(&b)).await;
    }

    #[tokio::test]
    async fn i3953_a_shared_id_or_nonce_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::a_shared_id_or_nonce_changes_no_halt(&b)).await;
    }

    #[tokio::test]
    async fn i2484_waiting_halt_reconcluded_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::a_waiting_halt_is_reconcluded_by_recheck(&b)).await;
    }

    #[tokio::test]
    async fn i2480_checkpoint_survives_a_reopen_postgres() {
        let Some(dsn) = crate::test_pg::isolated_dsn() else {
            return;
        };
        {
            let b = crate::store::postgres::PostgresBackend::connect(&dsn)
                .await
                .unwrap();
            b.run_migrations().await.unwrap();
            Box::pin(super::reopen_phase_one(&b)).await;
        }
        let b = crate::store::postgres::PostgresBackend::connect(&dsn)
            .await
            .unwrap();
        Box::pin(super::reopen_phase_two(&b)).await;
    }
}
