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
//! - **I2477–I2479** (HALT-235, SECURITY) — the fuse is
//!   COUNTED time: a wall clock moved forward does not lapse an unconfirmed
//!   halt (I2477); a restart resumes from the stored count and counts nothing
//!   across the boot change (I2478); a row stored with no record, or a
//!   23.4-shaped one, latches again at zero elapsed, never un-halted (I2479).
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
//! - **I3954–I3957** (v63.9.0, CIRISPersist#1398) — the kernel's reading: an
//!   earlier release's record carries over; a join that names a void bundle;
//!   two bundles side by side; a holder whose key moves.
//! - **I3958–I3961** (v63.9.0) — what a node wrote down, and when: a record that
//!   says less than its rows would; a confirmation that comes late; a halt whose
//!   holder is replaced before anybody asks; an owner's row nobody can read yet.
//! - **I3962–I3964** (v63.9.0) — a halt whose signer revokes their key in the next row;
//!   the fuse counted by the reads alone, after a restart and by two processes of one
//!   store; what ends a halt while the node cannot tell which of two bundles it reads.

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};
use ciris_crypto::composite::{CompositeSigningKey, MLDSA65_SIG_LEN};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{row_ref, sign_row_statement, Digest32};

use super::fixture_genesis::{
    bundle_v2, identity_ref_of, install_ceremony_v2, install_v2, join_v2, later_v2, rotate_v2,
    test_key, TestCeremonyV2, FAMILY_KEY_ID,
};
use super::genesis::genesis_in_force;
use super::halt::{
    checkpoint_fuse_at, halt_in_force, halt_in_force_at, put_invocation, put_invocation_at,
    put_lifecycle, put_lifecycle_at, HaltNotes, LifecycleKind, LifecycleOutcome, MonotonicReading,
    NotedRow, FAMILY_CONSTITUTIONAL, FAMILY_LIFECYCLE,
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
    let out = put_lifecycle(d, &c1).await.unwrap();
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
        stored(d).await.counted.contains_key(&NotedRow(row_of(&c0))),
        "I2342: that it was counted is written down"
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
    let out = put_lifecycle(d, &a2).await.unwrap();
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
    let again = put_invocation(d, &h).await.unwrap();
    assert!(!again.new && !again.latched, "I2342 re-put: {again:?}");
    assert!(halt_in_force(d, ACCORD, now).await.unwrap().is_none());
}

/// I2343 (HALT-235: the fuse is counted time on the fuse clock, driven
/// here by explicit readings on one boot).
pub(crate) async fn the_fuse(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let at = now_ms();
    let h = holder_halt(0, "c2-fuse-1", 0x61, at, at + 48 * HOUR_MS);
    let hid = row_of(&h);
    let out = put_invocation_at(d, &h, reading(0x43, 1_000))
        .await
        .unwrap();
    assert!(out.latched, "I2343: latched");
    let t0 = received_at(d).await;
    // A second halt within the fuse is a halt of its own: it latches, and the
    // first keeps its fuse.
    let second = holder_halt(1, "c2-fuse-2", 0x62, at + 1, at + 48 * HOUR_MS);
    let out = put_invocation_at(d, &second, reading(0x43, 11_000))
        .await
        .unwrap();
    assert!(out.new && out.latched && !out.held, "I2343 second: {out:?}");
    assert_eq!(received_at(d).await, t0, "I2343: the fuse is not reset");
    let f = halt_in_force_at(d, ACCORD, reading(0x43, 1_000 + FUSE_MS - 1_000))
        .await
        .unwrap()
        .expect("I2343: in force before the fuse runs");
    assert_eq!(f.halt_row, Some(hid), "I2343");
    assert_eq!(f.standing, [hid, row_of(&second)], "I2343: both stand");
    let f = halt_in_force_at(d, ACCORD, reading(0x43, 1_000 + FUSE_MS))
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
        put_lifecycle_at(d, &c0, after).await.unwrap(),
        LifecycleOutcome::Pending { .. }
    ));
    assert_eq!(
        put_lifecycle_at(d, &c1, after).await.unwrap(),
        LifecycleOutcome::Unchanged {
            row_id: row_of(&c0),
            new: true
        },
        "I2343: a confirmation after the fuse confirms nothing"
    );
    let f = halt_in_force_at(d, ACCORD, after).await.unwrap();
    assert_eq!(
        f.expect("I2343: the second stands").standing,
        [row_of(&second)],
        "I2343: the late confirmation never confirms the first"
    );
    // Both have run: nothing stands, and nothing latches again.
    let ran = reading(0x43, 11_000 + FUSE_MS);
    assert!(checkpoint_fuse_at(d, ACCORD, ran).await.unwrap().is_none());
    assert!(
        d.get_active_halt(ACCORD).await.unwrap().is_none(),
        "I2343: no halt is named once all have lapsed"
    );
    for old in [&h, &second] {
        let again = put_invocation_at(d, old, ran).await;
        assert!(!again.unwrap().latched, "I2343: a halt never latches twice");
    }
    // A fresh halt latches anew.
    let fresh = holder_halt(2, "c2-fuse-3", 0x64, at + 3, at + 48 * HOUR_MS);
    let out = put_invocation_at(d, &fresh, reading(0x43, 11_000 + FUSE_MS + 2_000))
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

/// What this node has written down of the accord's halts.
async fn stored(d: &dyn FederationDirectory) -> HaltNotes {
    let row = d
        .get_active_halt(ACCORD)
        .await
        .unwrap()
        .expect("a halt is latched");
    serde_json::from_str(row.latch_json.as_deref().expect("the notes are stored"))
        .expect("the stored notes read")
}

/// **I2477** (HALT-235, SECURITY) — a WALL clock moved forward does not lapse an
/// unconfirmed halt: the halt latched now is still in force read three days later on
/// the wall clock, with all of its fuse left but what the fuse clock counted; a second
/// halt that comes then latches by itself, and the first stays.
pub(crate) async fn a_wall_clock_forward_does_not_lapse(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let at = now_ms();
    let h = holder_halt(0, "h235-wall-1", 0x81, at, at + 48 * HOUR_MS);
    let out = put_invocation_at(d, &h, reading(0x77, 0)).await.unwrap();
    assert!(out.latched, "I2477: latched");
    // The host's own question, three days on. Its fuse clock is another boot's: nothing is
    // counted across it.
    let later = crate::host::clock::now() + Duration::days(3);
    let f = halt_in_force(d, ACCORD, later)
        .await
        .unwrap()
        .expect("I2477: three days on the wall clock lapse nothing");
    assert_eq!(f.remaining_ms, Some(FUSE_MS), "I2477: counted time only");
    let f = halt_in_force_at(d, ACCORD, reading(0x77, 1_000)).await;
    let f = f.unwrap().expect("I2477: in force");
    assert_eq!(f.remaining_ms, Some(FUSE_MS - 1_000), "I2477");
    let second = holder_halt(1, "h235-wall-2", 0x82, at + 1, at + 48 * HOUR_MS);
    let out = put_invocation_at(d, &second, reading(0x77, 2_000))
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
        stored(d).await.latched.first().map(|x| x.elapsed_ms),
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
    let at = now_ms();
    let h = holder_halt(0, "h235-restart-1", 0x83, at, at + 48 * HOUR_MS);
    assert!(
        put_invocation_at(d, &h, reading(0x01, 100))
            .await
            .unwrap()
            .latched
    );
    checkpoint_fuse_at(d, ACCORD, reading(0x01, 100 + 5_000))
        .await
        .unwrap()
        .expect("I2478: in force");
    assert_eq!(
        stored(d).await.latched.first().map(|x| x.elapsed_ms),
        Some(5_000),
        "I2478: five seconds counted and stored"
    );
    // A new boot: its clock reads lower; nothing is counted across it.
    let f = checkpoint_fuse_at(d, ACCORD, reading(0x02, 10))
        .await
        .unwrap()
        .expect("I2478: in force after the restart");
    assert_eq!(
        f.remaining_ms,
        Some(FUSE_MS - 5_000),
        "I2478: resumed, not reset"
    );
    let f = halt_in_force_at(d, ACCORD, reading(0x02, 10 + FUSE_MS - 5_000 - 1))
        .await
        .unwrap()
        .expect("I2478: in force until the counted fuse runs");
    assert_eq!(f.remaining_ms, Some(1), "I2478");
    assert!(
        halt_in_force_at(d, ACCORD, reading(0x02, 10 + FUSE_MS - 5_000))
            .await
            .unwrap()
            .is_none(),
        "I2478: lapsed once the whole fuse is counted"
    );
}

/// **I2479** (HALT-235) — a record that does not read is nothing: a halt row stored with
/// NO record (a store from before 23.5.0) and one with a 23.4-shaped one (a `received_at`
/// instant, no `elapsed_ms`) latch again from the halt that is held, at ZERO elapsed: in
/// force with the whole fuse left, never un-halted; the next checkpoint stores this
/// release's notes.
pub(crate) async fn the_upgrade_relatches(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let at = now_ms();
    let h = holder_halt(0, "h235-upgrade-1", 0x84, at, at + 48 * HOUR_MS);
    let id = row_of(&h).hex();
    let out = put_invocation_at(d, &h, reading(0x09, 0)).await.unwrap();
    assert!(out.latched);
    let legacy = format!(
        "{{\"halt\":{{\"halt_id\":\"h235-upgrade-1\",\"received_at\":{at},\"confirmed\":false}}}}"
    );
    for (what, latch) in [
        ("no record", None),
        ("a 23.4-shaped record", Some(legacy.as_str())),
    ] {
        d.set_active_halt(ACCORD, &id, latch).await.unwrap();
        let f = halt_in_force_at(d, ACCORD, reading(0x0a, 7))
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("I2479 ({what}): never un-halted"));
        assert_eq!(
            f.remaining_ms,
            Some(FUSE_MS),
            "I2479 ({what}): latched again at zero elapsed"
        );
        checkpoint_fuse_at(d, ACCORD, reading(0x0a, 7))
            .await
            .unwrap()
            .expect("I2479: in force");
        assert_eq!(
            stored(d).await.latched.first().map(|x| x.elapsed_ms),
            Some(0),
            "I2479 ({what}): the notes are stored"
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
    let e = put_lifecycle(d, &forged_iss).await.unwrap_err();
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
    let e = put_lifecycle(d, &outsider).await.unwrap_err();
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
        let e = put_lifecycle(d, st).await.unwrap_err();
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
    // No bundle held: it waits on the bundle its head names.
    let e = put_statement(d, &c0, None, INGEST_TIER).await.unwrap_err();
    assert!(waits(&e), "I2345: waits on the bundle: {e:?}");
    assert!(
        format!("{e:?}").contains(&hex::encode(s.object_id)),
        "I2345: it names the bundle: {e:?}"
    );
    install_v2(d).await.unwrap();
    // The bundle held, the halt not: it waits on the halt.
    let e = put_lifecycle(d, &c0).await.unwrap_err();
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
        put_lifecycle(d, &c0).await.unwrap(),
        LifecycleOutcome::Pending { .. }
    ));
    assert!(matches!(
        put_lifecycle(d, &c1).await.unwrap(),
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
        let e = put_lifecycle(d, st)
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
        put_lifecycle(d, &new_0).await.unwrap(),
        LifecycleOutcome::Pending { .. }
    ));
    assert!(
        matches!(
            put_lifecycle(d, &new_1).await.unwrap(),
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
    let at = now_ms();
    let h = holder_halt(0, "h235-reopen-1", 0x85, at, at + 48 * HOUR_MS);
    assert!(
        put_invocation_at(first, &h, reading(0x05, 100))
            .await
            .unwrap()
            .latched
    );
    checkpoint_fuse_at(first, ACCORD, reading(0x05, 100 + 7_000))
        .await
        .unwrap()
        .expect("I2480: in force");
}

/// The second phase of I2480: read through the REOPENED store.
pub(crate) async fn reopen_phase_two(d: &dyn FederationDirectory) {
    assert_eq!(
        stored(d).await.latched.first().map(|x| x.elapsed_ms),
        Some(7_000),
        "I2480: the counted time was stored, and read back after the reopen"
    );
    // The same boot, a little later: counted on from the stored checkpoint.
    let f = halt_in_force_at(d, ACCORD, reading(0x05, 100 + 8_000))
        .await
        .unwrap()
        .expect("I2480: in force after the reopen");
    assert_eq!(
        f.remaining_ms,
        Some(FUSE_MS - 8_000),
        "I2480: resumed from the checkpoint, not reset"
    );
    assert!(
        halt_in_force_at(d, ACCORD, reading(0x05, 100 + FUSE_MS))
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

/// **I2482** (HALT-235) — that a confirmation was counted is known two ways, by the node's
/// notes and by the door's own conclusion of the row. Each alone holds the halt past its fuse,
/// also once a later bundle has replaced the one the row was counted over: what counted once
/// stays counted (CC 4.2.1.3).
pub(crate) async fn confirmation_has_two_paths(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let at = now_ms();
    let on = |ms: u64| reading(0x06, ms);
    let h = holder_halt(0, "i2482-halt", 0x86, at, at + 48 * HOUR_MS);
    let id = row_of(&h);
    assert!(put_invocation_at(d, &h, on(0)).await.unwrap().latched);
    counted(d, &id, "confirmed", 0x88, at + 1, on(1_000)).await;
    let confirmed = row_of(&voice(
        0,
        "confirmed",
        &id.0,
        "i3950-confirmed-136",
        0x88,
        at + 1,
    ));
    let later = later_v2(bundle_v2(), &[1, 2, 4], &[11, 12], &[1, 2, 4]);
    install_ceremony_v2(d, &later).await.unwrap();
    let holds = |what: &'static str| async move {
        let f = halt_in_force_at(d, ACCORD, on(9 * FUSE_MS)).await.unwrap();
        let f = f.unwrap_or_else(|| panic!("I2482 {what}: a confirmed halt never lapses"));
        assert!(
            f.confirmed && f.remaining_ms.is_none(),
            "I2482 {what}: {f:?}"
        );
    };
    holds("both").await;
    // The door's conclusion alone.
    let mut notes = stored(d).await;
    assert!(
        notes.counted.remove(&NotedRow(confirmed)).is_some(),
        "I2482"
    );
    let alone = serde_json::to_string(&notes).unwrap();
    d.set_active_halt(ACCORD, &id.hex(), Some(&alone))
        .await
        .unwrap();
    holds("the conclusion").await;
    // The notes alone: the row is held as if it were short.
    checkpoint_fuse_at(d, ACCORD, on(2_000)).await.unwrap();
    assert!(stored(d).await.counted.contains_key(&NotedRow(confirmed)));
    super::fold::record_pending(
        d,
        confirmed,
        FAMILY_LIFECYCLE,
        INGEST_TIER,
        None,
        std::iter::once(super::fold::Dep::Row(id).read_key()).collect(),
    )
    .await
    .unwrap();
    holds("the notes").await;
}

/// **I3954** (CC 4.2.1.1; CIRISPersist#1398) — the record of an earlier release, CIRISVerify's
/// latch, carries over with its times: a halt goes on from the time it had counted, one it had
/// seen lapse does not stand again, a resumed one stays ended and a confirmed one stays
/// confirmed. `d` never judged any of the rows itself: it is a store that another release wrote.
///
/// **I3958** — `said` is `false`: that release wrote down the confirmation and the resumption
/// with the halts alone, and no conclusion of either row (it kept none where another door had
/// the deciding voice first). A later bundle has replaced the one they were counted over. The
/// confirmed halt stands and the resumed one has ended all the same. Up to 63.6.2 it did not
/// write down when a halt was confirmed, only that it was.
pub(crate) async fn an_earlier_record_carries_over(d: &dyn FederationDirectory, said: bool) {
    use super::halt::{read_invocation, verify_lifecycle_row, HaltReading, HaltRoster};
    use ciris_verify_core::accord_halt_latch::{ForwardRow, HaltLatch};
    install_v2(d).await.unwrap();
    let state = genesis_in_force(d).await.unwrap();
    let roster = HaltRoster::from_placement(state.head.as_ref().expect("I3954: the head"));
    let at = now_ms();
    let on = |ms: u64| reading(0x54, ms);
    let fuse = u64::from(roster.halt_fuse_secs());
    let mut latch = HaltLatch::new();
    let mut ids = Vec::new();
    // Four halts, each handed to the old latch as that release did, at the time it came.
    for (i, came) in [(0u8, 0), (1, FUSE_MS), (2, FUSE_MS), (3, FUSE_MS + 5_000)] {
        let n = 0xd0 + i;
        let st = holder_halt(
            usize::from(i) % 3,
            &format!("i3954-{i}"),
            n,
            at,
            at + HOUR_MS,
        );
        let (inv, admitted) = read_invocation(&st, &roster).unwrap();
        d.put_edition2_statement(&admitted).await.unwrap();
        latch.apply_forward(ForwardRow::Invocation(&inv), on(came), Some(at), fuse);
        ids.push((row_of(&st), inv));
    }
    // The second is confirmed, the third resumed, and the first has lapsed.
    for (i, leaf, n) in [(1usize, "confirmed", 0xd8u8), (2, "active", 0xd9)] {
        let voices: Vec<Vec<u8>> = (0..2)
            .map(|v| voice(v, leaf, &ids[i].0 .0, "i3954", n, at + 1))
            .collect();
        let HaltReading::Valid(row) = verify_lifecycle_row(&voices, &roster, &ids[i].1) else {
            panic!("I3954: a majority");
        };
        latch.apply_forward(ForwardRow::Lifecycle(&row), on(FUSE_MS + 6_000), None, fuse);
        for v in &voices {
            let admitted = super::door::admit_row(v, &roster, None, Default::default()).unwrap();
            d.put_edition2_statement(&admitted).await.unwrap();
        }
        if said {
            super::fold::record(
                d,
                row_of(&voices[0]),
                FAMILY_LIFECYCLE,
                INGEST_TIER,
                None,
                std::iter::once(super::fold::Dep::Row(ids[i].0).read_key()).collect(),
            )
            .await
            .unwrap();
        }
    }
    let mut json = serde_json::to_value(&latch).unwrap();
    if !said {
        for kept in json["halts"].as_array_mut().expect("I3958: the halts") {
            kept.as_object_mut().unwrap().remove("confirmed_at_ms");
        }
    }
    let first = latch.active_halt(fuse).expect("I3954: one stands");
    d.set_active_halt(
        ACCORD,
        &hex::encode(first.halt_row),
        Some(&json.to_string()),
    )
    .await
    .unwrap();
    if !said {
        let later = later_v2(bundle_v2(), &[1, 2, 3, 4], &[11, 12], &[1, 2, 4]);
        install_ceremony_v2(d, &later).await.unwrap();
    }

    let f = halt_in_force_at(d, ACCORD, on(FUSE_MS + 8_000)).await;
    let f = f.unwrap().expect("I3954: two stand");
    assert_eq!(f.standing, [ids[1].0, ids[3].0], "I3954");
    assert!(f.confirmed && f.remaining_ms.is_none(), "I3954: the first");
    let notes = f.latch.expect("I3954: this release's notes");
    let elapsed = |i: usize| notes.of(&ids[i].0).map(|n| n.elapsed_ms);
    let went_on = elapsed(3).expect("I3954: it is noted");
    if said {
        assert_eq!(went_on, 3_000, "I3954: it goes on from its time");
    } else {
        // The bundle's door read this process's own clock in between, which is another boot.
        let from = 1_000..1_000 + HOUR_MS;
        assert!(from.contains(&went_on), "I3958: from its time: {went_on}");
    }
    // A new boot counts nothing across it, and the fourth runs out on its own time.
    let far = |ms: u64| reading(0x55, ms);
    checkpoint_fuse_at(d, ACCORD, far(0)).await.unwrap();
    assert!(stored(d).await.of(&ids[3].0).is_some(), "I3954: stored");
    let f = halt_in_force_at(d, ACCORD, far(2 * FUSE_MS)).await;
    let f = f.unwrap().expect("I3954: the confirmed one stands");
    assert_eq!(f.standing, [ids[1].0], "I3954: the fourth lapsed");
}

/// Keep `statement` as the statement door does for a row another node sent.
async fn kept(d: &dyn FederationDirectory, statement: &[u8]) {
    let concluded = crate::ask::concluded::SeatsConcluded::new(d.as_dyn_directory());
    crate::ask::admit::admit(d, statement, None, &concluded, now_ms())
        .await
        .unwrap_or_else(|e| panic!("kept: {e:?}"));
}

/// **I3959** (CC 4.2.1.1: a confirmation counts "only if held before that node's own fuse
/// lapses") — nobody asks for a day, and the first who does is told that the halt has lapsed.
/// A majority's confirmation that another door keeps after that is late. And that door counts
/// the time itself before it keeps one, where nobody has asked.
pub(crate) async fn a_confirmation_that_comes_late(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let at = now_ms();
    let on = |ms: u64| reading(0x5a, ms);
    let st = holder_halt(0, "i3959", 0x5a, at, at + 48 * HOUR_MS);
    let id = row_of(&st);
    assert!(put_invocation_at(d, &st, on(0)).await.unwrap().latched);
    let f = halt_in_force_at(d, ACCORD, on(FUSE_MS + 1)).await.unwrap();
    assert!(f.is_none(), "I3959: lapsed: {f:?}");
    for i in 0..2 {
        kept(d, &voice(i, "confirmed", &id.0, "i3959", 0x5b, at + 1)).await;
    }
    let f = halt_in_force_at(d, ACCORD, on(FUSE_MS + 2)).await.unwrap();
    assert!(f.is_none(), "I3959: and stays so: {f:?}");

    let st = holder_halt(1, "i3959-b", 0x5c, at, at + 48 * HOUR_MS);
    let id = row_of(&st);
    assert!(put_invocation(d, &st).await.unwrap().latched);
    let counted = async || {
        let n = stored(d).await;
        n.of(&id).expect("I3959: a note").elapsed_ms
    };
    let before = counted().await;
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    assert_eq!(counted().await, before, "I3959: nobody asked");
    kept(d, &voice(0, "confirmed", &id.0, "i3959-b", 0x5d, at + 1)).await;
    let after = counted().await;
    assert!(
        after >= before + 30,
        "I3959: the door counted: {before}, {after}"
    );
}

/// **I3960** (CC 4.2.1.1) — another door keeps a holder's halt, and nobody asks before a
/// bundle comes that replaces that holder. The halt had latched under the bundle they were a
/// holder of, and stands. So it does where the latch is lost since, or reads as nothing: the
/// row's own record says that it latched here.
pub(crate) async fn a_halt_before_its_holder_is_replaced(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let first = bundle_v2();
    let st = halt_of(first, 3, "i3960", 0x5e, now_ms());
    kept(d, &st).await;
    let later = later_v2(first, &[1, 2, 4], &[11, 12], &[1, 2, 4]);
    install_ceremony_v2(d, &later).await.unwrap();
    let state = genesis_in_force(d).await.unwrap();
    let old = first.holder_identity_ref(2);
    assert!(
        state.holders().iter().all(|h| h.identity_ref != old),
        "I3960: no holder any more"
    );
    let f = halt_in_force(d, ACCORD, crate::host::clock::now()).await;
    let f = f.unwrap().expect("I3960: it stands");
    assert_eq!(f.standing, [row_of(&st)], "I3960");
    let id = row_of(&st).hex();
    for (n, latch) in [None, Some("[1]"), Some("{}")].into_iter().enumerate() {
        d.set_active_halt(ACCORD, &id, latch).await.unwrap();
        for ms in [1, 2] {
            let at = reading(0x5e + u8::try_from(n).unwrap(), ms);
            let f = checkpoint_fuse_at(d, ACCORD, at).await.unwrap();
            let f = f.unwrap_or_else(|| panic!("I3960: {latch:?}, asked {ms} times"));
            assert_eq!(f.standing, [row_of(&st)], "I3960: {latch:?}");
        }
    }
}

/// **I3966** (CC 4.2.1.3: "Once counted it stays counted") — the same of a resumption that another
/// door kept. Two holders resume a halt, and a later bundle replaces one of them. The halt stays
/// ended where the latch is lost since: the record of the resumption's own row says that it was
/// counted here.
pub(crate) async fn a_resumption_that_another_door_kept(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let first = bundle_v2();
    let at = now_ms();
    let on = |ms: u64| reading(0x70, ms);
    let st = holder_halt(0, "i3966", 0x70, at, at + 48 * HOUR_MS);
    let id = row_of(&st);
    assert!(put_invocation_at(d, &st, on(0)).await.unwrap().latched);
    for i in [0, 2] {
        kept(d, &voice(i, "active", &id.0, "i3966", 0x71, at + 1)).await;
    }
    let resumed = row_of(&voice(0, "active", &id.0, "i3966", 0x71, at + 1));
    let f = halt_in_force(d, ACCORD, crate::host::clock::now()).await;
    assert!(f.unwrap().is_none(), "I3966: it is resumed");
    assert!(is_noted(d, &resumed).await, "I3966: and written down");
    let later = later_v2(first, &[1, 2, 4], &[11, 12], &[1, 2, 4]);
    install_ceremony_v2(d, &later).await.unwrap();
    for latch in [None, Some("[1]"), Some("{}")] {
        d.set_active_halt(ACCORD, &id.hex(), latch).await.unwrap();
        let f = halt_in_force(d, ACCORD, crate::host::clock::now()).await;
        assert!(f.unwrap().is_none(), "I3966: {latch:?}");
        let state = d.fold_state(&resumed).await.unwrap();
        let state = state.expect("I3966: the row's own record");
        assert_eq!(state.family, FAMILY_LIFECYCLE, "I3966");
    }
}

/// The node of I3961, by its test seed: no holder's, and no holder's recovery key.
const NODE: u8 = 71;

/// The owner withdraws the binding of this node in a row that names one nobody has, so which
/// bundles the node acknowledged cannot be told.
async fn the_owners_row_waits(d: &dyn FederationDirectory, at: u64) {
    use crate::ask::produce::{claim_withdraw, further_voice, owner_binding, BindingScope, Pen};
    use crate::ask::root::RootError;
    assert_eq!(d.node_key_id(), Some(identity_ref_of(NODE)));
    let (owner, node) = (test_key(70), test_key(NODE));
    let pen = |k: &CompositeSigningKey| {
        let kid = ciris_verify_core::edition2::thumbprint(k.public_key());
        let iss = ciris_verify_core::edition2::identity_ref(&kid);
        Pen { kid, iss }
    };
    let sign = |k: &CompositeSigningKey, draft: super::emit::Draft| {
        draft.assemble(k.sign(&draft.sig_structure).unwrap())
    };
    let until = Some(at + 48 * HOUR_MS);
    for (k, ty, until) in [(&owner, "user", None), (&node, "node", until)] {
        let rec = super::emit::key_record_draft(k.public_key(), &[ty], at - 1, until, None);
        kept(d, &sign(k, rec.unwrap())).await;
    }
    let what = ["infra:serve".to_owned()];
    let bind = owner_binding(
        &pen(&owner),
        &pen(&node).iss,
        &what,
        &BindingScope::Federation,
        at,
    );
    let bind = sign(&owner, bind.unwrap());
    kept(d, &bind).await;
    kept(d, &sign(&node, further_voice(&bind, &pen(&node)).unwrap())).await;
    let nobodys = RowId([0x5f; 32]);
    let back = claim_withdraw(&pen(&owner), &bind, Some(&nobodys.0), at + 1).unwrap();
    kept(d, &sign(&owner, back)).await;
    let reader = crate::ask::accord_root::directory_reader(d).await;
    assert!(
        matches!(&reader, Err(RootError::Waiting { lacks, .. }) if lacks.contains(&nobodys)),
        "the reader waits: {reader:?}"
    );
}

/// **I3961** (CC 4.2.1.1) — which bundles the node acknowledged cannot be told
/// ([`the_owners_row_waits`]), and they stand in one line. What stops the agents waits for no
/// row: a holder's halt latches, and stands. Nor does what ends it: every reader of one line
/// reads the same tip.
pub(crate) async fn a_halt_waits_for_no_row_of_the_owner(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let later = later_v2(bundle_v2(), &[1, 2, 3, 4], &[11, 12], &[1, 2, 4]);
    install_ceremony_v2(d, &later).await.unwrap();
    let at = now_ms();
    the_owners_row_waits(d, at).await;
    let st = holder_halt(0, "i3961", 0x5f, at, at + 48 * HOUR_MS);
    assert!(put_invocation(d, &st).await.unwrap().latched, "I3961");
    let f = halt_in_force(d, ACCORD, crate::host::clock::now()).await;
    let f = f.unwrap().expect("I3961: it stands");
    assert_eq!(f.standing, [row_of(&st)], "I3961");
    let said = say(d, &later, &[1, 2, 3], "active", &row_of(&st), 0x61, at + 3).await;
    assert!(is_applied(&said[2]), "I3961: {said:?}");
    assert!(is_noted(d, &said[2].row_id()).await, "I3961: for good");
}

/// **I3964** (CC 4.2.1.3: "Once counted it stays counted") — the same where two bundles stand
/// side by side, and the node may turn out to read one of them alone. A majority confirms a
/// halt, and that is written down. A majority resumes it: the agents go on for now, and nothing
/// is written down of that. And no fuse runs out meanwhile. The row of the resumption, and the
/// halt that is left.
pub(crate) async fn nothing_ends_while_the_bundles_are_unknown(
    d: &dyn FederationDirectory,
) -> [RowId; 2] {
    install_v2(d).await.unwrap();
    let serve = [11u8, 12];
    let one = later_v2(bundle_v2(), &[1, 2, 3, 4], &serve, &[1, 2, 4]);
    let two = later_v2(bundle_v2(), &[1, 2, 3, 5], &serve, &[1, 2, 5]);
    for b in [&one, &two] {
        install_ceremony_v2(d, b).await.unwrap();
    }
    let at = now_ms();
    the_owners_row_waits(d, at).await;
    let on = |ms: u64| reading(0x64, ms);
    let mut ids = Vec::new();
    for (i, n) in [(0usize, 0x60u8), (1, 0x61)] {
        let st = holder_halt(i, &format!("i3964-{i}"), n, at, at + 48 * HOUR_MS);
        assert!(put_invocation_at(d, &st, on(0)).await.unwrap().latched);
        ids.push(row_of(&st));
    }
    let said = say(d, &one, &[1, 2, 3], "confirmed", &ids[0], 0x62, at + 2).await;
    assert!(is_applied(&said[2]), "I3964: {said:?}");
    assert!(
        is_noted(d, &said[2].row_id()).await,
        "I3964: the confirmation"
    );
    let said = say(d, &one, &[1, 2, 3], "active", &ids[0], 0x63, at + 3).await;
    assert!(said.iter().all(is_pending), "I3964: {said:?}");
    let resumed = said[2].row_id();
    let f = halt_in_force_at(d, ACCORD, on(3 * FUSE_MS)).await.unwrap();
    let f = f.expect("I3964: no fuse ran out");
    assert_eq!(f.standing, [ids[1]], "I3964: the first has ended for now");
    assert!(!is_noted(d, &resumed).await, "I3964: not for good");
    [resumed, ids[1]]
}

/// The end of I3964: the node knows again which bundles are in force for it.
/// The resumption is written down, and the time the other halt has stood is counted.
pub(crate) async fn a_resumption_is_noted_once_known(
    d: &dyn FederationDirectory,
    [resumed, other]: [RowId; 2],
) {
    let reader = crate::ask::accord_root::directory_reader(d).await;
    assert!(reader.is_ok(), "I3964: known again: {reader:?}");
    let on = |ms: u64| reading(0x64, ms);
    let f = halt_in_force_at(d, ACCORD, on(FUSE_MS / 2)).await.unwrap();
    let f = f.expect("I3964: the other stands");
    assert_eq!(f.standing, [other], "I3964");
    assert_eq!(f.remaining_ms, Some(FUSE_MS - FUSE_MS / 2), "I3964");
    assert!(is_noted(d, &resumed).await, "I3964: written down");
    let f = halt_in_force_at(d, ACCORD, on(FUSE_MS)).await.unwrap();
    assert!(f.is_none(), "I3964: and lapses");
}

/// Whether the node has written down that the lifecycle row `row` counted.
async fn is_noted(d: &dyn FederationDirectory, row: &RowId) -> bool {
    let notes = d.get_halt_latch(ACCORD).await.unwrap().expect("noted");
    let notes: HaltNotes = serde_json::from_str(&notes).unwrap();
    notes.counted.contains_key(&NotedRow(*row))
}

/// **I3962** (CC 4.2.1.1: a halt "fires on receipt") — a holder is made to sign, and revokes
/// their key in the next row. Another door keeps both, and nobody asks in between. The halt
/// stands, and so does what their voice decided on another; what the key signs from then on
/// waits.
pub(crate) async fn a_halt_before_its_signer_revokes(d: &dyn FederationDirectory) {
    use crate::ask::produce::{revoke_key, GrantPlacement, KeyRevocation, Pen};
    install_v2(d).await.unwrap();
    let first = bundle_v2();
    let at = now_ms();
    let theirs = halt_of(first, 3, "i3962", 0x62, at);
    let other = halt_of(first, 1, "i3962-other", 0x63, at);
    let ids = [row_of(&theirs), row_of(&other)];
    for st in [&theirs, &other] {
        kept(d, st).await;
    }
    for i in [0, 2] {
        kept(d, &voice(i, "confirmed", &ids[1].0, "i3962", 0x64, at + 1)).await;
    }
    let k = first.holder_key(2);
    let pen = Pen {
        kid: ciris_verify_core::edition2::thumbprint(k.public_key()),
        iss: first.holder_identity_ref(2).to_owned(),
    };
    let r = KeyRevocation {
        revoked_key: &pen.iss,
        revoked_after_ms: None,
        placement: GrantPlacement::Federation,
        cites: &[],
        trusted_through: &[],
        asserted_at_ms: at + 2,
    };
    let r = revoke_key(&pen, &r).unwrap();
    kept(d, &r.assemble(k.sign(&r.sig_structure).unwrap())).await;
    let late = halt_of(first, 3, "i3962-late", 0x65, at + 3);
    let late = put_invocation(d, &late).await.unwrap_err();
    assert!(waits(&late), "I3962: their key fires no more: {late:?}");
    let f = halt_in_force_at(d, ACCORD, reading(0x62, 1)).await;
    let f = f.unwrap().expect("I3962: both stand");
    assert_eq!(
        f.standing.iter().collect::<BTreeSet<_>>(),
        ids.iter().collect()
    );
    let far = halt_in_force_at(d, ACCORD, reading(0x62, 1 + FUSE_MS)).await;
    let far = far.unwrap().expect("I3962: the confirmed one stands");
    assert_eq!(far.standing, [ids[1]], "I3962");
}

/// **I3963** (CC 4.2.1.1: one holder's halt "MUST NOT stand past its fuse alone") — a host that
/// never ticks. After a restart the reads alone count the fuse on, and lose at most ten seconds
/// with each further one. Two processes that share the store and ask in turns count the same
/// time once, also where one read its clock before the other wrote.
pub(crate) async fn the_reads_alone_count_the_fuse(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let at = now_ms();
    let st = holder_halt(0, "i3963", 0x66, at, at + 48 * HOUR_MS);
    let out = put_invocation_at(d, &st, reading(0x71, 9)).await;
    assert!(out.unwrap().latched, "I3963");
    let left = async |boot: u8, ms: u64| {
        let f = halt_in_force_at(d, ACCORD, reading(boot, ms)).await;
        f.unwrap()
            .map(|f| f.remaining_ms.expect("I3963: a lone halt"))
    };
    // A restart, on a clock of its own.
    assert_eq!(left(0x72, 500).await, Some(FUSE_MS));
    assert_eq!(left(0x72, 500 + HOUR_MS).await, Some(FUSE_MS - HOUR_MS));
    // Five seconds more are counted and not written down, and the next restart loses them.
    let half = 500 + HOUR_MS + 5_000;
    assert_eq!(left(0x72, half).await, Some(FUSE_MS - HOUR_MS - 5_000));
    assert_eq!(left(0x73, 7).await, Some(FUSE_MS - HOUR_MS));
    // Another process beside it, whose clock is far ahead.
    let far = 40 * HOUR_MS;
    assert_eq!(left(0x74, far).await, Some(FUSE_MS - HOUR_MS));
    let hours = FUSE_MS / HOUR_MS - 1;
    for h in 1..hours {
        let rest = FUSE_MS - HOUR_MS - h * HOUR_MS;
        assert_eq!(left(0x73, 7 + h * HOUR_MS).await, Some(rest), "I3963: {h}");
        assert_eq!(
            left(0x74, far + h * HOUR_MS).await,
            Some(rest),
            "I3963: {h}"
        );
    }
    // The first reads its clock, the other counts and writes, and the first goes on: it has
    // the other's count then, and does not go on from it.
    let rest = |s: u64| Some(HOUR_MS - s * 1_000);
    let (one, two) = (7 + (hours - 1) * HOUR_MS, far + (hours - 1) * HOUR_MS);
    assert_eq!(left(0x74, two + 229_000).await, rest(229));
    assert_eq!(left(0x73, one + 200_000).await, rest(229));
    assert_eq!(left(0x73, one + 300_000).await, rest(300));
    assert_eq!(left(0x74, two + HOUR_MS).await, None, "I3963: over");
    assert_eq!(left(0x73, 7).await, None, "I3963: for the other too");
}

/// **I3965** (v63.10.0) — a node that cannot write (a full disk) answers with the halt it read,
/// and with its fuse as the reads count it. What was counted and not written down is lost with a
/// restart: the halt lasts longer then, never shorter.
pub(crate) async fn a_node_that_cannot_write_knows_its_halt(
    d: std::sync::Arc<dyn FederationDirectory>,
) {
    use crate::federation::directory_double::FaultInjectingDirectory;
    install_v2(d.as_ref()).await.unwrap();
    let at = now_ms();
    let st = holder_halt(0, "i3965", 0x68, at, at + 48 * HOUR_MS);
    let out = put_invocation_at(d.as_ref(), &st, reading(0x75, 9)).await;
    assert!(out.unwrap().latched, "I3965");
    let full = FaultInjectingDirectory::new(d.clone()).erroring("set_active_halt");
    let left = async |d: &dyn FederationDirectory, run: u8, ms: u64| {
        let f = halt_in_force_at(d, ACCORD, reading(run, ms)).await;
        f.expect("I3965: the halt is told")
            .map(|f| f.remaining_ms.expect("I3965: a lone halt"))
    };
    let counted = |hours: u64| Some(FUSE_MS - hours * HOUR_MS);
    for hours in [1, 2] {
        let now = left(&full, 0x75, 9 + hours * HOUR_MS).await;
        assert_eq!(now, counted(hours), "I3965: counted by the reads");
    }
    assert!(full.calls_of("set_active_halt") > 0, "I3965: it tried");
    for ms in [500, 500 + HOUR_MS] {
        let now = left(&full, 0x76, ms).await;
        assert_eq!(now, counted(0), "I3965: after a restart, nothing of it");
    }
    let now = left(d.as_ref(), 0x75, 9 + 3 * HOUR_MS).await;
    assert_eq!(now, counted(3), "I3965: it can write again");
}

/// Holder `seed`'s halt, under the key `bundle` seats them at.
fn halt_of(bundle: &TestCeremonyV2, seed: u8, id: &str, nonce: u8, at: u64) -> Vec<u8> {
    let i = bundle.holders.iter().position(|h| h.holder_seed == seed);
    let i = i.unwrap_or_else(|| panic!("{seed} is no holder"));
    let until = at + 48 * HOUR_MS;
    halt(
        &bundle.holder_key(i),
        bundle.holder_identity_ref(i),
        id,
        nonce,
        at,
        until,
    )
}

/// What the lifecycle door says to the voices `seeds` over one row of `leaf` about `halt`,
/// each under the key `bundle` seats them at, counted over `bundle`.
async fn say(
    d: &dyn FederationDirectory,
    bundle: &TestCeremonyV2,
    seeds: &[u8],
    leaf: &str,
    halt: &RowId,
    n: u8,
    at: u64,
) -> Vec<LifecycleOutcome> {
    let mut out = Vec::new();
    for seed in seeds {
        let i = bundle.holders.iter().position(|h| h.holder_seed == *seed);
        let i = i.unwrap_or_else(|| panic!("{seed} is no holder"));
        let v = lifecycle(
            &bundle.holder_key(i),
            bundle.holder_identity_ref(i),
            leaf,
            &halt.0,
            &bundle.object_id,
            &format!("say-{leaf}-{n}"),
            n,
            at,
        );
        out.push(put_lifecycle(d, &v).await.unwrap());
    }
    out
}

fn is_pending(o: &LifecycleOutcome) -> bool {
    matches!(o, LifecycleOutcome::Pending { .. })
}

fn is_applied(o: &LifecycleOutcome) -> bool {
    matches!(o, LifecycleOutcome::Applied { .. })
}

/// **I3955** (CIRISPersist#1398; CC 2.6.1.11, CC 3.2) — a bundle that joins two, one of them
/// void: the holders who made it had signed the other side too. The join is in force with the
/// holders it states, not those of an earlier bundle. One only the void side seated stops the
/// agents, and a majority of the seven confirms it.
pub(crate) async fn a_join_that_names_a_void_bundle(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let first = bundle_v2();
    let serve = [11u8, 12];
    // Two holders bring in 6 and 7, and sign with the third for 4 as well.
    let void = later_v2(first, &[1, 2, 3, 6, 7], &serve, &[1, 2, 6, 7]);
    let line = later_v2(first, &[1, 2, 3, 4], &serve, &[1, 2, 3, 4]);
    let line2 = later_v2(&line, &[1, 2, 3, 4, 5], &serve, &[1, 2, 4, 5]);
    let join = join_v2(&[&line2, &void], &[1, 2, 3, 4, 5, 6, 7], &[1, 2, 3, 6, 7]);
    for b in [&void, &line, &line2] {
        install_ceremony_v2(d, b).await.unwrap();
    }
    let before = genesis_in_force(d).await.unwrap();
    assert_eq!(
        before.head.map(|p| p.object_id),
        Some(line2.object_id),
        "I3955: the side of two double signers does not stand"
    );
    assert!(before.forks.is_empty(), "I3955: and is no fork");
    let at = now_ms();
    let e = put_invocation(d, &halt_of(&void, 7, "i3955-early", 0xe1, at)).await;
    assert!(waits(&e.unwrap_err()), "I3955: 7 is no holder in force yet");

    install_ceremony_v2(d, &join).await.unwrap();
    let state = genesis_in_force(d).await.unwrap();
    assert_eq!(
        state.head.as_ref().map(|p| p.object_id),
        Some(join.object_id),
        "I3955: the join is in force"
    );
    let mut holders: Vec<&str> = state
        .holders()
        .iter()
        .map(|h| h.identity_ref.as_str())
        .collect();
    let mut stated = join.holder_identity_refs();
    holders.sort_unstable();
    stated.sort_unstable();
    assert_eq!(holders, stated, "I3955: with the holders it states");

    let st = halt_of(&join, 7, "i3955-halt", 0xe2, at);
    let id = row_of(&st);
    assert!(put_invocation(d, &st).await.unwrap().latched, "I3955");
    let said = say(d, &join, &[1, 5, 6, 7], "confirmed", &id, 0xe3, at + 1).await;
    assert!(said[..3].iter().all(is_pending), "I3955: {said:?}");
    assert!(is_applied(&said[3]), "I3955: four of seven: {said:?}");
    let f = halt_in_force(d, ACCORD, crate::host::clock::now()).await;
    assert!(f.unwrap().expect("I3955: in force").confirmed, "I3955");
}

/// **I3956** (CC 4.2.1.1, ruled 2026-12-27: a missed halt cannot be recovered, and a wrong one
/// costs one fuse; CC 4.2.1.3) — two bundles side by side, neither void: both are in force, and
/// a holder only one of them seats stops the agents. A lifecycle row names one bundle and is
/// counted at each: a majority of one of the two is not enough. A halt that stands goes on
/// standing when a join names both.
pub(crate) async fn two_bundles_side_by_side(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let first = bundle_v2();
    let serve = [11u8, 12];
    let one = later_v2(first, &[1, 2, 3, 4], &serve, &[1, 2, 4]);
    let two = later_v2(first, &[1, 2, 3, 5], &serve, &[1, 2, 5]);
    for b in [&one, &two] {
        install_ceremony_v2(d, b).await.unwrap();
    }
    let state = genesis_in_force(d).await.unwrap();
    let mut tips: Vec<Digest32> = state.tips().iter().map(|p| p.object_id).collect();
    let mut both = vec![one.object_id, two.object_id];
    tips.sort_unstable();
    both.sort_unstable();
    assert_eq!(tips, both, "I3956: both are in force");
    assert!(state.head.is_none() && state.forks.len() == 1, "I3956");

    let at = now_ms();
    let mut ids = Vec::new();
    for (bundle, seed, n) in [(&one, 4u8, 0xf1u8), (&two, 5, 0xf2)] {
        let st = halt_of(bundle, seed, &format!("i3956-{seed}"), n, at);
        let out = put_invocation(d, &st).await.unwrap();
        assert!(out.latched, "I3956: {seed} is seated by one of the two");
        ids.push(row_of(&st));
    }
    let stand = async || {
        let f = halt_in_force(d, ACCORD, crate::host::clock::now()).await;
        f.unwrap().map(|f| f.standing).unwrap_or_default()
    };
    assert_eq!(stand().await, ids, "I3956: both stand");
    // Three of the four holders of the one, who are three of the four of the other too.
    let said = say(d, &one, &[1, 2, 3], "active", &ids[0], 0xf3, at + 1).await;
    assert!(
        said[..2].iter().all(is_pending) && is_applied(&said[2]),
        "I3956: a majority at each: {said:?}"
    );
    assert_eq!(stand().await, [ids[1]], "I3956: one resumed");
    // Three of the four of the other, of whom the one seats two.
    let said = say(d, &two, &[1, 2, 5], "active", &ids[1], 0xf5, at + 2).await;
    assert!(said.iter().all(is_pending), "I3956: short at one: {said:?}");
    let why = super::fold::why_held(d, &said[2].row_id()).await.unwrap();
    let why = why.expect("I3956: held").detail;
    assert!(why.contains("side by side"), "I3956: it says why: {why}");
    assert_eq!(stand().await, [ids[1]], "I3956");

    // The holders of both make one bundle of the two, and sign again over it.
    let join = join_v2(&[&one, &two], &[1, 2, 3, 4, 5], &[1, 2, 3, 4, 5]);
    install_ceremony_v2(d, &join).await.unwrap();
    assert_eq!(stand().await, [ids[1]], "I3956: a join");
    let said = say(d, &join, &[3, 4, 5], "active", &ids[1], 0xf4, at + 3).await;
    assert!(is_applied(&said[2]), "I3956: three of five: {said:?}");
    assert!(stand().await.is_empty(), "I3956");
}

/// **I3957** (C601; CC 2.6.1.11, CC 4.2.1.1) — a later bundle moves a holder's key, with no
/// recovery. They are the same holder: under the new key they stop the agents and count, one
/// voice, and the halt they signed before stands. Under the old key they do neither.
pub(crate) async fn a_holder_whose_key_moves(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let first = bundle_v2();
    let moved = rotate_v2(first, 1, &[1, 2]);
    let at = now_ms();
    let before = halt_of(first, 1, "i3957-before", 0xb1, at);
    assert!(put_invocation(d, &before).await.unwrap().latched, "I3957");
    install_ceremony_v2(d, &moved).await.unwrap();
    let state = genesis_in_force(d).await.unwrap();
    assert_eq!(
        state.head.as_ref().map(|p| p.object_id),
        Some(moved.object_id),
        "I3957: in force"
    );
    let names = state
        .holders()
        .iter()
        .map(|h| (h.identity_ref.clone(), h.kid));
    let seated: Vec<(String, Digest32)> = moved
        .holders
        .iter()
        .map(|h| (h.identity_ref.clone(), h.kid))
        .collect();
    assert_eq!(names.collect::<BTreeSet<_>>(), seated.into_iter().collect());

    let old = put_invocation(d, &halt_of(first, 1, "i3957-old", 0xb2, at)).await;
    assert!(waits(&old.unwrap_err()), "I3957: the key they left waits");
    let new = halt_of(&moved, 1, "i3957-new", 0xb3, at);
    assert!(put_invocation(d, &new).await.unwrap().latched, "I3957");
    let said = say(d, &moved, &[1, 3], "active", &row_of(&before), 0xb4, at + 1).await;
    assert!(
        is_pending(&said[0]) && is_applied(&said[1]),
        "I3957: {said:?}"
    );
    let f = halt_in_force(d, ACCORD, crate::host::clock::now()).await;
    let f = f.unwrap().expect("I3957: the new one stands");
    assert_eq!(f.standing, [row_of(&new)], "I3957");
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
        put_lifecycle_at(d, &v, on).await.unwrap();
    }
}

/// **I3950** (CC 4.2.1.1; CIRISVerify 27.4.0) — each halt latches by itself. A
/// halt that arrives while another stands is not lost when that one is resumed;
/// its confirmation counts meanwhile; and a resumption ends the halt it names
/// alone.
pub(crate) async fn a_halt_behind_another_is_not_lost(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let at = now_ms();
    let on = |ms: u64| reading(0x91, ms);
    let stolen = holder_halt(0, "i3950-stolen", 0x91, at, at + 48 * HOUR_MS);
    let real = holder_halt(1, "i3950-real", 0x92, at + 1, at + 48 * HOUR_MS);
    let (stolen_id, real_id) = (row_of(&stolen), row_of(&real));
    for (st, ms) in [(&stolen, 0), (&real, 1_000)] {
        let out = put_invocation_at(d, st, on(ms)).await;
        assert!(out.unwrap().latched, "I3950: each latches");
    }
    counted(d, &real_id, "confirmed", 0x93, at + 2, on(2_000)).await;
    counted(d, &stolen_id, "active", 0x94, at + 3, on(3_000)).await;
    let f = halt_in_force_at(d, ACCORD, on(4 * FUSE_MS))
        .await
        .unwrap()
        .expect("I3950: the real halt stands");
    assert_eq!((f.standing, f.confirmed), (vec![real_id], true), "I3950");
    let named = d.get_active_halt(ACCORD).await.unwrap().unwrap();
    assert_eq!(named.active_halt_id, real_id.hex(), "I3950");
    counted(d, &real_id, "active", 0x95, at + 4, on(5_000)).await;
    let f = halt_in_force_at(d, ACCORD, on(6_000)).await.unwrap();
    assert!(f.is_none(), "I3950: ended by its own resumption: {f:?}");
}

/// **I3951** (CC 4.2.1.1) — a store of an earlier version: it kept one halt and
/// no record of the others. Every held halt latches once, from zero, by the
/// first read, and is counted from there; one a held resumption names does not;
/// one a held confirmation names stands confirmed.
pub(crate) async fn an_earlier_store_latches_what_it_dropped(d: &dyn FederationDirectory) {
    install_v2(d).await.unwrap();
    let at = now_ms();
    let on = |ms: u64| reading(0x96, ms);
    let mut ids = Vec::new();
    for (i, n) in [(0usize, 0x96u8), (1, 0x97)] {
        let ts = at + u64::from(n);
        let st = holder_halt(i, &format!("i3951-{i}"), n, ts, ts + 48 * HOUR_MS);
        put_invocation_at(d, &st, on(0)).await.unwrap();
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
    let f = halt_in_force_at(d, ACCORD, on(5_000)).await.unwrap();
    let f = f.expect("I3951: the halt nobody resumed latches");
    assert_eq!(
        (f.standing, f.remaining_ms),
        (vec![ids[1]], Some(FUSE_MS)),
        "I3951: once, from zero"
    );
    let f = halt_in_force_at(d, ACCORD, on(6_000)).await.unwrap();
    assert_eq!(
        f.unwrap().remaining_ms,
        Some(FUSE_MS - 1_000),
        "I3951: counted"
    );
    let done = halt_in_force_at(d, ACCORD, on(5_000 + FUSE_MS)).await;
    assert!(done.unwrap().is_none(), "I3951: it lapses");
    checkpoint_fuse_at(d, ACCORD, on(5_000 + FUSE_MS))
        .await
        .unwrap();
    let again = halt_in_force_at(d, ACCORD, reading(0x99, 1)).await;
    assert!(again.unwrap().is_none(), "I3951: and never latches again");

    // The same, with a confirmation held.
    let ts = at + 200;
    let st = holder_halt(2, "i3951-2", 0x9a, ts, ts + 48 * HOUR_MS);
    put_invocation_at(d, &st, on(0)).await.unwrap();
    counted(d, &row_of(&st), "confirmed", 0x9b, ts + 1, on(1_000)).await;
    d.clear_active_halt(ACCORD, &row_of(&st).hex())
        .await
        .unwrap();
    let f = halt_in_force_at(d, ACCORD, on(2_000))
        .await
        .unwrap()
        .unwrap();
    assert!(f.standing.contains(&row_of(&st)), "I3951: {f:?}");
    let late = halt_in_force_at(d, ACCORD, on(9 * FUSE_MS)).await;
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
    let at = now_ms();
    let on = |ms: u64| reading(0xa1, ms);
    let halt = holder_halt(0, "i3952-halt", 0xa1, at, at + 48 * HOUR_MS);
    let id = row_of(&halt);
    let out = put_invocation_at(d, &halt, on(0)).await;
    assert!(out.unwrap().latched, "I3952");
    counted(d, &id, "confirmed", 0xa2, at + 1, on(1_000)).await;
    let copy = holder_halt(1, "i3952-copy", 0xa1, at - 10, at + 48 * HOUR_MS);
    put_invocation_at(d, &copy, on(2_000)).await.unwrap();
    let f = halt_in_force_at(d, ACCORD, on(9 * FUSE_MS)).await;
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
    let out = put_invocation_at(d, &later, on(3_000)).await;
    assert!(out.unwrap().latched, "I3952: a drill silences no halt");
}

/// **I3953** (CC 4.2.1.1) — what a row shares with a halt changes nothing for
/// the halt. A drill, a notice or another halt states its id, its nonce or
/// both, asserted before it: held before the halt it keeps it from nothing, and
/// arriving after it, it takes nothing out of the latch.
pub(crate) async fn a_shared_id_or_nonce_changes_no_halt(d: &dyn FederationDirectory) {
    use super::halt::{invocation_draft, InvocationTerms, InvokeKind};
    install_v2(d).await.unwrap();
    let at = now_ms();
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
                    let out = put_invocation_at(d, st, reading(0xc1, ms)).await;
                    let out = out.unwrap_or_else(|e| panic!("{case}: {e:?}"));
                    let is_halt = st == &halt || kind == InvokeKind::Constitutional;
                    assert_eq!(out.latched, is_halt, "{case}: {out:?}");
                    assert!(!out.held, "{case}: {out:?}");
                    if is_halt {
                        standing.insert(row_of(st));
                    }
                    let f = halt_in_force_at(d, ACCORD, reading(0xc1, ms)).await;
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
/// it `Kept` with no re-pull. The halt has latched by then: the bundle's own
/// door asks what it changes (v63.9.0), and a re-put latches nothing.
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
    assert!(!o.latched, "I2484: it has latched: {o:?}");
    let f = halt_in_force(d, ACCORD, crate::host::clock::now()).await;
    let f = f.unwrap().expect("I2484: the bundle's door latched it");
    assert_eq!(f.standing, [row_of(&h)], "I2484");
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
    async fn i3954_an_earlier_record_sqlite() {
        Box::pin(super::an_earlier_record_carries_over(&store().await, true)).await;
    }

    #[tokio::test]
    async fn i3958_an_earlier_record_says_less_sqlite() {
        Box::pin(super::an_earlier_record_carries_over(&store().await, false)).await;
    }

    #[tokio::test]
    async fn i3959_a_late_confirmation_sqlite() {
        Box::pin(super::a_confirmation_that_comes_late(&store().await)).await;
    }

    #[tokio::test]
    async fn i3960_a_halt_before_its_holder_is_replaced_sqlite() {
        Box::pin(super::a_halt_before_its_holder_is_replaced(&store().await)).await;
    }

    #[tokio::test]
    async fn i3966_a_resumption_that_another_door_kept_sqlite() {
        Box::pin(super::a_resumption_that_another_door_kept(&store().await)).await;
    }

    #[tokio::test]
    async fn i3961_a_halt_waits_for_no_row_of_the_owner_sqlite() {
        let b = store().await;
        b.set_node_key_id(super::identity_ref_of(super::NODE));
        Box::pin(super::a_halt_waits_for_no_row_of_the_owner(&b)).await;
    }

    #[tokio::test]
    async fn i3964_nothing_ends_while_the_bundles_are_unknown_sqlite() {
        let b = store().await;
        b.set_node_key_id(super::identity_ref_of(super::NODE));
        let left = Box::pin(super::nothing_ends_while_the_bundles_are_unknown(&b)).await;
        b.set_node_key_id(super::identity_ref_of(super::NODE + 1));
        Box::pin(super::a_resumption_is_noted_once_known(&b, left)).await;
    }

    #[tokio::test]
    async fn i3962_a_halt_before_its_signer_revokes_sqlite() {
        Box::pin(super::a_halt_before_its_signer_revokes(&store().await)).await;
    }

    #[tokio::test]
    async fn i3963_the_reads_alone_count_the_fuse_sqlite() {
        Box::pin(super::the_reads_alone_count_the_fuse(&store().await)).await;
    }

    #[tokio::test]
    async fn i3965_a_node_that_cannot_write_sqlite() {
        let d = std::sync::Arc::new(store().await);
        Box::pin(super::a_node_that_cannot_write_knows_its_halt(d)).await;
    }

    #[tokio::test]
    async fn i3955_a_join_over_a_void_bundle_sqlite() {
        Box::pin(super::a_join_that_names_a_void_bundle(&store().await)).await;
    }

    #[tokio::test]
    async fn i3956_two_bundles_side_by_side_sqlite() {
        Box::pin(super::two_bundles_side_by_side(&store().await)).await;
    }

    #[tokio::test]
    async fn i3957_a_holders_key_moves_sqlite() {
        Box::pin(super::a_holder_whose_key_moves(&store().await)).await;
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
    async fn i3954_an_earlier_record_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::an_earlier_record_carries_over(&b, true)).await;
    }

    #[tokio::test]
    async fn i3958_an_earlier_record_says_less_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::an_earlier_record_carries_over(&b, false)).await;
    }

    #[tokio::test]
    async fn i3959_a_late_confirmation_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::a_confirmation_that_comes_late(&b)).await;
    }

    #[tokio::test]
    async fn i3960_a_halt_before_its_holder_is_replaced_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::a_halt_before_its_holder_is_replaced(&b)).await;
    }

    #[tokio::test]
    async fn i3966_a_resumption_that_another_door_kept_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::a_resumption_that_another_door_kept(&b)).await;
    }

    #[tokio::test]
    async fn i3961_a_halt_waits_for_no_row_of_the_owner_postgres() {
        let Some(b) = store().await else { return };
        b.set_node_key_id(super::identity_ref_of(super::NODE));
        Box::pin(super::a_halt_waits_for_no_row_of_the_owner(&b)).await;
    }

    #[tokio::test]
    async fn i3964_nothing_ends_while_the_bundles_are_unknown_postgres() {
        let Some(b) = store().await else { return };
        b.set_node_key_id(super::identity_ref_of(super::NODE));
        let left = Box::pin(super::nothing_ends_while_the_bundles_are_unknown(&b)).await;
        b.set_node_key_id(super::identity_ref_of(super::NODE + 1));
        Box::pin(super::a_resumption_is_noted_once_known(&b, left)).await;
    }

    #[tokio::test]
    async fn i3962_a_halt_before_its_signer_revokes_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::a_halt_before_its_signer_revokes(&b)).await;
    }

    #[tokio::test]
    async fn i3963_the_reads_alone_count_the_fuse_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::the_reads_alone_count_the_fuse(&b)).await;
    }

    #[tokio::test]
    async fn i3965_a_node_that_cannot_write_postgres() {
        let Some(b) = store().await else { return };
        let d = std::sync::Arc::new(b);
        Box::pin(super::a_node_that_cannot_write_knows_its_halt(d)).await;
    }

    #[tokio::test]
    async fn i3955_a_join_over_a_void_bundle_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::a_join_that_names_a_void_bundle(&b)).await;
    }

    #[tokio::test]
    async fn i3956_two_bundles_side_by_side_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::two_bundles_side_by_side(&b)).await;
    }

    #[tokio::test]
    async fn i3957_a_holders_key_moves_postgres() {
        let Some(b) = store().await else { return };
        Box::pin(super::a_holder_whose_key_moves(&b)).await;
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
