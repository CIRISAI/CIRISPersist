//! CIRISPersist#1389, step 3: what one message costs in a room of N, and what `room_tips_of` costs there.
//! A measurement and no check: it is `ignore`d and prints. Every person, room and word is made here.
//!
//! Copy it into `tests/` of 63.9.0 (or of the trial with the new store, with the feature `ceg`), then
//! `cargo test --release --features "sqlite test-anchor" --test step3_rooms_measure -- --ignored --nocapture`.
//!
//! STEP3_DSN (`ceg://FOLDER/a` for the new store; default: a new SQLite file), STEP3_SIZES (default 100,1000,3000), STEP3_WRITERS (default 1).
#![cfg(feature = "sqlite")]

use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::admit::{key_directory_over, voice_reading};
use ciris_persist::ask::counters;
use ciris_persist::ask::party::room_tips_of;
use ciris_persist::ask::audience::may_receive;
use ciris_persist::ask::rows::{held, load_row};
use ciris_persist::ask::produce::{
    content_row, found_room, further_voice, ContentFacts, Founder, Founding, GroupKind, Pen, RoomVoice,
};
use ciris_persist::ask::seats::{concluded_room, group_id32, GroupId32};
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{verify_row_statement, Verdict};
use ed25519_dalek::SigningKey;
use std::sync::Arc;
use std::time::Instant;

struct Person {
    engine: Engine,
    pen: Pen,
    record: Vec<u8>,
}

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

async fn person(dsn: &str) -> Person {
    let seed = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "step3").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("step3-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("step3".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn).await.expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = composite_public_key(&signer).await.expect("key");
    let rec = key_record_draft(&key, &["user"], 0, None, None).expect("record");
    let record = engine.sign_draft(&rec).await.expect("sign");
    Person { engine, pen: Pen { kid, iss }, record }
}

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign")
}

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row id")
}

async fn room(at: &Engine, ps: &[Person]) -> (String, RowId) {
    let founders: Vec<Founder> = ps.iter().map(|p| Founder { key: p.pen.iss.clone(), role: None }).collect();
    let holder = [ps[0].pen.iss.as_str()];
    let duties: [(&str, &[&str]); 1] = [("moderate", &holder)];
    let founded = found_room(
        &ps[0].pen,
        &Founding {
            kind: GroupKind::Community,
            name: "a room",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: 1_000,
            nonce: &fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found");
    let first = sign(&ps[0], &founded.draft).await;
    let head = put(at, &first).await;
    for p in &ps[1..] {
        put(at, &sign(p, &further_voice(&first, &p.pen).unwrap()).await).await;
    }
    (founded.group, head)
}

async fn post(by: &Person, group: &str, head: &RowId, prev: Option<&RowId>, at: u64) -> Vec<u8> {
    let f = ContentFacts {
        kind: GroupKind::Community,
        group,
        head: &head.0,
        prev: prev.map(|p| &p.0),
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    };
    let words = Value::Map(vec![(Value::Text("a".into()), Value::Text("x".repeat(100)))]);
    let d = content_row(&by.pen, "chat:message:v1", &words, &f).expect("a post");
    sign(by, &d.draft).await
}

fn say(what: &str, mut ms: Vec<f64>) {
    ms.sort_by(f64::total_cmp);
    let at = |q: f64| ms[((ms.len() - 1) as f64 * q) as usize];
    println!(
        "  {what:<46} median {:>8.2} ms  p90 {:>8.2}  least {:>8.2}  most {:>8.2}  n={}",
        at(0.5), at(0.9), ms[0], ms[ms.len() - 1], ms.len()
    );
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

/// One room and who wrote what last there.
struct Room {
    group: String,
    gid: GroupId32,
    head: RowId,
    last: Vec<Option<RowId>>,
    n: u64,
}

impl Room {
    async fn new(at: &Engine, ps: &[Person]) -> Self {
        let (group, head) = room(at, ps).await;
        let gid = group_id32(&group).expect("group id");
        Room { group, gid, head, last: vec![None; ps.len()], n: 0 }
    }
    /// The next message, signed and not timed, then put: the time of the door alone.
    async fn next(&mut self, at: &Engine, ps: &[Person]) -> f64 {
        let w = self.n as usize % ps.len();
        let st = post(&ps[w], &self.group, &self.head, self.last[w].as_ref(), 10_000 + self.n).await;
        let t = Instant::now();
        let id = put(at, &st).await;
        let took = ms(t);
        self.last[w] = Some(id);
        self.n += 1;
        took
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement"]
async fn measure() {
    let env = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_owned());
    let folder = std::env::temp_dir().join(format!("step3-{}", hex::encode(&fresh()[..6])));
    std::fs::create_dir_all(&folder).unwrap();
    let dsn = env("STEP3_DSN", &format!("sqlite:///{}/a.db", folder.display()));
    let dsn = dsn.replace("FOLDER", &folder.display().to_string());
    let sizes: Vec<u64> = env("STEP3_SIZES", "100,1000,3000").split(',').map(|s| s.parse().unwrap()).collect();
    let writers: usize = env("STEP3_WRITERS", "1").parse().unwrap();
    println!("store {}  writers {writers}", dsn.split(':').next().unwrap());
    let mut ps = vec![person(&dsn).await];
    for _ in 1..writers.max(2) {
        ps.push(person("sqlite::memory:").await);
    }
    let e = ps[0].engine.clone();
    for p in &ps {
        put(&e, &p.record).await;
    }
    let ps = &ps[..writers];
    let (mut a, mut b) = (Room::new(&e, ps).await, Room::new(&e, ps).await);
    let who = ps[0].pen.iss.clone();
    let dir = e.federation_directory();
    for size in sizes {
        while a.n < size - 50 {
            a.next(&e, ps).await;
        }
        println!("room of {size}");
        let c0 = counters::counters();
        let mut took = vec![];
        for _ in 0..50 {
            took.push(a.next(&e, ps).await);
        }
        let c1 = counters::counters();
        say("one message", took);
        println!(
            "    for one message: rows read {:.1}, rows from memory {:.1}, sets concluded {:.1}, seat sets kept {:.1}",
            (c1.rows_read - c0.rows_read) as f64 / 50.0,
            (c1.rows_shared - c0.rows_shared) as f64 / 50.0,
            (c1.sets_concluded - c0.sets_concluded) as f64 / 50.0,
            (c1.seat_sets_shared - c0.seat_sets_shared) as f64 / 50.0,
        );
        let tips = |g: String| {
            let (e, who) = (e.clone(), who.clone());
            async move {
                let t = Instant::now();
                let r = e.room_tips_of(&g, &who).await.expect("tips");
                assert_eq!(r.tips.len(), 1);
                ms(t)
            }
        };
        let (mut first, mut again) = (vec![], vec![]);
        for _ in 0..5 {
            a.next(&e, ps).await;
            first.push(tips(a.group.clone()).await);
            for _ in 0..3 {
                again.push(tips(a.group.clone()).await);
            }
        }
        say("room_tips_of after a message there", first);
        say("room_tips_of asked again", again);
        let mut other = vec![];
        for _ in 0..5 {
            b.next(&e, ps).await;
            other.push(tips(a.group.clone()).await);
        }
        say("room_tips_of after a message in another room", other);
        // The same under the kept rows of a read door (`rows::held`), as the readings of who is in a room are asked.
        let (mut cold, mut warm) = (vec![], vec![]);
        for _ in 0..5 {
            a.next(&e, ps).await;
            for v in [&mut cold, &mut warm] {
                let t = Instant::now();
                let r = room_tips_of(dir.as_ref(), &a.group, &who);
                held(dir.as_ref(), r).await.expect("tips");
                v.push(ms(t));
            }
        }
        say("room_tips_of over kept rows, after a message", cold);
        say("room_tips_of over kept rows, asked again", warm);
        // One row read by id outside a read door, and what of that is the store's.
        let row = a.last[0].expect("a message");
        let (mut load, mut voices, mut mark) = (vec![], vec![], vec![]);
        for _ in 0..200 {
            let t = Instant::now();
            load_row(dir.as_ref(), &row).await.expect("row");
            load.push(ms(t));
            let t = Instant::now();
            dir.edition2_voices(&row).await.expect("voices");
            voices.push(ms(t));
            let t = Instant::now();
            dir.edition2_generation().await.expect("mark");
            mark.push(ms(t));
        }
        say("one row by id, outside a read door", load);
        say("  its statements from the store", voices);
        say("  the store's mark", mark);
        // The receive gate: one row, asked for each of up to 8 people of the room.
        let peers: Vec<_> = ps.iter().take(8).map(|p| p.pen.iss.clone()).collect();
        let (mut new, mut same, mut moved, c0) = (vec![], vec![], vec![], counters::counters());
        for _ in 0..10 {
            a.next(&e, ps).await;
            let w = (a.n as usize - 1) % ps.len();
            let row = a.last[w].expect("a message");
            for (v, elsewhere) in [(&mut new, false), (&mut same, false), (&mut moved, true)] {
                if elsewhere {
                    b.next(&e, ps).await;
                }
                let t = Instant::now();
                for k in &peers {
                    let r = may_receive(dir.as_ref(), &row, k).await.expect("gate");
                    std::hint::black_box(r);
                }
                v.push(ms(t));
            }
        }
        say(&format!("the gate, {} people, a new row", peers.len()), new);
        say("  asked again, the mark as it was", same);
        say("  asked again after a message elsewhere", moved);
        println!("    contexts built for these 30 rounds: {}", counters::counters().contexts_built - c0.contexts_built);
        // What the door asks of one statement, each step by itself.
        let st = post(&ps[0], &a.group, &a.head, a.last[0].as_ref(), 10_000 + a.n).await;
        let (mut whole, mut gather, mut one) = (vec![], vec![], vec![]);
        for _ in 0..20 {
            let t = Instant::now();
            voice_reading(dir.as_ref(), &st).await.expect("read");
            whole.push(ms(t));
            let t = Instant::now();
            let keys = key_directory_over(dir.as_ref(), &[&st]).await.expect("keys");
            gather.push(ms(t));
            let t = Instant::now();
            assert!(matches!(verify_row_statement(&st, &keys), Verdict::Valid(_)));
            one.push(ms(t));
        }
        say("whose voice it is (voice_reading)", whole);
        say("  its signer's keys gathered", gather);
        say("  the statement read once by Verify", one);
        let (mut same, mut elsewhere, mut twice) = (vec![], vec![], vec![]);
        for _ in 0..10 {
            for (r, v) in [(true, &mut same), (false, &mut elsewhere)] {
                if r { a.next(&e, ps).await } else { b.next(&e, ps).await };
                let t = Instant::now();
                concluded_room(dir.as_ref(), &a.gid).await.expect("room");
                v.push(ms(t));
            }
            let t = Instant::now();
            concluded_room(dir.as_ref(), &a.gid).await.expect("room");
            twice.push(ms(t));
        }
        // A row of membership that is none of this room's: somebody founds another.
        let mut founded = vec![];
        let c0 = counters::counters();
        for _ in 0..10 {
            Room::new(&e, ps).await;
            let t = Instant::now();
            concluded_room(dir.as_ref(), &a.gid).await.expect("room");
            founded.push(ms(t));
        }
        let c1 = counters::counters();
        say("who is in the room, after another is founded", founded);
        println!("    gathered anew for these 10: {}", c1.seat_gathers - c0.seat_gathers);
        say("who is in the room, after a message there", same);
        say("who is in the room, after one elsewhere", elsewhere);
        say("who is in the room, asked again", twice);
    }
    drop(e);
    let _ = std::fs::remove_dir_all(&folder);
}
