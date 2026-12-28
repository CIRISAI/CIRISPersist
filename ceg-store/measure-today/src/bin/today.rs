//! Today's Persist, its SQLite backend: `today <what> <folder>`. See README.md.
use ceg_store::sim::Rng;
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::{
    ask::{
        admit::voice_reading,
        rows::{decode_statement, load_row, Loaded},
    },
    federation::{
        edition2::{
            door::AdmittedRow,
            emit::{draft_row, key_record_draft},
            names::RowId,
            produce::{composite_public_key, signer_identity},
            store::put_row_sqlite,
        },
        FederationDirectory,
    },
    signing::LocalSigner,
    store::{sqlite::SqliteBackend, Backend},
    Engine,
};
use ciris_verify_core::{cde::Value, edition2::row_ref, namespace_match::family_id};
use ed25519_dalek::SigningKey;
use measure_today::*;
use std::{
    fs,
    io::Write,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::runtime::Runtime;

const SIGNERS: u64 = 300;
/// 2026-01-01, in milliseconds.
const BEGUN: u64 = 1_767_225_600_000;

/// The families of the rows: registered, and open to any key. A row of another family is kept and read as unproven.
#[rustfmt::skip]
const FAMILIES: [&str; 60] = [
    "chat:*", "blog:*", "news:*",
    "encyclopedia:*", "image:*", "audio:*",
    "video:*", "film:*", "model_3d:*",
    "activity_tier:{period}", "approach:{goal_id}", "autonomy:{aspect}",
    "benchmark:he300:{category}:{version}", "beneficence:{aspect}", "coherence_standing:{cohort}",
    "collection:{kind}", "conscience:coherence", "conscience:entropy",
    "conscience:epistemic_humility", "conscience:optimization_veto", "content_class:{class}",
    "content_rating:{scheme}:{rating}", "contribution:{subject_kind}", "credits:{domain}:{language}:{subject}",
    "cw_class:{class}", "detection:correlated_action:{axis}", "detection:distributive:access:{resource_type}",
    "detection:hash_chain_integrity", "detection:intra_agent_consistency", "detection:{detector}",
    "dma:csdma:*", "dma:dsdma:{domain}:*", "dma:idma:*",
    "dma:pdma:*", "event:attendance", "event:lifecycle:{state}",
    "event:rsvp_count", "evidence:{suite}:{kind}:{cell}:{prefix}", "expertise:{domain}:{language}",
    "fidelity:explainability_sla:{tier}", "fidelity:{aspect}", "goal:{scale}",
    "health:liveness:{version}", "holon:claim", "holon:stake",
    "integrity:{aspect}", "judge_model:verdict:{model_id}", "justice:{aspect}",
    "locality:decision:{scale}", "manifold_conformity:{cohort}", "method:{approach_id}:{substrate_rung}",
    "need:{domain}:{kind}", "non_maleficence:{aspect}", "peer_reachability:{network}",
    "progress_measure:{method_id}", "regard:{subject_kind}", "study:comparison",
    "study:link", "study:statement", "study:use",
];

struct Signer {
    signer: Arc<LocalSigner>,
    kid: [u8; 32],
    iss: String,
}

/// The key of a number, made here: nobody's.
fn signer(run: &Runtime, n: u64) -> Signer {
    let mut seed = [0x5A; 32];
    seed[..8].copy_from_slice(&n.to_be_bytes());
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "measure").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("measure-{n}"),
        Some(Arc::new(mldsa)),
        Some("measure".into()),
    ));
    let (kid, iss) = run.block_on(signer_identity(&signer)).unwrap();
    Signer { signer, kid, iss }
}

fn text(s: impl Into<String>) -> Value {
    Value::Text(s.into())
}

fn hex(n: usize, r: &mut Rng) -> String {
    let mut s = String::new();
    while s.len() < n {
        s += &format!("{:016x}", r.next());
    }
    s.truncate(n);
    s
}

/// Row `n`, not signed yet: its protected header, its payload, what is signed, and the row id.
struct Row {
    draft: ciris_persist::federation::edition2::emit::Draft,
    signer: u64,
    id: [u8; 32],
}

/// `name` gives the id of an earlier row. The statement is `size` bytes long when it is signed.
fn row(n: u64, shape: &Shape, signers: &[Signer], size: usize, name: impl Fn(u64) -> [u8; 32]) -> Row {
    let s = &signers[shape.signer as usize];
    let family = family_id(FAMILIES[shape.family as usize]);
    let sub = format!("measure-subject-{}", shape.subject);
    let mut names: Vec<[u8; 32]> = shape.names.iter().map(|n| name(*n)).collect();
    names.sort_unstable();
    names.dedup();
    let cites = Value::Array(names.iter().map(row_ref).collect());
    let refs = Value::Map(vec![(text("also"), Value::Map(vec![(text("cites"), cites)]))]);
    let make = |pad: String| {
        let mut payload = vec![
            (text("asserted_at"), Value::Uint(BEGUN + n % 10_000_000_000)),
            (text("author"), text(&s.iss)),
            (text("cohort_scope"), text("community")),
            (text("community_id"), text(format!("group-{:0>42}A", shape.room))),
            (text("n"), Value::Uint(n)),
            (text("pad"), Value::Bytes(pad.into_bytes())),
        ];
        // the first row names none
        if !shape.names.is_empty() {
            payload.push((text("refs"), refs.clone()));
        }
        let payload = Value::Map(payload);
        draft_row(&s.kid, &s.iss, &sub, "scores", &family, &payload).unwrap()
    };
    // a composite signature: 64 bytes and 3,309
    let mut rng = Rng(!n);
    let first = make(hex(300, &mut rng));
    let bare = first.assemble(vec![0; 3373]).len() - 300;
    let draft = make(hex(size.saturating_sub(bare), &mut Rng(!n)));
    let id = RowId::of_row("scores", &family, &sub, Some(&s.iss), &draft.payload).0;
    Row { draft, signer: shape.signer, id }
}

fn sign(run: &Runtime, signers: &[Signer], r: &Row) -> Vec<u8> {
    let s = &signers[r.signer as usize].signer;
    r.draft.assemble(run.block_on(s.sign_composite(&r.draft.sig_structure)).unwrap())
}

fn one_thread() -> Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
}

/// Signed and decoded, by all processors.
fn signed(signers: &[Signer], rows: &[Row]) -> Vec<AdmittedRow> {
    let threads = std::thread::available_parallelism().unwrap().get();
    std::thread::scope(|s| {
        let all: Vec<_> = rows
            .chunks(rows.len().div_ceil(threads).max(1))
            .map(|rows| {
                s.spawn(move || {
                    let run = one_thread();
                    rows.iter()
                        .map(|r| {
                            let a = decode_statement(&sign(&run, signers, r)).unwrap();
                            assert_eq!(a.row_id.0, r.id);
                            a
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        all.into_iter().flat_map(|t| t.join().unwrap()).collect()
    })
}

/// New rows, that name rows of the first `rows`.
fn new_rows(signers: &[Signer], ids: &Ids, rows: u64, many: u64, size: usize) -> Vec<AdmittedRow> {
    let from = unused();
    let made: Vec<Row> = (from..from + many)
        .map(|n| {
            let mut shape = shape(rows + n % 1000);
            shape.names.iter_mut().for_each(|m| *m %= rows);
            row(n, &shape, signers, size, |n| ids.get(n))
        })
        .collect();
    signed(signers, &made)
}

/// As a host opens it: the engine, with the node's key.
fn engine(run: &Runtime, folder: &Path, node: &Signer) -> Engine {
    let dsn = format!("sqlite:///{}", folder.join("store.db").display());
    run.block_on(Engine::with_signer(node.signer.clone(), &dsn)).unwrap()
}

fn sizes(folder: &Path) {
    for name in ["store.db", "store.db-wal", "store.db-shm"] {
        say(&format!("{name}_bytes"), fs::metadata(folder.join(name)).map_or(0, |m| m.len()));
    }
}

/// `ROWS` rows of `SIZE` bytes through the store's own function for a row, `BATCH` to a transaction. The door takes
/// one statement at a time. Nothing is synced meanwhile: only what follows is measured.
fn fill(folder: &Path) {
    let (rows, size) = (env("ROWS", 1_000_000), env("SIZE", 4500) as usize);
    fs::create_dir_all(folder).unwrap();
    let run = Runtime::new().unwrap();
    let signers: Vec<_> = (0..SIGNERS).map(|n| signer(&run, n)).collect();
    let e = engine(&run, folder, &signers[0]);
    for s in &signers {
        let key = run.block_on(composite_public_key(&s.signer)).unwrap();
        let d = key_record_draft(&key, &["user"], BEGUN, None, None).unwrap();
        let st = d.assemble(run.block_on(s.signer.sign_composite(&d.sig_structure)).unwrap());
        run.block_on(e.put_edition2_statement(&st, None)).unwrap();
    }
    let backend = e.sqlite_backend().unwrap().clone();
    run.block_on(backend.write(|c| c.execute_batch("PRAGMA synchronous = OFF"))).unwrap();
    let batch = env("BATCH", 50_000);
    let mut ids: Vec<[u8; 32]> = vec![];
    let t = Instant::now();
    let mut writing = Duration::ZERO;
    let mut bytes = 0;
    for from in (0..rows).step_by(batch as usize) {
        let mut made = vec![];
        for n in from..rows.min(from + batch) {
            let r = row(n, &shape(n), &signers, size, |m| ids[m as usize]);
            ids.push(r.id);
            made.push(r);
        }
        let all = signed(&signers, &made);
        bytes += all.iter().map(|a| a.bytes.len()).sum::<usize>();
        let w = Instant::now();
        run.block_on(backend.write(move |conn| {
            let tx = conn.transaction().unwrap();
            all.iter().for_each(|a| assert!(put_row_sqlite(&tx, a).unwrap()));
            tx.commit().unwrap();
        }));
        writing += w.elapsed();
        println!("{} rows, {:.0?}, {:.0?} of it writing", ids.len(), t.elapsed(), writing);
    }
    fs::write(folder.join("ids"), ids.concat()).unwrap();
    say("rows", rows);
    say("statement_bytes", bytes);
    say("fill_s", t.elapsed().as_secs());
    say("fill_writing_s", writing.as_secs());
    drop((backend, e));
    drop(run);
    sizes(folder);
}

/// Opens it, reads the first row, then 20,000. `HOW` is `engine` (as a host does) or `backend` (SQLite's part
/// alone). With `THEN=close` it closes the store; with `THEN=63` it puts so many rows and dies without a close;
/// with `THEN=write` it puts rows until it is killed.
fn open(folder: &Path) {
    let how = std::env::var("HOW").unwrap_or("engine".into());
    let then = std::env::var("THEN").unwrap_or("close".into());
    let run = Runtime::new().unwrap();
    let node = signer(&run, 0);
    let ids = Ids::open(folder);
    let (rows, mut r) = (ids.len(), Rng(unused()));
    let first = RowId(ids.get(r.below(rows)));
    let wal = fs::metadata(folder.join("store.db-wal")).map_or(0, |m| m.len());
    forget_the_most();
    say("before_most_kb", memory()[0]);
    let before = used();
    let t = Instant::now();
    let (backend, e) = if how == "engine" {
        let e = engine(&run, folder, &node);
        (e.sqlite_backend().unwrap().clone(), Some(e))
    } else {
        let b = run.block_on(SqliteBackend::open(folder.join("store.db").display().to_string())).unwrap();
        run.block_on(b.run_migrations()).unwrap();
        (Arc::new(b), None)
    };
    let opened = t.elapsed();
    let after = used();
    let gap = t.elapsed() - opened;
    let held = run.block_on(backend.edition2_voices(&first)).unwrap();
    let read = t.elapsed() - gap;
    assert_eq!(held.len(), 1);
    say("wal_bytes_found", wal);
    say("open_us", opened.as_micros());
    say("open_and_first_row_us", read.as_micros());
    say_memory("opened");
    say_used("open", &before, &after);
    if then != "write" {
        let t = Instant::now();
        for _ in 0..20_000 {
            let id = RowId(ids.get(r.below(rows)));
            assert_eq!(run.block_on(backend.edition2_voices(&id)).unwrap().len(), 1);
        }
        say("row_us", t.elapsed().as_micros() / 20_000);
        say_memory("reads");
    }
    match &*then {
        "close" => {
            drop((backend, e));
            drop(run);
        }
        "write" => {
            let signers: Vec<_> = (0..SIGNERS).map(|n| signer(&run, n)).collect();
            loop {
                let all = new_rows(&signers, &ids, rows, 4000, 4500);
                println!("writing");
                std::io::stdout().flush().unwrap();
                all.iter().for_each(|a| assert!(run.block_on(backend.put_edition2_statement(a)).unwrap()));
                println!("resting");
                std::io::stdout().flush().unwrap();
            }
        }
        many => {
            let signers: Vec<_> = (0..SIGNERS).map(|n| signer(&run, n)).collect();
            let all = new_rows(&signers, &ids, rows, many.parse().unwrap(), 4500);
            all.iter().for_each(|a| assert!(run.block_on(backend.put_edition2_statement(a)).unwrap()));
            std::process::exit(0);
        }
    }
}

/// Puts and reads a second, by one thread and by four.
fn speed(folder: &Path) {
    let run = Runtime::new().unwrap();
    let signers: Vec<_> = (0..SIGNERS).map(|n| signer(&run, n)).collect();
    let ids = Ids::open(folder);
    let rows = ids.len();
    let e = engine(&run, folder, &signers[0]);
    let b = e.sqlite_backend().unwrap().clone();
    let (puts, reads) = (env("PUTS", 8000), env("READS", 100_000));
    let what = std::env::var("WHAT").unwrap_or_default();
    let on = |name: &str| what.is_empty() || what.split(',').any(|w| w == name);

    if on("reads") {
        // what is read by all before the first number: the caches as full as they get
        threads("(warming)", 4, reads / 2, |t, n| {
            let id = RowId(ids.get(Rng(t << 32 | n).below(rows)));
            assert_eq!(run.block_on(b.edition2_voices(&id)).unwrap().len(), 1);
        });
        for many in [1, 4] {
            threads("reads by row id, the statement's bytes", many, reads / many, |t, n| {
                let id = RowId(ids.get(Rng(7 << 40 | t << 32 | n).below(rows)));
                assert_eq!(run.block_on(b.edition2_voices(&id)).unwrap().len(), 1);
            });
        }
        let dir = e.federation_directory();
        let loads = env("LOADS", 4000);
        for what in ["for the first time", "again"] {
            for many in [1, 4] {
                threads(&format!("load_row (proven and presented), {what}"), many, loads / many, |t, n| {
                    let id = RowId(ids.get((many * loads + t * loads / many + n) * 97 % rows));
                    let l = run.block_on(load_row(dir.as_ref(), &id)).unwrap();
                    if n == 0 && t == 0 {
                        let held = run.block_on(b.edition2_voices(&id)).unwrap();
                        let read = run.block_on(voice_reading(dir.as_ref(), &held[0])).unwrap();
                        println!("a row is {}, its voice is {read:?}", loaded(&l));
                    }
                });
            }
        }
    }
    let put = |what: &str| {
        for many in [1, 4] {
            let all = new_rows(&signers, &ids, rows, puts, 4500);
            let each = puts / many;
            threads(what, many, each, |t, n| {
                assert!(run.block_on(b.put_edition2_statement(&all[(t * each + n) as usize])).unwrap());
            });
        }
    };
    let pragma = |name: &'static str| {
        run.block_on(b.write(move |c| c.query_row(&format!("PRAGMA {name}"), [], |r| r.get::<_, i64>(0)))).unwrap()
    };
    if on("puts") {
        say("synchronous (1 is NORMAL, 2 is FULL)", pragma("synchronous"));
        put("puts, as Persist sets SQLite: not on the disk when they return");
    }
    // each put is followed by a look at a file that is not there, which strace shows between the syncs
    if what == "marked" {
        for a in new_rows(&signers, &ids, rows, puts, 4500) {
            assert!(run.block_on(b.put_edition2_statement(&a)).unwrap());
            assert!(!Path::new("/a-put-has-returned").exists());
        }
    }
    if on("full") {
        run.block_on(b.write(|c| c.execute_batch("PRAGMA synchronous = FULL"))).unwrap();
        say("synchronous (1 is NORMAL, 2 is FULL)", pragma("synchronous"));
        put("puts, with synchronous = FULL: on the disk when they return");
        run.block_on(b.write(|c| c.execute_batch("PRAGMA synchronous = NORMAL"))).unwrap();
    }
    if on("door") {
        // the engine's door: verified, then put
        for many in [1, 4] {
            let all: Vec<Vec<u8>> = (0..400).map(|n| door_row(&run, &signers, unused() ^ n)).collect();
            let each = 400 / many;
            threads("puts through the engine's door, which verifies", many, each, |t, n| {
                let out = run.block_on(e.put_edition2_statement(&all[(t * each + n) as usize], None)).unwrap();
                if t == 0 && n == 0 {
                    let read = run.block_on(voice_reading(e.federation_directory().as_ref(), &all[0])).unwrap();
                    println!("the door says {}, its voice is {read:?}", format!("{out:?}").replace('\n', " "));
                }
            });
        }
    }
    say_memory("speed");
}

fn loaded(l: &Loaded) -> &'static str {
    match l {
        Loaded::Row(_) => "a row",
        Loaded::Unproven { .. } => "unproven",
        Loaded::NotPresentable { .. } => "not presentable",
        Loaded::Absent => "absent",
        _ => "an object",
    }
}

/// A public message by one of the keys, as the door takes it, 4,500 bytes long.
fn door_row(run: &Runtime, signers: &[Signer], n: u64) -> Vec<u8> {
    let s = &signers[(n % 100) as usize];
    let make = |pad: usize| {
        let payload = Value::Map(vec![
            (text("asserted_at"), Value::Uint(BEGUN + n % 10_000_000_000)),
            (text("author"), text(&s.iss)),
            (text("cohort_scope"), text("federation")),
            (text("text"), text(hex(pad, &mut Rng(n)))),
        ]);
        draft_row(&s.kid, &s.iss, &s.iss, "scores", &family_id("chat:*"), &payload).unwrap()
    };
    let bare = make(300).assemble(vec![0; 3373]).len() - 300;
    let d = make(4500 - bare);
    d.assemble(run.block_on(s.signer.sign_composite(&d.sig_structure)).unwrap())
}

fn main() {
    let mut args = std::env::args().skip(1);
    let (what, folder) = (args.next().unwrap(), std::path::PathBuf::from(args.next().unwrap()));
    match &*what {
        "fill" => fill(&folder),
        "open" => open(&folder),
        "speed" => speed(&folder),
        _ => panic!("fill, open or speed"),
    }
}
