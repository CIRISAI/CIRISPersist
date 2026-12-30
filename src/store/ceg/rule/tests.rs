//! **The rule reads a statement as it did when the indexes there are were made.** An index is made again when [`CegRule::version`] is another
//! one, and at no other time. If the rule reads some statement otherwise under the same version, the index of each store is wrong from then
//! on, and nobody is told: a statement is held and not found. Two tests stand before that, and a look at the open of each store
//! (`../look.rs`).
//!
//! 1. [`the_rule_reads_as_it_did`]: some 100,000 statements are made here, from fixed seeds and with an encoder of their own. The rule reads
//!    them, and one hash of all it said has to be the one in `readings.txt`. **That file is part of the version.** So whoever writes
//!    the new hash into it has every index made again, and need not think of it.
//! 2. [`what_the_rule_takes_from_verify_was_looked_at`]: the first sees only what its statements have in them. So the text of what the
//!    rule uses of CIRISVerify has a hash too, in `verify_source.txt`. That file is not part of the version: whoever has looked, and is
//!    sure, writes the new hash.
use super::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// A rule of before that did not know this kind of key, for the statements of these signers alone. For the tests of the look at an open.
static BLIND: std::sync::Mutex<Vec<([u8; 32], u8)>> = std::sync::Mutex::new(vec![]);

/// From now on the rule leaves this kind of key out for the statements that have these 32 bytes in them. `None`: no longer.
pub(crate) fn blind_for(mark: [u8; 32], kind: Option<u8>) {
    let mut blind = BLIND.lock().unwrap();
    blind.retain(|(m, _)| *m != mark);
    blind.extend(kind.map(|k| (mark, k)));
}

/// By how much the seeds of the random tests of this part move, for a run with others: `SHIFT`.
pub(crate) fn shift() -> u64 {
    std::env::var("SHIFT").map_or(0, |s| s.parse::<u64>().unwrap() * 1000)
}

pub(super) fn blind(statement: &[u8], mut reading: Reading) -> Reading {
    let blind = BLIND.lock().unwrap().clone();
    for (mark, kind) in blind {
        if statement.windows(32).any(|w| w == mark) {
            reading.keys.retain(|k| k[0] != kind);
            reading.by_row.retain(|k| k[0] != kind);
        }
    }
    reading
}

// ---- an encoder that is not CIRISVerify's, so that it can also write what is refused

fn head(major: u8, n: u64) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..=23 => vec![m | n as u8],
        24..=0xff => vec![m | 24, n as u8],
        0x100..=0xffff => [&[m | 25][..], &(n as u16).to_be_bytes()].concat(),
        0x1_0000..=0xffff_ffff => [&[m | 26][..], &(n as u32).to_be_bytes()].concat(),
        _ => [&[m | 27][..], &n.to_be_bytes()].concat(),
    }
}

fn uint(n: u64) -> Vec<u8> {
    head(0, n)
}

/// `-1 - n`.
fn nint(n: u64) -> Vec<u8> {
    head(1, n)
}

fn bytes(b: &[u8]) -> Vec<u8> {
    [head(2, b.len() as u64), b.to_vec()].concat()
}

fn text(t: &str) -> Vec<u8> {
    [head(3, t.len() as u64), t.as_bytes().to_vec()].concat()
}

fn array(items: &[Vec<u8>]) -> Vec<u8> {
    [head(4, items.len() as u64), items.concat()].concat()
}

/// In the one order.
fn map(mut members: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<u8> {
    members.sort();
    in_this_order(&members)
}

fn in_this_order(members: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut all = head(5, members.len() as u64);
    for (k, v) in members {
        all.extend_from_slice(k);
        all.extend_from_slice(v);
    }
    all
}

fn tag(n: u64, of: Vec<u8>) -> Vec<u8> {
    [head(6, n), of].concat()
}

/// `[-16, digest]`.
fn digest(d: &[u8]) -> Vec<u8> {
    array(&[nint(15), bytes(d)])
}

fn row_ref(edition: u64, d: &[u8]) -> Vec<u8> {
    array(&[uint(edition), digest(d)])
}

// ---- the statements

/// Header and payload by their members, encoded. A member that is not there is not in the map.
#[derive(Clone)]
struct Made {
    header: BTreeMap<Vec<u8>, Vec<u8>>,
    payload: BTreeMap<Vec<u8>, Vec<u8>>,
}

fn encoded(m: &BTreeMap<Vec<u8>, Vec<u8>>) -> Vec<u8> {
    map(m.clone().into_iter().collect())
}

/// The four parts around these two.
fn signed(header: &[u8], payload: &[u8]) -> Vec<u8> {
    let parts = [
        bytes(header),
        map(vec![]),
        bytes(payload),
        bytes(&[0x51; 64]),
    ];
    tag(18, array(&parts))
}

impl Made {
    fn done(&self) -> Vec<u8> {
        signed(&encoded(&self.header), &encoded(&self.payload))
    }
}

const REF: &str = "urn:ietf:params:oauth:ckt:sha-256:";

fn who(n: u8) -> String {
    format!("{REF}{}", char::from(b'A' + n).to_string().repeat(43))
}

const HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// The families that the rule knows, in the words of the wire and not by CIRISVerify's function, and three that it does not know.
const FAMILIES: &[&str] = &[
    "chat:.",
    "file:.version",
    "trace:.form:.version",
    "custody:ack:.version",
    "custody:.",
    "provenance:build_manifest:.target",
    "provenance:file_manifest:.target",
    "mls:welcome",
    "group:roster",
    "membership:.stage",
    "identity:occurrence",
    "identity:occurrence_revocation",
    "key:record",
    "key:revocation",
    "accord:invoke:constitutional:.halt_id",
    "nobody:knows:.this",
    "",
];

const DIMENSIONS: &[&str] = &[
    "chat:message:v1",
    "custody:ack:v1",
    "custody:ack:v2",
    "key_grant:epoch:v1",
    "file:v1",
];

/// Every kind of value, and those that a member of some kind has to look like.
fn values() -> Vec<Vec<u8>> {
    let mut all: Vec<Vec<u8>> = vec![];
    all.extend(
        [
            0,
            1,
            23,
            24,
            255,
            256,
            65_535,
            65_536,
            u64::from(u32::MAX),
            1 << 32,
            u64::MAX,
        ]
        .map(uint),
    );
    all.extend([0, 15, 23, 24, u64::MAX].map(nint));
    all.extend([0, 1, 31, 32, 33, 64].map(|n| bytes(&vec![0xAB; n])));
    let upper = HEX.to_uppercase();
    all.extend(
        [
            "",
            "x",
            "self",
            "community",
            "ä",
            HEX,
            &who(1),
            REF,
            "file-1",
            "key_grant:epoch:v1",
            "custody:ack:v1",
        ]
        .map(text),
    );
    all.extend(
        [
            format!("sha256:{HEX}"),
            format!("sha256:{upper}"),
            format!("sha256:{}", &HEX[2..]),
            format!("sha512:{HEX}"),
            // 32 bytes, 31, and one with bits left over
            format!("group-{}", "A".repeat(43)),
            format!("group-{}", "A".repeat(42)),
            format!("group-{}B", "A".repeat(42)),
            format!("room-{}", "A".repeat(43)),
        ]
        .map(|t| text(&t)),
    );
    all.extend([array(&[]), map(vec![]), map(vec![(text("a"), uint(1))])]);
    for d in [[1; 32].as_slice(), &[1; 31]] {
        all.extend([
            digest(d),
            array(&[digest(d)]),
            array(&[digest(d), digest(d)]),
        ]);
        all.extend([array(&[nint(16), bytes(d)]), array(&[bytes(d)])]);
        all.extend([0, 1, 2, 3].map(|edition| row_ref(edition, d)));
        all.extend([
            array(&[row_ref(2, d)]),
            array(&[row_ref(2, d), row_ref(2, &[2; 32])]),
        ]);
        for name in ["digest", "content_hash", "manifest_hash"] {
            all.push(map(vec![(
                text(name),
                text(&format!("sha256:{}", hex::encode(d))),
            )]));
            all.push(map(vec![(text(name), bytes(d))]));
            all.push(map(vec![(text(name), digest(d))]));
        }
    }
    let both = vec![
        (text("digest"), text(&format!("sha256:{HEX}"))),
        (text("stream_id"), text("s")),
    ];
    all.extend([map(vec![both[1].clone()]), map(both)]);
    // false, true, null and another simple value
    all.extend([vec![0xf4], vec![0xf5], vec![0xf6], vec![0xf8, 59]]);
    // a decimal in its one form, small and with a large mantissa of each sign, and a large integer
    let large = |last: u8| [&[1][..], &[0; 7], &[last]].concat();
    all.push(tag(4, array(&[nint(0), uint(15)])));
    all.push(tag(4, array(&[nint(0), tag(2, bytes(&large(1)))])));
    all.push(tag(4, array(&[nint(0), tag(3, bytes(&large(1)))])));
    all.extend([tag(2, bytes(&large(0))), tag(1, uint(5))]);
    all
}

/// What the decoder refuses, each kind, as a value somewhere in a statement.
fn refused() -> Vec<Vec<u8>> {
    let mut deep = uint(0);
    for _ in 0..40 {
        deep = array(&[deep]);
    }
    // 2^64 + 4 is divisible by ten, and so is -1 - (2^64 + 3)
    let large = |last: u8| [&[1][..], &[0; 7], &[last]].concat();
    vec![
        // a head that could be shorter, at each length
        vec![0x18, 5],
        vec![0x19, 0, 200],
        vec![0x1a, 0, 0, 1, 0],
        vec![0x1b, 0, 0, 0, 0, 0, 1, 0, 0],
        vec![0x58, 1, 7],
        vec![0xf8, 20],
        // of no fixed length
        vec![0x5f, 0x41, 1, 0xff],
        vec![0x7f, 0x61, b'a', 0xff],
        vec![0x9f, 1, 0xff],
        vec![0xbf, 0x61, b'a', 1, 0xff],
        // reserved, a number with a point, undefined
        vec![0x1c],
        vec![0xf9, 0x3c, 0],
        vec![0xfa, 0, 0, 0, 0],
        vec![0xfb, 0, 0, 0, 0, 0, 0, 0, 0],
        vec![0xf7],
        // no text
        vec![0x62, 0xc3, 0x28],
        // members out of order, and one twice
        in_this_order(&[(text("b"), uint(1)), (text("a"), uint(1))]),
        in_this_order(&[(text("a"), uint(1)), (text("a"), uint(2))]),
        deep,
        // it says that more comes
        vec![0x44, 1],
        // decimals in another form
        tag(4, array(&[nint(0), uint(0)])),
        tag(4, array(&[nint(0), uint(10)])),
        tag(4, array(&[uint(1), uint(15)])),
        tag(4, array(&[nint(0)])),
        tag(4, array(&[nint(0), tag(2, bytes(&large(4)))])),
        tag(4, array(&[nint(0), tag(3, bytes(&large(3)))])),
        tag(4, array(&[nint(0), tag(2, bytes(&[1, 2]))])),
    ]
}

/// The members of a payload that the rule reads, and one that it does not.
const MEMBERS: &[&str] = &[
    "asserted_at",
    "attached_head_digest",
    "author",
    "body",
    "build",
    "cohort_scope",
    "community",
    "community_id",
    "dimension",
    "epoch",
    "evidence_refs",
    "family_id",
    "for_key_id",
    "group",
    "identity_key_id",
    "manifest",
    "minter",
    "occurrence_key_id",
    "refs",
    "somebody_elses",
    "tree",
];

/// Those that are read under some dimensions only.
const LOOKED_AT_UNDER_ONE: &[&str] =
    &["community", "dimension", "epoch", "evidence_refs", "minter"];

const ROLES: &[&str] = &[
    "target",
    "prev",
    "further_prev",
    "answers",
    "head",
    "trusted_through",
    "cites",
    "ack",
];

/// The labels of the header: the key, the claims, the type, the row's type, its family.
fn labels() -> [Vec<u8>; 5] {
    [uint(4), uint(15), uint(16), nint(70_000), nint(70_001)]
}

fn claims(iss: Option<Vec<u8>>, sub: Option<Vec<u8>>) -> Vec<u8> {
    let of = |n, v: Option<Vec<u8>>| v.map(|v| (uint(n), v));
    map([of(1, iss), of(2, sub)].into_iter().flatten().collect())
}

/// A statement of this family that has all its members as they are to be.
fn whole(family: &str, dimension: &str) -> Made {
    let [kid, cwt, typ, row_type, fam] = labels();
    let header = [
        (kid, bytes(&[7; 32])),
        (cwt, claims(Some(text(&who(0))), Some(text(&who(0))))),
        (typ, text("ceg-row/2")),
        (row_type, text("scores")),
        (fam, text(family)),
    ];
    let hashed = |member: &str, v: Vec<u8>| map(vec![(text(member), v)]);
    let names = map(vec![
        (text("prev"), row_ref(2, &[3; 32])),
        (text("target"), row_ref(2, &[4; 32])),
        (
            text("cites"),
            array(&[row_ref(2, &[5; 32]), row_ref(2, &[6; 32])]),
        ),
        (
            text("also"),
            map(vec![(text("ack"), array(&[row_ref(2, &[8; 32])]))]),
        ),
    ]);
    let address = text(&format!("sha256:{HEX}"));
    let group = format!("group-{}", "A".repeat(43));
    let payload = [
        ("asserted_at", uint(1_000)),
        ("attached_head_digest", digest(&[9; 32])),
        ("author", text(&who(0))),
        ("body", hashed("digest", address.clone())),
        ("build", hashed("manifest_hash", digest(&[10; 32]))),
        ("cohort_scope", text("community")),
        ("community", text(&group)),
        ("community_id", text(&group)),
        ("dimension", text(dimension)),
        ("epoch", uint(3)),
        ("evidence_refs", array(&[digest(&[11; 32])])),
        ("group", text(&group)),
        ("identity_key_id", text(&who(2))),
        ("manifest", hashed("content_hash", address)),
        ("minter", text(&who(3))),
        ("occurrence_key_id", text(&who(4))),
        ("refs", names),
        ("tree", hashed("manifest_hash", digest(&[12; 32]))),
    ];
    Made {
        header: header.into(),
        payload: payload.map(|(k, v)| (text(k), v)).into(),
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ z >> 30).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ z >> 27).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ z >> 31
    }
    fn to(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn of<'a, T>(&mut self, all: &'a [T]) -> &'a T {
        &all[self.to(all.len())]
    }
}

/// Every statement, one after the other, with the name of its group.
fn every_statement(tell: &mut dyn FnMut(&'static str, &[u8])) {
    let (values, refused) = (values(), refused());
    let all: Vec<&Vec<u8>> = values.iter().chain(&refused).collect();
    // each family as it is to be, with each member gone and with each value in its place
    for family in FAMILIES {
        for dimension in DIMENSIONS {
            let good = whole(family, dimension);
            tell("whole", &good.done());
            // most members are read alike under each
            let some = match *dimension {
                "chat:message:v1" => MEMBERS,
                "custody:ack:v1" | "key_grant:epoch:v1" => LOOKED_AT_UNDER_ONE,
                _ => continue,
            };
            for member in some {
                let mut one = good.clone();
                one.payload.remove(&text(member));
                tell("a member is gone", &one.done());
                for v in &all {
                    one.payload.insert(text(member), (*v).clone());
                    tell("a member is another", &one.done());
                }
            }
        }
        let good = whole(family, DIMENSIONS[0]);
        for label in labels() {
            let mut one = good.clone();
            one.header.remove(&label);
            tell("a label is gone", &one.done());
            for v in &all {
                one.header.insert(label.clone(), (*v).clone());
                tell("a label is another", &one.done());
            }
        }
        for v in &all {
            let mut one = good.clone();
            let cwt = uint(15);
            for of in [
                claims(Some((*v).clone()), Some(text("s"))),
                claims(Some(text("i")), Some((*v).clone())),
            ] {
                one.header.insert(cwt.clone(), of);
                tell("a claim is another", &one.done());
            }
            for role in ROLES {
                let mut one = good.clone();
                one.payload
                    .insert(text("refs"), map(vec![(text(role), (*v).clone())]));
                tell("a name is another", &one.done());
            }
            let mut one = good.clone();
            let also = map(vec![(text("target"), (*v).clone())]);
            one.payload
                .insert(text("refs"), map(vec![(text("also"), also)]));
            tell("a name is another", &one.done());
        }
    }
    // signed objects of a type, rows of none
    for typ in [
        "ceg-row/2",
        "ceg-row/1",
        "ceg-genesis-bundle/2",
        "other",
        "",
    ] {
        let mut one = whole("chat:.", DIMENSIONS[0]);
        one.header.insert(uint(16), text(typ));
        tell("a type", &one.done());
    }
    // what is around the two maps
    let good = whole("chat:.", DIMENSIONS[0]);
    let (h, p) = (encoded(&good.header), encoded(&good.payload));
    for v in &all {
        tell("no statement", v);
        tell("no statement", &signed(v, &p));
        tell("no statement", &signed(&h, v));
        tell("no statement", &tag(18, (*v).clone()));
        tell("no statement", &[&good.done()[..], v].concat());
    }
    // many things at once
    let mut rng = Rng(1389 + shift());
    let (keys, roles) = ([0u8, 1, 2, 3], ROLES);
    for _ in 0..30_000 {
        let mut one = whole(rng.of(FAMILIES), rng.of(DIMENSIONS));
        let (iss, sub, author) = (*rng.of(&keys), *rng.of(&keys), *rng.of(&keys));
        one.header.insert(
            uint(15),
            claims(Some(text(&who(iss))), Some(text(&who(sub)))),
        );
        one.payload.insert(text("author"), text(&who(author)));
        let names = (0..rng.to(4)).map(|_| {
            let some: Vec<Vec<u8>> = (0..1 + rng.to(3))
                .map(|_| row_ref(2, &[rng.to(256) as u8; 32]))
                .collect();
            (text(rng.of(roles)), array(&some))
        });
        let names: BTreeMap<_, _> = names.collect();
        one.payload
            .insert(text("refs"), map(names.into_iter().collect()));
        for _ in 0..rng.to(4) {
            let member = text(rng.of(MEMBERS));
            match rng.to(4) {
                0 => _ = one.payload.remove(&member),
                _ => _ = one.payload.insert(member, rng.of(&values).clone()),
            }
        }
        let mut done = one.done();
        tell("many at once", &done);
        // and spoilt: some bytes are others, or the end is missing
        if rng.to(3) == 0 {
            for _ in 0..=rng.to(3) {
                let at = rng.to(done.len());
                done[at] = rng.next() as u8;
            }
            if rng.to(4) == 0 {
                done.truncate(rng.to(done.len()));
            }
            tell("spoilt", &done);
        }
    }
}

/// Everything that a reading says, in one text.
fn said(r: &Reading) -> Vec<u8> {
    let mut all = vec![];
    let mut list = |items: Vec<&[u8]>| {
        all.extend((items.len() as u64).to_be_bytes());
        all.extend(items.concat());
    };
    list(r.names.iter().map(|x| &x[..]).collect());
    list(r.keys.iter().map(|x| &x[..]).collect());
    list(r.by_row.iter().map(|x| &x[..]).collect());
    if let Some((room, family)) = &r.room {
        all.extend(room);
        all.extend(family.to_be_bytes());
    }
    all
}

fn beside_the_rule(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/store/ceg/rule")
        .join(file)
}

/// Compare with the file, or write it if somebody says so.
fn is_as_noted(file: &str, noted: &str, now: &str, what_to_do: &str) {
    if std::env::var("CIRIS_CEG_WRITE_HASHES").is_ok_and(|v| v == file) {
        std::fs::write(beside_the_rule(file), now).expect("written");
        return;
    }
    assert!(
        noted == now,
        "\n{what_to_do}\n\nnoted in src/store/ceg/rule/{file}:\n{noted}\nnow:\n{now}"
    );
}

#[test]
fn the_rule_reads_as_it_did() {
    let (mut hash, mut groups, mut kinds) = (Sha256::new(), BTreeMap::new(), BTreeMap::new());
    let mut nothing = 0;
    let rule = CegRule::default();
    every_statement(&mut |group, statement| {
        let reading = rule.read(statement);
        *groups.entry(group).or_insert(0usize) += 1;
        nothing += usize::from(reading == Reading::default());
        for key in reading.keys.iter().chain(&reading.by_row) {
            *kinds.entry(key[0]).or_insert(0usize) += 1;
        }
        let said = said(&reading);
        hash.update((said.len() as u64).to_be_bytes());
        hash.update(&said);
    });
    let all: usize = groups.values().sum();
    println!(
        "{all} statements, {nothing} of which nothing is read: {groups:?}\nkeys by kind: {kinds:?}"
    );
    // the statements are worth something: each kind of key is made many times, and enough of them cannot be read
    let every_kind = (1..=9).chain(16..19).chain(24..27).chain(28..31);
    for kind in every_kind {
        assert!(
            kinds.get(&kind).is_some_and(|n| *n >= 3),
            "key {kind}: {kinds:?}"
        );
    }
    assert!(all > 90_000 && nothing * 20 > all && nothing * 2 < all);
    if shift() != 0 {
        // other statements, so there is no hash to compare
        return;
    }
    let now = format!("{all} statements\n{}\n", hex::encode(hash.finalize()));
    is_as_noted(
        "readings.txt",
        READINGS,
        &now,
        "THE RULE OF THE STORE'S INDEX READS SOME STATEMENT OTHERWISE THAN BEFORE. If you did not mean that, mend it. If you did, or a new \
         CIRISVerify does it: run this test with CIRIS_CEG_WRITE_HASHES=readings.txt. The new hash is part of the rule's version, so \
         every store makes its index again at its next open (90 s with 1,000,000 statements).",
    );
}

/// What the rule uses of CIRISVerify, and where it stands. (`resolve`, for the family of a custody receipt, is not here: it reads the
/// registry, which changes with every Constitution, and the one answer that counts is in the statements above.)
const TAKEN: &[(&str, &[&str])] = &[
    // the decoder and its values: all of it but its tests
    ("src/cde.rs", &[]),
    ("src/namespace_match.rs", &["pub fn family_id("]),
    (
        "src/edition2/mod.rs",
        &[
            "pub const ROW_TYP:",
            "pub const IDENTITY_REF_PREFIX:",
            "pub fn hash_digest_value(",
            "fn hash_digest(",
        ],
    ),
];

/// The folder of the CIRISVerify that this build has. **An error if there is none**: then nobody has looked.
fn verify_folder() -> PathBuf {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    // for this platform alone: the packages of others need not have been fetched
    let version = std::process::Command::new(&cargo).arg("-vV").output();
    let version = version.expect("cargo's version").stdout;
    let version = String::from_utf8(version).expect("a text");
    let host = version.lines().find_map(|l| l.strip_prefix("host: "));
    let told = std::process::Command::new(cargo)
        .args([
            "metadata",
            "--locked",
            "--offline",
            "--format-version",
            "1",
            "--filter-platform",
            host.expect("the platform that cargo runs on"),
            "--manifest-path",
        ])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
        .output()
        .expect("cargo, to ask where the source of CIRISVerify is");
    assert!(
        told.status.success(),
        "cargo metadata: {}",
        String::from_utf8_lossy(&told.stderr)
    );
    let told: serde_json::Value = serde_json::from_slice(&told.stdout).expect("what cargo says");
    let mut all = told["packages"].as_array().expect("packages").iter();
    let verify = all
        .find(|p| p["name"] == "ciris-verify-core")
        .expect("ciris-verify-core");
    let manifest = verify["manifest_path"].as_str().expect("its place");
    Path::new(manifest).parent().expect("its folder").to_owned()
}

/// The lines from the one that begins so to its end: a `}` or a `;`, at the left.
fn item<'a>(source: &'a str, begins: &str, file: &str) -> &'a str {
    let mut at = source.match_indices(begins).map(|(at, _)| at);
    let at = at.find(|at| *at == 0 || source[..*at].ends_with('\n'));
    let rest = &source
        [at.unwrap_or_else(|| panic!("{file} has no `{begins}` any more: look where it went"))..];
    let first = rest.lines().next().unwrap_or_default();
    let end = if first.ends_with(';') {
        first.len()
    } else {
        rest.find("\n}\n").expect("its end") + 2
    };
    &rest[..end]
}

/// A new CIRISVerify alone makes no index again: with 1,000,000 statements that takes 90 s, and nobody is served meanwhile. The proofs of
/// other rules end by the rules in their keys (`rows/tests.rs`, `proofs_of_other_rules_are_not_given_out`).
#[test]
fn the_version_is_the_revision_and_the_readings() {
    let rule = CegRule::default();
    assert_eq!(rule.version(), number_of(&[REVISION, READINGS]));
    // for an open that makes the index again: once another, and then the right one
    let again = CegRule::that_makes_the_index_again();
    assert_ne!(again.version(), rule.version());
    assert_eq!([again.version(), again.version()], [rule.version(); 2]);
}

#[test]
fn what_the_rule_takes_from_verify_was_looked_at() {
    let folder = verify_folder();
    let mut now = String::new();
    for (file, items) in TAKEN {
        let source = std::fs::read_to_string(folder.join(file));
        let source = source
            .unwrap_or_else(|e| panic!("{file} of CIRISVerify, in {}: {e}", folder.display()));
        let mut note = |name: &str, text: &str| {
            assert!(!text.trim().is_empty(), "{file} {name}");
            now += &format!("{} {file} {name}\n", hex::encode(Sha256::digest(text)));
        };
        if items.is_empty() {
            note(
                "without its tests",
                source.split("#[cfg(test)]").next().unwrap_or_default(),
            );
        }
        for begins in *items {
            note(begins, item(&source, begins, file));
        }
    }
    is_as_noted(
        "verify_source.txt",
        include_str!("verify_source.txt"),
        &now,
        "CIRISVERIFY HAS ANOTHER TEXT WHERE THE RULE OF THE STORE'S INDEX USES IT. Look at the difference: does it read any statement \
         otherwise, one that was refused before or is refused now among them? If it may, or if you are in doubt: raise REVISION in \
         src/store/ceg/rule.rs, and every store makes its index again. An index that is wrong tells nobody. Is it a kind of value that \
         `values()` or `refused()` in this file does not have? Then add it. After that: run this test with \
         CIRIS_CEG_WRITE_HASHES=verify_source.txt.",
    );
}
