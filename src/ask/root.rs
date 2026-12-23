//! The genesis in force, rebuilt on the kernel: VERIFY decides each bundle's
//! validity; the kernel's root lane decides which bundle is in force.
//!
//! [`in_force`] reads every held bundle object with ALL its held voices and
//! asks Verify's reader ([`read_lineage`], the existing function, anchored as
//! the door anchored it: a held first bundle by its own object id) which
//! bundles count. It reads NO fold state (the old `held_voices` read
//! `fold::why_held`). The valid bundles are presented through
//! [`crate::present::root`], every held holder revocation is presented
//! ([`holder_revocations`]), and the crate's `root::Root` answers the heads,
//! holders and seats ([`k5::root::Root::heads`], `counted`, `in_force`).
//!
//! THE READER. A node's reader is its acknowledgements ([`ReaderAcks`], the
//! crate's `root::Reader`), supplied by the host/store. With none supplied:
//! ONE valid bundle is read with the reader anchored at it; SEVERAL valid
//! bundles are [`RootError::Undecided`] (never the first as if in force).
//!
//! HALTS. A halt is in force only if a halt row is held:
//! [`in_force_with_halts`] presents every held row of [`HALT_FAMILY`] to the
//! root and asks `Root::halt_in_force` of each; [`in_force`] does not scan for
//! them (the scan is a full read) and says [`Halts::NotRead`].
//!
//! THE OLD SHAPE. [`to_genesis_in_force`] gives the old
//! [`GenesisInForce`] from the answer, with no read of `fold`. Field by field:
//!
//! - `held`, `valid`, `forks`, `statements`, `other_roots`: from Verify's
//!   reader over the held voices (`genesis::in_force_of`), no kernel input.
//!   `held` counts EVERY held bundle object, counted or not (the old read
//!   counted only the concluded ones, from the fold): the held-not-counted
//!   ones are [`RootInForce::held_not_counted`].
//! - `head` and `common` (`tips`, `holders`, `seats`): from the kernel. The
//!   tips are the crate's heads; `holders` and `seats` are the first tip's
//!   placements (Verify's `PlacedHolder`/`PlacedSeat`, which carry the keys
//!   and X-Wing keys the old readers use) kept where the crate's holders and
//!   seats in force name them. Where the crate answers several heads `head` is
//!   `None`, as on a fork.
//! - Cannot be filled without the fold: none. What the readers lose: a held
//!   bundle that is NOT counted no longer hides behind the fold's `why_held`;
//!   it shows in `held` and nowhere else.

use crate::ask::rows::{self, Loaded};
use crate::federation::edition2::genesis::{
    attestation_roots, attestation_roots_set, in_force_of, read_lineage, reader_anchor, Anchor,
    GenesisInForce, GenesisPlacement, LineageInput, LineageReading, RootChoice, TipsInCommon,
    GENESIS_BUNDLE_TYP,
};
use crate::federation::edition2::names::{names_of, RowId};
use crate::federation::edition2::store::HeldObject;
use crate::federation::FederationDirectory;
use crate::present::k5;
use crate::present::k5::root::RootBundle;
use crate::present::root::{
    revocation_of, root_of, BundleCtx, HolderRevocations, NamedBundle, PBundle, PGrant,
    RevocationCtx, HALT_FAMILY,
};
use crate::present::route::PRoute;
use crate::present::{Id, Key};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{object_id, statement_id, Digest32};
use ciris_verify_core::namespace_match::family_id;
use std::collections::{BTreeMap, BTreeSet};

/// The node's acknowledgements: the crate's reader.
pub type ReaderAcks = k5::root::Reader<Id, Key>;

/// Why the genesis in force could not be read.
#[derive(Debug, thiserror::Error)]
pub enum RootError {
    /// A directory read failed.
    #[error("directory: {0}")]
    Directory(Box<crate::federation::Error>),
    /// A gathering read failed.
    #[error("gathering rows: {0}")]
    Gather(Box<rows::Error>),
    /// A held bundle, voice or row does not present.
    #[error("not presentable (id {id:?}): {why}")]
    Present {
        /// The id, where known.
        id: Option<RowId>,
        /// What did not read.
        why: String,
    },
    /// The root lane cannot be concluded with what is held.
    #[error("undecided: {what} (row {row:?})")]
    Undecided {
        /// What cannot be concluded.
        what: String,
        /// The row, where one is named.
        row: Option<RowId>,
    },
    /// A row the read depends on is not held (or not yet presentable).
    #[error("waiting on {lacks:?} (not presentable: {not_presentable:?})")]
    Waiting {
        /// The rows waited on.
        lacks: Vec<RowId>,
        /// Held rows that cannot be presented as one row yet, each with the
        /// reason it does not.
        not_presentable: Vec<(RowId, String)>,
    },
}

impl RootError {
    /// v63.4.0 — **the row a waiting read waits on**: the least of the rows a
    /// [`RootError::Waiting`] names, not held or held and not presentable
    /// yet. `None` for every other error, and for a wait that names no row.
    /// A caller whose own error carries one row names this one.
    #[must_use]
    pub fn waited_row(&self) -> Option<RowId> {
        match self {
            RootError::Waiting {
                lacks,
                not_presentable,
            } => lacks
                .iter()
                .chain(not_presentable.iter().map(|(id, _)| id))
                .min()
                .copied(),
            _ => None,
        }
    }
}

impl From<crate::federation::Error> for RootError {
    fn from(e: crate::federation::Error) -> Self {
        RootError::Directory(Box::new(e))
    }
}

impl From<rows::Error> for RootError {
    fn from(e: rows::Error) -> Self {
        RootError::Gather(Box::new(e))
    }
}

fn undecided(what: impl Into<String>) -> RootError {
    RootError::Undecided {
        what: what.into(),
        row: None,
    }
}

fn not_presentable(id: Option<RowId>, why: impl Into<String>) -> RootError {
    RootError::Present {
        id,
        why: why.into(),
    }
}

/// One seat of the bundle in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatInForce {
    /// The seat's key (identity reference).
    pub key: Key,
    /// The binding row the bundle in force cites for it (a cited row that
    /// carries a route of the seat's key); `None` where it cites none.
    pub binding: Option<RowId>,
}

/// Whether a halt is in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Halts {
    /// Not asked ([`in_force`]); ask with [`in_force_with_halts`].
    NotRead,
    /// Every held halt row, and whether the crate says it halts (its signer
    /// is a holder in force). Empty: no halt row is held.
    Held(Vec<(RowId, bool)>),
}

/// The genesis in force.
#[derive(Clone, Debug)]
pub struct RootInForce {
    /// The bundle in force (object id): the crate's one head. `None` with
    /// nothing valid held, or where the crate answers several heads.
    pub bundle: Option<RowId>,
    /// The crate's heads, sorted.
    pub heads: Vec<RowId>,
    /// The lineage id (`present::root::lineage_id` of the family).
    pub lineage: Option<Id>,
    /// The accord's name (`family_key_id`).
    pub family_key_id: Option<String>,
    /// The holders in force (identity references).
    pub holders: BTreeSet<Key>,
    /// The seats in force, each with the binding the bundle cites.
    pub seats: Vec<SeatInForce>,
    /// Rows the head bundle cites that are not held.
    pub lacks: Vec<RowId>,
    /// Held bundle objects that do not count (Verify reads them not Valid).
    pub held_not_counted: Vec<RowId>,
    /// Whether a halt is in force.
    pub halts: Halts,
    /// v63.3.0 (CIRISPersist#1353; CC 2.6.1.13) — the suites in force for the
    /// reader, as the crate reads them (`Root::suites_in_force`): the bundle
    /// in force's `charter.suites`, the default set where it names none, the
    /// suites every tip names where several tips stand, and the default set
    /// where nothing valid is held.
    pub suites: k5::suites::Suites,
    /// Verify's reading in the old shape (`head` and `common` left to the
    /// kernel: see [`to_genesis_in_force`]).
    legacy: GenesisInForce,
}

impl RootInForce {
    /// Verify's valid placements of this store's root family, in lineage
    /// order.
    #[must_use]
    pub fn valid(&self) -> &[GenesisPlacement] {
        &self.legacy.valid
    }
}

/// One held bundle voice as the store record, with its decoded payload.
///
/// # Errors
/// [`RootError::Present`] for a statement that is no bundle voice.
pub(crate) fn held_object(bytes: &[u8]) -> Result<(HeldObject, Value), RootError> {
    let bad = |why: &str| not_presentable(None, format!("a held bundle voice: {why}"));
    let Value::Tag(18, inner) = cde::decode(bytes).map_err(|_| bad("not cbor"))? else {
        return Err(bad("not a COSE_Sign1"));
    };
    let parts = inner.as_array().ok_or_else(|| bad("not an array"))?;
    if parts.len() != 4 {
        return Err(bad("not four parts"));
    }
    let protected_raw = parts[0].as_bytes().ok_or_else(|| bad("protected"))?;
    let payload_raw = parts[2].as_bytes().ok_or_else(|| bad("payload"))?;
    let protected = cde::decode(protected_raw).map_err(|_| bad("protected cbor"))?;
    let payload = cde::decode(payload_raw).map_err(|_| bad("payload cbor"))?;
    let kid = protected
        .get_int(4)
        .and_then(Value::as_bytes)
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| bad("kid"))?;
    let iss = protected
        .get_int(15)
        .and_then(|c| c.get_int(1))
        .and_then(Value::as_text)
        .ok_or_else(|| bad("iss"))?
        .to_owned();
    let author = payload.get_text("author").and_then(Value::as_text);
    let oid: Digest32 = object_id(GENESIS_BUNDLE_TYP, author, payload_raw);
    Ok((
        HeldObject {
            object_id: RowId(oid),
            statement_id: statement_id(protected_raw, payload_raw),
            typ: GENESIS_BUNDLE_TYP.to_owned(),
            kid,
            iss,
            bytes: bytes.to_vec(),
        },
        payload,
    ))
}

/// The family a Verify reading roots in: the Valid first bundles name at most
/// one family (every Valid bundle is read), or only the PINNED anchor's.
/// (`genesis::store_root_family`, which is private there.)
fn root_choice(r: &LineageReading) -> RootChoice<'_> {
    let firsts: Vec<&GenesisPlacement> = r
        .objects
        .iter()
        .filter_map(|o| o.reading.verdict.placement())
        .filter(|p| p.prev.is_none())
        .collect();
    let families: BTreeSet<&str> = firsts.iter().map(|p| p.family_key_id.as_str()).collect();
    if families.len() < 2 {
        return RootChoice::Every;
    }
    let Anchor::ObjectId(pinned) = reader_anchor() else {
        return RootChoice::Unresolved;
    };
    match firsts.iter().find(|p| p.object_id == pinned) {
        Some(p) => RootChoice::Family(p.family_key_id.as_str()),
        None => RootChoice::Unresolved,
    }
}

/// What Verify's reader says of every held bundle voice, with the held voices
/// by object.
struct Lineage {
    legacy: GenesisInForce,
    not_counted: Vec<RowId>,
    voices: BTreeMap<RowId, Vec<(HeldObject, Value)>>,
}

/// v62.5.0 — **the lineage readings already made**, by a digest of their
/// whole input ([`lineage_key`]). `read_lineage` is pure (no clock, no I/O),
/// so a reading is reused only for the same bytes: a new or removed bundle
/// voice, a changed named row or a new test root is another key. Every
/// audience context load reads the lineage, and Verify's reader re-verifies
/// every bundle signature (Edge measured 84 ms a load on one bundle, debug).
/// Small: cleared when full (several stores in one process, tests).
static LINEAGE_MEMO: std::sync::LazyLock<
    std::sync::Mutex<BTreeMap<[u8; 32], std::sync::Arc<Lineage>>>,
> = std::sync::LazyLock::new(Default::default);

/// The most readings [`LINEAGE_MEMO`] keeps.
const LINEAGE_MEMO_MAX: usize = 16;

/// **Test builds only.** How many times Verify's lineage reader has run in
/// this process.
#[cfg(any(test, feature = "test-anchor"))]
#[must_use]
pub fn lineage_reads() -> usize {
    usize::try_from(crate::ask::counters().lineage_reads).unwrap_or(usize::MAX)
}

/// The digest of a lineage read's whole input with no anchor: the held voices
/// in the order held, the named rows by id, and the test attestation roots
/// (the baked roots are the build's). Each item is length-prefixed.
fn lineage_key(held: &[Vec<u8>], named: &BTreeMap<Digest32, Vec<u8>>) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    let mut item = |tag: u8, b: &[u8]| {
        h.update([tag]);
        h.update(u64::try_from(b.len()).unwrap_or(u64::MAX).to_be_bytes());
        h.update(b);
    };
    item(0, b"ciris-persist lineage memo v1");
    for v in held {
        item(1, v);
    }
    for (id, v) in named {
        item(2, id);
        item(3, v);
    }
    for r in crate::federation::edition2::genesis::test_attestation_roots() {
        item(4, &r);
    }
    h.finalize().into()
}

async fn lineage<D>(dir: &D, anchor: Option<&Anchor>) -> Result<std::sync::Arc<Lineage>, RootError>
where
    D: FederationDirectory + ?Sized,
{
    // v63.4.0 — the reading is a function of the held statements (and, in a
    // test build, of the roots set), so while none has changed it is the same.
    let state = match anchor {
        None => dir
            .edition2_generation()
            .await?
            .map(|g| (g.token, attestation_roots_set())),
        Some(_) => None,
    };
    if let Some(s) = &state {
        let kept = LINEAGE_AT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, l)) = kept.iter().find(|(k, _)| k == s) {
            crate::ask::counters::bump(&crate::ask::counters::LINEAGE_SHARED);
            return Ok(l.clone());
        }
    }
    let l = read_held_lineage(dir, anchor).await?;
    if let Some(s) = state {
        let mut kept = LINEAGE_AT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        kept.retain(|(k, _)| *k != s);
        kept.insert(0, (s, l.clone()));
        kept.truncate(LINEAGE_AT_MAX);
    }
    Ok(l)
}

/// The state of one store a lineage was read at: its generation token and how
/// many test roots were set.
type LineageState = ([u8; 16], usize);

/// The lineages kept by the state they were read at, newest first.
static LINEAGE_AT: std::sync::Mutex<Vec<(LineageState, std::sync::Arc<Lineage>)>> =
    std::sync::Mutex::new(Vec::new());

/// A process has one store; a test several.
const LINEAGE_AT_MAX: usize = 8;

async fn read_held_lineage<D>(
    dir: &D,
    anchor: Option<&Anchor>,
) -> Result<std::sync::Arc<Lineage>, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let held = dir.edition2_objects(GENESIS_BUNDLE_TYP).await?;
    let mut voices: BTreeMap<RowId, Vec<(HeldObject, Value)>> = BTreeMap::new();
    for v in &held {
        let (h, payload) = held_object(v)?;
        voices.entry(h.object_id).or_default().push((h, payload));
    }
    if held.is_empty() {
        return Ok(std::sync::Arc::new(Lineage {
            legacy: GenesisInForce::default(),
            not_counted: Vec::new(),
            voices,
        }));
    }
    // The rows the bundles name: the held statements by row id (a key record
    // is read as the key's OWN voice: a rotation record is one row with two).
    let mut want: BTreeSet<RowId> = BTreeSet::new();
    for g in voices.values() {
        for n in names_of(&g[0].1)
            .map_err(|e| not_presentable(Some(g[0].0.object_id), format!("{e:?}")))?
        {
            if n.role != "prev" {
                want.insert(n.row);
            }
        }
    }
    let mut named: BTreeMap<Digest32, Vec<u8>> = BTreeMap::new();
    for id in want {
        let mut vs = dir.edition2_voices(&id).await?;
        if vs.is_empty() {
            continue;
        }
        let own = vs.iter().position(|v| {
            crate::federation::edition2::ingest::is_key_record(v)
                && crate::federation::edition2::liveness::recorded_kid(v).is_some_and(|k| {
                    crate::federation::edition2::ingest::statement_kid(v) == Some(k)
                })
        });
        named.insert(id.0, vs.swap_remove(own.unwrap_or(0)));
    }
    // An anchored read roots a first bundle not held: not memoised.
    let key = anchor.is_none().then(|| lineage_key(&held, &named));
    if let Some(k) = &key {
        let memo = LINEAGE_MEMO
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(l) = memo.get(k) {
            crate::ask::counters::bump(&crate::ask::counters::LINEAGE_SHARED);
            return Ok(l.clone());
        }
    }
    crate::ask::counters::bump(&crate::ask::counters::LINEAGE_READS);
    let roots = attestation_roots();
    let reading = read_lineage(&LineageInput {
        held: &held,
        offered: &[],
        rows: &named,
        anchor,
        attestation_roots: &roots,
    });
    let legacy = in_force_of(&reading, &named, root_choice(&reading));
    let counted: BTreeSet<Digest32> = reading
        .objects
        .iter()
        .filter(|o| o.reading.verdict.placement().is_some())
        .map(|o| o.reading.object_id)
        .collect();
    let not_counted: Vec<RowId> = reading
        .objects
        .iter()
        .filter(|o| o.held && !counted.contains(&o.reading.object_id))
        .map(|o| RowId(o.reading.object_id))
        .collect();
    let l = std::sync::Arc::new(Lineage {
        legacy,
        not_counted,
        voices,
    });
    if let Some(k) = key {
        let mut memo = LINEAGE_MEMO
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if memo.len() >= LINEAGE_MEMO_MAX {
            memo.clear();
        }
        memo.insert(k, l.clone());
    }
    Ok(l)
}

/// The valid bundles of a reading, presented, with each one's `asserted_at`.
fn present_valid(l: &Lineage) -> Result<(Vec<PBundle>, BTreeMap<Id, i64>), RootError> {
    let mut bundles: Vec<PBundle> = Vec::with_capacity(l.legacy.valid.len());
    let mut asserted_ms: BTreeMap<Id, i64> = BTreeMap::new();
    for p in &l.legacy.valid {
        let oid = RowId(p.object_id);
        let group = l
            .voices
            .get(&oid)
            .ok_or_else(|| not_presentable(Some(oid), "a valid bundle with no held voice"))?;
        let held: Vec<HeldObject> = group.iter().map(|(h, _)| h.clone()).collect();
        bundles.push(
            PBundle::from_object(&held, &BundleCtx::default())
                .map_err(|e| not_presentable(Some(oid), e.to_string()))?,
        );
        let ms = group[0]
            .1
            .get_text("asserted_at")
            .and_then(Value::as_i64)
            .ok_or_else(|| not_presentable(Some(oid), "a bundle states no asserted_at"))?;
        asserted_ms.insert(oid, ms);
    }
    Ok((bundles, asserted_ms))
}

/// The root lane's inputs as this node holds them: the valid bundles
/// presented, every held holder revocation, and the node's reader. What a
/// reading of the root lane beside [`in_force`] is asked over (v62.0.3: the
/// steward purge's count, `crate::ask::steward`). No grant and no halt is
/// presented.
pub struct RootLane {
    /// The valid bundles, presented.
    pub bundles: Vec<PBundle>,
    /// Every held own-revocation of a seated holder key.
    pub revocations: HolderRevocations,
    /// The node's reader (anchored at the one valid bundle where none is
    /// supplied).
    pub reader: ReaderAcks,
}

impl RootLane {
    /// The crate's root over these inputs.
    #[must_use]
    pub fn root(&self) -> k5::root::Root<'_, PBundle, PGrant> {
        root_of(&self.bundles, &[], &self.revocations)
    }
}

/// [`RootLane`] on this node: `reader` as [`in_force`] takes it.
///
/// # Errors
/// [`RootError`]; [`RootError::Undecided`] with no valid bundle held.
pub async fn root_lane<D>(dir: &D, reader: Option<&ReaderAcks>) -> Result<RootLane, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let l = lineage(dir, None).await?;
    let (bundles, asserted_ms) = present_valid(&l)?;
    let reader = reader_for(&bundles, reader)?;
    let revocations = holder_revocations(dir, &bundles, &asserted_ms).await?;
    Ok(RootLane {
        bundles,
        revocations,
        reader,
    })
}

/// What the kernel answers of one held bundle's lineage (`Root::past`,
/// `Root::counted`, `Root::waits_on`), asked once per read of the held
/// bundles and never kept past it.
#[derive(Clone, Debug)]
pub(crate) struct BundleLine {
    /// The bundles behind it (`Root::past`).
    pub(crate) past: BTreeSet<Digest32>,
    /// `Root::counted` answers `Ok` for it.
    pub(crate) counted: bool,
    /// Every bundle behind it, itself included, is held (`Root::waits_on`
    /// names none of them).
    pub(crate) behind_held: bool,
}

/// **The kernel's answers about every held valid bundle's lineage**, by bundle
/// id: its past, whether it counts, and whether every bundle behind it is
/// held. Empty where no bundle is valid.
///
/// # Errors
/// [`RootError`] for a failed read or a bundle not presentable.
pub(crate) async fn bundle_lines<D>(dir: &D) -> Result<BTreeMap<Digest32, BundleLine>, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let l = lineage(dir, None).await?;
    if l.legacy.valid.is_empty() {
        return Ok(BTreeMap::new());
    }
    let (bundles, asserted_ms) = present_valid(&l)?;
    let revocations = holder_revocations(dir, &bundles, &asserted_ms).await?;
    let root = root_of(&bundles, &[], &revocations);
    let waits = |id: &Id| !root.waits_on(id).is_empty();
    Ok(bundles
        .iter()
        .map(|b| {
            let id = *b.id();
            let past = root.past(&id);
            let behind_held = !waits(&id) && !past.iter().any(waits);
            (
                id.0,
                BundleLine {
                    past: past.into_iter().map(|p| p.0).collect(),
                    counted: root.counted(&id).is_ok(),
                    behind_held,
                },
            )
        })
        .collect())
}

/// **Does the bundle `m` a manifest names descend from the bundle `g` a grant
/// names?** The one composition of the kernel's answers (`lines`,
/// [`bundle_lines`]) behind `HeldBundles::descends`:
/// 1. `m` not held: `NotHeld`.
/// 2. `m` is `g`, or `g` is behind `m`, and `m` counts: `SameOrLater`.
/// 3. `m` descends from `g` and does not count: `NotHeld` (it does not stand).
/// 4. `m` does not descend: `NotHeld` while a bundle behind `m` is not held,
///    else `Not` (an older bundle or a sibling).
///
/// No node's acceptance of `m` is asked.
pub(crate) fn descent_of(
    lines: &BTreeMap<Digest32, BundleLine>,
    m: &Digest32,
    g: &Digest32,
) -> ciris_verify_core::edition2::build_standing::Descent {
    use ciris_verify_core::edition2::build_standing::Descent;
    let Some(line) = lines.get(m) else {
        return Descent::NotHeld;
    };
    if m == g || line.past.contains(g) {
        return if line.counted {
            Descent::SameOrLater
        } else {
            Descent::NotHeld
        };
    }
    if line.behind_held {
        Descent::Not
    } else {
        Descent::NotHeld
    }
}

/// The object ids of every held bundle Verify reads Valid on this node (the
/// store's root family; the one in force and any superseded one): the bundles
/// that COUNT. No kernel input.
///
/// # Errors
/// [`RootError`].
pub async fn counted_bundles<D>(dir: &D) -> Result<BTreeSet<RowId>, RootError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(lineage(dir, None)
        .await?
        .legacy
        .valid
        .iter()
        .map(|p| RowId(p.object_id))
        .collect())
}

/// Every held revocation of a seated holder key of `bundles`, presented once
/// per voice (`revocation_of`; the crate keeps the key's own), for EVERY root
/// call (KERNEL_ANSWERS_SEAT sections 16 and
/// 17). A held revocation row not yet presentable is waited on.
pub(crate) async fn holder_revocations<D>(
    dir: &D,
    bundles: &[PBundle],
    asserted_ms: &BTreeMap<Id, i64>,
) -> Result<HolderRevocations, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let holders: BTreeSet<Key> = bundles
        .iter()
        .flat_map(|b| b.holders().iter().cloned())
        .collect();
    let rev = family_id("key:revocation");
    // v62.7.0 (CIRISPersist#1330) — each holder's revocations by the
    // `(sub, family)` index, no scan.
    let mut ids: Vec<RowId> = Vec::new();
    for h in &holders {
        ids.extend(rows::rows_about_in_family(dir, &rev, h).await?);
    }
    ids.sort_unstable();
    ids.dedup();
    let ctx = RevocationCtx {
        is_holder_key: true,
        named_bundles: asserted_ms
            .iter()
            .map(|(id, ms)| NamedBundle {
                id: *id,
                asserted_at_ms: *ms,
            })
            .collect(),
        newest_in_one_line: None,
    };
    let mut out = Vec::new();
    let mut lacks = Vec::new();
    for id in ids {
        match rows::load_row(dir, &id).await? {
            Loaded::Row(row) => {
                if let Some(o) = revocation_of(&row, &ctx)
                    .map_err(|e| not_presentable(Some(id), format!("{e:?}")))?
                {
                    out.push(o.revocation);
                    out.extend(o.further);
                }
            }
            Loaded::Absent | Loaded::NotPresentable { .. } => lacks.push(id),
            // v62.8.0 — found by the holder's index: not a voice yet, skipped.
            Loaded::Object { .. } | Loaded::Unproven { .. } => {}
        }
    }
    if !lacks.is_empty() {
        return Err(RootError::Waiting {
            lacks,
            not_presentable: Vec::new(),
        });
    }
    Ok(if out.is_empty() {
        HolderRevocations::NoneHeld
    } else {
        HolderRevocations::Presented(out)
    })
}

/// The valid bundles of a lineage reading, presented, and every held
/// own-revocation of their holders' keys (never omitted: an empty list is
/// fail-open, so "none held" is stated as such).
async fn presented_bundles<D>(
    dir: &D,
    l: &Lineage,
) -> Result<(Vec<PBundle>, HolderRevocations), RootError>
where
    D: FederationDirectory + ?Sized,
{
    let mut bundles: Vec<PBundle> = Vec::with_capacity(l.legacy.valid.len());
    let mut asserted_ms: BTreeMap<Id, i64> = BTreeMap::new();
    for p in &l.legacy.valid {
        let oid = RowId(p.object_id);
        let group = l
            .voices
            .get(&oid)
            .ok_or_else(|| not_presentable(Some(oid), "a valid bundle with no held voice"))?;
        let held: Vec<HeldObject> = group.iter().map(|(h, _)| h.clone()).collect();
        bundles.push(
            PBundle::from_object(&held, &BundleCtx::default())
                .map_err(|e| not_presentable(Some(oid), e.to_string()))?,
        );
        let ms = group[0]
            .1
            .get_text("asserted_at")
            .and_then(Value::as_i64)
            .ok_or_else(|| not_presentable(Some(oid), "a bundle states no asserted_at"))?;
        asserted_ms.insert(oid, ms);
    }
    let held_revocations = holder_revocations(dir, &bundles, &asserted_ms).await?;
    Ok((bundles, held_revocations))
}

/// What the crate says of one root grant for a reader
/// ([`grant_in_force`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantReading {
    /// The grant row.
    pub grant: RowId,
    /// The key the grant confers on (the row's `sub`).
    pub to: Key,
    /// The one duty word of its `scope` (as the charter names it).
    pub duty: String,
    /// The grant's `projects` set (a build pipeline's grant); empty when the
    /// row states none.
    pub projects: Vec<String>,
    /// `Ok`: the crate says the grant resolves for the reader
    /// (`Root::grant_in_force`). `Err`: the crate's reason.
    pub in_force: Result<(), &'static str>,
    /// Where it does not resolve yet: the row the crate waits on
    /// (`Root::grant_waits`).
    pub waits_on: Option<RowId>,
    /// Every voice the grant holds: its own signers and the signers of the
    /// cosignatures held since (`Root::grant_voices`).
    pub voices: BTreeSet<Key>,
}

/// **A root grant (`trust:confers:v1`, counted by the accord's holders),
/// asked of the crate** for `reader`: the grant row is presented
/// (`present::root::grant_of`) with the held bundles and the holders'
/// revocations, and `k5::root::Root::grant_in_force` answers. Presented as
/// the Kernel ruled (2026-12-01) for a grant that names no room: its scope is
/// the bundle it names (`refs.head`), and every held voice is an issuance
/// voice (the crate unions a grant's voices). Persist decides nothing here.
///
/// # Errors
/// [`RootError`]: a failed read, a row that is no root grant (or has not one
/// duty), no bundle valid, or no reader anchored in the lineage.
pub async fn grant_in_force<D>(
    dir: &D,
    reader: Option<&ReaderAcks>,
    grant: &RowId,
) -> Result<GrantReading, RootError>
where
    D: FederationDirectory + ?Sized,
{
    use k5::root::RootGrant as _;
    let row = match rows::load_row(dir, grant).await? {
        Loaded::Row(r) => r,
        Loaded::Absent | Loaded::NotPresentable { .. } | Loaded::Unproven { .. } => {
            return Err(RootError::Waiting {
                lacks: vec![*grant],
                not_presentable: Vec::new(),
            })
        }
        Loaded::Object { .. } => {
            return Err(not_presentable(Some(*grant), "a signed object, not a row"))
        }
    };
    let l = lineage(dir, None).await?;
    if l.legacy.valid.is_empty() {
        return Err(undecided("no bundle is valid"));
    }
    let (bundles, held_revocations) = presented_bundles(dir, &l).await?;
    let rd = reader_for(&bundles, reader)?;
    let head = row
        .refs
        .iter()
        .find(|n| n.role == "head")
        .map(|n| n.row)
        .ok_or_else(|| not_presentable(Some(*grant), "a root grant names no refs.head"))?;
    let ctx = crate::present::root::RootCtx {
        room: Some(head),
        room_token: None,
        issuance: Some(row.voices.iter().map(|v| v.statement_id).collect()),
    };
    let projects: Vec<String> = row
        .payload
        .as_ref()
        .and_then(|p| p.get_text("projects"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_text)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let g = crate::present::root::grant_of(&row, &ctx, &held_revocations)
        .map_err(|e| not_presentable(Some(*grant), e.to_string()))?;
    let grants = vec![g];
    let root = root_of(&bundles, &grants, &held_revocations);
    let g = &grants[0];
    Ok(GrantReading {
        grant: *grant,
        to: g.to().clone(),
        duty: g.duty().clone(),
        projects,
        in_force: root.grant_in_force(grant, &rd),
        waits_on: root.grant_waits(grant, &rd),
        voices: root.grant_voices(grant),
    })
}

/// v63.4.0 -- the root as the Kernel reads it, with the held `grants`: what
/// [`crate::ask::manifest_standing`] presents.
pub(crate) struct PresentedRoot {
    /// The valid bundles.
    pub(crate) bundles: Vec<PBundle>,
    /// The grants asked for that are held and presentable.
    pub(crate) grants: Vec<PGrant>,
    revocations: HolderRevocations,
    /// The reader the answers are for.
    pub(crate) reader: ReaderAcks,
}

impl PresentedRoot {
    /// The Kernel's root over what is presented.
    pub(crate) fn root(&self) -> k5::root::Root<'_, PBundle, PGrant> {
        root_of(&self.bundles, &self.grants, &self.revocations)
    }
}

/// [`PresentedRoot`] for `reader` (as [`grant_in_force`] reads it). A grant
/// that is not held or not presentable is left out: the Kernel waits on it.
///
/// # Errors
/// [`RootError`]: a failed read, no bundle valid, or no reader anchored.
pub(crate) async fn presented_with<D>(
    dir: &D,
    reader: Option<&ReaderAcks>,
    grants: &BTreeSet<RowId>,
) -> Result<PresentedRoot, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let l = lineage(dir, None).await?;
    if l.legacy.valid.is_empty() {
        return Err(undecided("no bundle is valid"));
    }
    let (bundles, revocations) = presented_bundles(dir, &l).await?;
    let reader = reader_for(&bundles, reader)?;
    let mut out = Vec::new();
    for id in grants {
        let Loaded::Row(row) = rows::load_row(dir, id).await? else {
            continue;
        };
        let Some(head) = row.refs.iter().find(|n| n.role == "head").map(|n| n.row) else {
            continue;
        };
        let ctx = crate::present::root::RootCtx {
            room: Some(head),
            room_token: None,
            issuance: Some(row.voices.iter().map(|v| v.statement_id).collect()),
        };
        if let Ok(g) = crate::present::root::grant_of(&row, &ctx, &revocations) {
            out.push(g);
        }
    }
    Ok(PresentedRoot {
        bundles,
        grants: out,
        revocations,
        reader,
    })
}

/// The reader for `valid` bundles: the node's acknowledgements, or, with none
/// supplied, a reader with no acknowledgements at the node's anchor
/// ([`reader_anchor`]) where that names a valid bundle: a node that
/// acknowledged nothing reads at its anchor.
///
/// # Errors
/// [`RootError::Undecided`] (`genesis_bundle_not_anchored`) with several valid
/// bundles, no reader, and an anchor that names none of them.
pub fn reader_for(valid: &[PBundle], reader: Option<&ReaderAcks>) -> Result<ReaderAcks, RootError> {
    if let Some(r) = reader {
        return Ok(r.clone());
    }
    match valid {
        [] => Err(undecided("no bundle is valid")),
        [one] => Ok(ReaderAcks {
            anchor: Some(*one.id()),
            thumbs: None,
            acks: Vec::new(),
            after: None,
        }),
        // The reader of a node that acknowledged nothing reads at the anchor
        // its trust edge names; a store holding none of that is refused.
        _ => match reader_anchor() {
            Anchor::ObjectId(x) if valid.iter().any(|b| *b.id() == RowId(x)) => Ok(ReaderAcks {
                anchor: Some(RowId(x)),
                thumbs: None,
                acks: Vec::new(),
                after: None,
            }),
            _ => Err(undecided(
                "genesis_bundle_not_anchored: several bundles held and the node's anchor names \
                 none of them",
            )),
        },
    }
}

/// The genesis in force on this node, as Verify reads the held voices and the
/// kernel's root lane reads the valid bundles. No halt scan
/// ([`Halts::NotRead`]).
///
/// `reader` is the node's acknowledgements (see the module doc); `anchor` is
/// Verify's anchor for a first bundle not held (none: nothing new is rooted).
///
/// # Errors
/// [`RootError`].
pub async fn in_force<D>(
    dir: &D,
    reader: Option<&ReaderAcks>,
    anchor: Option<&Anchor>,
) -> Result<RootInForce, RootError>
where
    D: FederationDirectory + ?Sized,
{
    in_force_inner(dir, reader, anchor, false).await
}

/// [`in_force`] and the halts: every held row of [`HALT_FAMILY`] is presented
/// and the crate says whether it halts. SLOW(lead): a full scan.
///
/// # Errors
/// [`RootError`].
pub async fn in_force_with_halts<D>(
    dir: &D,
    reader: Option<&ReaderAcks>,
    anchor: Option<&Anchor>,
) -> Result<RootInForce, RootError>
where
    D: FederationDirectory + ?Sized,
{
    in_force_inner(dir, reader, anchor, true).await
}

async fn in_force_inner<D>(
    dir: &D,
    reader: Option<&ReaderAcks>,
    anchor: Option<&Anchor>,
    with_halts: bool,
) -> Result<RootInForce, RootError>
where
    D: FederationDirectory + ?Sized,
{
    let l = lineage(dir, anchor).await?;
    let mut out = RootInForce {
        bundle: None,
        heads: Vec::new(),
        lineage: None,
        family_key_id: None,
        holders: BTreeSet::new(),
        seats: Vec::new(),
        lacks: Vec::new(),
        held_not_counted: l.not_counted.clone(),
        suites: k5::suites::Suites::default_set(),
        halts: if with_halts {
            Halts::Held(Vec::new())
        } else {
            Halts::NotRead
        },
        legacy: l.legacy.clone(),
    };
    if l.legacy.valid.is_empty() {
        return Ok(out);
    }
    let (bundles, held_revocations) = presented_bundles(dir, &l).await?;
    let rd = reader_for(&bundles, reader)?;
    // halts
    let mut grants: Vec<PGrant> = Vec::new();
    if with_halts {
        // v62.7.0 (CIRISPersist#1330) — the family's index, no scan.
        for id in &rows::rows_by_family(dir, HALT_FAMILY).await? {
            match rows::load_row(dir, id).await? {
                Loaded::Row(row) => grants.push(
                    PGrant::halt(&row).map_err(|e| not_presentable(Some(*id), format!("{e:?}")))?,
                ),
                Loaded::Absent | Loaded::NotPresentable { .. } => {
                    return Err(RootError::Waiting {
                        lacks: vec![*id],
                        not_presentable: Vec::new(),
                    })
                }
                // v62.8.0 — found by the family index: not a voice yet.
                Loaded::Object { .. } | Loaded::Unproven { .. } => {}
            }
        }
    }
    let root = root_of(&bundles, &grants, &held_revocations);
    let Some((holders, seats)) = root.in_force(&rd) else {
        return Err(undecided(
            "the reader is not anchored in the bundle lineage",
        ));
    };
    out.suites = root.suites_in_force(&rd, &k5::suites::Suites::default_set());
    let mut heads = root
        .heads(&rd)
        .ok_or_else(|| undecided("the reader is not anchored in the bundle lineage"))?;
    heads.sort();
    for h in &heads {
        if let Err(why) = root.counted(h) {
            return Err(RootError::Undecided {
                what: format!("the bundle in force does not count: {why}"),
                row: Some(*h),
            });
        }
    }
    if with_halts {
        let held: Vec<(RowId, bool)> = grants
            .iter()
            .map(|g| (g.row().id, root.halt_in_force(&g.row().id, &rd).is_ok()))
            .collect();
        out.halts = Halts::Held(held);
    }
    out.holders = holders;
    out.heads = heads.clone();
    if let [head] = heads.as_slice() {
        out.bundle = Some(*head);
        if let Some(b) = bundles.iter().find(|b| b.id() == head) {
            out.lineage = Some(*b.family());
        }
        if let Some(p) = l.legacy.valid.iter().find(|p| RowId(p.object_id) == *head) {
            out.family_key_id = Some(p.family_key_id.clone());
        }
        // each seat's binding: the head bundle's cited route of the seat key
        let payload = &l.voices[head][0].1;
        let cites: Vec<RowId> = names_of(payload)
            .map_err(|e| not_presentable(Some(*head), format!("{e:?}")))?
            .into_iter()
            .filter(|n| n.role == "also:cites")
            .map(|n| n.row)
            .collect();
        let mut routes: BTreeMap<Key, BTreeSet<RowId>> = BTreeMap::new();
        for id in cites {
            match rows::load_row(dir, &id).await? {
                Loaded::Absent | Loaded::NotPresentable { .. } | Loaded::Unproven { .. } => {
                    out.lacks.push(id)
                }
                Loaded::Object { .. } => {}
                Loaded::Row(row) => {
                    let pr = PRoute::new(*row, 0, false)
                        .map_err(|e| not_presentable(Some(id), e.to_string()))?;
                    if let Some(r) = pr.route() {
                        routes.entry(r.node_key.clone()).or_default().insert(id);
                    }
                }
            }
        }
        for key in seats {
            let binding = match routes
                .get(&key)
                .map(|s| s.iter().copied().collect::<Vec<_>>())
            {
                None => None,
                Some(v) if v.len() == 1 => Some(v[0]),
                Some(_) => {
                    return Err(undecided(
                        "the bundle in force cites several routes of one seat",
                    ))
                }
            };
            out.seats.push(SeatInForce { key, binding });
        }
    } else {
        // several heads: the seats the crate answers, no single bundle to
        // read a binding from
        out.seats = seats
            .into_iter()
            .map(|key| SeatInForce { key, binding: None })
            .collect();
    }
    Ok(out)
}

/// The old [`GenesisInForce`] from the answer. See the module doc for each
/// field's source.
#[must_use]
pub fn to_genesis_in_force(r: &RootInForce) -> GenesisInForce {
    let mut g = r.legacy.clone();
    g.head = None;
    g.common = None;
    let tips: Vec<&GenesisPlacement> = r
        .heads
        .iter()
        .filter_map(|h| g.valid.iter().find(|p| RowId(p.object_id) == *h))
        .collect();
    if let [one] = tips.as_slice() {
        if g.forks.is_empty() {
            g.head = Some((*one).clone());
        }
    }
    if let Some(first) = tips.first() {
        let seat_keys: BTreeSet<&Key> = r.seats.iter().map(|s| &s.key).collect();
        g.common = Some(TipsInCommon {
            tips: tips.iter().map(|p| p.object_id).collect(),
            holders: first
                .holders
                .iter()
                .filter(|h| r.holders.contains(&h.identity_ref))
                .cloned()
                .collect(),
            seats: first
                .seats
                .iter()
                .filter(|s| seat_keys.contains(&s.identity_ref))
                .cloned()
                .collect(),
        });
    }
    g
}

#[cfg(test)]
mod descent_tests {
    use super::{descent_of, BundleLine};
    use ciris_verify_core::edition2::build_standing::Descent;
    use std::collections::{BTreeMap, BTreeSet};

    fn id(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn line(past: &[u8], counted: bool, behind_held: bool) -> BundleLine {
        BundleLine {
            past: past.iter().map(|n| id(*n)).collect::<BTreeSet<_>>(),
            counted,
            behind_held,
        }
    }

    fn lines() -> BTreeMap<[u8; 32], BundleLine> {
        // 1 <- 2 (counted), 1 <- 3 (sibling of 2), 1 <- 4 (not counted),
        // 5 names a predecessor that is not held.
        BTreeMap::from([
            (id(1), line(&[], true, true)),
            (id(2), line(&[1], true, true)),
            (id(3), line(&[1], true, true)),
            (id(4), line(&[1], false, true)),
            (id(5), line(&[], true, false)),
        ])
    }

    #[test]
    fn a_manifest_names_the_bundle_in_force_when_it_is_signed() {
        let l = lines();
        assert_eq!(descent_of(&l, &id(9), &id(1)), Descent::NotHeld);
        assert_eq!(descent_of(&l, &id(1), &id(1)), Descent::SameOrLater);
        assert_eq!(descent_of(&l, &id(2), &id(1)), Descent::SameOrLater);
        assert_eq!(descent_of(&l, &id(4), &id(1)), Descent::NotHeld);
        assert_eq!(descent_of(&l, &id(1), &id(2)), Descent::Not);
        assert_eq!(descent_of(&l, &id(3), &id(2)), Descent::Not);
        assert_eq!(descent_of(&l, &id(5), &id(1)), Descent::NotHeld);
    }
}

#[cfg(test)]
mod waited_row_tests {
    use super::{not_presentable, undecided, RootError};
    use crate::federation::edition2::names::RowId;

    fn id(n: u8) -> [u8; 32] {
        [n; 32]
    }

    #[test]
    fn a_waiting_read_names_the_least_row_it_waits_on() {
        let w = RootError::Waiting {
            lacks: vec![RowId(id(7)), RowId(id(3))],
            not_presentable: vec![(RowId(id(2)), "why".into()), (RowId(id(9)), "why".into())],
        };
        assert_eq!(w.waited_row(), Some(RowId(id(2))));
        let held_only = RootError::Waiting {
            lacks: Vec::new(),
            not_presentable: vec![(RowId(id(5)), "why".into())],
        };
        assert_eq!(held_only.waited_row(), Some(RowId(id(5))));
        let lacks_only = RootError::Waiting {
            lacks: vec![RowId(id(4))],
            not_presentable: Vec::new(),
        };
        assert_eq!(lacks_only.waited_row(), Some(RowId(id(4))));
        let none = RootError::Waiting {
            lacks: Vec::new(),
            not_presentable: Vec::new(),
        };
        assert_eq!(none.waited_row(), None);
        assert_eq!(undecided("x").waited_row(), None);
        assert_eq!(not_presentable(Some(RowId(id(1))), "x").waited_row(), None);
    }
}
