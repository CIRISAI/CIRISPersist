//! v63.4.0 (CC 3.1.2.1, CC 4.2.1, CC 2.4.1.1) -- **whether a manifest row
//! stands, asked of the Kernel** (`manifest::stands_held`).
//!
//! The answer is a function of the held rows, so the Kernel gives it. Persist
//! presents: the manifest row, the rows of its slot and the rows it cites
//! (each read by Verify's row reader, which parses and checks a row's own
//! signature and shape), the acceptances and declines of the grants they
//! stand on, those rows' withdrawals, the owner bindings of the signer, the
//! receipts, the bundles, the node's reader, and the raw facts of each blob.
//! It works out no line of the verdict.
//!
//! A part that was cut at a cap, or that holds a row whose key's standing
//! cannot be told yet, is presented as not whole: the Kernel then waits.

use crate::ask::accord_root::directory_reader;
use crate::ask::authority::{self, Speaks};
use crate::ask::root::{self, RootError};
use crate::ask::rows::{self, Loaded};
use crate::federation::edition2::names::{single, RowId};
use crate::federation::{BlobStorage, FederationDirectory};
use crate::present::k5::manifest::{self as km, Blob, Kind, ManifestRow, Part, Verdict};
use crate::present::k5::root::{Identity, RootBundle};
use crate::present::k5::standing::{self, StandingRow};
use crate::present::k5::withdraws::{Parties, WithdrawRow};
use crate::present::{Id, Key, PRow};
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::build_standing as bs;
use std::collections::{BTreeMap, BTreeSet};

/// The most rows read for one verdict; past it the answer waits.
const ROWS_CAP: usize = 1024;

/// The Kernel's answer for one manifest row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManifestVerdict {
    /// Every line of CC 3.1.2.1 holds.
    Stands,
    /// A held row is the wrong one.
    Refused {
        /// The row that failed: the row asked about, or one it cites.
        row: RowId,
        /// The verdict table's token.
        token: &'static str,
        /// For an equivocation or a supersession, the other row.
        other: Option<RowId>,
    },
    /// Nothing held is wrong and these are needed: `(part, row)`.
    Waits(Vec<(&'static str, RowId)>),
    /// The node's own reader cannot be told (no bundle is valid, or its
    /// anchor names none of several): the token.
    Undecided(String),
}

impl ManifestVerdict {
    /// Whether the row stands.
    #[must_use]
    pub fn stands(&self) -> bool {
        matches!(self, Self::Stands)
    }

    /// `stands`, `refused:{token}`, `waiting:{part+part}` or
    /// `undecided:{token}`.
    #[must_use]
    pub fn token(&self) -> String {
        match self {
            Self::Stands => "stands".into(),
            Self::Refused { token, .. } => format!("refused:{token}"),
            Self::Waits(w) => {
                let parts: BTreeSet<&str> = w.iter().map(|(p, _)| *p).collect();
                format!("waiting:{}", Vec::from_iter(parts).join("+"))
            }
            Self::Undecided(t) => format!("undecided:{t}"),
        }
    }
}

/// The Kernel's answer, and whether every blob it needed was compared.
#[derive(Clone, Debug)]
pub(crate) struct Asked {
    pub(crate) verdict: ManifestVerdict,
    pub(crate) blob_checked: bool,
}

/// A row as `manifest::HeldRow` reads it. Keys are the identities rows speak
/// for (`author`, else the signing key), never a device's key.
#[derive(Clone, Debug)]
struct MRow {
    id: Id,
    party: Key,
    manifest: Option<Box<bs::BuildRow>>,
    kind: standing::Kind,
    head: Option<Id>,
    on: Option<Id>,
    cites: Option<Vec<Id>>,
    node: Option<Key>,
    owner: Option<Key>,
    cosigned: bool,
    withdraws: Option<Id>,
    decline: bool,
    sub: Option<Key>,
    answers: Option<Id>,
    voices: Vec<Key>,
    lifts: bool,
    family: Option<String>,
}

impl MRow {
    fn bare(id: Id, party: Key, kind: standing::Kind) -> Self {
        MRow {
            id,
            party,
            manifest: None,
            kind,
            head: None,
            on: None,
            cites: None,
            node: None,
            owner: None,
            cosigned: true,
            withdraws: None,
            decline: false,
            sub: None,
            answers: None,
            voices: Vec::new(),
            lifts: false,
            family: None,
        }
    }

    fn of_manifest(b: bs::BuildRow, family: &str) -> Self {
        let mut r = MRow::bare(RowId(b.row.row_id), b.row.iss.clone(), standing::Kind::Act);
        r.head = Some(RowId(b.head));
        r.on = b.stands_on.map(RowId);
        r.family = Some(crate::present::audience::registry_pattern(family));
        r.manifest = Some(Box::new(b));
        r
    }

    /// The manifest row, read only where `is_manifest` (the Kernel's own
    /// contract: only then are the `ManifestRow` facts read).
    fn m(&self) -> &bs::BuildRow {
        self.manifest.as_deref().expect("a manifest row")
    }
}

impl ManifestRow for MRow {
    type Id = Id;
    type Key = Key;
    fn id(&self) -> &Id {
        &self.id
    }
    fn kind(&self) -> Kind {
        match self.m().kind {
            bs::ManifestKind::Build => Kind::Build,
            bs::ManifestKind::FileTree => Kind::Tree,
            bs::ManifestKind::Approval => Kind::Approval,
        }
    }
    fn signer(&self) -> &Key {
        &self.party
    }
    fn project(&self) -> Option<&str> {
        let m = self.m();
        (m.kind != bs::ManifestKind::Approval).then_some(m.project.as_str())
    }
    fn version(&self) -> Option<&str> {
        let m = self.m();
        (m.kind != bs::ManifestKind::Approval).then_some(m.version.as_str())
    }
    fn target(&self) -> &str {
        &self.m().target
    }
    fn head(&self) -> Id {
        RowId(self.m().head)
    }
    fn stands_on(&self) -> Option<Id> {
        self.m().stands_on.map(RowId)
    }
    fn cites(&self) -> Vec<Id> {
        self.m().cites.iter().copied().map(RowId).collect()
    }
    fn supersedes(&self) -> Option<Id> {
        self.manifest.as_ref()?.superseding.map(RowId)
    }
    fn same_descriptor(&self, other: &Self) -> bool {
        let (a, b) = (self.m(), other.m());
        if a.kind == bs::ManifestKind::Approval {
            a.evidence_refs == b.evidence_refs
        } else {
            a.manifest_hash == b.manifest_hash && a.manifest_size == b.manifest_size
        }
    }
    fn manifest_size(&self) -> u64 {
        self.m().manifest_size
    }
    fn manifest_hash(&self) -> &[u8] {
        &self.m().manifest_hash
    }
    fn evidence_refs(&self) -> Vec<&[u8]> {
        self.m().evidence_refs.iter().map(|d| &d[..]).collect()
    }
}

impl StandingRow for MRow {
    type Id = Id;
    type Key = Key;
    fn id(&self) -> &Id {
        &self.id
    }
    fn kind(&self) -> standing::Kind {
        self.kind
    }
    fn signer(&self) -> &Key {
        &self.party
    }
    fn head(&self) -> Option<&Id> {
        self.head.as_ref()
    }
    fn on(&self) -> Option<&Id> {
        self.on.as_ref()
    }
    fn cites(&self) -> Option<&[Id]> {
        self.cites.as_deref()
    }
    fn node(&self) -> Option<&Key> {
        self.node.as_ref()
    }
    fn owner(&self) -> Option<&Key> {
        self.owner.as_ref()
    }
    fn lifts(&self) -> bool {
        self.lifts
    }
    fn cosigned_by_key(&self) -> bool {
        self.cosigned
    }
}

impl WithdrawRow for MRow {
    type Id = Id;
    type Key = Key;
    fn id(&self) -> &Id {
        &self.id
    }
    fn signer(&self) -> &Key {
        &self.party
    }
    fn head(&self) -> Option<&Id> {
        self.head.as_ref()
    }
    fn family(&self) -> Option<&str> {
        self.family.as_deref()
    }
}

impl km::HeldRow for MRow {
    fn is_manifest(&self) -> bool {
        self.manifest.is_some()
    }
    fn withdraws(&self) -> Option<&Id> {
        self.withdraws.as_ref()
    }
    fn is_decline(&self) -> bool {
        self.decline
    }
    fn sub(&self) -> Option<&Key> {
        self.sub.as_ref()
    }
    fn answers(&self) -> Option<&Id> {
        self.answers.as_ref()
    }
    fn voices(&self) -> Vec<&Key> {
        self.voices.iter().collect()
    }
}

/// What has been gathered for one verdict.
struct Gather<'d, D: ?Sized> {
    dir: &'d D,
    rows: BTreeMap<Id, MRow>,
    blobs: BTreeMap<Id, Blob>,
    /// Acceptances not placed at `federation`.
    misplaced: BTreeSet<Id>,
    grants: BTreeSet<Id>,
    /// The parts that are not whole.
    bounded: Vec<Part>,
}

fn party_of(r: &PRow) -> Key {
    r.author.clone().unwrap_or_else(|| r.signer.clone())
}

impl<D> Gather<'_, D>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    fn bound(&mut self, p: Part) {
        if !self.bounded.contains(&p) {
            self.bounded.push(p);
        }
    }

    async fn load(&self, id: &Id) -> Result<Option<Box<PRow>>, RootError> {
        Ok(match rows::load_row(self.dir, id).await? {
            Loaded::Row(r) => Some(r),
            _ => None,
        })
    }

    /// The row `id` as Verify's reader for its family reads it; `None` where
    /// it is not held, is no manifest row, or does not read as valid.
    async fn manifest(&self, id: &Id) -> Result<Option<MRow>, RootError> {
        let voices = self.dir.edition2_voices(id).await?;
        let Some(first) = voices.first() else {
            return Ok(None);
        };
        let Ok(decoded) = rows::decode_statement(first) else {
            return Ok(None);
        };
        let fam = ciris_verify_core::namespace_match::family_id;
        let kind = if decoded.family == fam(super::builds::BUILD_MANIFEST_FAMILY) {
            bs::ManifestKind::Build
        } else if decoded.family == fam(super::file_trees::FILE_MANIFEST_FAMILY) {
            bs::ManifestKind::FileTree
        } else {
            bs::ManifestKind::Approval
        };
        let all: Vec<&[u8]> = voices.iter().map(Vec::as_slice).collect();
        let keys = crate::ask::admit::key_directory_over(self.dir, &all).await?;
        Ok(all
            .iter()
            .find_map(|v| match bs::read_manifest_row(kind, v, &keys) {
                bs::Reading::Valid(b) => Some(MRow::of_manifest(b, &decoded.family)),
                _ => None,
            }))
    }

    /// The raw facts of a manifest row's blob. The codec is Verify's.
    async fn blob_of(&self, b: &bs::BuildRow) -> Result<Blob, RootError> {
        use sha2::{Digest as _, Sha256};
        let digests: Vec<[u8; 32]> = if b.kind == bs::ManifestKind::Approval {
            b.evidence_refs.clone()
        } else {
            vec![b.manifest_hash]
        };
        for d in digests {
            let bytes = match self.dir.get_blob(&d).await {
                Ok(Some(crate::federation::blobs::BlobBody::Inline(bytes))) => bytes,
                Ok(_) => continue,
                Err(e) => {
                    return Err(RootError::Directory(Box::new(
                        crate::federation::Error::Backend(format!("manifest blob: {e}")),
                    )))
                }
            };
            let read = match b.kind {
                bs::ManifestKind::Build => {
                    ciris_verify_core::edition2::build_manifest::decode(&bytes)
                        .map(|m| (m.project.clone(), m.version.clone(), m.target.clone()))
                        .map_err(|e| e.token())
                }
                _ => ciris_verify_core::edition2::file_manifest::decode(&bytes)
                    .map(|m| (m.project.clone(), m.version.clone(), m.target.clone()))
                    .map_err(|e| e.token()),
            };
            let (codec, names) = match read {
                Ok(n) => (None, Some(n)),
                Err(token) => (Some(token), None),
            };
            let (project, version, target) = match names {
                Some((p, v, t)) => (Some(p), Some(v), Some(t)),
                None => (None, None, None),
            };
            return Ok(Blob::Held {
                len: bytes.len() as u64,
                digest: Sha256::digest(&bytes).to_vec(),
                codec,
                project,
                version,
                target,
            });
        }
        Ok(Blob::NotHeld)
    }

    /// Every held withdrawal of `target` whose key speaks for a person, in
    /// that person's name.
    async fn withdrawals(&mut self, target: &Id, part: Part) -> Result<(), RootError> {
        let ws = crate::ask::withdrawals::withdrawals_naming(self.dir, target).await?;
        let refs: Vec<&PRow> = ws.iter().collect();
        let speaks = authority::speak_for_authors(self.dir, &refs, &[*target]).await?;
        for (w, s) in ws.iter().zip(speaks) {
            let party = match s {
                Speaks::Yes { party } => party,
                Speaks::No => continue,
                Speaks::NotYet { .. } => {
                    self.bound(part);
                    continue;
                }
            };
            let mut r = MRow::bare(w.id, party, standing::Kind::Other);
            r.withdraws = Some(*target);
            r.head = single(&w.refs, "head");
            self.rows.insert(w.id, r);
        }
        Ok(())
    }

    /// The manifest row `id` with its slot, withdrawals, blob and receipts;
    /// answers the rows it cites.
    async fn manifest_and_slot(&mut self, id: &Id) -> Result<Vec<Id>, RootError> {
        let Some(row) = self.manifest(id).await? else {
            return Ok(Vec::new());
        };
        let b = row.m().clone();
        self.blobs.insert(*id, self.blob_of(&b).await?);
        self.rows.insert(*id, row);
        let mut slot = vec![*id];
        for peer in rows::rows_about_in_family(self.dir, &b.row.family, &b.row.sub).await? {
            if peer == *id || self.rows.contains_key(&peer) {
                continue;
            }
            if slot.len() > super::builds::SLOT_PEERS_CAP || self.rows.len() > ROWS_CAP {
                self.bound(Part::Slot);
                break;
            }
            let Some(p) = self.manifest(&peer).await? else {
                continue;
            };
            // An approval's project and version are its blob's: every row of
            // the family by the signer is presented, and the Kernel compares.
            let same = p.m().same_slot(&b)
                || (b.kind == bs::ManifestKind::Approval && p.party == b.row.iss);
            if !same && p.m().superseding != Some(id.0) {
                continue;
            }
            self.blobs.insert(peer, self.blob_of(p.m()).await?);
            self.rows.insert(peer, p);
            slot.push(peer);
        }
        for s in &slot {
            self.withdrawals(s, Part::Withdrawals).await?;
        }
        for n in rows::rows_naming_role(self.dir, id, "also:ack").await? {
            self.receipt(&n, id).await?;
        }
        if let Some(a) = b.stands_on {
            self.acceptance(&RowId(a)).await?;
        }
        Ok(b.cites.iter().copied().map(RowId).collect())
    }

    async fn receipt(&mut self, id: &Id, act: &Id) -> Result<(), RootError> {
        let Some(p) = self.load(id).await? else {
            self.bound(Part::Receipts);
            return Ok(());
        };
        let dim = p
            .payload
            .as_ref()
            .and_then(|v| v.get_text("dimension"))
            .and_then(Value::as_text);
        if !dim.is_some_and(|d| d.starts_with("act:ack:")) {
            return Ok(());
        }
        let mut r = MRow::bare(*id, party_of(&p), standing::Kind::Receipt);
        r.on = Some(*act);
        self.rows.insert(*id, r);
        Ok(())
    }

    /// The acceptance `id`, the grant it answers and everything held about
    /// that grant: the other answers, the withdrawals, the owner bindings.
    async fn acceptance(&mut self, id: &Id) -> Result<(), RootError> {
        if self.rows.contains_key(id) {
            return Ok(());
        }
        let Some(p) = self.load(id).await? else {
            return Ok(());
        };
        let Some(grant) = self.reply(&p) else {
            // Held and no acceptance: the Kernel refuses it by name.
            self.rows
                .insert(*id, MRow::bare(*id, party_of(&p), standing::Kind::Other));
            return Ok(());
        };
        self.withdrawals(id, Part::Answers).await?;
        if !self.grants.insert(grant) {
            return Ok(());
        }
        for n in rows::rows_naming(self.dir, &grant).await? {
            if self.rows.contains_key(&n) {
                continue;
            }
            let Some(r) = self.load(&n).await? else {
                self.bound(Part::Answers);
                continue;
            };
            if r.row_type == "withdraws" && single(&r.refs, "target") == Some(grant) {
                let mut w = MRow::bare(n, party_of(&r), standing::Kind::GrantEnd);
                w.withdraws = Some(grant);
                w.head = single(&r.refs, "head");
                w.voices = r.voices.iter().map(|v| v.iss.clone()).collect();
                w.lifts = r
                    .payload
                    .as_ref()
                    .and_then(|v| v.get_text("lifts"))
                    .is_some_and(|v| matches!(v, Value::Bool(true)));
                self.rows.insert(n, w);
            } else if self.reply(&r).is_some() {
                self.withdrawals(&n, Part::Answers).await?;
            }
        }
        let Some(g) = self.load(&grant).await? else {
            return Ok(());
        };
        self.bindings(&g.sub).await
    }

    /// Keeps `p` where it is an acceptance or a decline of a grant, and
    /// answers the grant it replies to.
    fn reply(&mut self, p: &PRow) -> Option<Id> {
        let payload = p.payload.as_ref()?;
        let dim = payload.get_text("dimension").and_then(Value::as_text)?;
        let decline = dim.starts_with("membership:decline:");
        if !decline && !dim.starts_with("membership:acceptance:") {
            return None;
        }
        let grant = single(&p.refs, "answers")?;
        let kind = if decline {
            standing::Kind::Other
        } else {
            standing::Kind::Acceptance
        };
        let mut r = MRow::bare(p.id, party_of(p), kind);
        r.decline = decline;
        r.sub = Some(p.sub.clone());
        r.answers = Some(grant);
        r.family = Some(crate::present::audience::registry_pattern(&p.family));
        if !decline {
            r.cites = Some(
                p.refs
                    .iter()
                    .filter(|n| n.role == "also:cites")
                    .map(|n| n.row)
                    .collect(),
            );
            if payload.get_text("cohort_scope").and_then(Value::as_text) != Some("federation") {
                self.misplaced.insert(p.id);
            }
        }
        self.rows.insert(p.id, r);
        Some(grant)
    }

    async fn bindings(&mut self, node: &Key) -> Result<(), RootError> {
        let family =
            ciris_verify_core::namespace_match::family_id(crate::ask::audience::OWNERSHIP_PREFIX);
        for id in rows::rows_about_in_family(self.dir, &family, node).await? {
            match rows::load_row(self.dir, &id).await? {
                Loaded::Row(p) if !matches!(p.row_type.as_str(), "withdraws" | "recants") => {
                    let mut r = MRow::bare(id, party_of(&p), standing::Kind::Binding);
                    r.node = Some(p.sub.clone());
                    r.owner = p.author.clone();
                    r.on = single(&p.refs, "target");
                    self.rows.insert(id, r);
                }
                Loaded::Row(_) => {}
                // A binding held in one voice is no binding in force and
                // nothing waits on it (CC 3.2): kept by id, not cosigned.
                _ => {
                    let mut r = MRow::bare(id, node.clone(), standing::Kind::Binding);
                    r.node = Some(node.clone());
                    r.cosigned = false;
                    self.rows.insert(id, r);
                }
            }
        }
        Ok(())
    }
}

/// **Does the manifest row `row` stand?** (CC 3.1.2.1.) The Kernel's answer
/// over everything held here.
///
/// # Errors
/// [`RootError::Directory`] and [`RootError::Gather`] for a failed read.
pub(crate) async fn ask<D>(dir: &D, row: &RowId) -> Result<Asked, RootError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let undecided = |t: String| Asked {
        verdict: ManifestVerdict::Undecided(t),
        blob_checked: false,
    };
    let reader = match directory_reader(dir).await {
        Ok(r) => r,
        Err(RootError::Undecided { what, .. }) => return Ok(undecided(what)),
        Err(e) => return Err(e),
    };
    let mut g = Gather {
        dir,
        rows: BTreeMap::new(),
        blobs: BTreeMap::new(),
        misplaced: BTreeSet::new(),
        grants: BTreeSet::new(),
        bounded: Vec::new(),
    };
    // The row and every row it cites, breadth first. A cited row past the
    // bound is not presented, so the row that cites it waits.
    let mut seen: BTreeSet<Id> = BTreeSet::new();
    let mut frontier = vec![*row];
    for _ in 0..=super::builds::CITES_DEPTH {
        let mut next = Vec::new();
        for id in frontier {
            if g.rows.len() > ROWS_CAP || !seen.insert(id) {
                continue;
            }
            let cites = g.manifest_and_slot(&id).await?;
            if cites.len() <= super::builds::CITES_CAP {
                next.extend(cites);
            }
        }
        frontier = next;
        if frontier.is_empty() {
            break;
        }
    }
    let p = match root::presented_with(dir, reader.as_ref(), &g.grants).await {
        Ok(p) => p,
        Err(RootError::Undecided { what, .. }) => return Ok(undecided(what)),
        Err(e) => return Err(e),
    };
    // The bundles, as rows of the standing (they name no head there).
    for b in &p.bundles {
        let r = MRow::bare(*RootBundle::id(b), Key::new(), standing::Kind::Bundle);
        g.rows.insert(*RootBundle::id(b), r);
    }

    // The facts the Kernel asks for synchronously.
    let mut pasts: BTreeMap<Id, rows::Past> = BTreeMap::new();
    for (id, r) in &g.rows {
        if r.kind == standing::Kind::Bundle {
            continue;
        }
        match rows::past_of(dir, id, crate::ask::withdrawals::PAST_LIMIT).await {
            Ok(past) => {
                pasts.insert(*id, past);
            }
            Err(rows::Error::PastLimit { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    let mut line: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
    for b in &p.bundles {
        let mut past: BTreeSet<Id> = BTreeSet::new();
        let mut todo: Vec<Id> = b.prev().to_vec();
        while let Some(x) = todo.pop() {
            if past.insert(x) {
                if let Some(e) = p.bundles.iter().find(|e| *RootBundle::id(*e) == x) {
                    todo.extend(e.prev());
                }
            }
        }
        line.insert(*RootBundle::id(b), past);
    }
    let past = |a: &Id, b: &Id| -> Result<bool, Id> {
        // Strict: no row is in its own past. A bundle read as older than
        // itself voids every end that names it (`end_void.stale_head`).
        if a == b {
            return Ok(false);
        }
        if let Some(l) = line.get(b) {
            return Ok(l.contains(a));
        }
        // A past over the limit, or a row not presented, cannot be told.
        let p = pasts.get(b).ok_or(*b)?;
        if p.rows.contains_key(a)
            || p.objects.contains(a)
            || p.objects
                .iter()
                .any(|o| line.get(o).is_some_and(|l| l.contains(a)))
        {
            return Ok(true);
        }
        match p.lacks.iter().next() {
            Some(x) => Err(*x),
            None => Ok(false),
        }
    };
    let mut types: BTreeMap<Key, Vec<String>> = BTreeMap::new();
    for x in &p.grants {
        let k = &x.row().sub;
        if let Some(t) = crate::ask::admit::identity_types_of(dir, k).await? {
            types.insert(k.clone(), t);
        }
    }
    let identity = |k: &Key| {
        let is = |w: &str| types.get(k).is_some_and(|t| t.iter().any(|x| x == w));
        Identity {
            user: is("user"),
            node: is("node"),
        }
    };
    let holders: BTreeSet<&Key> = p.bundles.iter().flat_map(|b| b.holders()).collect();
    let conferrer = |k: &Key| holders.contains(k);
    let misplaced = |id: &Id| g.misplaced.contains(id);
    let blobs = |id: &Id| g.blobs.get(id).cloned().unwrap_or(Blob::NotHeld);
    let complete = |part: Part| !g.bounded.contains(&part);
    // Rows carry the person they speak for, so rule 1 is equality.
    let same = |a: &Key, b: &Key| a == b;
    let yes = |_: &Key| true;
    let no = |_: &Key| false;
    let no_row = |_: &Key, _: &Key| -> Option<Id> { None };
    let no_owner = |_: &Id, _: &Key| -> Option<(Key, BTreeSet<Id>)> { None };
    let not_kept = |_: &Id| false;
    let parties = Parties {
        not_affiliation: &yes,
        same_person: &same,
        same_author: &same,
        proxy_live: &no_row,
        delegate_live: &no_row,
        owner_recovery: &no_row,
        owner_at_head: &no_owner,
        competing: &no,
        kept: &not_kept,
    };
    let held: Vec<MRow> = g.rows.values().cloned().collect();
    let root = p.root();
    let ask_over = |held: &[MRow]| {
        km::stands_held(
            row,
            &km::Held::new(
                held, &root, &p.reader, &identity, &past, &parties, &conferrer, &misplaced, &blobs,
                &complete,
            ),
        )
    };
    let mut answer = ask_over(&held);
    // Until the Kernel reads several ends of one grant itself: over two
    // withdrawals of a grant its conferral reading says nothing of either
    // (`SeveralEnds`), and the row would stand. Each is asked alone, with the
    // voices of every withdrawal of the grant at its head, as the count reads
    // them; a refusal under any one is the answer.
    let ends: Vec<&MRow> = held
        .iter()
        .filter(|r| r.kind == standing::Kind::GrantEnd)
        .collect();
    if matches!(answer.verdict, Verdict::Stands) && ends.len() > 1 {
        for e in &ends {
            let mut alone = (*e).clone();
            alone.voices = ends
                .iter()
                .filter(|o| o.withdraws == e.withdraws && o.head == e.head)
                .flat_map(|o| o.voices.iter().cloned())
                .collect();
            let mut one: Vec<MRow> = held
                .iter()
                .filter(|r| r.kind != standing::Kind::GrantEnd || r.withdraws != e.withdraws)
                .cloned()
                .collect();
            one.push(alone);
            let a = ask_over(&one);
            if !matches!(a.verdict, Verdict::Stands) {
                answer = a;
                break;
            }
        }
    }
    let verdict = match answer.verdict {
        Verdict::Stands => ManifestVerdict::Stands,
        Verdict::Refused { row, token, other } => ManifestVerdict::Refused {
            row,
            token: token.as_str(),
            other,
        },
        Verdict::Waits(w) => {
            ManifestVerdict::Waits(w.into_iter().map(|x| (x.part.as_str(), x.id)).collect())
        }
    };
    crate::ask::verdict_log::verdict(
        "manifest_stands",
        Some(row),
        if verdict.stands() {
            "counts"
        } else {
            "no_effect"
        },
        "the Kernel's reading of a manifest row",
        &[],
    );
    Ok(Asked {
        verdict,
        blob_checked: answer.blob_checked,
    })
}
