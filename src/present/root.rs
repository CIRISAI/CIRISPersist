//! The root lane: a held genesis bundle as `root::RootBundle` ([`PBundle`]),
//! and a root grant, acceptance edge or halt as `root::RootGrant`
//! ([`PGrant`]) (`WIRE_MAP.md` sections 6.3, 7.10, 7.11). Lane ROOT.
//!
//! A plain [`PRow`] is NEVER a `RootGrant`: [`PGrant`] is built only by
//! [`grant_of`], [`PGrant::edge`], [`PGrant::halt`] and [`cosign_rows`],
//! so a grant always has its resolved room and its duty. For the rows that
//! are no grant (an edge, a halt, a cosignature) the trait forces
//! `scope()`, `duty()` and `to()` to return something; the crate documents
//! those accessors as unread there (`ciris-kernel` `root.rs:97-101`: "For a
//! row that is no grant, the grant accessors are not read"). The smallest
//! honest value is returned: the row's own id for `scope()`, its family text
//! for `duty()`.
//!
//! Known 0.5.0 limits, recorded and not worked around here (both fixed in
//! kernel 0.5.1): a root grant naming an OWNED key seats nobody; a root grant
//! naming a PERSON seats only where that person's genesis key signed the
//! acceptance. Root answers come from the crate (`root::Root`,
//! `RootReading`), never from Verify's `in_force`.
//!
//! ORDER RULES of 0.5.0 (Kernel, 2026-11-29; a crate gap, REMOVE AT THE 0.5.1
//! PIN). `recovery_ok` compares `b.holders() == want.as_slice()` IN ORDER
//! (`root.rs:559`, `563-564`), `want` being the predecessor's holders with the
//! recovered key replaced in place. So:
//! 1. `recovery()` is SORTED by holder key, everywhere.
//! 2. `holders()` and `seats()` are in the WIRE ARRAY ORDER of the signed
//!    payload, never re-sorted and never put through a set.
//! 3. For a RECOVERY bundle, `holders()` and `seats()` are rebuilt from the
//!    PREDECESSOR (new key in the old key's place); the predecessor is
//!    supplied in [`BundleCtx::predecessor`], and a recovery without it is not
//!    presentable. On a recovery bundle `recovery()` keys the recovering
//!    holder's entry by the NEW key it seats, with the holder's NEXT
//!    commitment (never the one this recovery spent); every other entry is
//!    unchanged, keyed by the key it is seated at; and `recovery()`'s keys must
//!    equal `holders()` (confirmed by Kernel; `root.rs:347-350`). A later
//!    bundle carrying a SPENT commitment concludes nothing (`root.rs:634-638`),
//!    which locks the lineage: tooling that builds bundles must check it;
//!    presentation does not.
//! 4. `prev()` is `refs.prev` then `refs.further_prev`, wire order.
//!
//! CALLER DUTY (unresolved room): a root grant whose room is not resolved
//! (none held, or rivals) is not presented ([`RootPresentError`]). For a root
//! seat `seat_rule_why` then answers `Ok(false)`, not `Wait`, because its grant
//! is unpresented or its room unresolved, and that false must NOT be cached:
//! re-read root seats when the grant is presented or its room's founding row
//! lands.
//!
//! Grant `scope()` is the ROOM (the founding row's id, as the seat lane's
//! `Obj::Row`); `duty()` is the one duty Word. The room token's wire spelling
//! is open with the Constitution: it comes from [`RootCtx`]; a token that is a
//! group id (`group-` prefix, WIRE_MAP section 4) or `sub_delegation` is never
//! a duty.
//!
//! Absent wire members make a bundle NOT presentable ([`BundlePresentError`]);
//! no default stands in for one.
//!
//! This file was written against CIRISVerify's 23.5 line. From CIRISVerify
//! 23.8 the bundle reader carries `further_prev` and `voices`; this file
//! reads `refs.further_prev`
//! straight from the payload (`names_of`, role `further_prev`), and `voices`
//! would replace the per-voice pairs built in [`PBundle::from_object`].

use super::{k5, Id, Key, PRow, PVoice, Word};
use crate::federation::edition2::names::{names_of, single, Name, RowId};
use crate::federation::edition2::store::HeldObject;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::{identity_ref, is_identity_ref, Digest32};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// The domain of a lineage's store-local id (agreed with Kernel
/// 2026-11-29): `family` is SHA-256 over this text, a 0x00 byte, then the
/// payload's `family_key_id` text. An injective store-local mapping: nothing
/// else reads it, and it is never written.
pub const LINEAGE_DOMAIN: &str = "persist-present/lineage";

/// The store-local spelling of a recovery commitment as a crate `Key`
/// (`RootBundle::recovery`'s second element, and the key a recovery
/// statement is presented under, so the crate's equality test holds). It is
/// no wire token.
///
/// NON-COLLISION: a commitment key must never equal any holder, seat or
/// statement key, because the crate unions a holder with its commitment key
/// into one owner class and takes the LOWER key as the class representative.
/// `~` (0x7E) sorts above `u` (0x75), so a commitment string sorts ABOVE
/// every identity reference (`urn:ietf:...`): a real holder key is always the
/// representative, and `no_say` (`root.rs:1185`, the only public root answer
/// that returns a class representative) never returns a commitment string.
/// The representative is the MINIMUM over the holder's keys, so after a
/// recovery or rotation it may be the NEW key: a caller maps a `no_say` entry
/// back as "any key of that holder", not "the holder's first key".
/// [`is_commitment_key`] tells a commitment string from an identity
/// reference.
pub const COMMITMENT_PREFIX: &str = "~persist-present/recovery-commitment:";

/// Is `k` a commitment key ([`COMMITMENT_PREFIX`]) rather than an identity
/// reference?
#[must_use]
pub fn is_commitment_key(k: &str) -> bool {
    k.starts_with(COMMITMENT_PREFIX)
}

/// The `charter.scope` token that marks sub-delegation.
pub const SUB_DELEGATION: &str = "sub_delegation";

/// The `typ` of a genesis bundle voice.
pub const BUNDLE_TYP: &str = "ceg-genesis-bundle/2";

/// The lineage's id: [`LINEAGE_DOMAIN`], 0x00, the `family_key_id` text.
#[must_use]
pub fn lineage_id(family_key_id: &str) -> Id {
    let mut h = Sha256::new();
    h.update(LINEAGE_DOMAIN.as_bytes());
    h.update([0u8]);
    h.update(family_key_id.as_bytes());
    RowId(h.finalize().into())
}

/// A recovery commitment as the crate `Key` it is compared as.
#[must_use]
pub fn commitment_key(digest: &Digest32) -> Key {
    format!("{COMMITMENT_PREFIX}{}", hex::encode(digest))
}

/// Why a bundle cannot be presented.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundlePresentError {
    /// No voice held.
    NoVoice,
    /// Voices of more than one object.
    MixedObjects,
    /// The object's `typ` is not `ceg-genesis-bundle/2`, or its bytes are no
    /// `COSE_Sign1`.
    NotABundle,
    /// A required payload member is absent or of the wrong shape.
    Malformed(&'static str),
    /// A voice states no CWT `iat`.
    MissingStatementIat,
    /// A holder or a seat is not an identity reference.
    NotAnIdentityRef(String),
    /// A recovery bundle presented without its predecessor
    /// ([`BundleCtx::predecessor`]), or without the new key.
    RecoveryNeedsPredecessor,
    /// A recovery bundle without [`BundleCtx::recovery_new_key`].
    RecoveryNeedsNewKey,
    /// The supplied predecessor is not the bundle's `prev`.
    PredecessorMismatch,
    /// The recovered holder is not a holder of the predecessor.
    RecoveredHolderUnknown,
}

impl std::fmt::Display for BundlePresentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "bundle not presentable: {self:?}")
    }
}

impl std::error::Error for BundlePresentError {}

/// What a bundle voice is, as the store holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleVoice {
    /// The signing key's `kid` (thumbprint bytes).
    pub kid: [u8; 32],
    /// The CWT `iss`.
    pub iss: String,
    /// The CWT `iat`, seconds. Required: a voice that states none is not
    /// presentable.
    pub iat: u64,
    /// The statement id (orders the voices).
    pub statement_id: [u8; 32],
}

/// Facts a bundle needs from OTHER rows or objects, supplied by the caller.
#[derive(Clone, Debug, Default)]
pub struct BundleCtx {
    /// For a `kid` that is a recovery key: the commitment digest of its key
    /// set (Verify's `recovery_commitment`). Such a statement is presented
    /// under [`commitment_key`], the spelling `recovery()` uses, so the crate
    /// can compare them. A bundle whose lone voice is such a key IS a
    /// recovery bundle (G31).
    pub commitment_of_kid: BTreeMap<[u8; 32], Digest32>,
    /// G31: the key of the holder's new signing-key record cited under
    /// `refs.also.cites` that is not the `kid`'s. Read by a recovery bundle
    /// only.
    pub recovery_new_key: Option<Key>,
    /// A recovery bundle's predecessor, already presented. Required for a
    /// recovery bundle (order rule 3).
    pub predecessor: Option<Box<PBundle>>,
}

/// One held genesis bundle, as `root::RootBundle` (`WIRE_MAP.md` 7.10).
#[derive(Clone, Debug)]
pub struct PBundle {
    id: Id,
    family: Id,
    version: u64,
    prev: Vec<Id>,
    holders: Vec<Key>,
    seats: Vec<Key>,
    charter: Word,
    duties: Vec<Word>,
    sub_delegation: Vec<Word>,
    names: Vec<Id>,
    recovery: Vec<(Key, Key)>,
    settles: Option<Id>,
    recovers: Option<(Key, Key)>,
    iat: u64,
    statements: Vec<(Key, u64)>,
    signer: Key,
    /// The identity each holder slot stands for (the wire `holders` of the
    /// first bundle of the lineage): `holders[i]` is the key now seated for
    /// `identities[i]`, the same until a recovery replaces it.
    identities: Vec<Key>,
    /// v63.3.0 (Kernel 0.8.0; CC 2.6.1.13) — `charter.suites`, `None` where
    /// the charter has no such member ([`suites_of`]).
    suites: Option<k5::suites::Suites>,
}

/// `charter.suites` as the Kernel reads it (CC 2.6.1.13): the signature and
/// digest suites as COSE ids, the key exchange suites as `wrap_algorithm`
/// names. `None` where the member is absent. The door has checked its shape
/// (Verify's genesis reader); a kind missing from it, or an element of
/// another type, is presented as nothing of that kind, which the Kernel
/// reads as `genesis_bundle_schema`.
fn suites_of(charter: &Value) -> Option<k5::suites::Suites> {
    let m = charter.get_text("suites")?;
    let ints = |k: &str| -> std::collections::BTreeSet<i64> {
        m.get_text(k)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| match v {
                        Value::Uint(u) => i64::try_from(*u).ok(),
                        Value::Nint(n) => i64::try_from(*n).ok().map(|n| -1 - n),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    Some(k5::suites::Suites {
        signature: ints("signature"),
        key_exchange: texts(m.get_text("key_exchange"))
            .unwrap_or_default()
            .into_iter()
            .collect(),
        digest: ints("digest"),
    })
}

/// An array of text members, in wire order; `None` if absent, not an array,
/// or any member is not text.
fn texts(v: Option<&Value>) -> Option<Vec<String>> {
    v?.as_array()?
        .iter()
        .map(|x| x.as_text().map(str::to_owned))
        .collect()
}

fn hash_digest(v: &Value) -> Option<Digest32> {
    match v.as_array()? {
        [alg, b] if alg.as_i64() == Some(-16) => <[u8; 32]>::try_from(b.as_bytes()?).ok(),
        _ => None,
    }
}

/// The charter as the crate's one comparable `Word`: hex of the
/// deterministic encoding of the payload's `charter` map WITHOUT its
/// `recovery_commitments`. WIRE_MAP 7.10 says "compared whole"; but the crate
/// compares commitments apart (`recovery()`), and a bundle that adds a holder
/// or changes a commitment must keep its charter equal to its predecessor's.
/// Confirmed by Kernel 2026-11-29: the Word is the charter's deterministic
/// encoding WITHOUT `recovery_commitments` (`root.rs:565-566`, `recovery_ok`,
/// compares `charter()` and `recovery()` separately).
#[must_use]
pub fn charter_word(charter: &Value) -> Word {
    let kept = match charter {
        Value::Map(m) => Value::Map(
            m.iter()
                .filter(|(k, _)| k.as_text() != Some("recovery_commitments"))
                .cloned()
                .collect(),
        ),
        other => other.clone(),
    };
    hex::encode(cde::encode(&kept))
}

impl PBundle {
    /// A bundle from the voices this node holds over ONE object (every
    /// `HeldObject` shares `object_id`; the door verified each signature).
    ///
    /// # Errors
    /// [`BundlePresentError`]: no voice, voices of two objects, a `typ` that
    /// is not `ceg-genesis-bundle/2` (on the held record or in the protected
    /// header), bytes that are no statement, or any member missing.
    pub fn from_object(
        objects: &[HeldObject],
        ctx: &BundleCtx,
    ) -> Result<Self, BundlePresentError> {
        let first = objects.first().ok_or(BundlePresentError::NoVoice)?;
        if objects.iter().any(|o| o.object_id != first.object_id) {
            return Err(BundlePresentError::MixedObjects);
        }
        let mut payload: Option<Value> = None;
        let mut voices = Vec::new();
        for o in objects {
            if o.typ != BUNDLE_TYP {
                return Err(BundlePresentError::NotABundle);
            }
            let Ok(Value::Tag(18, inner)) = cde::decode(&o.bytes) else {
                return Err(BundlePresentError::NotABundle);
            };
            let parts = inner.as_array().ok_or(BundlePresentError::NotABundle)?;
            if parts.len() != 4 {
                return Err(BundlePresentError::NotABundle);
            }
            let prot = parts[0]
                .as_bytes()
                .and_then(|b| cde::decode(b).ok())
                .ok_or(BundlePresentError::NotABundle)?;
            if prot.get_int(16).and_then(Value::as_text) != Some(BUNDLE_TYP) {
                return Err(BundlePresentError::NotABundle);
            }
            let iat = prot
                .get_int(15)
                .and_then(|c| c.get_int(6))
                .and_then(Value::as_u64)
                .ok_or(BundlePresentError::MissingStatementIat)?;
            if payload.is_none() {
                payload = Some(
                    parts[2]
                        .as_bytes()
                        .and_then(|b| cde::decode(b).ok())
                        .ok_or(BundlePresentError::NotABundle)?,
                );
            }
            voices.push(BundleVoice {
                kid: o.kid,
                iss: o.iss.clone(),
                iat,
                statement_id: o.statement_id,
            });
        }
        let payload = payload.ok_or(BundlePresentError::NoVoice)?;
        Self::from_parts(first.object_id, &payload, &voices, ctx)
    }

    /// A bundle from its object id, decoded payload and verified voices.
    ///
    /// # Errors
    /// [`BundlePresentError`], as [`PBundle::from_object`].
    pub fn from_parts(
        id: Id,
        payload: &Value,
        voices: &[BundleVoice],
        ctx: &BundleCtx,
    ) -> Result<Self, BundlePresentError> {
        use BundlePresentError as E;
        if voices.is_empty() {
            return Err(E::NoVoice);
        }
        let family_key_id = payload
            .get_text("family_key_id")
            .and_then(Value::as_text)
            .ok_or(E::Malformed("family_key_id"))?;
        let version = payload
            .get_text("version")
            .and_then(Value::as_u64)
            .ok_or(E::Malformed("version"))?;
        let iat = payload
            .get_text("asserted_at")
            .and_then(Value::as_u64)
            .ok_or(E::Malformed("asserted_at"))?
            / 1000;
        let names = names_of(payload).map_err(|_| E::Malformed("refs"))?;
        // order rule 4: refs.prev, then refs.further_prev, wire order
        let mut prev: Vec<Id> = names
            .iter()
            .filter(|n| n.role == "prev")
            .map(|n| n.row)
            .collect();
        prev.extend(
            names
                .iter()
                .filter(|n| n.role == "further_prev")
                .map(|n| n.row),
        );
        let charter_v = payload.get_text("charter").ok_or(E::Malformed("charter"))?;
        let charter = charter_word(charter_v);
        let suites = suites_of(charter_v);
        let duties = texts(charter_v.get_text("scope")).ok_or(E::Malformed("charter.scope"))?;
        // G29: the wire states sub_delegation once for the charter; every
        // duty of the charter carries it where `charter.scope` holds it.
        let sub_delegation: Vec<Word> = if duties.iter().any(|d| d == SUB_DELEGATION) {
            duties
                .iter()
                .filter(|d| *d != SUB_DELEGATION)
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        // order rule 2: wire array order
        let mut holders = texts(payload.get_text("holders")).ok_or(E::Malformed("holders"))?;
        let mut seats =
            texts(payload.get_text("serve_nodes")).ok_or(E::Malformed("serve_nodes"))?;
        for k in holders.iter().chain(seats.iter()) {
            if !is_identity_ref(k) {
                return Err(E::NotAnIdentityRef(k.clone()));
            }
        }
        // G30: holder -> the commitment digest, as a Key spelling
        let mut recovery: Vec<(Key, Key)> = Vec::new();
        for (k, v) in charter_v
            .get_text("recovery_commitments")
            .and_then(Value::as_map)
            .ok_or(E::Malformed("charter.recovery_commitments"))?
        {
            let holder = k
                .as_text()
                .ok_or(E::Malformed("recovery_commitments key"))?;
            let d = hash_digest(v).ok_or(E::Malformed("recovery_commitments value"))?;
            recovery.push((holder.to_owned(), commitment_key(&d)));
        }
        // PROVISIONAL (WIRE_MAP N8/N9), dead at bd4337d (the bundle's refs
        // are a closed map of prev, further_prev, also.cites): a settler
        // names the sibling that stands under refs.target, and its other
        // contested siblings under refs.also.cites.
        let settles = single(&names, "target");
        let sibs: Vec<Id> = if settles.is_some() {
            names
                .iter()
                .filter(|n| n.role == "also:cites")
                .map(|n| n.row)
                .collect()
        } else {
            Vec::new()
        };
        let mut vs: Vec<&BundleVoice> = voices.iter().collect();
        vs.sort_by_key(|v| v.statement_id);
        let spell = |kid: &[u8; 32]| match ctx.commitment_of_kid.get(kid) {
            Some(d) => commitment_key(d),
            None => identity_ref(kid),
        };
        let statements: Vec<(Key, u64)> = vs.iter().map(|v| (spell(&v.kid), v.iat)).collect();
        let signer = statements[0].0.clone();
        // G31: a lone voice under a recovery key, its iss the holder.
        let mut identities = holders.clone();
        let recovers = match vs.as_slice() {
            [v] if ctx.commitment_of_kid.contains_key(&v.kid) && v.iss != identity_ref(&v.kid) => {
                let new = ctx.recovery_new_key.clone().ok_or(E::RecoveryNeedsNewKey)?;
                let p = ctx
                    .predecessor
                    .as_deref()
                    .ok_or(E::RecoveryNeedsPredecessor)?;
                if prev.len() != 1 || prev[0] != p.id {
                    return Err(E::PredecessorMismatch);
                }
                // the holder's slot, by its identity; the key the PREDECESSOR
                // seats there (the identity itself until a first recovery,
                // then that recovery's new key) is what `recovers()` names
                let idx = p
                    .identities
                    .iter()
                    .position(|i| *i == v.iss)
                    .ok_or(E::RecoveredHolderUnknown)?;
                let seated = p.holders[idx].clone();
                // order rule 3: the predecessor's order, the new key in the
                // old key's place
                holders = p.holders.clone();
                holders[idx].clone_from(&new);
                seats = p.seats.clone();
                identities = p.identities.clone();
                // the pairs are keyed by the key each holder is seated at
                for (h, _) in &mut recovery {
                    let Some(i) = p.identities.iter().position(|x| x == h) else {
                        return Err(E::RecoveredHolderUnknown);
                    };
                    *h = if i == idx {
                        new.clone()
                    } else {
                        p.holders[i].clone()
                    };
                }
                Some((seated, new))
            }
            _ => None,
        };
        // order rule 1
        recovery.sort();
        Ok(Self {
            id,
            family: lineage_id(family_key_id),
            version,
            prev,
            holders,
            seats,
            charter,
            duties,
            sub_delegation,
            names: sibs,
            recovery,
            settles,
            recovers,
            iat,
            statements,
            signer,
            identities,
            suites,
        })
    }

    /// The key of the voice with the least statement id (G2), as
    /// `StandingRow::signer` of a bundle.
    #[must_use]
    pub fn signer(&self) -> &Key {
        &self.signer
    }
}

impl k5::root::RootBundle for PBundle {
    type Id = Id;
    type Key = Key;
    type Word = Word;
    fn id(&self) -> &Id {
        &self.id
    }
    fn family(&self) -> &Id {
        &self.family
    }
    fn version(&self) -> u64 {
        self.version
    }
    fn prev(&self) -> &[Id] {
        &self.prev
    }
    fn holders(&self) -> &[Key] {
        &self.holders
    }
    fn seats(&self) -> &[Key] {
        &self.seats
    }
    fn charter(&self) -> &Word {
        &self.charter
    }
    fn duties(&self) -> &[Word] {
        &self.duties
    }
    fn sub_delegation(&self) -> &[Word] {
        &self.sub_delegation
    }
    fn suites(&self) -> Option<&k5::suites::Suites> {
        self.suites.as_ref()
    }
    // PROVISIONAL (WIRE_MAP N8/N9)
    fn names(&self) -> &[Id] {
        &self.names
    }
    fn recovery(&self) -> &[(Key, Key)] {
        &self.recovery
    }
    // PROVISIONAL (WIRE_MAP N8/N9)
    fn settles(&self) -> Option<&Id> {
        self.settles.as_ref()
    }
    fn recovers(&self) -> Option<(&Key, &Key)> {
        self.recovers.as_ref().map(|(a, b)| (a, b))
    }
    fn iat(&self) -> u64 {
        self.iat
    }
    fn statements(&self) -> &[(Key, u64)] {
        &self.statements
    }
}

/// A genesis bundle is a `standing::Bundle` row: its id the object id; it
/// names no head and stands on nothing (`StandingRow::head`, `on`: "None on
/// any other row").
impl k5::standing::StandingRow for PBundle {
    type Id = Id;
    type Key = Key;
    fn id(&self) -> &Id {
        &self.id
    }
    fn kind(&self) -> k5::standing::Kind {
        k5::standing::Kind::Bundle
    }
    fn signer(&self) -> &Key {
        &self.signer
    }
    fn head(&self) -> Option<&Id> {
        None
    }
    fn on(&self) -> Option<&Id> {
        None
    }
}

/// A genesis bundle is a conferral `Head`.
impl k5::conferral::ConferralRow for PBundle {
    type Id = Id;
    type Key = Key;
    fn id(&self) -> &Id {
        &self.id
    }
    fn kind(&self) -> k5::conferral::Kind {
        k5::conferral::Kind::Head
    }
    fn signer(&self) -> &Key {
        &self.signer
    }
    fn head(&self) -> Option<&Id> {
        None
    }
}

// ----------------------------------------------------------------- grants

/// The family of a root grant (a counted `trust:confers:v1`).
pub const GRANT_FAMILY: &str = "trust:.job:.version";
/// The dimension of a root grant.
pub const GRANT_DIMENSION: &str = "trust:confers:v1";
/// The dimension of an acceptance edge.
pub const ACCEPTS_DIMENSION: &str = "trust:accepts:v1";
/// The family of a holder's halt.
pub const HALT_FAMILY: &str = "accord:invoke:constitutional:.halt_id";
/// The row type of a grant and an edge.
pub const DELEGATES_TO: &str = "delegates_to";

/// Why a root-lane row cannot be presented. Persist presents no made-up id:
/// a grant that cannot name its room or its duty is not presentable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RootPresentError {
    /// A root grant whose room the caller did not resolve (none held, or
    /// rivals): [`RootCtx::room`].
    RoomUnresolved,
    /// A root grant with no duty token in `scope[]`.
    NoDuty,
    /// The row is not a root grant (family, dimension and row type).
    NotAGrant,
    /// The row is not an acceptance edge carrying `attached_head_digest`.
    NotAnEdge,
    /// The row is not a holder's halt.
    NotAHalt,
    /// The caller gave no issuance split of the grant's voices
    /// ([`RootCtx::issuance`]), or none of the named statements is held.
    VoiceSplitUnknown,
    /// A root grant with several duty tokens: held in 0.5.0.
    MultiDuty,
}

impl std::fmt::Display for RootPresentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RoomUnresolved => f.write_str("root grant: room not resolved"),
            Self::NoDuty => f.write_str("root grant: no duty token"),
            Self::NotAGrant => f.write_str("row is not a root grant"),
            Self::NotAnEdge => f.write_str("row is not an acceptance edge"),
            Self::NotAHalt => f.write_str("row is not a halt"),
            Self::VoiceSplitUnknown => f.write_str("root grant: issuance voices not given"),
            Self::MultiDuty => f.write_str("root grant: several duties are held in 0.5.0"),
        }
    }
}

impl std::error::Error for RootPresentError {}

/// Facts a grant needs from OTHER rows, supplied by the caller.
#[derive(Clone, Debug, Default)]
pub struct RootCtx {
    /// G32: the room the grant seats in, as the founding row id the caller
    /// resolved from the room's group id. Absent (none held, or rivals): a
    /// root grant is not presentable ([`RootPresentError::RoomUnresolved`]).
    pub room: Option<Id>,
    /// G32: the `scope[]` token that names the room, where the caller knows
    /// its spelling. It is no duty. (A `group-` token and `sub_delegation`
    /// are never duties either way.)
    pub room_token: Option<String>,
    /// The statement ids of the grant's ISSUANCE voices; every other voice
    /// of the row is a later voice ([`cosign_rows`]). THE RULE the caller
    /// implements (ruled by the Constitution, 2026-11-29, interim): a
    /// statement counts toward the grant's EXISTENCE only where the node held
    /// it BEFORE it took up any bundle of the lineage newer than the one the
    /// grant names; with no newer bundle taken up, every held statement is
    /// issuance; a statement first held after that is a later voice, never
    /// issuance. Never inferred here. Absent: not presentable.
    pub issuance: Option<Vec<[u8; 32]>>,
}

fn dimension(row: &PRow) -> Option<&str> {
    row.payload.as_ref()?.get_text("dimension")?.as_text()
}

/// Is the row a root grant: family `trust:.job:.version`, dimension
/// `trust:confers:v1`, row type `delegates_to`.
#[must_use]
pub fn is_root_grant(row: &PRow) -> bool {
    row.family == GRANT_FAMILY
        && dimension(row) == Some(GRANT_DIMENSION)
        && row.row_type == DELEGATES_TO
}

/// A root-lane row as `root::RootGrant`: a grant (one per duty), an
/// acceptance edge, a halt, or a later cosignature. Built only by
/// [`grant_of`], [`PGrant::edge`], [`PGrant::halt`] and [`cosign_rows`].
#[derive(Clone, Debug)]
pub struct PGrant {
    row: PRow,
    is_grant: bool,
    attached_head: Option<Id>,
    cosigns: Option<Id>,
    halts: bool,
    bundles: Vec<Id>,
    to: Key,
    room: Id,
    duty: Word,
    signers: Vec<Key>,
    later: Vec<PVoice>,
    projects: Option<Vec<String>>,
}

impl PGrant {
    /// The underlying row (its id, voices and payload).
    #[must_use]
    pub fn row(&self) -> &PRow {
        &self.row
    }

    fn base(row: &PRow) -> Self {
        PGrant {
            row: row.clone(),
            is_grant: false,
            attached_head: None,
            cosigns: None,
            halts: false,
            bundles: row
                .refs
                .iter()
                .filter(|n| n.role == "head" || n.role == "further_heads")
                .map(|n| n.row)
                .collect(),
            to: row.sub.clone(),
            // unread where `is_grant` is false (kernel root.rs:97-101)
            room: row.id,
            duty: row.family.clone(),
            signers: row.voices.iter().map(|v| v.key.clone()).collect(),
            later: Vec::new(),
            projects: row
                .payload
                .as_ref()
                .and_then(|p| texts(p.get_text("projects"))),
        }
    }

    /// An acceptance edge: `trust:accepts:v1` carrying `attached_head_digest`
    /// (a `hash-digest`, the bundle's object id). The digest is added to the
    /// row's `names` and `refs` (WIRE_MAP section 3) on this copy only.
    ///
    /// # Errors
    /// [`RootPresentError::NotAnEdge`].
    pub fn edge(row: &PRow) -> Result<Self, RootPresentError> {
        if dimension(row) != Some(ACCEPTS_DIMENSION) {
            return Err(RootPresentError::NotAnEdge);
        }
        let head = row
            .payload
            .as_ref()
            .and_then(|p| p.get_text("attached_head_digest"))
            .and_then(hash_digest)
            .map(RowId)
            .ok_or(RootPresentError::NotAnEdge)?;
        let mut g = Self::base(row);
        if !g.row.names.contains(&head) {
            g.row.names.push(head);
            g.row.refs.push(Name {
                role: "attached_head_digest".to_owned(),
                row: head,
            });
        }
        g.attached_head = Some(head);
        Ok(g)
    }

    /// A holder's halt: family `accord:invoke:constitutional:.halt_id`.
    ///
    /// # Errors
    /// [`RootPresentError::NotAHalt`].
    pub fn halt(row: &PRow) -> Result<Self, RootPresentError> {
        if row.family != HALT_FAMILY {
            return Err(RootPresentError::NotAHalt);
        }
        let mut g = Self::base(row);
        g.halts = true;
        Ok(g)
    }
}

/// A root grant as the crate reads it: one duty, its room resolved, its
/// issuance statements as `signers()` and its later ones held for
/// [`cosign_rows`]. The row's voices are split by [`RootCtx::issuance`]. The
/// room token (the caller's word, or any `group-` token) and `sub_delegation`
/// are no duty. A statement by a key whose own revocation is in `held` is
/// dropped from both halves (see the module doc).
///
/// # Errors
/// [`RootPresentError::NotAGrant`]; [`RootPresentError::RoomUnresolved`]
/// when `ctx.room` is absent; [`RootPresentError::VoiceSplitUnknown`] without
/// a split; [`RootPresentError::NoDuty`] when no duty token remains;
/// [`RootPresentError::MultiDuty`] when several do. Nothing is presented in
/// any of these cases.
pub fn grant_of(
    row: &PRow,
    ctx: &RootCtx,
    held: &HolderRevocations,
) -> Result<PGrant, RootPresentError> {
    if !is_root_grant(row) {
        return Err(RootPresentError::NotAGrant);
    }
    let room = ctx.room.ok_or(RootPresentError::RoomUnresolved)?;
    let issuance = ctx
        .issuance
        .as_ref()
        .ok_or(RootPresentError::VoiceSplitUnknown)?;
    let (issued, later): (Vec<&PVoice>, Vec<&PVoice>) = row
        .voices
        .iter()
        .partition(|v| issuance.contains(&v.statement_id));
    if issued.is_empty() {
        return Err(RootPresentError::VoiceSplitUnknown);
    }
    let revoked = held.revoked_keys();
    let mut duties: Vec<Word> = row
        .payload
        .as_ref()
        .and_then(|p| p.get_text("scope"))
        .and_then(|v| texts(Some(v)))
        .unwrap_or_default()
        .into_iter()
        .filter(|t| {
            t != SUB_DELEGATION
                && !t.starts_with("group-")
                && ctx.room_token.as_deref() != Some(t.as_str())
        })
        .collect();
    if duties.len() > 1 {
        return Err(RootPresentError::MultiDuty);
    }
    let duty = duties.pop().ok_or(RootPresentError::NoDuty)?;
    let mut g = PGrant::base(row);
    g.is_grant = true;
    g.room = room;
    g.duty = duty;
    g.signers = issued
        .iter()
        .filter(|v| !revoked.contains(&v.key))
        .map(|v| v.key.clone())
        .collect();
    g.later = later
        .iter()
        .filter(|v| !revoked.contains(&v.key))
        .map(|v| (*v).clone())
        .collect();
    Ok(g)
}

/// A later statement over a grant's payload, presented as its own row
/// (`RootGrant::cosigns`): one per voice of the grant row that
/// [`RootCtx::issuance`] did not name. THIS is the one place the STATEMENT id
/// is the crate row id (WIRE_MAP section 1): `Row::id` is the statement id,
/// `Row::signer` that voice's key, `cosigns()` the grant's row id. The row is
/// no grant (`is_grant` false), so it is not counted twice. Its `names()` are
/// empty (the crate does not read them).
/// A voice by a revoked holder key was dropped when the grant was built.
///
/// Order carries no meaning: the crate unions the signers of a grant with the
/// signers of its cosignatures into a set (`grant_voices`, `root.rs:1480`);
/// rows come out in statement-id order only so the output is stable. The
/// issuance/later split's wire rule is OPEN with the Constitution.
#[must_use]
pub fn cosign_rows(grant: &PGrant) -> Vec<PGrant> {
    let mut vs: Vec<&PVoice> = grant.later.iter().collect();
    vs.sort_by_key(|v| v.statement_id);
    vs.into_iter()
        .map(|v| {
            let mut g = PGrant::base(&grant.row);
            // names() EMPTY: the crate does not read a cosign row's head or
            // named bundle (root.rs:1480-1490), and an empty past is the safe
            // form: nothing copied from the grant can seat a bundle in its past
            g.row.names.clear();
            g.row.refs.clear();
            g.bundles.clear();
            g.row.id = RowId(v.statement_id);
            g.row.signer = v.key.clone();
            g.row.voices = vec![v.clone()];
            g.signers = vec![v.key.clone()];
            g.cosigns = Some(grant.row.id);
            // unread (is_grant false): the row's own id and family
            g.room = g.row.id;
            g
        })
        .collect()
}

/// What the caller knows of holder-key revocations: the revocations it
/// presents on this call (built by [`revocation_of`]), or its statement that
/// it looked and holds none. Omitting them is fail-open.
#[derive(Clone, Debug)]
pub enum HolderRevocations {
    /// The caller looked: no revocation of any seated holder's key is held.
    NoneHeld,
    /// Every held revocation of a seated holder's key, presented once per
    /// voice with the key that signed it (`by`).
    Presented(Vec<k5::root::Revocation<Id, Key>>),
}

impl HolderRevocations {
    /// The keys revoked: no grant voice by one of them is presented. A key
    /// is revoked only by its OWN revocation (`by == key`, CC 2.6.1.11), the
    /// rule the crate applies to the same list.
    #[must_use]
    pub fn revoked_keys(&self) -> BTreeSet<Key> {
        match self {
            Self::NoneHeld => BTreeSet::new(),
            Self::Presented(v) => v
                .iter()
                .filter(|r| r.by == r.key)
                .map(|r| r.key.clone())
                .collect(),
        }
    }
}

/// The one way to build a crate `Root` from this lane.
#[must_use]
pub fn root_of<'a>(
    bundles: &'a [PBundle],
    grants: &'a [PGrant],
    held: &'a HolderRevocations,
) -> k5::root::Root<'a, PBundle, PGrant> {
    let revs: &'a [k5::root::Revocation<Id, Key>] = match held {
        HolderRevocations::NoneHeld => &[],
        HolderRevocations::Presented(v) => v.as_slice(),
    };
    k5::root::Root::new(bundles, revs, grants)
}

/// A bundle of the lineage a revocation names, with its `asserted_at`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedBundle {
    /// The bundle's object id.
    pub id: Id,
    /// Its payload `asserted_at`, ms.
    pub asserted_at_ms: i64,
}

/// What other objects say about a revocation, supplied by the caller.
#[derive(Clone, Debug, Default)]
pub struct RevocationCtx {
    /// The revoked key is (or was) a seated holder's key in the lineage.
    pub is_holder_key: bool,
    /// The ids under the revocation's `refs.trusted_through` that are held
    /// bundles of the lineage, each with its `asserted_at`.
    pub named_bundles: Vec<NamedBundle>,
    /// Where several bundles remain named and they are all in ONE line, the
    /// newest of them; `None` where two are not in one line (persist does not
    /// compute lineage order here: it comes from the crate's past over
    /// bundles).
    pub newest_in_one_line: Option<Id>,
}

/// A built revocation, and whether the Constitution is to be told of a
/// bound it could not name.
#[derive(Clone, Debug)]
pub struct RevocationOutcome {
    /// The crate's revocation, as the row's presenting voice signed it
    /// (`by` is that voice's key).
    pub revocation: k5::root::Revocation<Id, Key>,
    /// The same revocation once per FURTHER voice of the row (Kernel 0.6.13
    /// `Revocation::by`): a row several keys voice is presented once per
    /// voice, and the crate keeps the one the key itself signed.
    pub further: Vec<k5::root::Revocation<Id, Key>>,
    /// Several bundles remained named and are NOT in one line: no bound; the
    /// Constitution wants to be told.
    pub not_in_one_line: bool,
}

/// A holder key's revocation as `root::Revocation` (CC 2.6.1.11; Kernel
/// 0.6.13). Source: a `key:revocation` row whose `sub` is a holder key
/// (`ctx.is_holder_key`); any other row is `Ok(None)`. `key` is `sub`.
///
/// WHO SIGNED is presented, not decided here: one `Revocation` per voice of
/// the row, `by` that voice's key. A holder's key leaves a root count only
/// through its OWN revocation, and the crate keeps exactly the revocations
/// whose `by` is `key`; a revocation of a holder key that only another key
/// signed (an owner's, a roster's) is presented and takes nothing out.
///
/// `bound` is the bundle named among `refs.trusted_through`. The stricter of
/// two rules (ruled, until the text is fixed): where the revocation states
/// `revoked_after` at or before the `asserted_at` of a bundle it names, that
/// name holds nothing good and is dropped. After dropping: none left, no
/// bound; one, that one; several, `ctx.newest_in_one_line` if given, else no
/// bound and `not_in_one_line`. Where `trusted_through` cannot be read the
/// bound is None (fail closed).
///
/// # Errors
/// None today; the signature keeps the lane's error type for a later ruling.
#[allow(clippy::unnecessary_wraps)]
pub fn revocation_of(
    row: &PRow,
    ctx: &RevocationCtx,
) -> Result<Option<RevocationOutcome>, RootPresentError> {
    if row.family != "key:revocation" || !ctx.is_holder_key {
        return Ok(None);
    }
    let key = row.sub.clone();
    let readable = row.payload.is_some();
    let revoked_after = row
        .payload
        .as_ref()
        .and_then(|p| p.get_text("revoked_after"))
        .and_then(Value::as_i64);
    let mut left: Vec<&NamedBundle> = if readable {
        row.refs
            .iter()
            .filter(|n| n.role == "trusted_through")
            .filter_map(|n| ctx.named_bundles.iter().find(|b| b.id == n.row))
            .filter(|b| revoked_after.is_none_or(|ra| ra > b.asserted_at_ms))
            .collect()
    } else {
        Vec::new()
    };
    left.sort_by_key(|b| b.id);
    left.dedup_by_key(|b| b.id);
    let (bound, not_in_one_line) = match left.as_slice() {
        [] => (None, false),
        [one] => (Some(one.id), false),
        many => match ctx.newest_in_one_line {
            Some(n) if many.iter().any(|b| b.id == n) => (Some(n), false),
            _ => (None, true),
        },
    };
    // One per voice: the presenting signer first, then every other key that
    // voiced the row.
    let mut by: Vec<Key> = vec![row.signer.clone()];
    for v in &row.voices {
        if !by.contains(&v.key) {
            by.push(v.key.clone());
        }
    }
    let mut each = by.into_iter().map(|by| k5::root::Revocation {
        key: key.clone(),
        by,
        bound,
    });
    let Some(revocation) = each.next() else {
        return Ok(None);
    };
    Ok(Some(RevocationOutcome {
        revocation,
        further: each.collect(),
        not_in_one_line,
    }))
}

impl k5::Row for PGrant {
    type Id = Id;
    type Key = Key;
    fn id(&self) -> &Id {
        &self.row.id
    }
    fn names(&self) -> &[Id] {
        &self.row.names
    }
    fn signer(&self) -> &Key {
        &self.row.signer
    }
}

impl k5::root::RootGrant for PGrant {
    type Word = Word;
    fn is_grant(&self) -> bool {
        self.is_grant
    }
    fn attached_head(&self) -> Option<&Id> {
        self.attached_head.as_ref()
    }
    fn cosigns(&self) -> Option<&Id> {
        self.cosigns.as_ref()
    }
    fn halts(&self) -> bool {
        self.halts
    }
    fn bundles(&self) -> &[Id] {
        &self.bundles
    }
    fn to(&self) -> &Key {
        &self.to
    }
    fn scope(&self) -> &Id {
        &self.room
    }
    fn signers(&self) -> &[Key] {
        &self.signers
    }
    fn duty(&self) -> &Word {
        &self.duty
    }
    // v63.4.0 (CC 3.1.2.1): the projects a pipeline's grant lists.
    fn projects(&self) -> Option<&[String]> {
        self.projects.as_deref()
    }
}
