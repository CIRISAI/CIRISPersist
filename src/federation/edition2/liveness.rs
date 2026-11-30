//! Key liveness under edition 2 (CC 2.4.1.1, CC 2.6.1.7).
//!
//! A statement of this form is signed by a composite key, and that key is
//! live only through a `key:record` of this form. A key record of the earlier
//! form gives standing to nothing (CC 2.6.1.12), so this directory holds only
//! edition-2 statements. It never holds an earlier-form record, or a key held
//! in part by an earlier-form commitment (Verify's `insert_partial`).
//!
//! **The reading** ([`HeldKeys::liveness`]):
//! - A key is **live** at an instant when one of its valid records covers that
//!   instant, and no revocation by one of the three revokers has taken effect
//!   by then. A record covers `[asserted_at, valid_until)` (half-open, CC ruling; [`crate::kernel::key_end::within_record`]), or
//!   `[asserted_at, ∞)` where it states no end.
//! - Renewals that do not name each other all count, so the key lives to the
//!   greatest end they state.
//! - A key is **revoked** at an instant when a valid `key:revocation` row by
//!   one of the three revokers names it as `sub`, and either states no
//!   `revoked_after` or states one at or before the instant. This answer is
//!   final.
//! - The three revokers are the key itself, its owner under the
//!   owner-binding, and the roster that seats it. [`RevokerStanding`] answers
//!   for the owner and the roster. The default, [`SelfOnly`], admits only the
//!   key itself. A revocation by any other key revokes nothing.
//! - A signed instant that no held record covers is **not covered**. The
//!   statement is retryable, the same as one signed by a key not yet held
//!   (CC 2.4.1.1). This deliberately differs from Verify's
//!   `KeyRecordDirectory`, which reads an instant after `valid_until` as
//!   Invalid. CC lets a renewal signed after the end revive the key, so the
//!   reading cannot be final.
//! - Each record is checked against the end rule (Verify's `check_key_record`):
//!   - a set mixing a person's role with a machine's is refused;
//!   - `user` / `accord_holder` carries no `valid_until`;
//!   - `node` / `agent` carries one, at most `key_record_max_secs` after
//!     `asserted_at`.
//!
//!   A record that breaks the rule gives no liveness.
//!
//! **Whose key it is** (v62.0.0, JSON-cut slice A, I2101; CC 2.6.1.7, CC
//! 2.4.1.1; the key-chain rule, CC-READING(next-edition)). A statement's
//! `iss` is the identity-ref of the signer's genesis key. When `kid` is not
//! that genesis key, [`HeldKeys::key_of`] answers whether it is a key OF
//! that identity: `Yes` only when ALL of these hold for some held record
//! row of `kid`:
//! 1. the key's OWN statement over its `key:record` carries that `iss`;
//! 2. its `refs.target` names the predecessor's record;
//! 3. a valid statement by the predecessor key over the SAME row id carries
//!    the same `iss`, and the predecessor is itself a key of `iss`
//!    (recursively, to the genesis key);
//! 4. the named record is held, is a record of the predecessor, and covers
//!    the rotation's instant;
//! 5. no rival rotation of the predecessor is held (another key's record
//!    naming the same predecessor record, carrying the predecessor's
//!    statement under the same `iss`, and that record covering the rival's
//!    instant, the same test as the rotation path): two rotations that do
//!    not name each other hand on nothing (CC 2.4.1.1, CC 2.7.7).
//!
//!
//! **The seat arm** (CC 3.1.3, CC-READING(next-edition)): a key the
//! accord's genesis bundle in force seats for `iss` is a key of `iss` (a
//! recovery replaces a holder's key with no rotation record). With no
//! bundle held, a key signing as an accord holder's identity that the chain
//! does not reach waits on the bundle ([`ChainMissing::Bundle`]).
//!
//! A missing link waits ([`KeyOf::Waiting`]): the predecessor's statement
//! (its key), or the named record ([`ChainMissing::Record`]). A record of a
//! key signed only by other keys never makes it a key of another identity.
//! v62.0.0 (K1, triage round 3): nor does a record stating an end make the
//! key live unless the key's own voice is on it (CC 2.4.1.1: "Each key's own
//! holder signs its record of this form"; the kernel's
//! `key_end::well_formed`).
//!
//! **One check, two callers** (v62.0.0, slice C3: CIRISVerify 23.3.0).
//! Verify's row reader asks `KeyDirectory::key_of` itself, after the
//! signature verifies and only when `kid` is not `iss`, and refuses
//! `kid_not_of_iss`. `HeldKeys` (and the scoped views its own records are
//! verified through) answer that question with [`HeldKeys::key_of`], so
//! Verify's reader and persist's door give one verdict. [`KeyOf`] and
//! [`ChainMissing`] stay persist's richer reading (the seat arm's
//! [`ChainMissing::Bundle`] has no Verify counterpart); [`KeyOf::to_verify`]
//! is the one mapping onto Verify's `KeyOf` / `MissingKey`.
//!
//! Where this reading and Verify's `KeyRecordDirectory` agree and differ
//! (`edition2/key_of_iss_v1.json`, replayed in `verify_vectors_replay`):
//! - as Verify: a co-statement over the rotation held and not valid under
//!   `iss` (none waiting) hands on nothing; a named record held as some
//!   other row hands on nothing; a named record not held is waited on;
//! - a rotation whose predecessor statement is not held at all WAITS on the
//!   predecessor key here (a door receives a row's voices one at a time,
//!   CC 2.6.1.8; I2101), where Verify 23.3.0's directory answered `No` (the
//!   v1 file's answer). Verify 23.3.1 (CC rc21) waits too, naming the
//!   missing voice (`MissingKey::Voice`): the verdict now agrees, the link
//!   named differs;
//! - a rotation whose NEW key's own statement is not held, the
//!   predecessor's voice over a sound rotation being held, waits on that
//!   voice ([`ChainMissing::Voice`]; R1 round 3, CC 2.6.1.9), as Verify
//!   23.3.1 does (`rotation_lacks_possession`); v1 says `kid_not_of_iss`;
//! - a rotation whose predecessor statement waits names the link I2101
//!   names (the predecessor key when its record is held, else the record
//!   `target` names), where Verify names the key that statement waits on.
//!   Both wait: the verdict is the same, the link named differs.
//!
//! **Through the kernel** (v62.0.0, kernel pass 2, K1, I2814–I2817): whether
//! a held, verified record covers the instant is the kernel's `key_end`
//! conclusion ([`crate::kernel::key_end`]: `well_formed` under the end rule
//! and the `key_record_max_secs` ceiling, `conclude_rule`, `live`) over the
//! key's records and its own revocations, never a sweep. The kernel reads a
//! record as covering `[asserted_at, valid_until)` (CC 2.6.2: "has not yet
//! reached its `valid_until`"), so a statement signed AT `valid_until` is
//! not covered (retryable); the earlier inclusive reading is the
//! differential's reference, the named class `key_end_half_open`. What stays
//! persist's: verifying each record (Verify's `verify_row_statement`), and
//! the owner / roster revokers ([`RevokerStanding`]), which the kernel's
//! key-end reading does not count (CC 2.4.1.1: "No other row enters that
//! reading") and persist keeps until a ruling.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::names::{names_of, single};
use ciris_crypto::composite::CompositePublicKey;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::keys::{check_key_record, KeyRecord, KEY_RECORD_FAMILY};
use ciris_verify_core::edition2::{
    identity_ref, verify_row_statement, Digest32, KeyDirectory, KeyLookup, KeyOf as VerifyKeyOf,
    MissingKey, Verdict,
};

/// The family of a key revocation (CC 3.1.3, `key:revocation:v1`'s family id).
pub const KEY_REVOCATION_FAMILY: &str = "key:revocation";

/// How deep a chain of signer records is followed (Verify's bound).
const MAX_DEPTH: usize = ciris_verify_core::edition2::keys::MAX_RECORD_DEPTH;

/// Who besides the key itself may revoke it (CC 2.4.1.1, "Who may revoke a
/// key"): its owner under the owner-binding, and the roster that seats it.
///
/// v62.0.0 (kernel pass 2, K1): the kernel's key-end reading counts the
/// key's own revocation only (CC 2.4.1.1); these two revokers are persist's,
/// kept on top of it until a ruling. A host that holds the edition-2
/// owner-binding and roster rows answers here.
pub trait RevokerStanding: Send + Sync {
    /// Does `revoker` (an identity-ref) hold standing to revoke `subject` (an
    /// identity-ref), other than as the key itself?
    fn may_revoke(&self, revoker: &str, subject: &str) -> bool;
}

/// Only the key itself revokes (no owner or roster is held).
#[derive(Clone, Copy, Debug, Default)]
pub struct SelfOnly;

impl RevokerStanding for SelfOnly {
    fn may_revoke(&self, _revoker: &str, _subject: &str) -> bool {
        false
    }
}

/// What the held records say of a key at an instant.
#[derive(Clone, Debug)]
pub enum Liveness {
    /// A valid record covers the instant, and no revocation has taken effect.
    Live(Box<KeyRecord>),
    /// Valid records are held, but none covers the instant. Retryable.
    NotCovered,
    /// A revocation by one of the three revokers has taken effect. Final.
    Revoked,
    /// No record of this key is held.
    NotHeld,
    /// Every held record is invalid (the end rule, the family, a bad
    /// signature) or the chain is too deep.
    Invalid,
    /// A record waits on a deeper key.
    Waiting(Vec<MissingKey>),
}

/// The held edition-2 key records and key revocations of a reader.
#[derive(Clone)]
pub struct HeldKeys {
    records: BTreeMap<Digest32, Vec<Vec<u8>>>,
    revocations: Vec<Vec<u8>>,
    standing: Arc<dyn RevokerStanding>,
    seats: BundleSeats,
    /// v62.0.0 (wave O1, I3020) — the key-of-issuer check's occurrence arm
    /// ([`super::occurrence::OccurrenceSeats`]).
    occurrences: super::occurrence::OccurrenceSeats,
}

impl Default for HeldKeys {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for HeldKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldKeys")
            .field("keys", &self.records.len())
            .field("revocations", &self.revocations.len())
            .finish()
    }
}

/// The protected header and payload of a `COSE_Sign1`, decoded, without any
/// check: for filing a statement. Judging it is the reader's.
pub(crate) fn statement_parts(bytes: &[u8]) -> Option<(Value, Value)> {
    let Value::Tag(18, inner) = cde::decode(bytes).ok()? else {
        return None;
    };
    let parts = inner.as_array()?;
    if parts.len() != 4 {
        return None;
    }
    let protected = cde::decode(parts[0].as_bytes()?).ok()?;
    let payload = cde::decode(parts[2].as_bytes()?).ok()?;
    Some((protected, payload))
}

/// The kid of the key a key-record statement records (its payload `key`).
#[must_use]
pub fn recorded_kid(statement: &[u8]) -> Option<Digest32> {
    let (_, payload) = statement_parts(statement)?;
    check_key_record(&payload).ok().map(|r| r.kid).or_else(|| {
        // A record that breaks the end rule is still filed under its key, so
        // a lookup reaches it and answers Invalid rather than NotHeld.
        let k = payload.get_text("key")?.get_int(-1)?.as_bytes()?;
        CompositePublicKey::from_bytes(k)
            .ok()
            .map(|pk| ciris_verify_core::edition2::thumbprint(&pk))
    })
}

impl HeldKeys {
    /// An empty directory where only a key revokes itself.
    #[must_use]
    pub fn new() -> Self {
        HeldKeys {
            records: BTreeMap::new(),
            revocations: Vec::new(),
            standing: Arc::new(SelfOnly),
            seats: BundleSeats::default(),
            occurrences: super::occurrence::OccurrenceSeats::none(),
        }
    }

    /// With the seats of the accord's genesis bundle in force
    /// ([`BundleSeats`]), for the key-of-iss check's seat arm.
    #[must_use]
    pub fn with_seats(mut self, seats: BundleSeats) -> Self {
        self.seats = seats;
        self
    }

    /// v62.0.0 (wave O1, I3020; CC 3.3.6, the rc21 rule) — with the live,
    /// unevicted occurrences the key-of-issuer check admits as keys of their
    /// identity ([`super::occurrence::occurrence_seats_for`]).
    #[must_use]
    pub fn with_occurrences(mut self, occurrences: super::occurrence::OccurrenceSeats) -> Self {
        self.occurrences = occurrences;
        self
    }

    /// With an owner / roster answer for revocations.
    #[must_use]
    pub fn with_standing(mut self, standing: Arc<dyn RevokerStanding>) -> Self {
        self.standing = standing;
        self
    }

    /// Hold a `key:record` statement under the key it records. Returns that
    /// key's kid, or `None` if the bytes carry no readable payload `key`. The
    /// statement is judged when a lookup reaches it.
    pub fn insert_record(&mut self, statement: Vec<u8>) -> Option<Digest32> {
        let kid = recorded_kid(&statement)?;
        let v = self.records.entry(kid).or_default();
        if !v.contains(&statement) {
            v.push(statement);
        }
        Some(kid)
    }

    /// Hold a `key:revocation` statement. It is judged at reading.
    pub fn insert_revocation(&mut self, statement: Vec<u8>) {
        if !self.revocations.contains(&statement) {
            self.revocations.push(statement);
        }
    }

    /// The same records with no revocation held: the reading of whether a
    /// statement was signed by a key with a valid record, apart from
    /// whether that key was revoked since. The projection
    /// ([`super::projection`]) maps a held record or revocation through it,
    /// and an already-held key-plane statement is re-read through it
    /// ([`super::ingest::put_statement`]): a revoke-all revocation does not
    /// make its own bytes, or the record it ends, unreadable.
    #[must_use]
    pub fn without_revocations(&self) -> HeldKeys {
        HeldKeys {
            records: self.records.clone(),
            revocations: Vec::new(),
            standing: Arc::clone(&self.standing),
            seats: self.seats.clone(),
            occurrences: self.occurrences.clone(),
        }
    }

    /// Is this exact statement held, as a record or a revocation?
    #[must_use]
    pub fn holds(&self, statement: &[u8]) -> bool {
        self.records
            .values()
            .any(|v| v.iter().any(|s| s.as_slice() == statement))
            || self.revocations.iter().any(|s| s.as_slice() == statement)
    }

    /// The kids of the keys a statement's records are held for.
    pub fn kids(&self) -> impl Iterator<Item = &Digest32> {
        self.records.keys()
    }

    /// Is a statement over the row `row` held among the records?
    fn holds_row(&self, row: &Digest32) -> bool {
        self.records
            .values()
            .flatten()
            .any(|st| super::names::RowId::of_statement(st).is_some_and(|r| r.0 == *row))
    }

    /// The key whose held record has row id `row`, if any.
    fn record_owner(&self, row: &Digest32, depth: usize) -> Option<Digest32> {
        self.records.iter().find_map(|(k, sts)| {
            sts.iter()
                .any(|st| super::names::RowId::of_statement(st).is_some_and(|r| r.0 == *row))
                .then_some(*k)
                .filter(|_| depth <= MAX_DEPTH)
        })
    }
}

/// A held key record that verifies and keeps the end rule
/// ([`HeldKeys::valid_records`]).
#[derive(Clone, Debug)]
pub struct ValidRecord {
    /// The record's reading.
    pub record: KeyRecord,
    /// The record row's id.
    pub row_id: Digest32,
    /// v62.0.0 (kernel pass 2, K1) — the kid whose voice over the row is
    /// this statement (the key itself, or a predecessor's over a rotation).
    pub signer: Digest32,
    /// The statement as held.
    pub statement: Vec<u8>,
}

/// Does a record's window cover `at`? v62.0.0 (CC ruling, kernel pass 2,
/// K1): half-open, `[asserted_at, valid_until)`, through the one boundary
/// function ([`crate::kernel::key_end::within_record`]) — the key-of-iss
/// chain's predecessor record covering a rotation's instant, and a key's own
/// liveness, read the same window.
fn covers((from, until): (u64, Option<u64>), at: u64) -> bool {
    // v62: re-sourced on ask::* (was deleted code)
    unimplemented!("v62: covers re-sourced on ask::*")
}

/// The former, inclusive window `[asserted_at, valid_until]`: the
/// differential's reference only (test builds).
#[cfg(test)]
fn inclusive((from, until): (u64, Option<u64>), at: u64) -> bool {
    from <= at && until.is_none_or(|u| at <= u)
}

/// Has one of the honoured revocations taken effect at `at`?
fn in_effect(honoured: &[HonouredRevocation], at: u64) -> bool {
    honoured.iter().any(|r| match r.revoked_after {
        // Absent: revoke-all.
        None => true,
        // Statements signed before the bound still stand.
        Some(bound) => at >= bound,
    })
}

/// One verified voice over a record row of a key.
struct Voice {
    record: KeyRecord,
    row: ciris_verify_core::edition2::VerifiedRow,
}

/// What a key-chain link waits on ([`KeyOf::Waiting`]). Verify's
/// `MissingKey` carries `Kid`, `Record` and `Voice` ([`KeyOf::to_verify`]).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ChainMissing {
    /// A key, by its thumbprint: its statement over the rotation, or its
    /// own records.
    Kid(Digest32),
    /// The predecessor's record the rotation names, by row id: not held.
    Record(Digest32),
    /// The accord's genesis bundle in force, which seats holders' keys:
    /// none held. Persist's own; Verify's bundle reader answers seats.
    Bundle,
    /// v62.0.0 (R1 round 3; CC 2.6.1.9) — a voice of a held rotation row
    /// that is not held: `kid`'s own statement over `row` (proof of
    /// possession). Verify 23.3.1's `MissingKey::Voice`.
    Voice {
        /// The key whose statement is missing.
        kid: Digest32,
        /// The row it would be over.
        row: Digest32,
    },
}

/// The keys the accord's genesis bundle in force seats, by holder
/// identity-ref (v62.0.0, JSON-cut slice A, I2101's seat arm).
///
/// The seats are the keys the bundle IN FORCE places for each seat, never
/// an earlier bundle's: a holder or serve node re-seated at a new key by a
/// later bundle is read at that key only.
///
/// `edition2::genesis::bundle_seats_in_force` yields it from Verify's
/// bundle placement. TODO(bundle-seats): the store door does not read it
/// yet and holds [`BundleSeats::not_held`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BundleSeats(Option<BTreeMap<String, std::collections::BTreeSet<Digest32>>>);

/// What [`BundleSeats`] says of one key for one identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seat {
    /// The bundle in force seats the key for the identity.
    Seated,
    /// A bundle is held, and does not.
    NotSeated,
    /// No bundle is held.
    BundleNotHeld,
}

impl BundleSeats {
    /// No bundle held (pre-genesis, or not yet read).
    #[must_use]
    pub fn not_held() -> Self {
        BundleSeats(None)
    }

    /// The seats of a held bundle: each holder identity-ref and the key(s)
    /// it seats for it.
    #[must_use]
    pub fn held(seats: impl IntoIterator<Item = (String, Digest32)>) -> Self {
        let mut m: BTreeMap<String, std::collections::BTreeSet<Digest32>> = BTreeMap::new();
        for (holder, kid) in seats {
            m.entry(holder).or_default().insert(kid);
        }
        BundleSeats(Some(m))
    }

    /// Is `kid` seated for `holder`?
    #[must_use]
    pub fn seat(&self, holder: &str, kid: &Digest32) -> Seat {
        match &self.0 {
            None => Seat::BundleNotHeld,
            Some(m) if m.get(holder).is_some_and(|ks| ks.contains(kid)) => Seat::Seated,
            Some(_) => Seat::NotSeated,
        }
    }
}

/// Whether a key is a key of an identity ([`HeldKeys::key_of`]):
/// persist's reading, mapped onto Verify's `KeyOf` by [`KeyOf::to_verify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyOf {
    /// It is: the chain reaches the identity's genesis key.
    Yes,
    /// It is not.
    No,
    /// A link of the chain is not held.
    Waiting(Vec<ChainMissing>),
}

impl KeyOf {
    /// **The one mapping onto CIRISVerify's `KeyDirectory::key_of`
    /// answer** (v62.0.0, slice C3). A key or a record maps to Verify's
    /// `MissingKey::Kid` / `MissingKey::Record`. [`ChainMissing::Bundle`]
    /// (no genesis bundle in force held) maps to `MissingKey::Kid(kid)`, the
    /// signing key the bundle would seat, so the reading stays retryable.
    /// R1 (Verify 23.3.1): Verify now has `MissingKey::Bundle(object_id)`,
    /// but persist's seat arm does not know the object id of a bundle it
    /// does not hold ([`BundleSeats`]), so the mapping is unchanged.
    #[must_use]
    pub fn to_verify(&self, kid: &Digest32) -> VerifyKeyOf {
        match self {
            KeyOf::Yes => VerifyKeyOf::Yes,
            KeyOf::No => VerifyKeyOf::No,
            KeyOf::Waiting(m) => VerifyKeyOf::Waiting(
                m.iter()
                    .map(|c| match c {
                        ChainMissing::Kid(k) => MissingKey::Kid(*k),
                        ChainMissing::Record(r) => MissingKey::Record(*r),
                        ChainMissing::Bundle => MissingKey::Kid(*kid),
                        ChainMissing::Voice { kid: k, row } => {
                            MissingKey::Voice { kid: *k, row: *row }
                        }
                    })
                    .collect(),
            ),
        }
    }
}

/// A `key:revocation` the reading honours ([`HeldKeys::honoured_revocations`]).
#[derive(Clone, Debug)]
pub struct HonouredRevocation {
    /// The statement as held.
    pub statement: Vec<u8>,
    /// Verify's reading of it.
    pub row: ciris_verify_core::edition2::VerifiedRow,
    /// Its `revoked_after` bound, POSIX ms; `None` revokes the key outright.
    pub revoked_after: Option<u64>,
}

/// The view a key record's own statement is verified through: its own key
/// (a self-signed record) is taken from its payload, every other key from
/// the directory one level deeper (Verify's `Scoped`, over persist's reading).
struct Scoped<'a> {
    held: &'a HeldKeys,
    depth: usize,
    own: Digest32,
    own_key: Option<CompositePublicKey>,
}

struct RecordsOnly<'a> {
    held: &'a HeldKeys,
    depth: usize,
}

fn lookup_of(l: Liveness, kid: &Digest32, at: u64) -> KeyLookup {
    match l {
        Liveness::Live(r) => KeyLookup::Held(Box::new(r.key)),
        // Retryable: the key itself may still arrive (CC 2.4.1.1).
        Liveness::NotHeld => KeyLookup::Waiting(vec![MissingKey::Kid(*kid)]),
        // Retryable: a record of the key covering the instant may still
        // arrive (CC 2.4.1.1; Verify 23.3.0's `MissingKey::CoveringRecord`).
        Liveness::NotCovered => KeyLookup::Waiting(vec![MissingKey::CoveringRecord {
            kid: *kid,
            at_ms: at,
        }]),
        Liveness::Waiting(m) => KeyLookup::Waiting(m),
        Liveness::Revoked | Liveness::Invalid => KeyLookup::Invalid,
    }
}
