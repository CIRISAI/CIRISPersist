//! v62.0.3 (CC 2.6.1.10) — **blind members are minted as disclosures and held
//! on the bytes plane.**
//!
//! Erasability is decided at MINT. A family whose erasure route is a subject
//! request or a purge blinds every free-text member and every member another
//! party authored, `body.note` first (the family model's `blind` column; the
//! Kernel's `blind::admits` refuses a row that carries one in clear). A blind
//! member is minted as an SD-CWT disclosure (draft-ietf-spice-sd-cwt, as CC
//! 2.6.1 uses it): `[salt(16), value, key]`, CDE-encoded; the SHA-256 of
//! those bytes stands in its map's `simple(59)` redacted-keys array, inside
//! the signed payload, and the member itself is absent.
//!
//! The statement replicates with its commitment and without its disclosures
//! ([`split`]: the door stores the statement with an empty unprotected
//! `sd_claims`). The set is held on the bytes plane and fetched on demand
//! (`crate::ask::disclosures`); presented in `sd_claims` (COSE unprotected
//! label 17, where CIRISVerify's `edition2::disclosure::open` reads them) only
//! to one who may see it ([`with_disclosures`]). Erasure is a bytes-plane
//! tombstone: no signed byte changes and the row id never changes, because
//! neither the row id nor the statement id covers the unprotected header, and
//! Verify reads an undisclosed digest as fine.
//!
//! This module is the producer's half: [`seal`] mints members of a payload
//! blind, [`seal_draft`] does it for a drafted statement, and [`split`] /
//! [`with_disclosures`] move a disclosure set off and onto a statement.

use ciris_verify_core::cde::{self, Value};
use sha2::{Digest, Sha256};

use super::edition2::emit::Draft;

/// The CDE simple value whose map entry holds the digests of a map's blind
/// members (SD-CWT `redacted_claim_keys`).
pub const SIMPLE_REDACTED_KEYS: u8 = 59;
/// The tag of a blind array element (SD-CWT `redacted_claim_element`).
pub const TAG_REDACTED_ELEMENT: u64 = 60;
/// The COSE unprotected-header label of `sd_claims`, the disclosures
/// presented beside a statement.
pub const HDR_SD_CLAIMS: i64 = 17;
/// A disclosure's salt, in bytes.
pub const SALT_LEN: usize = 16;
/// The COSE_Sign1 tag.
const TAG_COSE_SIGN1: u64 = 18;

/// A disclosure's SHA-256, the digest its map carries.
pub type DisclosureDigest = [u8; 32];

/// **WHICH branch refused** a [`seal`] call. The token set is APPEND-ONLY.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealRefusal {
    /// The payload (or a map on a member's path) is not a map.
    HeaderNotAnObject,
    /// Zero members named: there is nothing to mint blind.
    NoErasableMembers,
    /// A named member is not carried in clear by the payload.
    MemberAbsent(String),
    /// The RNG refused a salt draw. A predictable salt defeats the only thing
    /// the salt is for, so this is a refusal and never a fallback.
    SaltDrawRefused,
    /// A draft's payload bytes do not decode.
    PayloadUndecodable,
}

impl SealRefusal {
    /// The stable program token.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::HeaderNotAnObject => "header_not_an_object",
            Self::NoErasableMembers => "no_erasable_members",
            Self::MemberAbsent(_) => "member_absent",
            Self::SaltDrawRefused => "salt_draw_refused",
            Self::PayloadUndecodable => "payload_undecodable",
        }
    }
}

impl std::fmt::Display for SealRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberAbsent(m) => write!(f, "member_absent: {m}"),
            other => f.write_str(other.as_str()),
        }
    }
}

impl std::error::Error for SealRefusal {}

impl From<SealRefusal> for super::Error {
    fn from(r: SealRefusal) -> Self {
        super::Error::InvalidArgument(format!("blind member not minted: {r}"))
    }
}

/// A statement's disclosure set: each disclosure's bytes exactly as
/// `sd_claims` carries them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisclosureSet {
    /// The disclosures, in the order the minter produced them.
    pub disclosures: Vec<Vec<u8>>,
}

impl DisclosureSet {
    /// Whether the set holds no disclosure.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.disclosures.is_empty()
    }

    /// Each disclosure's digest, in order.
    #[must_use]
    pub fn digests(&self) -> Vec<DisclosureDigest> {
        self.disclosures.iter().map(|d| digest_of(d)).collect()
    }

    /// Drop the disclosure whose digest is `digest`. `true` if one was held.
    pub fn erase(&mut self, digest: &DisclosureDigest) -> bool {
        let before = self.disclosures.len();
        self.disclosures.retain(|d| digest_of(d) != *digest);
        self.disclosures.len() != before
    }
}

/// v63.8.0 — do `bytes` have the form of a disclosure, `[salt(16), value, key]`
/// or `[salt(16), value]`, in the deterministic encoding? What
/// `edition2::disclosure::open` of CIRISVerify asks of each before it looks for
/// its place in a row.
#[must_use]
pub fn is_a_disclosure(bytes: &[u8]) -> bool {
    let Ok(Value::Array(a)) = cde::decode(bytes) else {
        return false;
    };
    let salted = a
        .first()
        .and_then(Value::as_bytes)
        .is_some_and(|s| s.len() == SALT_LEN);
    salted
        && match a.len() {
            2 => true,
            3 => matches!(a[2], Value::Text(_)),
            _ => false,
        }
}

/// The SHA-256 of a disclosure's bytes.
#[must_use]
pub fn digest_of(disclosure: &[u8]) -> DisclosureDigest {
    Sha256::digest(disclosure).into()
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// Mint one member disclosure `[salt(16), value, key]`.
fn mint(key: &str, value: Value) -> Result<Vec<u8>, SealRefusal> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::getrandom(&mut salt).map_err(|_| SealRefusal::SaltDrawRefused)?;
    Ok(cde::encode(&Value::Array(vec![
        Value::Bytes(salt.to_vec()),
        value,
        text(key),
    ])))
}

/// Blind the member at dotted `path` (`body.note`) inside map `m`: remove it,
/// mint its disclosure, and add its digest to the redacted-keys array of the
/// map that held it.
fn blind_member(
    m: &mut Vec<(Value, Value)>,
    path: &str,
    out: &mut Vec<Vec<u8>>,
) -> Result<(), SealRefusal> {
    let (head, rest) = match path.split_once('.') {
        Some((h, r)) => (h, Some(r)),
        None => (path, None),
    };
    let Some(pos) = m.iter().position(|(k, _)| k.as_text() == Some(head)) else {
        return Err(SealRefusal::MemberAbsent(path.to_owned()));
    };
    match rest {
        Some(r) => {
            let Value::Map(inner) = &mut m[pos].1 else {
                return Err(SealRefusal::HeaderNotAnObject);
            };
            blind_member(inner, r, out).map_err(|e| match e {
                SealRefusal::MemberAbsent(_) => SealRefusal::MemberAbsent(path.to_owned()),
                other => other,
            })
        }
        None => {
            let (_, value) = m.remove(pos);
            let d = mint(head, value)?;
            let digest = Value::Bytes(digest_of(&d).to_vec());
            out.push(d);
            let slot = m
                .iter()
                .position(|(k, _)| *k == Value::Simple(SIMPLE_REDACTED_KEYS));
            match slot {
                Some(i) => {
                    let Value::Array(a) = &mut m[i].1 else {
                        return Err(SealRefusal::HeaderNotAnObject);
                    };
                    a.push(digest);
                    a.sort_by_key(cde::encode);
                }
                None => m.push((
                    Value::Simple(SIMPLE_REDACTED_KEYS),
                    Value::Array(vec![digest]),
                )),
            }
            Ok(())
        }
    }
}

/// **Mint `members` of `payload` blind.** Each member (a dotted path,
/// `body.note`) must be carried in clear; it leaves the payload, its
/// disclosure joins the returned set, and its digest stands in the
/// `simple(59)` array of the map that held it. The returned payload is the
/// one to sign; the set rides beside the statement ([`with_disclosures`]).
///
/// # Errors
/// [`SealRefusal`] naming which branch refused.
pub fn seal(payload: &Value, members: &[&str]) -> Result<(Value, DisclosureSet), SealRefusal> {
    if members.is_empty() {
        return Err(SealRefusal::NoErasableMembers);
    }
    let Value::Map(m) = payload else {
        return Err(SealRefusal::HeaderNotAnObject);
    };
    let mut m = m.clone();
    let mut out = Vec::with_capacity(members.len());
    for path in members {
        blind_member(&mut m, path, &mut out)?;
    }
    Ok((Value::Map(m), DisclosureSet { disclosures: out }))
}

/// Mint one array-element disclosure `[salt(16), value]`.
fn mint_element(value: Value) -> Result<Vec<u8>, SealRefusal> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::getrandom(&mut salt).map_err(|_| SealRefusal::SaltDrawRefused)?;
    Ok(cde::encode(&Value::Array(vec![
        Value::Bytes(salt.to_vec()),
        value,
    ])))
}

/// v62.0.3 (CC 5.1, the leaf vouch) — **mint the elements of the array
/// member `member` blind**: each of `elements` becomes a tag-60 redacted
/// element standing for its disclosure `[salt(16), value]`, then `pad` random 32-byte digests (the entries no disclosure
/// opens), so the array's length is `elements.len() + pad`. The array is
/// the member's value in the top-level map of `payload`. The slots are
/// shuffled: a position betrays neither a real entry nor padding.
///
/// # Errors
/// [`SealRefusal`]: `HeaderNotAnObject` where `payload` is no map,
/// `MemberAbsent` where it carries no `member`, `SaltDrawRefused` where the
/// RNG refuses (also for a pad digest or the shuffle).
pub fn seal_elements(
    payload: &Value,
    member: &str,
    elements: Vec<Value>,
    pad: usize,
) -> Result<(Value, DisclosureSet), SealRefusal> {
    let Value::Map(m) = payload else {
        return Err(SealRefusal::HeaderNotAnObject);
    };
    let mut m = m.clone();
    let Some(pos) = m.iter().position(|(k, _)| k.as_text() == Some(member)) else {
        return Err(SealRefusal::MemberAbsent(member.to_owned()));
    };
    let mut slots: Vec<Value> = Vec::with_capacity(elements.len() + pad);
    let mut out = Vec::with_capacity(elements.len());
    for e in elements {
        let d = mint_element(e)?;
        slots.push(Value::Tag(
            TAG_REDACTED_ELEMENT,
            Box::new(Value::Bytes(digest_of(&d).to_vec())),
        ));
        out.push(d);
    }
    for _ in 0..pad {
        let mut r = [0u8; 32];
        getrandom::getrandom(&mut r).map_err(|_| SealRefusal::SaltDrawRefused)?;
        slots.push(Value::Tag(
            TAG_REDACTED_ELEMENT,
            Box::new(Value::Bytes(r.to_vec())),
        ));
    }
    // Fisher-Yates over the slots: a position betrays neither a real entry
    // nor a padding one.
    for i in (1..slots.len()).rev() {
        let mut r = [0u8; 8];
        getrandom::getrandom(&mut r).map_err(|_| SealRefusal::SaltDrawRefused)?;
        let j = usize::try_from(u64::from_le_bytes(r) % (i as u64 + 1)).unwrap_or(0);
        slots.swap(i, j);
    }
    m[pos].1 = Value::Array(slots);
    Ok((Value::Map(m), DisclosureSet { disclosures: out }))
}

/// Whether `payload` carries any blind member or element.
#[must_use]
pub fn is_erasable(payload: &Value) -> bool {
    !digests(payload).is_empty()
}

/// Every digest a value carries: each `simple(59)` array entry and each
/// tag-60 element, at any depth.
#[must_use]
pub fn digests(v: &Value) -> Vec<DisclosureDigest> {
    fn walk(v: &Value, out: &mut Vec<DisclosureDigest>) {
        match v {
            Value::Map(m) => {
                for (k, x) in m {
                    if *k == Value::Simple(SIMPLE_REDACTED_KEYS) {
                        for d in x.as_array().into_iter().flatten() {
                            if let Some(b) = d.as_bytes().and_then(|b| <[u8; 32]>::try_from(b).ok())
                            {
                                out.push(b);
                            }
                        }
                    } else {
                        walk(x, out);
                    }
                }
            }
            Value::Array(a) => {
                for x in a {
                    match x {
                        Value::Tag(t, d) if *t == TAG_REDACTED_ELEMENT => {
                            if let Some(b) = d.as_bytes().and_then(|b| <[u8; 32]>::try_from(b).ok())
                            {
                                out.push(b);
                            }
                        }
                        _ => walk(x, out),
                    }
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(v, &mut out);
    out
}

/// **`payload` with the given disclosures put back in place** (CC 2.6.1.10):
/// each disclosure that opens a digest the payload carries (or a value
/// already put back carries) is restored, a map member under its own name
/// and an array element in its position, and its digest leaves the
/// `simple(59)` array (the array itself, once empty). A digest no given
/// disclosure opens stays as it is: the member is absent, as for a reader
/// it was never disclosed to. A disclosure that opens nothing, is no
/// `[salt, value]` / `[salt, value, key]` array, or names a member the map
/// already holds is not used.
///
/// This is a READ: the result is not the signed payload and never re-encodes
/// to it.
#[must_use]
pub fn opened(payload: &Value, disclosures: &[Vec<u8>]) -> Value {
    use std::collections::BTreeMap;
    // digest -> (value, member name or None for an element)
    let mut by: BTreeMap<DisclosureDigest, (Value, Option<String>)> = BTreeMap::new();
    for d in disclosures {
        let Ok(Value::Array(mut a)) = cde::decode(d) else {
            continue;
        };
        let key = match a.len() {
            2 => None,
            3 => match a.pop() {
                Some(Value::Text(k)) => Some(k),
                _ => continue,
            },
            _ => continue,
        };
        let Some(value) = a.pop() else { continue };
        by.insert(digest_of(d), (value, key));
    }
    fn digest(d: &Value) -> Option<DisclosureDigest> {
        d.as_bytes().and_then(|b| <[u8; 32]>::try_from(b).ok())
    }
    fn walk(v: &Value, by: &BTreeMap<DisclosureDigest, (Value, Option<String>)>) -> Value {
        match v {
            Value::Map(m) => {
                let mut out: Vec<(Value, Value)> = Vec::with_capacity(m.len());
                let mut restored: Vec<(Value, Value)> = Vec::new();
                for (k, x) in m {
                    if *k != Value::Simple(SIMPLE_REDACTED_KEYS) {
                        out.push((k.clone(), walk(x, by)));
                        continue;
                    }
                    let mut left = Vec::new();
                    for d in x.as_array().into_iter().flatten() {
                        let hit = digest(d).and_then(|h| by.get(&h)).and_then(|(val, key)| {
                            let name = key.as_ref()?;
                            let taken = m.iter().any(|(mk, _)| mk.as_text() == Some(name.as_str()))
                                || restored
                                    .iter()
                                    .any(|(rk, _)| rk.as_text() == Some(name.as_str()));
                            (!taken).then(|| (Value::Text(name.clone()), walk(val, by)))
                        });
                        match hit {
                            Some(member) => restored.push(member),
                            None => left.push(d.clone()),
                        }
                    }
                    if !left.is_empty() {
                        out.push((k.clone(), Value::Array(left)));
                    }
                }
                out.extend(restored);
                Value::Map(out)
            }
            Value::Array(a) => Value::Array(
                a.iter()
                    .map(|x| match x {
                        Value::Tag(t, d) if *t == TAG_REDACTED_ELEMENT => {
                            match digest(d).and_then(|h| by.get(&h)) {
                                Some((val, None)) => walk(val, by),
                                _ => x.clone(),
                            }
                        }
                        _ => walk(x, by),
                    })
                    .collect(),
            ),
            other => other.clone(),
        }
    }
    walk(payload, &by)
}

/// A drafted statement whose blind members are minted: the draft to sign
/// and the disclosures to carry beside the signed statement.
#[derive(Debug, Clone)]
pub struct BlindDraft {
    /// The draft over the sealed payload.
    pub draft: Draft,
    /// The disclosures of its blind members.
    pub disclosures: DisclosureSet,
}

impl BlindDraft {
    /// The bytes to sign (the draft's `Sig_structure`).
    #[must_use]
    pub fn sig_structure(&self) -> &[u8] {
        &self.draft.sig_structure
    }

    /// The tag-18 statement over `signature`, presenting its disclosures in
    /// `sd_claims`. This is the statement to put: the door keeps the set and
    /// stores the statement bare. The inner `draft.assemble` gives the bare
    /// statement, and a set never presented is held by nobody. A blind draft
    /// does not deref to its draft, so the bare path is always written out.
    #[must_use]
    pub fn assemble(&self, signature: Vec<u8>) -> Vec<u8> {
        let statement = self.draft.assemble(signature);
        with_disclosures(&statement, &self.disclosures.disclosures).unwrap_or(statement)
    }
}

/// **[`seal`] for a drafted statement**: the payload is decoded, `members`
/// are minted blind, and the draft is rebuilt over the sealed payload with
/// the same protected header (no header member reads a blinded member).
///
/// # Errors
/// [`SealRefusal`].
pub fn seal_draft(draft: &Draft, members: &[&str]) -> Result<BlindDraft, SealRefusal> {
    let payload = cde::decode(&draft.payload).map_err(|_| SealRefusal::PayloadUndecodable)?;
    let (sealed, disclosures) = seal(&payload, members)?;
    let payload = cde::encode(&sealed);
    let sig_structure = ciris_verify_core::edition2::sig_structure(&draft.protected, &payload);
    Ok(BlindDraft {
        draft: Draft {
            protected: draft.protected.clone(),
            payload,
            sig_structure,
        },
        disclosures,
    })
}

/// The four parts of a COSE_Sign1 statement.
fn sign1_parts(statement: &[u8]) -> Option<[Value; 4]> {
    let Value::Tag(TAG_COSE_SIGN1, inner) = cde::decode(statement).ok()? else {
        return None;
    };
    let Value::Array(a) = *inner else {
        return None;
    };
    <[Value; 4]>::try_from(a).ok()
}

fn assemble_parts(parts: [Value; 4]) -> Vec<u8> {
    cde::encode(&Value::Tag(
        TAG_COSE_SIGN1,
        Box::new(Value::Array(parts.into())),
    ))
}

/// **Take a statement's disclosures off it**: the statement with no
/// `sd_claims` (every other unprotected member kept), and the disclosures it
/// presented, each as its bytes. `None` when the bytes are not a COSE_Sign1.
/// The signature, the statement id and the row id are unchanged: none covers
/// the unprotected header.
#[must_use]
pub fn split(statement: &[u8]) -> Option<(Vec<u8>, DisclosureSet)> {
    let [p, u, pl, s] = sign1_parts(statement)?;
    let Value::Map(um) = u else {
        return None;
    };
    // A statement that carries no `sd_claims` comes back byte for byte.
    if !um.iter().any(|(k, _)| k.as_i64() == Some(HDR_SD_CLAIMS)) {
        return Some((statement.to_vec(), DisclosureSet::default()));
    }
    let mut disclosures = Vec::new();
    let mut kept = Vec::with_capacity(um.len());
    for (k, v) in um {
        if k.as_i64() == Some(HDR_SD_CLAIMS) {
            for d in v.as_array().into_iter().flatten() {
                if let Some(b) = d.as_bytes() {
                    disclosures.push(b.to_vec());
                }
            }
        } else {
            kept.push((k, v));
        }
    }
    Some((
        assemble_parts([p, Value::Map(kept), pl, s]),
        DisclosureSet { disclosures },
    ))
}

/// **Present a statement with `disclosures`** in `sd_claims` (replacing any
/// it carried; none leaves it with no `sd_claims`). `None` when the bytes are
/// not a COSE_Sign1.
#[must_use]
pub fn with_disclosures(statement: &[u8], disclosures: &[Vec<u8>]) -> Option<Vec<u8>> {
    let [p, u, pl, s] = sign1_parts(statement)?;
    let Value::Map(um) = u else {
        return None;
    };
    let mut kept: Vec<(Value, Value)> = um
        .into_iter()
        .filter(|(k, _)| k.as_i64() != Some(HDR_SD_CLAIMS))
        .collect();
    if !disclosures.is_empty() {
        kept.push((
            Value::Uint(HDR_SD_CLAIMS as u64),
            Value::Array(
                disclosures
                    .iter()
                    .map(|d| Value::Bytes(d.clone()))
                    .collect(),
            ),
        ));
    }
    Some(assemble_parts([p, Value::Map(kept), pl, s]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(v: Vec<(&str, Value)>) -> Value {
        Value::Map(v.into_iter().map(|(k, v)| (text(k), v)).collect())
    }

    #[test]
    fn seal_blinds_body_note_and_verify_opens_it() {
        let p = map(vec![
            ("asserted_at", Value::Uint(1)),
            (
                "body",
                map(vec![("note", text("free text")), ("n", Value::Uint(2))]),
            ),
        ]);
        let (sealed, set) = seal(&p, &["body.note"]).unwrap();
        let body = sealed.get_text("body").unwrap();
        assert!(
            body.get_text("note").is_none(),
            "the note leaves the payload"
        );
        assert_eq!(digests(&sealed), set.digests());
        assert!(is_erasable(&sealed));
        let claims: Vec<Value> = set
            .disclosures
            .iter()
            .map(|d| Value::Bytes(d.clone()))
            .collect();
        let opened =
            ciris_verify_core::edition2::disclosure::open(&sealed, &claims).expect("opens");
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].key.as_deref(), Some("note"));
        assert_eq!(opened[0].value, text("free text"));
        // Withholding is fine.
        assert!(ciris_verify_core::edition2::disclosure::open(&sealed, &[])
            .unwrap()
            .is_empty());
        // Salted: the same note mints a different digest each time.
        let (again, _) = seal(&p, &["body.note"]).unwrap();
        assert_ne!(digests(&again), digests(&sealed));
    }

    #[test]
    fn opened_puts_held_members_and_elements_back_and_leaves_the_rest_blind() {
        let p = map(vec![
            ("asserted_at", Value::Uint(1)),
            (
                "body",
                map(vec![
                    ("n", Value::Uint(2)),
                    ("note", text("free text")),
                    ("text", text("hello")),
                ]),
            ),
        ]);
        let (sealed, set) = seal(&p, &["body.note", "body.text"]).unwrap();
        // every disclosure held: the read equals what was sealed
        let all = opened(&sealed, &set.disclosures);
        assert!(digests(&all).is_empty());
        let body = all.get_text("body").unwrap();
        assert_eq!(body.get_text("note"), Some(&text("free text")));
        assert_eq!(body.get_text("text"), Some(&text("hello")));
        assert_eq!(body.get_text("n"), Some(&Value::Uint(2)));
        // one held: the other stays its digest
        let one = opened(&sealed, &set.disclosures[..1]);
        assert_eq!(digests(&one).len(), 1);
        let body = one.get_text("body").unwrap();
        assert_eq!(
            [
                body.get_text("note").is_some(),
                body.get_text("text").is_some()
            ]
            .iter()
            .filter(|b| **b)
            .count(),
            1
        );
        // none held, or a disclosure of another payload: nothing changes
        assert_eq!(opened(&sealed, &[]), sealed);
        let (_, other) = seal(&p, &["body.note"]).unwrap();
        assert_eq!(opened(&sealed, &other.disclosures), sealed);
        // not a disclosure at all
        assert_eq!(opened(&sealed, &[vec![0xff, 0x00]]), sealed);

        // array elements, in position; padding stays
        let arr = map(vec![("entries", Value::Array(vec![text("a"), text("b")]))]);
        let (sealed, set) = seal_elements(&arr, "entries", vec![text("a"), text("b")], 2).unwrap();
        let back = opened(&sealed, &set.disclosures);
        let entries = back.get_text("entries").unwrap().as_array().unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(
            entries
                .iter()
                .filter(|e| **e == text("a") || **e == text("b"))
                .count(),
            2
        );
        assert_eq!(digests(&back).len(), 2, "the padding opens to nothing");
    }

    #[test]
    fn seal_refusals() {
        let p = map(vec![("asserted_at", Value::Uint(1))]);
        assert_eq!(seal(&p, &[]), Err(SealRefusal::NoErasableMembers));
        assert_eq!(
            seal(&p, &["body.note"]),
            Err(SealRefusal::MemberAbsent("body.note".into()))
        );
        assert_eq!(
            seal(&Value::Uint(1), &["x"]),
            Err(SealRefusal::HeaderNotAnObject)
        );
    }

    #[test]
    fn split_and_present_round_trip() {
        let st = cde::encode(&Value::Tag(
            18,
            Box::new(Value::Array(vec![
                Value::Bytes(vec![0xa0]),
                Value::Map(vec![]),
                Value::Bytes(vec![0xa0]),
                Value::Bytes(vec![1, 2, 3]),
            ])),
        ));
        let (same, none) = split(&st).unwrap();
        assert_eq!(same, st);
        assert!(none.is_empty());
        let with = with_disclosures(&st, &[vec![9, 9]]).unwrap();
        assert_ne!(with, st);
        let (bare, set) = split(&with).unwrap();
        assert_eq!(bare, st, "split returns the bare statement byte for byte");
        assert_eq!(set.disclosures, vec![vec![9, 9]]);
        assert_eq!(with_disclosures(&with, &[]).unwrap(), st);
    }
}
