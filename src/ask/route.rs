//! A node's route, read off its `identity:occurrence` row. Lane ROUTE.
//!
//! The mesh's transport must not parse rows. This file is the typed read of
//! one node's ROUTE: a pure DECODE of one presented row
//! ([`crate::present::PRow`]) and the one-row recognition of a row that
//! changes a route. Nothing here touches storage.
//!
//! THE WIRE (Constitution `v1.0-rc23-pre2`, `family_payloads_v2.cddl` rule
//! `identity-occurrence`, `signed_object_v2.cddl` rules
//! `transport-destination-binding` and `transport-destination`). A node's
//! route is an `identity:occurrence` row (wire `identity:occurrence:v1`)
//! carrying `transport_destination` {`reticulum_x25519_pubkey` (32 bytes),
//! `reticulum_ed25519_pubkey` (32 bytes), `app_name` (text), `aspects` (a
//! sequence of text), `destination_hash` (16 bytes)}, a closed map. At the
//! payload's top level stand `transit_xwing_pubkey` and
//! `onion_hop_xwing_pubkey` (each 1216 bytes, each optional), `onion_relay`
//! (optional, exactly `{"opt_out": true}`), and `dial_hints` (optional, one
//! to eight `[type, body]` pairs, most preferred first). `author` is the
//! identity named by `identity_key_id`; `occurrence_key_id` is the node key,
//! equal to the CWT `sub`, whose own statement over the payload is the second
//! voice; `refs.head` is the self-roster head the signer stood on;
//! `asserted_at`, and an optional `valid_until` later than it.
//!
//! RELAY MEMBERS NEVER MAKE A NODE UNREACHABLE. Reachability must not depend
//! on `onion_relay` or `onion_hop_xwing_pubkey`; relay placement fails
//! closed. A marker beside a hop key on the same row withdraws the key
//! (`hop_key_ignored_under_opt_out`); an unreadable marker or hop key opts the
//! node out (`onion_relay_malformed`). Errors remain for the members a link
//! cannot be keyed without: the `transport_destination` members, a present
//! but ill-typed `transit_xwing_pubkey`, and the row's ids.
//!
//! WHAT THIS FILE DOES NOT DECIDE. "Live" (which occurrence row is in force
//! for a node, after `supersedes` and `withdraws`) is the rule crate's answer
//! over the self roster, and is supplied by the caller. [`route_of`] decodes
//! one row; [`route_change`] says only that one row is the kind of row that
//! changes a route. Neither says that a change is in force.
//!
//! CHANGES. A route is superseded by a `supersedes` row of the same family
//! by the same signer naming the previous row in `refs.target` (no epoch
//! compare), and retired by a `withdraws`. A `withdraws` carries its
//! target's family id, no `dimension`, and its target's `sub` (Kernel's
//! `WIRE_MAP.md` section 1); a `supersedes` is read the same way (the
//! family is the target's, the `sub` is the node key), its target named by
//! the CDDL's `refs.target` member of `self-roster-refs`.
//!
//! FIRST CONTACT ORDER ([`first_contact_order`]). A dialled node sends its
//! statements so nothing waits at the receiver: every row before any row
//! that names it. In order: the identity's genesis key record; the node
//! key's record, where it is a different key; the self-roster rows up to the
//! head the occurrence names, each after what it names; then the occurrence
//! row with BOTH its statements (the author's and the node key's).

use crate::present::kind::{refs_role, single_ref};
use crate::present::{Id, Key, PRow};
use ciris_verify_core::cde::Value;
use std::collections::BTreeSet;

/// The family id of an occurrence row.
const FAMILY: &str = "identity:occurrence";
/// The closed set of `device_class` (CDDL `identity-occurrence`).
const DEVICE_CLASSES: [&str; 6] = ["phone", "laptop", "server", "embedded", "agent", "service"];
/// The members of `transport-destination`, a closed map.
const TD_MEMBERS: [&str; 5] = [
    "reticulum_x25519_pubkey",
    "reticulum_ed25519_pubkey",
    "app_name",
    "aspects",
    "destination_hash",
];
/// The size of an X-Wing public key.
const XWING: usize = 1216;
/// The most `dial_hints` a row carries.
const MAX_HINTS: usize = 8;

/// One `dial_hints` entry: a type and a body (CC 2.6.8), the body byte for
/// byte that of the node code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialHint {
    /// The hint's type (`uint .le 255`).
    pub kind: u8,
    /// The hint's body (`bstr .size (0..255)`).
    pub body: Vec<u8>,
}

/// One verified statement over the occurrence payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteStatement {
    /// The statement id.
    pub statement_id: [u8; 32],
    /// The signing key, as an identity reference.
    pub key: Key,
}

/// A node's route, as one occurrence row states it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeRoute {
    /// The node key: `occurrence_key_id`, equal to the CWT `sub`.
    pub node_key: Key,
    /// The identity the occurrence speaks for (`identity_key_id`).
    pub identity: Key,
    /// `device_class` (required by the CDDL; one of its closed set).
    pub device_class: String,
    /// `reticulum_x25519_pubkey`.
    pub reticulum_x25519_pubkey: [u8; 32],
    /// `reticulum_ed25519_pubkey`.
    pub reticulum_ed25519_pubkey: [u8; 32],
    /// `destination_hash` (16 bytes by the CDDL).
    pub destination_hash: [u8; 16],
    /// `app_name`.
    pub app_name: String,
    /// `aspects`: a sequence of text, in the order the hash reads them.
    pub aspects: Vec<String>,
    /// `transit_xwing_pubkey`, where present.
    pub transit_xwing_pubkey: Option<Box<[u8; XWING]>>,
    /// `onion_hop_xwing_pubkey`, where present.
    pub onion_hop_xwing_pubkey: Option<Box<[u8; XWING]>>,
    /// The node is not placed as a relay: `onion_relay` was exactly
    /// `{"opt_out": true}`, or the relay members were unreadable
    /// ([`NodeRoute::onion_relay_malformed`]); relay placement fails closed.
    pub onion_relay_opt_out: bool,
    /// An `onion_hop_xwing_pubkey` stood beside the opt-out marker on the
    /// row and was withdrawn from this reading (the key is not valid for
    /// relaying). For a caller that counts them.
    pub hop_key_ignored_under_opt_out: bool,
    /// `onion_relay` was anything but exactly `{"opt_out": true}`, or the
    /// hop key was ill-typed or of the wrong length. The route is still
    /// returned; the node is treated as opted out.
    pub onion_relay_malformed: bool,
    /// `dial_hints`, most preferred first; `None` is absence (never empty).
    pub dial_hints: Option<Vec<DialHint>>,
    /// `dial_hints` was present and ill-formed: read as `None`, the route
    /// still returned (hints are an aid, never needed to key a link).
    pub dial_hints_malformed: bool,
    /// The self-roster head the row stands on (`refs.head`).
    pub head: Id,
    /// The row's id.
    pub row_id: Id,
    /// Every verified statement over the payload, presenting one first.
    pub statements: Vec<RouteStatement>,
    /// `asserted_at`, POSIX ms.
    pub asserted_at_ms: i64,
    /// `valid_until`, POSIX ms, where the row states its own end.
    pub valid_until_ms: Option<i64>,
}

/// Why a row that carries a route cannot be read as one.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RouteError {
    /// The row has no decoded payload.
    #[error("occurrence row presented without a payload")]
    NoPayload,
    /// The payload is not a map.
    #[error("occurrence payload is not a map")]
    PayloadNotAMap,
    /// A required member is absent.
    #[error("missing member `{0}`")]
    Missing(&'static str),
    /// A member has the wrong type.
    #[error("member `{0}` has the wrong type")]
    WrongType(&'static str),
    /// A fixed-length member has the wrong length.
    #[error("member `{member}` is {got} bytes, must be {want}")]
    WrongLength {
        /// The member.
        member: &'static str,
        /// The length the CDDL gives.
        want: usize,
        /// The length found.
        got: usize,
    },
    /// `transport_destination` carries a member the closed map does not.
    #[error("unknown member `{0}` in transport_destination")]
    UnknownMember(String),
    /// `device_class` is outside the closed set.
    #[error("device_class `{0}` is not in the closed set")]
    BadDeviceClass(String),
    /// `occurrence_key_id` is not the row's CWT `sub`.
    #[error("occurrence_key_id is not the row's sub")]
    KeyIsNotSub,
    /// `asserted_at` or `valid_until` does not fit a signed millisecond
    /// count.
    #[error("instant `{0}` out of range")]
    InstantRange(&'static str),
    /// `valid_until` is not later than `asserted_at` (CC 2.6.2).
    #[error("valid_until is not later than asserted_at")]
    ValidUntilNotLater,
    /// `refs.head` is not named exactly once.
    #[error("refs.head is named {0} times, must be once")]
    HeadCount(usize),
}

/// What one row does to a route. A recognition from ONE row: whether the
/// change is in force is the rule crate's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteChange {
    /// An occurrence row that carries a route.
    Published {
        /// The node key (the row's `sub`).
        node_key: Key,
    },
    /// A `supersedes` of the occurrence family naming the row it replaces.
    Superseded {
        /// The node key (the row's `sub`).
        node_key: Key,
        /// The previous row (`refs.target`).
        previous: Id,
    },
    /// A `withdraws` of the occurrence family.
    Withdrawn {
        /// The node key (the row's `sub`).
        node_key: Key,
        /// The withdrawn row (`refs.target`).
        target: Id,
    },
}

fn bytes_exact<const N: usize>(v: &Value, member: &'static str) -> Result<[u8; N], RouteError> {
    let b = v.as_bytes().ok_or(RouteError::WrongType(member))?;
    <[u8; N]>::try_from(b).map_err(|_| RouteError::WrongLength {
        member,
        want: N,
        got: b.len(),
    })
}

fn text(v: &Value, member: &'static str) -> Result<String, RouteError> {
    v.as_text()
        .map(str::to_owned)
        .ok_or(RouteError::WrongType(member))
}

fn required<'a>(map: &'a Value, member: &'static str) -> Result<&'a Value, RouteError> {
    map.get_text(member).ok_or(RouteError::Missing(member))
}

fn xwing(map: &Value, member: &'static str) -> Result<Option<Box<[u8; XWING]>>, RouteError> {
    map.get_text(member)
        .map(|v| bytes_exact::<XWING>(v, member).map(Box::new))
        .transpose()
}

fn instant(map: &Value, member: &'static str) -> Result<Option<i64>, RouteError> {
    map.get_text(member)
        .map(|v| {
            let n = v.as_u64().ok_or(RouteError::WrongType(member))?;
            i64::try_from(n).map_err(|_| RouteError::InstantRange(member))
        })
        .transpose()
}

/// `None` when the list is not one to eight `[type, body]` pairs.
fn dial_hints(v: &Value) -> Option<Vec<DialHint>> {
    let a = v.as_array()?;
    if a.is_empty() || a.len() > MAX_HINTS {
        return None;
    }
    a.iter()
        .map(|h| match h.as_array() {
            Some([k, b]) => Some(DialHint {
                kind: k.as_u64().and_then(|n| u8::try_from(n).ok())?,
                body: b.as_bytes().filter(|b| b.len() <= 255)?.to_vec(),
            }),
            _ => None,
        })
        .collect()
}

/// The route one row states.
///
/// `Ok(None)` when the row is not of the occurrence family, is a
/// `withdraws` or `recants`, or carries no `transport_destination` (an
/// occurrence without a route is legal). A `supersedes` row carries the new
/// occurrence and so reads as a route like any other.
///
/// # Errors
/// [`RouteError`] for a present but ill-typed or wrong-length member, a
/// missing required member of a row that carries a route, or a contradiction
/// between members. Nothing is defaulted or truncated.
pub fn route_of(row: &PRow) -> Result<Option<NodeRoute>, RouteError> {
    if row.family != FAMILY || matches!(row.row_type.as_str(), "withdraws" | "recants") {
        return Ok(None);
    }
    let p = row.payload.as_ref().ok_or(RouteError::NoPayload)?;
    if p.as_map().is_none() {
        return Err(RouteError::PayloadNotAMap);
    }
    let Some(td) = p.get_text("transport_destination") else {
        return Ok(None);
    };
    let members = td
        .as_map()
        .ok_or(RouteError::WrongType("transport_destination"))?;
    for (k, _) in members {
        match k.as_text() {
            Some(k) if TD_MEMBERS.contains(&k) => {}
            Some(k) => return Err(RouteError::UnknownMember(k.to_owned())),
            None => return Err(RouteError::WrongType("transport_destination")),
        }
    }
    let x25519 = bytes_exact::<32>(
        required(td, "reticulum_x25519_pubkey")?,
        "reticulum_x25519_pubkey",
    )?;
    let ed25519 = bytes_exact::<32>(
        required(td, "reticulum_ed25519_pubkey")?,
        "reticulum_ed25519_pubkey",
    )?;
    let app_name = text(required(td, "app_name")?, "app_name")?;
    let aspects = required(td, "aspects")?
        .as_array()
        .ok_or(RouteError::WrongType("aspects"))?
        .iter()
        .map(|a| text(a, "aspects"))
        .collect::<Result<Vec<_>, _>>()?;
    let destination_hash =
        bytes_exact::<16>(required(td, "destination_hash")?, "destination_hash")?;

    let node_key = text(required(p, "occurrence_key_id")?, "occurrence_key_id")?;
    if node_key != row.sub {
        return Err(RouteError::KeyIsNotSub);
    }
    let identity = text(required(p, "identity_key_id")?, "identity_key_id")?;
    let device_class = text(required(p, "device_class")?, "device_class")?;
    if !DEVICE_CLASSES.contains(&device_class.as_str()) {
        return Err(RouteError::BadDeviceClass(device_class));
    }

    let transit = xwing(p, "transit_xwing_pubkey")?;
    // The relay members never make a node unreachable. A marker beside a hop
    // key withdraws the key (the Constitution's reading for a consumer); an
    // unreadable marker or hop key fails closed: not placed as a relay.
    let mut relay_malformed = false;
    let mut opt_out = false;
    if let Some(v) = p.get_text("onion_relay") {
        match v.as_map() {
            Some([(k, Value::Bool(true))]) if k.as_text() == Some("opt_out") => opt_out = true,
            _ => relay_malformed = true,
        }
    }
    let mut hop = match xwing(p, "onion_hop_xwing_pubkey") {
        Ok(h) => h,
        Err(_) => {
            relay_malformed = true;
            None
        }
    };
    let hop_ignored = opt_out && hop.is_some();
    if opt_out || relay_malformed {
        opt_out = true;
        hop = None;
    }
    // Dial hints only aid reaching a node; a bad list never hides a good
    // transport destination.
    let (hints, hints_malformed) = match p.get_text("dial_hints").map(dial_hints) {
        None => (None, false),
        Some(Some(h)) => (Some(h), false),
        Some(None) => (None, true),
    };

    let asserted_at_ms = instant(p, "asserted_at")?.ok_or(RouteError::Missing("asserted_at"))?;
    let valid_until_ms = instant(p, "valid_until")?;
    if valid_until_ms.is_some_and(|u| u <= asserted_at_ms) {
        return Err(RouteError::ValidUntilNotLater);
    }

    let heads = refs_role(row, "head").count();
    let head = match single_ref(row, "head") {
        Some(h) => *h,
        None => return Err(RouteError::HeadCount(heads)),
    };

    Ok(Some(NodeRoute {
        node_key,
        identity,
        device_class,
        reticulum_x25519_pubkey: x25519,
        reticulum_ed25519_pubkey: ed25519,
        destination_hash,
        app_name,
        aspects,
        transit_xwing_pubkey: transit,
        onion_hop_xwing_pubkey: hop,
        onion_relay_opt_out: opt_out,
        hop_key_ignored_under_opt_out: hop_ignored,
        onion_relay_malformed: relay_malformed,
        dial_hints: hints,
        dial_hints_malformed: hints_malformed,
        head,
        row_id: row.id,
        statements: row
            .voices
            .iter()
            .map(|v| RouteStatement {
                statement_id: v.statement_id,
                key: v.key.clone(),
            })
            .collect(),
        asserted_at_ms,
        valid_until_ms,
    }))
}

/// Whether ONE row changes a route, and how. `None` for a row of another
/// family, a `recants`, a change whose `refs.target` is not named exactly
/// once, or an occurrence row that carries no `transport_destination`.
///
/// This is a recognition, not a verdict: whether the change is in force is
/// the rule crate's answer.
#[must_use]
pub fn route_change(row: &PRow) -> Option<RouteChange> {
    if row.family != FAMILY {
        return None;
    }
    let node_key = row.sub.clone();
    match row.row_type.as_str() {
        "supersedes" => Some(RouteChange::Superseded {
            node_key,
            previous: *single_ref(row, "target")?,
        }),
        "withdraws" => Some(RouteChange::Withdrawn {
            node_key,
            target: *single_ref(row, "target")?,
        }),
        "recants" => None,
        _ => row
            .payload
            .as_ref()?
            .get_text("transport_destination")
            .map(|_| RouteChange::Published { node_key }),
    }
}

/// Why the statements of a first contact cannot be ordered.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FirstContactError {
    /// The occurrence row is not among the rows given.
    #[error("occurrence row {0:?} is not among the rows given")]
    OccurrenceNotGiven(Id),
    /// A row names a row that is not among the rows given.
    #[error("row {row:?} names {missing:?}, which is not among the rows given")]
    Missing {
        /// The row that names it.
        row: Id,
        /// The row that is missing.
        missing: Id,
    },
    /// The same row id was given twice.
    #[error("row {0:?} given twice")]
    Duplicate(Id),
    /// The rows name one another in a cycle, or a row names the occurrence
    /// row (which goes last).
    #[error("row {0:?} cannot be placed: a cycle, or it names the occurrence row")]
    Cycle(Id),
    /// The occurrence row holds no statement to send.
    #[error("occurrence row holds {0} statement(s), nothing to send")]
    OccurrenceVoices(usize),
}

/// The statements, in the order a dialled node must send them so nothing
/// waits at the receiver: every row before any row that names it, the
/// occurrence row last with BOTH of its statements.
///
/// `rows` are the rows a first contact holds: the identity's genesis key
/// record, the node key's record if different, the self-roster rows up to the
/// head `occurrence` names, and the occurrence row itself. Input and output
/// are ids only. Among rows free to go, the one asserted earliest goes first,
/// then the lower row id, so the order does not depend on how `rows` is
/// listed. A row's statements keep their presented order (the presenting one
/// first, then by statement id).
///
/// # Errors
/// [`FirstContactError`], naming the missing id where a row names one that
/// is not given.
pub fn first_contact_order(
    rows: &[PRow],
    occurrence: &Id,
) -> Result<Vec<[u8; 32]>, FirstContactError> {
    let mut seen = BTreeSet::new();
    for r in rows {
        if !seen.insert(r.id) {
            return Err(FirstContactError::Duplicate(r.id));
        }
    }
    let occ = rows
        .iter()
        .find(|r| r.id == *occurrence)
        .ok_or(FirstContactError::OccurrenceNotGiven(*occurrence))?;
    for r in rows {
        if let Some(m) = r.names.iter().find(|n| !seen.contains(*n)) {
            return Err(FirstContactError::Missing {
                row: r.id,
                missing: *m,
            });
        }
    }
    // An unowned node's one key signs both voices: one statement may serve.
    if occ.voices.is_empty() {
        return Err(FirstContactError::OccurrenceVoices(occ.voices.len()));
    }
    let mut rest: Vec<&PRow> = rows.iter().filter(|r| r.id != *occurrence).collect();
    if let Some(r) = rest.iter().find(|r| r.names.contains(occurrence)) {
        return Err(FirstContactError::Cycle(r.id));
    }
    let mut placed: BTreeSet<Id> = BTreeSet::new();
    let mut ordered: Vec<&PRow> = Vec::with_capacity(rows.len());
    while !rest.is_empty() {
        let next = rest
            .iter()
            .enumerate()
            .filter(|(_, r)| r.names.iter().all(|n| placed.contains(n)))
            .min_by_key(|(_, r)| (r.asserted_at_ms, r.id))
            .map(|(i, _)| i);
        match next {
            Some(i) => {
                let r = rest.remove(i);
                placed.insert(r.id);
                ordered.push(r);
            }
            None => {
                let stuck = rest.iter().map(|r| r.id).min().unwrap_or(*occurrence);
                return Err(FirstContactError::Cycle(stuck));
            }
        }
    }
    ordered.push(occ);
    Ok(ordered
        .iter()
        .flat_map(|r| r.voices.iter().map(|v| v.statement_id))
        .collect())
}
