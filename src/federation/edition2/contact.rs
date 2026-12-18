//! v62.0.0 (RL-fix2; Constitution's ruling on the node code, Eric
//! 2026-11-20: "no directory services, but you can add a peer with a
//! nodecode; it includes the transport hint") — **first contact between
//! rootless nodes, persist's part.**
//!
//! The code layout is Verify's and is not parsed here: a host decodes the
//! code and hands persist the decoded fields. The code commits to the node's
//! KEY by its kid. It carries no pin and no transit commitment: the node's
//! own signed route row authenticates its transit pair through the pre-seal
//! route request (CC 5.3.3.10 E1 steps 5–9; CC 3.3.6.2; CC 5.3.4 "Before the
//! first sealed link"; CC 5.4.6). "Rooted standing is not required to seal …
//! two peers who hold each other's signed bindings seal and root each other
//! with no canonical in the path" (CC 3.3.6, part_3 l.1887).
//!
//! The path, as a host walks it:
//!
//! 1. **Dial hint** ([`record_dial_hints`]): from the decoded code, a LOCAL,
//!    UNSIGNED record per node kid — the node's 64-byte Reticulum transport
//!    identity (X25519 ‖ Ed25519) and an ORDERED list of opaque `(tag,
//!    body)` hints, 1:1 with Verify's edition-2 FedCode `Endpoint` (most
//!    preferred first; possibly empty), optionally the identity kid the
//!    code named and its kind. It is never a transit pair and never served
//!    to another node; it lives in its own table, so no route, binding or
//!    transit read can confuse it with a signed row.
//! 2. **Pre-seal answer** ([`admit_pre_seal_answer`]): the node's own
//!    `key:record` and its own `identity:occurrence` bind carrying
//!    `transport_destination` and `transit_xwing_pubkey`, admitted only if
//!    the key record's thumbprint is the dialled kid and the node signed and
//!    is the subject of both. Any mismatch is a named refusal with NOTHING
//!    stored (E1 step 7: "a row signed by or about another key is refused
//!    and never stored"). Then `transit_kex_pair_for` answers from the
//!    edition-2 bind arm.
//! 3. **After the seal** ([`admit_contact_owner_rows`]): for a `user` code,
//!    the owner's key record and owner binding, admitted only if the owner's
//!    thumbprint is the code's identity kid and the binding binds the node.
//!    A `node` code has no owner check.

use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{identity_ref, Digest32};
use serde::{Deserialize, Serialize};

use super::ingest::{
    apply_replicated_statement, kid_of_identity_ref, statement_kid, ReplicatedStatementOutcome,
};
use super::liveness::{recorded_kid, statement_parts};
use super::names::RowId;
use crate::federation::{malformed_row, Error, FederationDirectory};

/// The plane this module's refusals name.
pub const PLANE: &str = "contact";

/// The owner-binding family a bound key's binding is filed under.
const OWNERSHIP_FAMILY: &str = "ownership:{relation}:{target_kind}:{version}";

/// The most hints one node's endpoint carries: VERIFY's own cap, read, never
/// copied (CC rc22 2.6.8, 3004759: `hint_count(1) = 0..=8`), so the unsigned
/// store and the signed hints (`edition2::DIAL_HINTS_MAX`, the same const)
/// can never disagree. v62.0.0 (HT-fix1): was a local `4`. An unknown type
/// counts toward it.
pub const MAX_DIAL_HINTS: usize = ciris_verify_core::edition2::fedcode::FEDCODE_E2_MAX_HINTS;
/// The most bytes of the code's whole payload (Verify's FedCode cap, read):
/// one node's hint bodies together never exceed it.
pub const MAX_DIAL_HINT_PAYLOAD_BYTES: usize =
    ciris_verify_core::edition2::fedcode::FEDCODE_E2_MAX_PAYLOAD;
/// The most bytes one hint body carries (inside the payload cap).
pub const MAX_DIAL_HINT_BODY_BYTES: usize = 255;
/// A Reticulum transport public identity: X25519 (32) ‖ Ed25519 (32).
pub const TRANSPORT_IDENTITY_LEN: usize = 64;

/// One transport hint, OPAQUE to persist and 1:1 with Verify's FedCode
/// `Hint`: its wire tag and its body bytes, in the code's order. The eight
/// assigned types (CC rc22 2.6.8) are 1 `tcp`, 2 `udp`, 3 `auto`, 4
/// `rnode`, 5 `http`, 6 `i2p`, 7 `kiss`, 8 `ble`; "a decoder carries a hint
/// of any other type as unknown and a dialler skips it", so an unknown hint
/// round-trips unchanged here, and persist judges no body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialHint {
    /// The hint's wire tag: ONE byte, as the code and a signed `dial_hints`
    /// entry carry it (`type(1)`, CC rc22 2.6.8). v62.0.0 (HT-fix1, ruling:
    /// the wire is the authority): was `u16`. Tag 0 and 9..=255 are unknown
    /// types, carried. A stored body naming a tag above 255 does not decode
    /// (it is refused on read, never wrapped).
    pub tag: u8,
    /// The hint's body, as the code carries it.
    pub body: Vec<u8>,
}

/// What the code said the contact is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContactKind {
    /// A person's code: `identity` is the person, and the node is theirs.
    User,
    /// A node's own code: no owner is named, and none is checked.
    Node,
}

/// **The local dial hint of one node** (never signed, never served).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialHints {
    /// The node's identity-ref (its kid, as the code commits to it).
    pub node: String,
    /// The node's Reticulum transport identity, X25519 ‖ Ed25519 (64 bytes).
    pub transport_identity: Vec<u8>,
    /// The hints, in the code's order, most preferred first. May be empty.
    pub hints: Vec<DialHint>,
    /// The identity-ref the code named, if any.
    pub identity: Option<String>,
    /// What the code said the contact is, if it said.
    pub kind: Option<ContactKind>,
    /// When this record was written (POSIX ms, this node's clock).
    pub recorded_at_ms: i64,
}

/// What the pre-seal door admitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreSealAdmission {
    /// The node's key record at the replicated door.
    pub key_record: ReplicatedStatementOutcome,
    /// The node's bind at the replicated door.
    pub route: ReplicatedStatementOutcome,
    /// v62.0.3 — the bind just admitted is held here and reads as a route
    /// carrying a `transit_xwing_pubkey` ([`crate::ask::reads::node_routes`]).
    /// A storage fact, not a decision: which of the node's routes is IN FORCE
    /// (the one a dialler seals to) is the Kernel's answer,
    /// [`crate::ask::reads::node_route`]. Was `transit_ready` (the deleted
    /// `transit_kex_pair_for` read).
    pub route_held: bool,
}

/// v62.0.3 — what the Kernel's owner reading
/// ([`crate::ask::seats::owner_reading`]) answers for the contact's node
/// after the owner rows went through the door. Whether the binding
/// CONCLUDES is the Kernel's; persist reports it, never decides it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KernelOwner {
    /// The Kernel names the node's one owner (`None`: no owner, or two live
    /// owners), and the binding rows it keeps live.
    Read {
        /// The one owner, an identity-ref.
        owner: Option<String>,
        /// The live owner-binding rows.
        live: Vec<RowId>,
    },
    /// The set is incomplete (a binding short of a voice, a named row not
    /// held): the Kernel is not asked. Never a refusal.
    Waiting {
        /// The rows not held, or held and not yet presentable.
        lacks: Vec<RowId>,
    },
    /// The Kernel had no answer (a row it cannot present, an undecided
    /// step): its message.
    Unanswered(String),
}

/// What the post-seal owner door admitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactOwner {
    /// The outcomes, the owner's key record first, then each binding voice.
    pub outcomes: Vec<ReplicatedStatementOutcome>,
    /// The Kernel's owner reading names the code's identity as the node's one
    /// owner ([`KernelOwner::Read`] with that owner). The Kernel's answer,
    /// not persist's.
    pub owner_resolved: bool,
    /// The Kernel's owner reading, as it answered.
    pub kernel_owner: KernelOwner,
}

fn refuse(reason: &'static str, detail: impl Into<String>) -> Error {
    Error::malformed_row(PLANE, reason, detail)
}

fn kid_of(what: &str, s: &str) -> Result<Digest32, Error> {
    kid_of_identity_ref(s).ok_or_else(|| {
        Error::InvalidArgument(format!("contact: `{what}` is not an identity-ref: {s:?}"))
    })
}

/// The statement's header family, CWT `iss` and `sub`.
fn header(statement: &[u8]) -> Option<(String, Option<String>, Option<String>, Value)> {
    let (protected, payload) = statement_parts(statement)?;
    let family = protected.get_int(-70002)?.as_text()?.to_owned();
    let claims = protected.get_int(15);
    let text = |label: i64| {
        claims
            .and_then(|c| c.get_int(label))
            .and_then(Value::as_text)
            .map(str::to_owned)
    };
    Some((family, text(1), text(2), payload))
}

fn payload_text(payload: &Value, member: &str) -> Option<String> {
    payload
        .get_text(member)
        .and_then(Value::as_text)
        .map(str::to_owned)
}

/// The composite public key a `key:record` statement records (its payload
/// `key`, COSE label -1).
fn recorded_public_key(statement: &[u8]) -> Option<ciris_crypto::composite::CompositePublicKey> {
    let (_, payload) = statement_parts(statement)?;
    let b = payload.get_text("key")?.get_int(-1)?.as_bytes()?;
    ciris_crypto::composite::CompositePublicKey::from_bytes(b).ok()
}

/// v62.0.3 — the Ed25519 halves of `key`'s federation key, read off every
/// held `key:record` statement that records it (the edition-2 store; the
/// earlier-form `federation_keys` projection is not written in v62).
async fn federation_ed25519_of<F>(dir: &F, key: &str) -> Result<Vec<[u8; 32]>, Error>
where
    F: FederationDirectory + ?Sized,
{
    let Some(kid) = kid_of_identity_ref(key) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for st in dir
        .edition2_statements_about(ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY, key)
        .await?
    {
        if recorded_kid(&st) != Some(kid) {
            continue;
        }
        let Some(pk) = recorded_public_key(&st) else {
            continue;
        };
        let ed = *pk.ed25519_half();
        if !out.contains(&ed) {
            out.push(ed);
        }
    }
    Ok(out)
}

/// v62.0.3 — the Kernel's owner reading of `node`
/// ([`crate::ask::seats::owner_reading`]) over the held owner bindings about
/// it. Directory failures are errors; every other answer is reported.
async fn kernel_owner_of<F>(dir: &F, node: &str) -> Result<KernelOwner, Error>
where
    F: FederationDirectory + ?Sized,
{
    use crate::ask::seats::AskError;
    let family = ciris_verify_core::namespace_match::family_id(OWNERSHIP_FAMILY);
    let ids = crate::ask::rows::rows_about_in_family(dir, &family, node)
        .await
        .map_err(|e| match e {
            crate::ask::rows::Error::Directory(e) => *e,
            other => Error::Backend(format!("contact: the owner bindings of {node}: {other}")),
        })?;
    match crate::ask::seats::owner_reading(
        dir,
        &node.to_owned(),
        &ids,
        crate::ask::seats::Reader::Everyone,
    )
    .await
    {
        Ok(r) => Ok(KernelOwner::Read {
            owner: r.owner,
            live: r.live,
        }),
        Err(AskError::Waiting {
            lacks,
            not_presentable,
        }) => {
            let mut lacks = lacks;
            lacks.extend(not_presentable.into_iter().map(|(id, _)| id));
            Ok(KernelOwner::Waiting { lacks })
        }
        Err(AskError::Directory(e)) => Err(*e),
        Err(e) => Ok(KernelOwner::Unanswered(e.to_string())),
    }
}

/// v62.0.0 (HT-fix1) — **one hint from a host's JSON** (`{"tag": int,
/// "body_hex": hex}`, hint `index` of the list): the host surfaces' one
/// parser (PyO3 `record_dial_hints`). The tag is VALIDATED as the wire's
/// one byte, never truncated.
///
/// # Errors
/// [`malformed_row::DIAL_HINT_OUT_OF_BOUNDS`] for an integer tag above 255;
/// `InvalidArgument` for a missing or non-integer tag, or a body that is not
/// hex.
pub fn dial_hint_from_json(index: usize, h: &serde_json::Value) -> Result<DialHint, Error> {
    let tag = h
        .get("tag")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| {
            Error::InvalidArgument(format!(
                "hints_json[{index}]: needs an integer `tag` (0..=255) and `body_hex`"
            ))
        })?;
    let tag = u8::try_from(tag).map_err(|_| {
        refuse(
            malformed_row::DIAL_HINT_OUT_OF_BOUNDS,
            format!(
                "hints_json[{index}]: tag {tag} is out of range: a hint's type is one byte \
                 (0..=255, CC 2.6.8)"
            ),
        )
    })?;
    let body = h
        .get("body_hex")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| Error::InvalidArgument(format!("hints_json[{index}]: needs `body_hex`")))?;
    let body = hex::decode(body).map_err(|e| {
        Error::InvalidArgument(format!("hints_json[{index}].body_hex: not hex: {e}"))
    })?;
    Ok(DialHint { tag, body })
}

/// **Record a node's dial hint** from a decoded code. Re-recording the same
/// node replaces its list. Refused (nothing written):
///
/// - [`malformed_row::DIAL_HINT_OUT_OF_BOUNDS`] — a transport
///   identity not [`TRANSPORT_IDENTITY_LEN`] bytes, more than
///   [`MAX_DIAL_HINTS`] hints, a body over [`MAX_DIAL_HINT_BODY_BYTES`], or
///   bodies past [`MAX_DIAL_HINT_PAYLOAD_BYTES`] with the identity;
/// - [`malformed_row::FEDCODE_TRANSPORT_IS_FEDERATION_KEY`] (Verify's own
///   token, so a host sees one name whichever layer caught it) — the
///   transport identity's Ed25519 half is the node's or its owner's
///   federation key's Ed25519 half, where this node holds that key's record
///   (CC 2.6.8 constraint 1: a transport key is never a federation key). The
///   owner is the code's identity, and the owner the Kernel's owner reading
///   names, if it names one.
///
/// `recorded_at_ms` is overwritten with this node's clock.
///
/// # Errors
/// The refusals above; `node` or `identity` not an identity-ref; the store.
pub async fn record_dial_hints<F>(dir: &F, mut hints: DialHints) -> Result<(), Error>
where
    F: FederationDirectory + ?Sized,
{
    kid_of("node", &hints.node)?;
    if let Some(i) = &hints.identity {
        kid_of("identity", i)?;
    }
    let body_total: usize = hints.hints.iter().map(|h| h.body.len()).sum();
    if hints.transport_identity.len() != TRANSPORT_IDENTITY_LEN
        || hints.hints.len() > MAX_DIAL_HINTS
        || hints
            .hints
            .iter()
            .any(|h| h.body.len() > MAX_DIAL_HINT_BODY_BYTES)
        || body_total + TRANSPORT_IDENTITY_LEN > MAX_DIAL_HINT_PAYLOAD_BYTES
    {
        return Err(refuse(
            malformed_row::DIAL_HINT_OUT_OF_BOUNDS,
            format!(
                "a dial hint record carries a {TRANSPORT_IDENTITY_LEN}-byte transport identity \
                 and at most {MAX_DIAL_HINTS} hints of at most {MAX_DIAL_HINT_BODY_BYTES} bytes, \
                 within the code's {MAX_DIAL_HINT_PAYLOAD_BYTES}-byte payload"
            ),
        ));
    }
    let transport_ed25519 = &hints.transport_identity[32..];
    let mut federation_keys = vec![hints.node.clone()];
    federation_keys.extend(hints.identity.clone());
    if let KernelOwner::Read { owner: Some(o), .. } = kernel_owner_of(dir, &hints.node).await? {
        if !federation_keys.contains(&o) {
            federation_keys.push(o);
        }
    }
    for k in &federation_keys {
        if federation_ed25519_of(dir, k)
            .await?
            .iter()
            .any(|ed| ed.as_slice() == transport_ed25519)
        {
            return Err(refuse(
                malformed_row::FEDCODE_TRANSPORT_IS_FEDERATION_KEY,
                format!(
                    "the transport identity's Ed25519 half is {k}'s federation key; a transport \
                     key is never a federation key (CC 2.6.8)"
                ),
            ));
        }
    }
    hints.recorded_at_ms = crate::host::clock::now().timestamp_millis();
    dir.put_dial_hints(&hints).await
}

/// **The dial hint this node holds for `node`**, if any.
///
/// # Errors
/// The store.
pub async fn dial_hints_for<F>(dir: &F, node: &str) -> Result<Option<DialHints>, Error>
where
    F: FederationDirectory + ?Sized,
{
    dir.dial_hints_for(node).await
}

/// **Every dial hint this node holds**, by node: "who can I dial" on a node
/// with no directory service.
///
/// # Errors
/// The store.
pub async fn list_dial_hints<F>(dir: &F) -> Result<Vec<DialHints>, Error>
where
    F: FederationDirectory + ?Sized,
{
    dir.list_dial_hints().await
}

/// **Remove a contact's dial hint** (a removed contact keeps none). `false`
/// when none was held.
///
/// # Errors
/// The store.
pub async fn remove_dial_hints<F>(dir: &F, node: &str) -> Result<bool, Error>
where
    F: FederationDirectory + ?Sized,
{
    dir.remove_dial_hints(node).await
}

/// The pure checks of the pre-seal answer (E1 steps 5–7): every one runs
/// before anything is stored.
fn check_pre_seal_rows(n: &Digest32, key_record: &[u8], route: &[u8]) -> Result<(), Error> {
    let n_ref = identity_ref(n);
    // (i) the key record is the dialled key's, in its own voice.
    let record_ok = header(key_record)
        .is_some_and(|(f, ..)| f == ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY)
        && recorded_kid(key_record).as_ref() == Some(n)
        && statement_kid(key_record).as_ref() == Some(n);
    if !record_ok {
        return Err(refuse(
            malformed_row::CODE_NODE_KEY_MISMATCH,
            format!(
                "the key record answered for {n_ref} is not that key's own record (the code \
                 commits to the node's key by its kid)"
            ),
        ));
    }
    // (ii) the route is the node's own bind of itself: signed by N, about N.
    let Some((family, _iss, sub, payload)) = header(route) else {
        return Err(refuse(
            malformed_row::CODE_ROUTE_SIGNER_MISMATCH,
            "the route answered is not an edition-2 row statement",
        ));
    };
    let own = family == super::occurrence::OCCURRENCE_FAMILY
        && statement_kid(route).as_ref() == Some(n)
        && sub.as_deref() == Some(n_ref.as_str())
        && payload_text(&payload, "occurrence_key_id").as_deref() == Some(n_ref.as_str())
        && payload_text(&payload, "identity_key_id").as_deref() == Some(n_ref.as_str())
        && payload_text(&payload, "author").as_deref() == Some(n_ref.as_str());
    if !own {
        return Err(refuse(
            malformed_row::CODE_ROUTE_SIGNER_MISMATCH,
            format!(
                "the route answered for {n_ref} is not that node's own `identity:occurrence` \
                 bind of itself, signed by it (E1 step 7: a row signed by or about another key \
                 is refused and never stored)"
            ),
        ));
    }
    // (iii) it carries a route and a transit key.
    let carries = payload.get_text("transport_destination").is_some()
        && payload
            .get_text(crate::federation::self_at_login::TRANSIT_XWING_PUBKEY_MEMBER)
            .and_then(Value::as_bytes)
            .is_some();
    if !carries {
        return Err(refuse(
            malformed_row::CODE_ROUTE_CARRIES_NO_TRANSIT_KEY,
            format!("the bind answered for {n_ref} carries no route or no transit key"),
        ));
    }
    Ok(())
}

async fn offer<F>(dir: &F, st: &[u8]) -> Result<ReplicatedStatementOutcome, Error>
where
    F: FederationDirectory + ?Sized,
{
    let id = RowId::of_statement(st).ok_or_else(|| {
        refuse(
            malformed_row::CODE_ROUTE_SIGNER_MISMATCH,
            "a contact row is not a row statement",
        )
    })?;
    Box::pin(apply_replicated_statement(dir, st, &id.0)).await
}

/// v62.0.3 — **pick the pre-seal answer out of a hello's statements**: the
/// dialled node's own `key:record` (it records `dialled` and `dialled`
/// signed it) and its own `identity:occurrence` bind (signed by `dialled`,
/// `sub` = `dialled`). Pure; the first of each in the set's order. A host
/// that receives the hello as a set hands it here, then the pair to
/// [`admit_pre_seal_answer`], which runs every check again.
///
/// # Errors
/// [`malformed_row::CODE_NODE_KEY_MISMATCH`] when no statement is the
/// node's own key record; [`malformed_row::CODE_ROUTE_SIGNER_MISMATCH`] when
/// none is its own bind; `dialled` not an identity-ref.
pub fn pre_seal_rows<'a, S>(
    dialled: &str,
    statements: &'a [S],
) -> Result<(&'a [u8], &'a [u8]), Error>
where
    S: AsRef<[u8]>,
{
    let n = kid_of("dialled", dialled)?;
    let n_ref = identity_ref(&n);
    let record = statements.iter().map(AsRef::as_ref).find(|st| {
        header(st).is_some_and(|(f, ..)| f == ciris_verify_core::edition2::keys::KEY_RECORD_FAMILY)
            && recorded_kid(st).as_ref() == Some(&n)
            && statement_kid(st).as_ref() == Some(&n)
    });
    let Some(record) = record else {
        return Err(refuse(
            malformed_row::CODE_NODE_KEY_MISMATCH,
            format!("the hello carries no key record of {n_ref} in its own voice"),
        ));
    };
    let route = statements.iter().map(AsRef::as_ref).find(|st| {
        header(st).is_some_and(|(f, _, sub, _)| {
            f == super::occurrence::OCCURRENCE_FAMILY && sub.as_deref() == Some(n_ref.as_str())
        }) && statement_kid(st).as_ref() == Some(&n)
    });
    let Some(route) = route else {
        return Err(refuse(
            malformed_row::CODE_ROUTE_SIGNER_MISMATCH,
            format!("the hello carries no `identity:occurrence` bind of {n_ref} signed by it"),
        ));
    };
    Ok((record, route))
}

/// **The checked admission of a pre-seal answer** (CC 5.3.3.10 E1 steps
/// 5–9), for the node `dialled` (its identity-ref, the kid the code commits
/// to):
///
/// - (i) `key_record` records the dialled key and is signed by it, else
///   [`malformed_row::CODE_NODE_KEY_MISMATCH`];
/// - (ii) `route` is the node's own `identity:occurrence` bind of itself
///   (signer, subject, identity and author all the node), else
///   [`malformed_row::CODE_ROUTE_SIGNER_MISMATCH`];
/// - (iii) it carries `transport_destination` and `transit_xwing_pubkey`,
///   else [`malformed_row::CODE_ROUTE_CARRIES_NO_TRANSIT_KEY`];
/// - (iv) both signatures verify, under the answered key record alone, by
///   the door's own verifier (`door::admit_row`), before either is stored.
///
/// These are one-row identity checks (persist's door checks). On any
/// refusal NOTHING is stored. Then the key record and the bind go through the
/// statement door ([`apply_replicated_statement`], `ask::admit`), and
/// [`PreSealAdmission::route_held`] says whether the bind is held as a route
/// carrying a transit key. Which route is in force is the Kernel's
/// ([`crate::ask::reads::node_route`]).
///
/// # Errors
/// The refusals above; the door's own refusals; `dialled` not an
/// identity-ref; directory failures.
pub async fn admit_pre_seal_answer<F>(
    dir: &F,
    dialled: &str,
    key_record: &[u8],
    route: &[u8],
) -> Result<PreSealAdmission, Error>
where
    F: FederationDirectory + ?Sized,
{
    let n = kid_of("dialled", dialled)?;
    check_pre_seal_rows(&n, key_record, route)?;
    // (iv) verify both against the answered record alone, storing nothing.
    let mut keys = std::collections::BTreeMap::new();
    if let Some(pk) = recorded_public_key(key_record) {
        keys.insert(n, pk);
    }
    for st in [key_record, route] {
        super::door::admit_row(
            st,
            &keys,
            None,
            ciris_verify_core::edition2::family::SelectContext::default(),
        )?;
    }
    let key_out = offer(dir, key_record).await?;
    let route_out = offer(dir, route).await?;
    let route_id = RowId::of_statement(route);
    let held = crate::ask::reads::node_routes(dir, &identity_ref(&n))
        .await
        .map_err(|e| match e {
            crate::ask::reads::ReadError::Directory(e) => *e,
            other => Error::Backend(format!("contact: the route of {dialled}: {other}")),
        })?;
    let route_held = held
        .iter()
        .any(|h| Some(h.row) == route_id && h.route.transit_xwing_pubkey.is_some());
    Ok(PreSealAdmission {
        key_record: key_out,
        route: route_out,
        route_held,
    })
}

/// The pure checks of the post-seal owner rows.
fn check_owner_rows<B: AsRef<[u8]>>(
    node: &Digest32,
    identity: &Digest32,
    owner_key_record: &[u8],
    binding: &[B],
) -> Result<(), Error> {
    let (node_ref, id_ref) = (identity_ref(node), identity_ref(identity));
    let record_ok = recorded_kid(owner_key_record).as_ref() == Some(identity)
        && statement_kid(owner_key_record).as_ref() == Some(identity);
    if !record_ok {
        return Err(refuse(
            malformed_row::CODE_OWNER_MISMATCH,
            format!("the owner's key record is not {id_ref}'s own (the code's identity kid)"),
        ));
    }
    let mut by_owner = false;
    for st in binding {
        let st = st.as_ref();
        let Some((family, _iss, sub, payload)) = header(st) else {
            return Err(refuse(
                malformed_row::CODE_OWNER_BINDING_NOT_FOR_NODE,
                "an owner binding voice is not an edition-2 row statement",
            ));
        };
        let signer = statement_kid(st);
        // A person's owner binding is `self:delegates_to`; one at the
        // `ownership:responsible_party:node:v1` dimension names the bound
        // key as `sub` under the `ownership:{..}` family.
        let ownership = ciris_verify_core::namespace_match::family_id(OWNERSHIP_FAMILY);
        let ok = (family == super::emit::DELEGATES_TO_FAMILY
            || family == OWNERSHIP_FAMILY
            || family == ownership)
            && sub.as_deref() == Some(node_ref.as_str())
            && payload_text(&payload, "author").as_deref() == Some(id_ref.as_str())
            && (signer.as_ref() == Some(identity) || signer.as_ref() == Some(node));
        if !ok {
            return Err(refuse(
                malformed_row::CODE_OWNER_BINDING_NOT_FOR_NODE,
                format!("an owner binding voice does not bind {node_ref} to {id_ref}"),
            ));
        }
        by_owner |= signer.as_ref() == Some(identity);
    }
    if !by_owner {
        return Err(refuse(
            malformed_row::CODE_OWNER_BINDING_NOT_FOR_NODE,
            format!("no owner binding voice is {id_ref}'s own"),
        ));
    }
    Ok(())
}

/// **The post-seal owner check** for a `user` code: the contact's owner key
/// record and owner binding, after the seal. A `node` code has no owner and
/// no owner step. The owner's key record must be the code's `identity` kid's
/// own ([`malformed_row::CODE_OWNER_MISMATCH`]), and every binding voice must
/// bind `node` to that identity, at least one in the identity's own voice
/// ([`malformed_row::CODE_OWNER_BINDING_NOT_FOR_NODE`]). These are one-row
/// identity checks; on a refusal nothing of the owner rows is stored. Then
/// each row goes through the statement door, and the Kernel's owner reading
/// ([`crate::ask::seats::owner_reading`]) is reported as
/// [`ContactOwner::kernel_owner`]: whether the binding CONCLUDES is the
/// Kernel's answer, never persist's.
///
/// # Errors
/// The refusals above; the door's refusals; `node` or `identity` not an
/// identity-ref; directory failures.
pub async fn admit_contact_owner_rows<F, B>(
    dir: &F,
    node: &str,
    identity: &str,
    owner_key_record: &[u8],
    binding: &[B],
) -> Result<ContactOwner, Error>
where
    F: FederationDirectory + ?Sized,
    B: AsRef<[u8]>,
{
    let n = kid_of("node", node)?;
    let i = kid_of("identity", identity)?;
    check_owner_rows(&n, &i, owner_key_record, binding)?;
    let mut outcomes = vec![offer(dir, owner_key_record).await?];
    for st in binding {
        outcomes.push(offer(dir, st.as_ref()).await?);
    }
    let kernel_owner = kernel_owner_of(dir, &identity_ref(&n)).await?;
    let owner_resolved = match &kernel_owner {
        KernelOwner::Read { owner: Some(o), .. } => {
            crate::ask::audience::stand_for_one_person(dir, o, &identity_ref(&i))
                .await
                .map_err(|e| {
                    crate::ask::wait_error::federation_error(
                        e,
                        "ask:contact_owner",
                        "contact: the owner's person",
                    )
                })?
        }
        _ => false,
    };
    Ok(ContactOwner {
        outcomes,
        owner_resolved,
        kernel_owner,
    })
}

/// sqlite: replace `hints.node`'s record.
///
/// # Errors
/// sqlite errors; a record that does not serialize.
#[cfg(feature = "sqlite")]
pub fn put_sqlite(conn: &mut rusqlite::Connection, hints: &DialHints) -> Result<(), Error> {
    let body =
        serde_json::to_string(hints).map_err(|e| Error::Backend(format!("ceg_dial_hints: {e}")))?;
    conn.execute(
        "INSERT INTO ceg_dial_hints (node, body, recorded_at_ms) VALUES (?1, ?2, ?3) \
         ON CONFLICT (node) DO UPDATE SET body = excluded.body, \
         recorded_at_ms = excluded.recorded_at_ms",
        rusqlite::params![hints.node, body, hints.recorded_at_ms],
    )
    .map(|_| ())
    .map_err(|e| Error::Backend(format!("ceg_dial_hints: {e}")))
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
fn parse(body: &str) -> Result<DialHints, Error> {
    serde_json::from_str(body).map_err(|e| Error::Backend(format!("ceg_dial_hints: {e}")))
}

/// sqlite: one node's record.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn get_sqlite(conn: &rusqlite::Connection, node: &str) -> Result<Option<DialHints>, Error> {
    use rusqlite::OptionalExtension as _;
    let body: Option<String> = conn
        .query_row(
            "SELECT body FROM ceg_dial_hints WHERE node = ?1",
            rusqlite::params![node],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| Error::Backend(format!("ceg_dial_hints: {e}")))?;
    body.as_deref().map(parse).transpose()
}

/// sqlite: every record, by node.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn list_sqlite(conn: &rusqlite::Connection) -> Result<Vec<DialHints>, Error> {
    let be = |e: rusqlite::Error| Error::Backend(format!("ceg_dial_hints: {e}"));
    let mut st = conn
        .prepare("SELECT body FROM ceg_dial_hints ORDER BY node")
        .map_err(be)?;
    let bodies = st
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(be)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(be)?;
    bodies.iter().map(|b| parse(b)).collect()
}

/// sqlite: remove one node's record.
///
/// # Errors
/// sqlite errors.
#[cfg(feature = "sqlite")]
pub fn remove_sqlite(conn: &mut rusqlite::Connection, node: &str) -> Result<bool, Error> {
    conn.execute(
        "DELETE FROM ceg_dial_hints WHERE node = ?1",
        rusqlite::params![node],
    )
    .map(|n| n > 0)
    .map_err(|e| Error::Backend(format!("ceg_dial_hints: {e}")))
}

/// postgres: replace `hints.node`'s record.
///
/// # Errors
/// postgres errors; a record that does not serialize.
#[cfg(feature = "postgres")]
pub async fn put_postgres<C>(client: &C, hints: &DialHints) -> Result<(), Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let body =
        serde_json::to_string(hints).map_err(|e| Error::Backend(format!("ceg_dial_hints: {e}")))?;
    client
        .execute(
            "INSERT INTO cirislens.ceg_dial_hints (node, body, recorded_at_ms) \
             VALUES ($1, $2, $3) ON CONFLICT (node) DO UPDATE SET body = EXCLUDED.body, \
             recorded_at_ms = EXCLUDED.recorded_at_ms",
            &[&hints.node, &body, &hints.recorded_at_ms],
        )
        .await
        .map(|_| ())
        .map_err(|e| Error::Backend(format!("ceg_dial_hints: {e}")))
}

/// postgres: one node's record.
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn get_postgres<C>(client: &C, node: &str) -> Result<Option<DialHints>, Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let row = client
        .query_opt(
            "SELECT body FROM cirislens.ceg_dial_hints WHERE node = $1",
            &[&node],
        )
        .await
        .map_err(|e| Error::Backend(format!("ceg_dial_hints: {e}")))?;
    row.map(|r| parse(&r.get::<_, String>(0))).transpose()
}

/// postgres: every record, by node.
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn list_postgres<C>(client: &C) -> Result<Vec<DialHints>, Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    let rows = client
        .query(
            "SELECT body FROM cirislens.ceg_dial_hints ORDER BY node",
            &[],
        )
        .await
        .map_err(|e| Error::Backend(format!("ceg_dial_hints: {e}")))?;
    rows.iter().map(|r| parse(&r.get::<_, String>(0))).collect()
}

/// postgres: remove one node's record.
///
/// # Errors
/// postgres errors.
#[cfg(feature = "postgres")]
pub async fn remove_postgres<C>(client: &C, node: &str) -> Result<bool, Error>
where
    C: deadpool_postgres::GenericClient + Sync,
{
    client
        .execute(
            "DELETE FROM cirislens.ceg_dial_hints WHERE node = $1",
            &[&node],
        )
        .await
        .map(|n| n > 0)
        .map_err(|e| Error::Backend(format!("ceg_dial_hints: {e}")))
}
