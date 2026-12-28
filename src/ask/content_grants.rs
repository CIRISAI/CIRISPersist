//! v62.0.3 (CC 2.6.1.10, CC 3.3.2) — **the self/family content-grant
//! cascade, restored on the statement layer** (`key_grant:content:v1`).
//!
//! A `self` or `family` row's disclosure is sealed at rest under a fresh
//! content DEK ([`crate::ask::disclosures::keep_set`]). At those scopes bytes
//! leave a node sealed under a DEK the recipient was granted, or not at all.
//! This module is what 0.5's `at_rest_cascade` did for them, with every
//! decision it made handed to the Kernel:
//!
//! - **Who the recipients are** ([`recipients`]): a person's live devices are
//!   the Kernel's `seat::person_keys` (read through
//!   [`crate::ask::seats::devices_of`], which also gives each device's
//!   content-KEM keys from its concluded `identity:occurrence` row); a
//!   family's are the live keys of every seated key of the family's
//!   concluded room ([`crate::ask::seats::concluded_room`]'s `keys_of`). A
//!   key whose occurrence row states no content-KEM keys is reported keyless
//!   and granted nothing (never a plaintext fallback).
//! - **Whether a grant is live** ([`fetch_sealed`]): the recipient is in that
//!   same Kernel-read set NOW. A device evicted or a member removed since is
//!   not, so it is served nothing new, whatever grant rows it once had.
//!
//! What persist keeps: the wraps (the at-rest grant table, one row per
//! recipient device), the envelope at its own address, and the relation
//! digest to envelope (`disclosure_seals`, V301). The rows themselves are
//! `key_grant:content:v1` statements the sealer signs
//! (`ask::produce::key_grant`, emitted by the Engine); an admitted one is
//! projected into the grant table ([`project_grant_statement`]).
//!
//! The walks:
//! - [`grant_row`]: after a row's disclosures are sealed, wrap each DEK to
//!   every recipient.
//! - [`regrant`]: after a cohort's recipients may have grown (a device added
//!   to a person, a member seated in a family), wrap every DEK this node
//!   self-retains for that cohort to each recipient that lacks a grant. The
//!   full enumeration, never the delta: a re-run adds nothing.
//! - [`fetch_sealed`] / [`keep_sealed`]: the sealed serve and its receiving
//!   half (the envelope and the recipient's own wrap; never plaintext).

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ciris_verify_core::cde::Value;
use sha2::{Digest, Sha256};

use crate::ask::audience::{may_receive, AudienceError, MayReceive};
use crate::ask::rows::{self, Loaded};
use crate::ask::seats::{self, AskError};
use crate::federation::at_rest_cascade as arc;
use crate::federation::blobs::{BlobBody, BlobError};
use crate::federation::edition2::names::RowId;
use crate::federation::erasable::{digest_of, DisclosureDigest};
use crate::federation::{BlobStorage, FederationDirectory};
use crate::present::kind::text_of;
use crate::present::Key;
use crate::present::PRow;

/// The dimension of a content grant row.
pub const CONTENT_GRANT_DIMENSION: &str = "key_grant:content:v1";

/// Errors of the content-grant walks.
#[derive(Debug, thiserror::Error)]
pub enum GrantError {
    /// A seat-lane read (the Kernel's answer) failed or did not answer.
    #[error("content grants: seat lane: {0}")]
    Seats(#[from] AskError),
    /// A held-row read failed.
    #[error("content grants: row read: {0}")]
    Rows(#[from] rows::Error),
    /// The audience read failed.
    #[error("content grants: audience: {0}")]
    Audience(#[from] AudienceError),
    /// The byte store failed.
    #[error("content grants: store: {0}")]
    Store(#[from] BlobError),
    /// A directory read or write failed.
    #[error("content grants: directory: {0}")]
    Directory(#[from] crate::federation::Error),
    /// Wrapping, opening or sealing failed.
    #[error("content grants: at rest: {0}")]
    AtRest(String),
}

fn at_rest(e: impl std::fmt::Display) -> GrantError {
    GrantError::AtRest(e.to_string())
}

/// A blob-plane error as this lane's.
fn plane(e: crate::ask::blobs::BlobPlaneError) -> GrantError {
    use crate::ask::blobs::BlobPlaneError as Be;
    match e {
        Be::Rows(e) => GrantError::Rows(e),
        Be::Audience(e) => GrantError::Audience(e),
        Be::Store(e) => GrantError::Store(e),
        Be::Directory(e) => GrantError::Directory(e),
        e @ (Be::Waiting { .. } | Be::RoomUnresolved(_)) => at_rest(e),
    }
}

/// Whose content a sealed row is: the cohort its grants go to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cohort {
    /// A `self` row: the person (the Kernel's `person_of_key` of the signer).
    Person(Key),
    /// A `family` row: the family's group id (its `family_id` member).
    Family(String),
}

impl Cohort {
    /// The `cohort_scope` a grant of this cohort carries.
    #[must_use]
    pub fn scope(&self) -> &'static str {
        match self {
            Cohort::Person(_) => "self",
            Cohort::Family(_) => "family",
        }
    }

    /// The content's owner, as a grant's `owner` member names it.
    #[must_use]
    pub fn owner(&self) -> &str {
        match self {
            Cohort::Person(k) | Cohort::Family(k) => k,
        }
    }
}

/// The cohort of a held row: `None` for a row at any other scope, or a
/// `self` row whose signer the Kernel places under no one person (an evicted
/// key, a key two persons claim).
///
/// # Errors
/// [`GrantError::Seats`].
pub async fn cohort_of<D>(dir: &D, row: &PRow) -> Result<Option<Cohort>, GrantError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(payload) = row.payload.as_ref() else {
        return Ok(None);
    };
    Ok(match text_of(payload, "cohort_scope") {
        Some("self") => seats::person_of_key(dir, &row.signer, crate::ask::seats::Reader::Everyone)
            .await?
            .map(Cohort::Person),
        Some("family") => text_of(payload, "family_id").map(|f| Cohort::Family(f.to_owned())),
        _ => None,
    })
}

/// One recipient device: whom its grant is to and its content-KEM keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    /// v62.3.0 (CIRISPersist#1323) — the voice, the key and the voice
    /// roster's heads the grant states ([`seats::WrapTo`]).
    pub to: seats::WrapTo,
    /// `encryption_pubkeys.x25519` (32 bytes).
    pub x25519: Vec<u8>,
    /// `encryption_pubkeys.ml_kem_768` (1184 bytes).
    pub ml_kem_768: Vec<u8>,
    /// The key is on the list again after a removal that took effect
    /// ([`seats::Device::returned`]): a device that returns to the list is
    /// not given earlier content by itself.
    pub returned: bool,
}

/// A cohort's recipients, as the Kernel's seat lane reads them now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recipients {
    /// Live keys with content-KEM keys: each is wrapped to.
    pub granted: Vec<Recipient>,
    /// Live keys whose occurrence row states no content-KEM keys: granted
    /// nothing (fail-secure), reported.
    pub keyless: Vec<Key>,
}

impl Recipients {
    /// Is `key` a live recipient with keys?
    #[must_use]
    pub fn contains(&self, key: &str) -> bool {
        self.granted.iter().any(|r| r.to.key == key)
    }
}

fn sort_into(out: &mut Recipients, to: seats::WrapTo, device: Option<&seats::Device>) {
    if out.contains(&to.key) || out.keyless.contains(&to.key) {
        return;
    }
    match device.and_then(|d| Some((d.x25519.as_ref()?, d.ml_kem_768.as_ref()?, d.returned))) {
        Some((x, m, returned)) if !x.is_empty() && !m.is_empty() => out.granted.push(Recipient {
            to,
            x25519: x.clone(),
            ml_kem_768: m.clone(),
            returned,
        }),
        _ => out.keyless.push(to.key),
    }
}

/// **Who a cohort's content is wrapped to**, as the Kernel reads it now.
///
/// - a person: `devices_of(person, live)`, the Kernel's `seat::person_keys`;
/// - a family: the family's concluded room's wrap set as grants state it
///   ([`seats::ConcludedRoom::wrap_to`]: per seated voice, its live keys and
///   roster heads), each with the KEM keys its concluded occurrence row
///   states (`devices_of` of the voice).
///
/// # Errors
/// [`GrantError::Seats`] where the Kernel does not answer (a room not held,
/// rivals, a set that waits).
pub async fn recipients<D>(dir: &D, cohort: &Cohort) -> Result<Recipients, GrantError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out = Recipients::default();
    match cohort {
        Cohort::Person(p) => {
            for d in seats::devices_of(dir, p, false, crate::ask::seats::Reader::Everyone).await? {
                let to = seats::WrapTo {
                    voice: p.clone(),
                    key: d.key.clone(),
                    roster_heads: d.roster_heads.clone(),
                };
                sort_into(&mut out, to, Some(&d));
            }
        }
        Cohort::Family(f) => {
            let Some(gid) = seats::group_id32(f) else {
                return Ok(out);
            };
            let room = seats::concluded_room(dir, &gid).await?;
            let mut devices: BTreeMap<Key, Vec<seats::Device>> = BTreeMap::new();
            for to in room.wrap_to() {
                if !devices.contains_key(&to.voice) {
                    let ds = seats::devices_of(
                        dir,
                        &to.voice,
                        false,
                        crate::ask::seats::Reader::Everyone,
                    )
                    .await?;
                    devices.insert(to.voice.clone(), ds);
                }
                let device = devices[&to.voice].iter().find(|d| d.key == to.key).cloned();
                sort_into(&mut out, to, device.as_ref());
            }
        }
    }
    Ok(out)
}

/// One grant this node wrote: what the Engine emits as a
/// `key_grant:content:v1` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewGrant {
    /// The sealed envelope's address.
    pub at_rest_sha256: [u8; 32],
    /// v62.3.0 (CIRISPersist#1323) — whom the grant row is to: its `sub`,
    /// `recipient_key` and cited roster heads.
    pub to: seats::WrapTo,
    /// The `KeyGrantWrapV2` JSON.
    pub wrapped_dek: String,
    /// Whose content it is.
    pub cohort: Cohort,
}

/// What a walk did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GrantReport {
    /// Sealed envelopes this node self-retains that the walk visited.
    pub envelopes: usize,
    /// Grants written (each is a row the Engine emits).
    pub granted: Vec<NewGrant>,
    /// Live recipients with no content-KEM keys: granted nothing.
    pub keyless: Vec<Key>,
    /// Rows whose cohort the Kernel did not answer for, with why: skipped,
    /// left for the next walk.
    pub undecided: Vec<(RowId, String)>,
    /// Keys that returned to the list: the backfill gave them nothing for
    /// earlier content; [`regrant_to`] does, once the person confirms.
    pub held_back: Vec<Key>,
}

/// Which recipients a walk grants to.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Pass {
    /// A row's own seal: every live recipient (a returned key too: what is
    /// put now is granted as usual).
    Put,
    /// The backfill over a cohort: a device that returns to the list is not
    /// given earlier content by itself.
    Backfill,
    /// The person's confirmation of one key: that key only, everything.
    To(Key),
}

impl GrantReport {
    fn note_keyless(&mut self, r: &Recipients) {
        for k in &r.keyless {
            if !self.keyless.contains(k) {
                self.keyless.push(k.clone());
            }
        }
    }
}

/// The DEK of the envelope at `address`, when this node self-retains it.
async fn self_dek<D>(dir: &D, address: &[u8; 32]) -> Result<Option<[u8; arc::DEK_LEN]>, GrantError>
where
    D: BlobStorage + ?Sized,
{
    let Some((_, wrapped)) = dir
        .get_at_rest_grant(address, arc::PERSIST_SELF_RECIPIENT)
        .await?
    else {
        return Ok(None);
    };
    let master = dir.load_or_init_content_master().await?;
    Ok(Some(
        arc::unwrap_dek_for_persist(&master, &wrapped).map_err(at_rest)?,
    ))
}

/// As the disclosure lane's: whether a tombstone keeps `sha` back from `row`.
async fn tombstoned<D>(dir: &D, row: &RowId, sha: &[u8; 32]) -> Result<bool, GrantError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(crate::ask::takedown::withheld_from(dir, row, sha)
        .await?
        .is_some())
}

/// The `grant_row` of a slot this node's own walk wrote from the DEK it
/// holds (no row id: the node is the sealer by construction).
pub const WALK_WRITTEN: &str = "walk";

/// The `grant_row` of a slot whose wrap a peer served and this node OPENED
/// with its own content-KEM key, the plain bytes matching the row's digest.
pub const OPENED_HERE: &str = "opened";

/// The `at_rest_sha256` of a content grant payload.
pub(crate) fn content_sha(payload: &Value) -> Option<[u8; 32]> {
    let sha = match payload.get_text("at_rest_sha256") {
        Some(Value::Array(a)) => a.get(1).and_then(Value::as_bytes),
        Some(Value::Bytes(b)) => Some(b.as_slice()),
        _ => None,
    };
    <[u8; 32]>::try_from(sha?).ok()
}

/// A concluding content-grant row to `voice` for `(address, key)` whose wrap is
/// `wrapped`: the row a stored wrap came from. One indexed read of the voice's
/// grant rows; only a row that names this slot and this wrap is read by the
/// signer leg.
async fn concluding_row_of<D>(
    dir: &D,
    voice: &str,
    address: &[u8; 32],
    key: &str,
    wrapped: Option<&str>,
) -> Result<Option<RowId>, GrantError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(family) = crate::ask::key_grants::grant_family() else {
        return Ok(None);
    };
    for id in rows::rows_about_in_family(dir, family, voice).await? {
        let Loaded::Row(p) = rows::load_row(dir, &id).await? else {
            continue;
        };
        let Some(payload) = p.payload.as_ref() else {
            continue;
        };
        let names_slot = text_of(payload, "dimension") == Some(CONTENT_GRANT_DIMENSION)
            && text_of(payload, "recipient_key") == Some(key)
            && content_sha(payload).as_ref() == Some(address)
            && wrapped.is_none_or(|w| {
                matches!(payload.get_text("wrapped_dek"),
                    Some(Value::Bytes(b)) if b.as_slice() == w.as_bytes())
            });
        if !names_slot {
            continue;
        }
        match crate::ask::key_grants::grant_reading_of(dir, &p).await {
            Ok(crate::ask::key_grants::GrantReading::Concludes { .. }) => return Ok(Some(id)),
            Ok(_) | Err(AskError::Waiting { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(None)
}

/// **The wrap of a FILLED slot** `(wrap_algorithm, wrapped_dek)` for
/// `(address, key)`, `key` a key of `voice`: a slot is filled when it names the
/// concluding grant row it came from, or is persist's own sentinel. A slot
/// written before the column (no `grant_row`) is confirmed once, lazily: a
/// concluding row of the same wrap is looked up and stamped, and the slot is
/// filled; where none is held it is not (the walk replaces it, and a read
/// serves nothing). A slot with no slot at all, or an unconfirmed one, costs
/// one indexed read of the voice's grant rows per call (`concluding_row_of`);
/// nothing is remembered, so a grant whose sealing row lands opens on the very
/// next read. A confirmed slot costs one read of the slot.
#[doc(hidden)]
pub async fn sealed_slot<D>(
    dir: &D,
    voice: &str,
    address: &[u8; 32],
    key: &str,
) -> Result<Option<(String, String)>, GrantError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Some((alg, wrapped, grant_row)) = dir.get_at_rest_grant_row(address, key).await? else {
        // No slot. A grant that arrived before its sealing row concluded
        // nothing and projected nothing; once the seal is held it concludes,
        // and the first touch of the slot projects it (a device is not left
        // out until some walk).
        // (One indexed read of the voice's grant rows per miss; not
        // remembered, since the seal landing is what turns the answer.)
        if key == arc::PERSIST_SELF_RECIPIENT {
            return Ok(None);
        }
        return match concluding_row_of(dir, voice, address, key, None).await? {
            Some(id) if project_grant_row(dir, &id).await? => {
                Ok(dir.get_at_rest_grant(address, key).await?)
            }
            _ => Ok(None),
        };
    };
    if grant_row.is_some() || key == arc::PERSIST_SELF_RECIPIENT {
        return Ok(Some((alg, wrapped)));
    }
    match concluding_row_of(dir, voice, address, key, Some(&wrapped)).await? {
        Some(id) => {
            dir.stamp_at_rest_grant(address, key, &wrapped, &id.hex())
                .await?;
            Ok(Some((alg, wrapped)))
        }
        None => Ok(None),
    }
}

/// Wrap `dek` to each recipient lacking a grant on `address`; record each.
async fn grant_envelope<D>(
    dir: &D,
    address: &[u8; 32],
    dek: &[u8; arc::DEK_LEN],
    cohort: &Cohort,
    to: &Recipients,
    pass: &Pass,
    report: &mut GrantReport,
) -> Result<(), GrantError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    for r in &to.granted {
        match pass {
            Pass::Put => {}
            Pass::Backfill if r.returned => {
                if !report.held_back.contains(&r.to.key) {
                    report.held_back.push(r.to.key.clone());
                    crate::ask::verdict_log::verdict(
                        "content_grant",
                        None,
                        "waits",
                        "a device that returns to the list is not given earlier content by itself",
                        &[],
                    );
                }
                continue;
            }
            Pass::Backfill => {}
            Pass::To(k) if *k != r.to.key => continue,
            Pass::To(_) => {}
        }
        if sealed_slot(dir, &r.to.voice, address, &r.to.key)
            .await?
            .is_some()
        {
            continue;
        }
        let wrap = arc::wrap_dek_v2(&B64.encode(&r.x25519), &B64.encode(&r.ml_kem_768), dek)
            .map_err(at_rest)?;
        // The slot is replaced, not kept: a wrap no concluding row stands
        // behind (one a node projected before the signer was read) must not
        // stand between the recipient and the owner's grant. This node made
        // the wrap from the DEK it holds, so it is the sealer: the slot says
        // so ([`WALK_WRITTEN`]), whether or not a row can be emitted for it
        // (a family whose roster head the Kernel does not answer has none).
        dir.replace_at_rest_grant(
            address,
            &r.to.key,
            arc::WRAP_ALGORITHM_V2,
            &wrap,
            cohort.scope(),
            Some(WALK_WRITTEN),
        )
        .await?;
        report.granted.push(NewGrant {
            at_rest_sha256: *address,
            to: r.to.clone(),
            wrapped_dek: wrap,
            cohort: cohort.clone(),
        });
    }
    Ok(())
}

/// A row's seals: `(disclosure digest, sealed envelope address)`.
type Seals = Vec<([u8; 32], [u8; 32])>;

/// The seals recorded for each row, by row id.
async fn seals_by_row<D>(dir: &D) -> Result<BTreeMap<String, Seals>, GrantError>
where
    D: FederationDirectory + ?Sized,
{
    let mut out: BTreeMap<String, Seals> = BTreeMap::new();
    for (digest, address, row) in dir.list_disclosure_seals().await? {
        out.entry(row).or_default().push((digest, address));
    }
    Ok(out)
}

/// Walk the seals of `rows` (all, when `None`), granting each DEK this node
/// self-retains to the current recipients of its row's cohort, where the
/// cohort is `only` (any, when `None`).
async fn walk<D>(
    dir: &D,
    rows_wanted: Option<&BTreeSet<String>>,
    only: Option<&Cohort>,
    pass: &Pass,
) -> Result<GrantReport, GrantError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let mut report = GrantReport::default();
    let mut recipients_of: BTreeMap<Cohort, Recipients> = BTreeMap::new();
    for (row_hex, seals) in seals_by_row(dir).await? {
        if rows_wanted.is_some_and(|w| !w.contains(&row_hex)) {
            continue;
        }
        let Some(row) = hex::decode(&row_hex)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .map(RowId)
        else {
            continue;
        };
        let Loaded::Row(p) = rows::load_row(dir, &row).await? else {
            continue;
        };
        let cohort = match cohort_of(dir, &p).await {
            Ok(Some(c)) => c,
            Ok(None) => continue,
            Err(e) => {
                report.undecided.push((row, e.to_string()));
                continue;
            }
        };
        if only.is_some_and(|o| o != &cohort) {
            continue;
        }
        if !recipients_of.contains_key(&cohort) {
            match recipients(dir, &cohort).await {
                Ok(r) => {
                    recipients_of.insert(cohort.clone(), r);
                }
                Err(e) => {
                    report.undecided.push((row, e.to_string()));
                    continue;
                }
            }
        }
        let to = &recipients_of[&cohort];
        report.note_keyless(to);
        if crate::ask::disclosures::admitted_withdrawal(dir, &row)
            .await
            .map_err(at_rest)?
            .is_some()
        {
            continue;
        }
        for (digest, address) in seals {
            if tombstoned(dir, &row, &digest).await? || tombstoned(dir, &row, &address).await? {
                continue;
            }
            let Some(dek) = self_dek(dir, &address).await? else {
                continue;
            };
            report.envelopes += 1;
            grant_envelope(dir, &address, &dek, &cohort, to, pass, &mut report).await?;
        }
    }
    Ok(report)
}

/// **Grant a row's sealed disclosures** to its cohort's recipients: what a
/// seal is followed by. `again`: the seals were there already, so this finishes
/// a run that was cut short, and a device that returned to the list is held back
/// as in every later walk ([`regrant`]).
///
/// # Errors
/// [`GrantError`].
pub async fn grant_row<D>(dir: &D, row: &RowId, again: bool) -> Result<GrantReport, GrantError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let wanted = BTreeSet::from([row.hex()]);
    let pass = if again { Pass::Backfill } else { Pass::Put };
    walk(dir, Some(&wanted), None, &pass).await
}

/// **Re-grant every sealed disclosure this node self-retains** for `cohort`
/// (every cohort when `None`) to the recipients the Kernel reads now: what a
/// device added to a person, or a member seated in a family, is followed by.
/// Idempotent: a recipient already holding a grant is skipped.
///
/// # Errors
/// [`GrantError`].
pub async fn regrant<D>(dir: &D, cohort: Option<&Cohort>) -> Result<GrantReport, GrantError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    walk(dir, None, cohort, &Pass::Backfill).await
}

/// **Grant everything this node self-retains to ONE key** of the cohorts it
/// is a recipient of: the person's confirmation of a device that returned to
/// the list. Idempotent; a key that is not live recipient gets nothing.
///
/// # Errors
/// [`GrantError`].
pub async fn regrant_to<D>(dir: &D, key: &Key) -> Result<GrantReport, GrantError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    walk(dir, None, None, &Pass::To(key.clone())).await
}

/// One sealed disclosure as served: the envelope and the recipient's wrap
/// of its DEK. Never plaintext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedDisclosure {
    /// The digest of the disclosure's plain bytes (the row commits to it;
    /// the envelope's AAD).
    pub digest: DisclosureDigest,
    /// The sealed envelope ([`arc::AtRestEnvelope`] bytes).
    pub envelope: Vec<u8>,
    /// The wrap's algorithm.
    pub wrap_algorithm: String,
    /// The recipient's `KeyGrantWrapV2` JSON.
    pub wrapped_dek: String,
}

/// **The sealed disclosures of `row` for `peer`**: served only when the
/// Kernel places `peer` among the row cohort's live recipients now, and
/// only those this node holds a grant to `peer` for. `None` when there is
/// nothing to serve (not a sealed row, not a live recipient, no grant, an
/// admitted withdrawal, a tombstone).
///
/// # Errors
/// [`GrantError`].
pub async fn fetch_sealed<D>(
    dir: &D,
    peer: &Key,
    row: &RowId,
) -> Result<Option<Vec<SealedDisclosure>>, GrantError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(None);
    };
    let Some(cohort) = cohort_of(dir, &p).await? else {
        return Ok(None);
    };
    let granted = recipients(dir, &cohort).await?;
    let Some(voice) = granted
        .granted
        .iter()
        .find(|r| &r.to.key == peer)
        .map(|r| r.to.voice.clone())
    else {
        return Ok(None);
    };
    if crate::ask::disclosures::admitted_withdrawal(dir, row)
        .await
        .map_err(at_rest)?
        .is_some()
    {
        return Ok(None);
    }
    let row_hex = row.hex();
    let stated = p
        .payload
        .as_ref()
        .map(crate::federation::erasable::digests)
        .unwrap_or_default();
    let mut out = Vec::new();
    for (digest, address, r) in dir.list_disclosure_seals().await? {
        // The seal names the row the words came under first; they are every
        // row's they came under (v63.8.0).
        let mine = r == row_hex
            || (stated.contains(&digest)
                && crate::ask::blobs::own_content(dir, row, &address)
                    .await
                    .map_err(plane)?);
        if !mine || tombstoned(dir, row, &digest).await? || tombstoned(dir, row, &address).await? {
            continue;
        }
        let Some((alg, wrapped)) = sealed_slot(dir, &voice, &address, peer).await? else {
            continue;
        };
        let Some(BlobBody::Inline(envelope)) = dir.get_blob(&address).await? else {
            continue;
        };
        out.push(SealedDisclosure {
            digest,
            envelope,
            wrap_algorithm: alg,
            wrapped_dek: wrapped,
        });
    }
    Ok((!out.is_empty()).then_some(out))
}

/// What [`keep_sealed`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeepSealed {
    /// The row is not held here (or is not a sealed row).
    NoRow,
    /// The presenter is not in the row's audience.
    NotInAudience,
    /// This node holds an admitted withdrawal of the row.
    Withdrawn,
    /// An item did not open to its digest with this node's content-KEM key,
    /// or the opened set does not open against the row: nothing kept.
    NotOpened(String),
    /// Kept: the digests newly held, and those a tombstone names (not kept).
    Kept {
        /// Newly held.
        stored: Vec<DisclosureDigest>,
        /// A tombstone stands: not kept.
        erased: Vec<DisclosureDigest>,
    },
}

/// **Keep sealed disclosures a peer served this node** for held row `row`,
/// `me` being this node's device key the wraps are addressed to: each wrap
/// is opened with this node's content-KEM private halves, the envelope
/// opened under the digest as AAD, the plain bytes hashed to the digest and
/// the set opened against the row (Verify). Then the envelope is held at its
/// own address, the recipient's grant recorded, and the DEK self-retained
/// under this node's content master ([`crate::ask::disclosures`] reads it
/// back like any sealed disclosure).
///
/// The slot is stamped [`OPENED_HERE`] only after every wrap opened its
/// envelope (AEAD, digest as AAD) and the plain bytes hashed to the digest: a
/// well-formed wrap of a WRONG DEK returns [`KeepSealed::NotOpened`] before
/// anything is written, so no slot is filled. That is read from the code, not
/// witnessed: a fixture needs a disclosure row, an audience and a content-KEM
/// keypair, which is more than a small one (BELIEVED, not TESTED).
///
/// # Errors
/// [`GrantError`].
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) async fn keep_sealed<D>(
    dir: &D,
    me: &Key,
    presenter: &Key,
    row: &RowId,
    items: &[SealedDisclosure],
) -> Result<KeepSealed, GrantError>
where
    D: crate::federation::blob_admit::BlobWriteStore,
{
    use crate::federation::blobs::StorageFloor;
    use crate::federation::types::cohort_scope::CryptoTier;

    let Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(KeepSealed::NoRow);
    };
    let Some(payload) = p.payload.as_ref() else {
        return Ok(KeepSealed::NoRow);
    };
    let scope = text_of(payload, "cohort_scope")
        .unwrap_or("community")
        .to_owned();
    let floor = StorageFloor::resolved(CryptoTier::InvisibleEncrypted);
    if floor.check_scope(&scope).is_err() {
        return Ok(KeepSealed::NoRow);
    }
    if may_receive(dir, row, presenter).await? != MayReceive::Yes {
        return Ok(KeepSealed::NotInAudience);
    }
    if crate::ask::disclosures::admitted_withdrawal(dir, row)
        .await
        .map_err(at_rest)?
        .is_some()
    {
        return Ok(KeepSealed::Withdrawn);
    }
    let private = dir.load_content_kem_private_halves().await?;
    let mut opened = Vec::with_capacity(items.len());
    for it in items {
        let dek = match arc::unwrap_dek_v2_json(&private, &it.wrapped_dek) {
            Ok(d) => d,
            Err(e) => return Ok(KeepSealed::NotOpened(format!("wrap: {e}"))),
        };
        let env = match arc::AtRestEnvelope::from_bytes(&it.envelope) {
            Ok(e) => e,
            Err(e) => return Ok(KeepSealed::NotOpened(format!("envelope: {e}"))),
        };
        let plain = match arc::open(&dek, &env, Some(&it.digest)) {
            Ok(b) => b,
            Err(e) => return Ok(KeepSealed::NotOpened(format!("open: {e}"))),
        };
        if digest_of(&plain) != it.digest {
            return Ok(KeepSealed::NotOpened("not the digest".into()));
        }
        opened.push((it, dek, plain));
    }
    let claims: Vec<Value> = opened
        .iter()
        .map(|(_, _, plain)| Value::Bytes(plain.clone()))
        .collect();
    if let Err(i) = ciris_verify_core::edition2::disclosure::open(payload, &claims) {
        return Ok(KeepSealed::NotOpened(
            crate::federation::edition2::door::invalid_label(&i),
        ));
    }
    let master = dir.load_or_init_content_master().await?;
    let (mut stored, mut erased) = (Vec::new(), Vec::new());
    for (it, dek, _) in opened {
        let address: [u8; 32] = Sha256::digest(&it.envelope).into();
        if tombstoned(dir, row, &it.digest).await? || tombstoned(dir, row, &address).await? {
            erased.push(it.digest);
            continue;
        }
        let held = dir.has_blob(&address).await?;
        if !held {
            match crate::federation::blob_admit::store_blob_local_planned(
                dir,
                &address,
                BlobBody::Inline(it.envelope.clone()),
                None,
                &scope,
                floor,
                None,
                None,
                crate::ask::takedown::passed_over(dir, Some(row), &address).await?,
            )
            .await
            {
                Ok(()) => {}
                Err(BlobError::Purged { .. }) => {
                    erased.push(it.digest);
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
        }
        // v63.5.0 (CC 3.1.3.3): as `disclosures::keep_set` records it. v63.8.0:
        // the copy the digest reads from, where that is another one, is this
        // row's too.
        if held {
            crate::ask::blobs::note_received_again(dir, row, &address)
                .await
                .map_err(plane)?;
        } else {
            dir.note_blob_received(&address, row).await?;
        }
        if let Some(read_from) = dir.disclosure_seal_of(&it.digest).await? {
            if read_from != address && dir.has_blob(&read_from).await? {
                crate::ask::blobs::note_received_again(dir, row, &read_from)
                    .await
                    .map_err(plane)?;
            }
        }
        // The wrap opened with this node's own key and the bytes it opens
        // match the row's digest: no junk wrap does that, so the slot says it
        // was opened here ([`OPENED_HERE`]) and needs no grant row.
        dir.replace_at_rest_grant(
            &address,
            me,
            &it.wrap_algorithm,
            &it.wrapped_dek,
            &scope,
            Some(OPENED_HERE),
        )
        .await?;
        let wrapped_self = arc::wrap_dek_for_persist(&master, &dek).map_err(at_rest)?;
        dir.put_disclosure_seal(&it.digest, &address, &row.hex(), &wrapped_self, &scope)
            .await?;
        stored.push(it.digest);
    }
    Ok(KeepSealed::Kept { stored, erased })
}

/// **Project an admitted `key_grant:content:v1` row** into the grant table:
/// the wrap it carries, addressed to its `recipient_key`, on its
/// `at_rest_sha256`, at its `cohort_scope`. The table is a union (first
/// write replaces: the sealer's wrap is the one served, whatever reached the
/// slot before). Projecting a row authorizes nothing: [`fetch_sealed`] serves
/// only a live recipient as the Kernel reads it. `false` when `row` is no
/// content grant row, or (v62.3.0, CIRISPersist#1323) one that does not
/// conclude ([`crate::ask::key_grants`]: the earlier shape, a void, or a
/// reading that waits).
///
/// # Errors
/// [`GrantError`].
pub async fn project_grant_row<D>(dir: &D, row: &RowId) -> Result<bool, GrantError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Loaded::Row(p) = rows::load_row(dir, row).await? else {
        return Ok(false);
    };
    let Some(payload) = p.payload.as_ref() else {
        return Ok(false);
    };
    if text_of(payload, "dimension") != Some(CONTENT_GRANT_DIMENSION) {
        return Ok(false);
    }
    let Some(sha) = content_sha(payload) else {
        return Ok(false);
    };
    let (Some(alg), Some(Value::Bytes(wrapped)), Some(scope)) = (
        text_of(payload, "wrap_algorithm"),
        payload.get_text("wrapped_dek"),
        text_of(payload, "cohort_scope"),
    ) else {
        return Ok(false);
    };
    let Ok(wrapped) = std::str::from_utf8(wrapped) else {
        return Ok(false);
    };
    // v62.3.0 (CIRISPersist#1323) — only a grant that CONCLUDES is projected,
    // to its `recipient_key`. An earlier-shape row, a void, or a row whose
    // reading waits is not, nor one whose signer is not the sealer
    // ([`GrantReading::NotSealer`]): a row that never concludes must not take
    // a key's slot. A concluding row's wrap REPLACES what the slot holds
    // (the table has no sealer column, so a wrap that reached the slot
    // before the sealer's cannot be told from it; the sealer's is the one
    // served). A wait is fail-closed; the owner's own walk re-grants what is missing
    // ([`regrant`] skips a key only where the table holds its grant).
    let (key, by_sealer) = match crate::ask::key_grants::grant_reading_of(dir, &p).await {
        Ok(crate::ask::key_grants::GrantReading::Concludes { key, by, .. }) => (
            key,
            matches!(by, crate::ask::key_grants::ConcludedBy::Sealer),
        ),
        Ok(_) | Err(AskError::Waiting { .. }) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    // A slot another signer's grant (or this node's own walk, or a wrap it
    // opened) already stands behind is not replaced: a second WRITER of the
    // same address (an insider who authored its own row over the same digest)
    // concludes, but its wrap may not displace a recipient's good slot. A
    // slot with no provenance is replaced, as before.
    if let Some((_, _, Some(standing))) = dir.get_at_rest_grant_row(&sha, &key).await? {
        if standing == WALK_WRITTEN || standing == OPENED_HERE {
            return Ok(false);
        }
        if standing != row.hex() {
            let same_signer = match hex::decode(&standing)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                .map(RowId)
            {
                Some(id) => match rows::load_row(dir, &id).await? {
                    // The same writer: a key in common, or both rows conclude
                    // through the sealer and name the same writer (`owner`),
                    // whichever of the writer's devices signed either. The
                    // row in the slot is read again, not trusted. The Kernel's
                    // answer also knows when a device has ended; this rule does not.
                    Loaded::Row(q) => {
                        q.voices
                            .iter()
                            .any(|v| p.voices.iter().any(|w| w.key == v.key))
                            || (by_sealer
                                && text_of(payload, "owner").is_some()
                                && q.payload.as_ref().and_then(|x| text_of(x, "owner"))
                                    == text_of(payload, "owner")
                                && matches!(
                                    crate::ask::key_grants::grant_reading_of(dir, &q).await,
                                    Ok(crate::ask::key_grants::GrantReading::Concludes {
                                        by: crate::ask::key_grants::ConcludedBy::Sealer,
                                        ..
                                    })
                                ))
                    }
                    _ => false,
                },
                None => false,
            };
            if !same_signer {
                return Ok(false);
            }
        }
    }
    dir.replace_at_rest_grant(&sha, &key, alg, wrapped, scope, Some(&row.hex()))
        .await?;
    Ok(true)
}

/// **The device key and the person an arriving list row names**: an
/// `identity:occurrence` (the device it adds and the identity it adds it
/// to), or a `key:record` of a device key another key issued (the key and its
/// issuer). `None` for any other row. A hint for which rows to try again,
/// never an answer.
#[must_use]
pub fn late_list_of(row: &PRow) -> Option<(Key, Key)> {
    let payload = row.payload.as_ref()?;
    if row.family == crate::federation::edition2::occurrence::OCCURRENCE_FAMILY
        || text_of(payload, "occurrence_key_id").is_some()
    {
        return Some((
            text_of(payload, "occurrence_key_id")?.to_owned(),
            text_of(payload, "identity_key_id")?.to_owned(),
        ));
    }
    if row.family == crate::federation::edition2::emit::KEY_RECORD_FAMILY {
        let issuer = row.author.clone()?;
        return (issuer != row.sub).then(|| (row.sub.clone(), issuer));
    }
    None
}

/// [`late_list_of`] for a row that completes a list by naming the add: an
/// assent or a window landing (an `objection:*` or `window:*` row) whose
/// `answers` or `target` is an occurrence row. From the third device on an
/// add lands only with another device's assent, so the occurrence may have
/// arrived long before the row that completes it.
pub async fn late_list_of_target<D>(dir: &D, row: &PRow) -> Option<(Key, Key)>
where
    D: FederationDirectory + ?Sized,
{
    use ciris_verify_core::namespace_match::family_id;
    if row.family != family_id("objection:{state}") && row.family != family_id("window:{state}") {
        return None;
    }
    for n in row
        .refs
        .iter()
        .filter(|n| n.role == "answers" || n.role == "target")
    {
        if let Ok(Loaded::Row(t)) = rows::load_row(dir, &n.row).await {
            if let Some(found) = late_list_of(&t) {
                return Some(found);
            }
        }
    }
    None
}

/// The held rows a late list row may now let conclude.
#[derive(Clone, Debug, Default)]
pub struct LateRows {
    /// Content grants signed by the device, or about the person (a grant's
    /// `sub` is its recipient's voice).
    pub grants: Vec<RowId>,
    /// Other rows the device signed that name a target: withdrawal
    /// candidates.
    pub withdrawals: Vec<RowId>,
}

/// The rows of ONE device key (and its person) a late list row may change:
/// three reads, whatever the store holds: the rows signed by `device`, the
/// content grants about `person`, and the heads of both sets.
///
/// # Errors
/// [`GrantError`].
pub async fn late_rows_of<D>(dir: &D, device: &Key, person: &Key) -> Result<LateRows, GrantError>
where
    D: FederationDirectory + ?Sized,
{
    let grant_family =
        crate::federation::edition2::emit::family_of_dimension(CONTENT_GRANT_DIMENSION)
            .unwrap_or_default();
    let mut ids: BTreeSet<RowId> = rows::rows_by_signer(dir, device)
        .await?
        .into_iter()
        .collect();
    ids.extend(rows::rows_about_in_family(dir, &grant_family, person).await?);
    let ids: Vec<RowId> = ids.into_iter().collect();
    let heads = rows::heads(dir, &ids).await?;
    let mut out = LateRows::default();
    for id in ids {
        let Some(h) = heads.get(&id) else { continue };
        if h.family == grant_family {
            out.grants.push(id);
        } else if !h.targets.is_empty() {
            out.withdrawals.push(id);
        }
    }
    Ok(out)
}

/// **The cohort whose recipients an admitted row may have changed**, by its
/// family: an `identity:occurrence` (a device added) or
/// `identity:occurrence_revocation` names its `identity_key_id`; a
/// `membership:*` stage row or a roster row of a family names its
/// `family_id`; a `key:record` names the identity it speaks for (v62.8.0).
/// `None` for any other row. A hint for which walk to run, never
/// an answer: [`regrant`] asks the Kernel who the recipients are.
#[must_use]
pub fn cohort_touched(row: &PRow) -> Option<Cohort> {
    let payload = row.payload.as_ref()?;
    if row.family == crate::federation::edition2::occurrence::OCCURRENCE_FAMILY
        || text_of(payload, "occurrence_key_id").is_some()
    {
        return text_of(payload, "identity_key_id").map(|i| Cohort::Person(i.to_owned()));
    }
    // v62.8.0 — a key record can be the row that proves a device's own
    // voice (a statement is a voice once its signer's record is held), so
    // the person it speaks for may have gained a recipient.
    if row.family == crate::federation::edition2::emit::KEY_RECORD_FAMILY {
        return row.author.clone().map(Cohort::Person);
    }
    let family = text_of(payload, "family_id")?;
    let is_roster = text_of(payload, "dimension")
        .is_some_and(|d| d.starts_with("membership:") || d.starts_with("group:"))
        || row.family.starts_with("membership:")
        || row.family.starts_with("group:");
    is_roster.then(|| Cohort::Family(family.to_owned()))
}

/// A voice's roster heads with the held answers (assents) its rows stand on:
/// a grant to a device that landed by another device's assent names the assent
/// beside the heads, so the add is landed in the grant's own past (the
/// planner's rule, [`crate::ask::occurrence_plan::answers_standing_on`]).
///
/// # Errors
/// [`GrantError`] from the store's reads.
pub async fn heads_with_answers<D>(dir: &D, heads: &[RowId]) -> Result<Vec<RowId>, GrantError>
where
    D: FederationDirectory + ?Sized,
{
    if heads.is_empty() {
        return Ok(Vec::new());
    }
    let seeds: std::collections::BTreeSet<RowId> = heads.iter().copied().collect();
    let mut below = rows::past(dir, &seeds).await?;
    below.extend(seeds);
    let ids: Vec<RowId> = below.iter().copied().collect();
    let answers = crate::ask::occurrence_plan::answers_standing_on(dir, &ids, &below).await?;
    let mut out: Vec<RowId> = heads.to_vec();
    out.extend(answers.into_iter().map(RowId));
    out.sort_unstable();
    out.dedup();
    Ok(out)
}
