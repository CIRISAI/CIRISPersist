//! v45.0.0 (CIRISPersist#871, `FSD/MEDIA_SOURCE.md` §4–§5) — **the rendition
//! index and the sized holder claim**, the pure half.
//!
//! CC 3.3.13: *"Renditions are separate blobs … any derived rendition is its
//! own blob with its own digest and `derived_from` naming the original."*
//! A row whose `media.derived_from` is set therefore describes TWO blobs,
//! and the question a renderer asks — *"which renditions of this digest
//! exist?"* — is a fold over every such row. V149 `blob_renditions` is that
//! fold, projected in the same write that admits the row and removed by the
//! same retraction fold that retires it (the V109 `consent_peer_set`
//! discipline). DERIVED / rebuildable: it is a read accelerator over
//! `federation_attestations`, never new authority.
//!
//! CC 5.3.2.5: *"Every blob carries its size, and size is checked first."*
//! [`HolderClaim`] is the puller's budget: the holder's key and the byte
//! length its SIGNED holding claim (`custody:ack:v1` `here`, v55.0.0,
//! CIRISPersist#989) declares, so a `ContentFetch` caps
//! its read BEFORE hashing (AV-88) and refuses a holder whose number
//! disagrees with the descriptor it is fetching for (AV-89).
//!
//! Nothing here validates the struct — that is `media_source::check_media_source`,
//! the one gate at every door. [`rendition_of_row`] reads only what the
//! projection needs and answers `None` for anything else; a row the gate
//! admitted and this fold declines is a row with no `derived_from`.

use serde::{Deserialize, Serialize};

use super::{Attestation, Error};

/// One row of V149 `blob_renditions`: a blob that is a rendition of another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rendition {
    /// The rendition blob's own sha256 (the struct's `digest`), lowercase hex.
    pub rendition_sha256_hex: String,
    /// The original it derives from (the struct's `derived_from`), lowercase hex.
    pub original_sha256_hex: String,
    /// The rendition's RFC 6838 essence (`type/subtype`), as the struct declared it.
    pub format: String,
    /// The rendition's byte length (CC 5.3.2.5: every blob carries its size).
    pub size: u64,
    /// Layout hint, when the struct carried one.
    pub width: Option<u32>,
    /// Layout hint, when the struct carried one.
    pub height: Option<u32>,
    /// [`role_of`] the struct's `name`: one of the closed set, else `other`.
    pub role: String,
    /// The attestation row this projection was folded from; the retraction
    /// fold keys on it.
    pub source_attestation_id: String,
    /// The row's `cohort_scope` — a rendition is placed in the same crossing
    /// as its original (FSD §5, the placement rule).
    pub cohort_scope: String,
}

/// v45.0.0 (#871, FSD §4) — one holder's `here` claim with the byte length
/// the holder SIGNED. The puller's budget for a `ContentFetch`. v55.0.0
/// (CIRISPersist#989) — the claim is the one holding claim, `custody:ack:v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolderClaim {
    /// The holder (`attesting_key_id` of the claim).
    pub key_id: String,
    /// The byte length the claim declares (`envelope.size`).
    pub size: u64,
}

/// The closed rendition roles (FSD §5). A struct `name` that is exactly one
/// of these IS that role; anything else, including no name, is `other`.
pub const ROLES: [&str; 4] = ["thumbnail", "poster", "transcode", "caption_track"];

/// The role a rendition takes from the struct's `name`: an exact match on
/// one of [`ROLES`], else `"other"`.
#[must_use]
pub fn role_of(name: Option<&str>) -> &'static str {
    match name {
        Some(n) => ROLES.iter().copied().find(|r| *r == n).unwrap_or("other"),
        None => "other",
    }
}

/// True iff `s` is exactly 64 lowercase hex characters — the spelling the
/// struct's digest members carry and the index is keyed by.
fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The [`Rendition`] a row projects, or `None` when the row describes no
/// rendition. **Pure and permissive by design**: it reads
/// `attestation_envelope.media` and answers `Some` only when that struct
/// has a `derived_from` of 64 lowercase hex, a `digest` of 64 hex, an
/// integer `size > 0` and a string `format`; `width` / `height` ride along
/// when they are `u32`. It does NO other validation — the door gate
/// (`check_media_source`) refused a malformed struct before this fold ever
/// sees the row, and a fold that re-validated would be a second, drifting
/// gate.
#[must_use]
pub fn rendition_of_row(row: &Attestation) -> Option<Rendition> {
    let media = row.attestation_envelope.get("media")?.as_object()?;
    let derived_from = media.get("derived_from")?.as_str()?;
    if !is_lower_hex64(derived_from) {
        return None;
    }
    let digest = media.get("digest")?.as_str()?;
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let size = media.get("size")?.as_u64()?;
    if size == 0 {
        return None;
    }
    let format = media.get("format")?.as_str()?;
    let dim = |k: &str| -> Option<u32> {
        media
            .get(k)
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
    };
    Some(Rendition {
        rendition_sha256_hex: digest.to_ascii_lowercase(),
        original_sha256_hex: derived_from.to_owned(),
        format: format.to_owned(),
        size,
        width: dim("width"),
        height: dim("height"),
        role: role_of(media.get("name").and_then(serde_json::Value::as_str)).to_owned(),
        source_attestation_id: row.attestation_id.clone(),
        cohort_scope: row.cohort_scope.clone(),
    })
}

/// The 32-byte digest a `list_derived_hex` argument names, or
/// `InvalidArgument` when it is not 64 hex characters. Every backend decodes
/// through this so the three agree on what a malformed argument is.
pub fn decode_sha256_hex(hex64: &str) -> Result<[u8; 32], Error> {
    let bytes = hex::decode(hex64)
        .map_err(|e| Error::InvalidArgument(format!("sha256 hex `{hex64}`: {e}")))?;
    <[u8; 32]>::try_from(bytes).map_err(|b| {
        Error::InvalidArgument(format!(
            "sha256 hex `{hex64}`: {} bytes, expected 32",
            b.len()
        ))
    })
}

// ─────────────────────────────────────────────────────────────────────────
// v45.0.0 (#871, FSD §5) — the placement rule, enforced where persist can
// see it.
// ─────────────────────────────────────────────────────────────────────────

/// What the placement check asks a backend: the `cohort_scope` under which
/// THIS node holds the blob `sha256`, or `None` when it holds no such blob.
///
/// Sqlite and postgres answer from the blob row they wrote
/// ([`super::BlobStorage::blob_cohort_scope`]: the cohort the write NAMED).
/// Memory has no blob storage and answers `None` — it never holds an
/// original, so on that backend the rule is always the node's (FSD §5).
/// The trait exists so the three attestation doors run ONE gate by ONE name
/// (`store::parity` pins the sequence) rather than two backends checking
/// and one silently not.
pub trait HeldBlobScope {
    /// The stored `cohort_scope` of the blob `sha256` if this node holds it.
    fn held_blob_cohort_scope(
        &self,
        sha256: &[u8; 32],
    ) -> impl std::future::Future<Output = Result<Option<String>, Error>> + Send;

    /// v55.0.0 (CIRISPersist#989, CC 3.1.3.3 rule 1) — the scope a holding
    /// claim about the blob `sha256` must be placed at, if this node holds it
    /// ([`content_claim_scope`](super::holding_claim::content_claim_scope)).
    /// Memory holds no blobs and answers `None`, as for the placement rule.
    fn held_claim_scope(
        &self,
        sha256: &[u8; 32],
    ) -> impl std::future::Future<Output = Result<Option<super::holding_claim::ClaimScope>, Error>> + Send;

    /// v62.0.0 (T2-fix7; E8's residual, BLOB_ENCRYPTION_AT_REST §11.5) —
    /// THIS node's own key id, the holder of its own holding claims: a `here`
    /// claim this node signs about bytes it does not hold waits
    /// (`blob_not_held`). `None` (the default; memory and test doubles): no
    /// own claim is told apart.
    fn own_holder_key_id(&self) -> Option<String> {
        None
    }
}

/// The `derived_from` digest a row's struct names, when it names one.
/// Reads only that member: a row reaching the placement check has already
/// passed `check_media_source`, so the spelling is 64 hex by then.
#[must_use]
pub fn derived_from_of(envelope: &serde_json::Value) -> Option<&str> {
    envelope
        .get("media")?
        .as_object()?
        .get("derived_from")?
        .as_str()
}

/// **The placement rule, pure.** CC 3.3.13: a rendition inherits the
/// original's `cohort_scope` and audience and is placed in the same
/// crossing. Given the scope a row names and the scope this node holds the
/// original under, refuse a mismatch by the member that made the row a
/// rendition (`derived_from`), naming both scopes.
pub fn check_placement_against(row_scope: &str, original_scope: &str) -> Result<(), Error> {
    if row_scope == original_scope {
        return Ok(());
    }
    Err(super::media_source::MediaSourceError {
        member: "derived_from".to_owned(),
        reason: format!(
            "this node holds the original at cohort_scope `{original_scope}`; a rendition is \
             placed in the same crossing as its original (CC 3.3.13, FSD/MEDIA_SOURCE.md §5), \
             not `{row_scope}`"
        ),
    }
    .into())
}

/// **The placement gate at the six attestation write doors** (three ingest
/// doors, three local writers; FSD §5–§6). A row whose struct names a
/// `derived_from` this node holds is refused unless it names the original's
/// own `cohort_scope`. A row with no `derived_from`, or whose original this
/// node does not hold, passes: the rule is then the node's, not persist's.
///
/// AV-76 TIER 4 — it reads the blob store, so it runs after the crypto and
/// beside the other state-reading gates, never ahead of them.
pub async fn check_rendition_placement<B: HeldBlobScope + ?Sized>(
    backend: &B,
    envelope: &serde_json::Value,
    cohort_scope: &str,
) -> Result<(), Error> {
    let Some(derived_from) = derived_from_of(envelope) else {
        return Ok(());
    };
    let sha = decode_sha256_hex(derived_from)?;
    // v62.0.0 (wave GC3; CC 2.7.3) — the original's placement is ANOTHER
    // row's (the held blob's cohort): declared for the fold under the
    // original's digest, and a mismatch HOLDS the rendition inside a fold
    // attempt (`rendition_placement_mismatch`). The digest's spelling above
    // is the row's own bytes and stays a refusal.
    super::edition2::fold::reads(super::edition2::fold::Dep::key(derived_from));
    let Some(held) = backend.held_blob_cohort_scope(&sha).await? else {
        return Ok(());
    };
    check_placement_against(cohort_scope, &held).map_err(|e| {
        super::edition2::fold::hold(
            super::edition2::fold::reason::RENDITION_PLACEMENT_MISMATCH,
            e,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::federation::types::{attestation_tier, attestation_type};

    fn hex64(seed: &str) -> String {
        use sha2::Digest as _;
        hex::encode(sha2::Sha256::digest(seed.as_bytes()))
    }

    fn row_with(envelope: serde_json::Value) -> Attestation {
        let at = chrono::Utc::now();
        Attestation {
            attestation_id: "r-1".into(),
            attesting_key_id: "k".into(),
            attested_key_id: "k".into(),
            attestation_type: attestation_type::SCORES.to_owned(),
            weight: None,
            asserted_at: at,
            expires_at: None,
            attestation_envelope: envelope,
            original_content_hash: String::new(),
            scrub_signature_classical: String::new(),
            scrub_signature_pqc: None,
            scrub_key_id: "k".into(),
            scrub_timestamp: at,
            pqc_completed_at: None,
            persist_row_hash: String::new(),
            subject_key_ids: Vec::new(),
            withdraws_admission_rule: None,
            cohort_scope: "community".into(),
            tier: attestation_tier::FEDERATION.to_owned(),
            promoted_at: None,
            additional_scrubs: Vec::new(),
        }
    }

    #[test]
    fn role_is_an_exact_match_on_the_closed_set_else_other() {
        for r in ROLES {
            assert_eq!(role_of(Some(r)), r);
        }
        assert_eq!(role_of(None), "other");
        assert_eq!(role_of(Some("Thumbnail")), "other");
        assert_eq!(role_of(Some("thumbnail ")), "other");
        assert_eq!(role_of(Some("cat.jpg")), "other");
        assert_eq!(role_of(Some("")), "other");
    }

    #[test]
    fn a_full_struct_projects_every_column() {
        let (orig, thumb) = (hex64("orig"), hex64("thumb"));
        let row = row_with(serde_json::json!({
            "evidence_refs": [thumb],
            "media": {"digest": thumb, "size": 512, "format": "image/webp",
                      "width": 32, "height": 24, "name": "poster", "derived_from": orig},
        }));
        assert_eq!(
            rendition_of_row(&row),
            Some(Rendition {
                rendition_sha256_hex: thumb.clone(),
                original_sha256_hex: orig.clone(),
                format: "image/webp".into(),
                size: 512,
                width: Some(32),
                height: Some(24),
                role: "poster".into(),
                source_attestation_id: "r-1".into(),
                cohort_scope: "community".into(),
            })
        );
    }

    #[test]
    fn hints_and_name_are_optional_and_the_digest_is_lowercased() {
        let (orig, thumb) = (hex64("orig"), hex64("thumb"));
        let row = row_with(serde_json::json!({
            "media": {"digest": thumb.to_ascii_uppercase(), "size": 1, "format": "image/png",
                      "derived_from": orig},
        }));
        let r = rendition_of_row(&row).expect("a rendition with no hints");
        assert_eq!((r.width, r.height, r.role.as_str()), (None, None, "other"));
        assert_eq!(
            r.rendition_sha256_hex, thumb,
            "keyed by the lowercase spelling"
        );
        // A hint that is not a u32 is dropped, not refused (the gate's job).
        let row = row_with(serde_json::json!({
            "media": {"digest": thumb, "size": 1, "format": "image/png",
                      "derived_from": orig, "width": -1, "height": 4294967296u64},
        }));
        let r = rendition_of_row(&row).unwrap();
        assert_eq!((r.width, r.height), (None, None));
    }

    #[test]
    fn a_row_without_the_four_required_members_projects_nothing() {
        let (orig, thumb) = (hex64("orig"), hex64("thumb"));
        let good = serde_json::json!({"digest": thumb, "size": 5, "format": "image/png", "derived_from": orig});
        assert!(rendition_of_row(&row_with(serde_json::json!({"media": good}))).is_some());
        // no media at all / media not an object
        assert!(rendition_of_row(&row_with(serde_json::json!({}))).is_none());
        assert!(rendition_of_row(&row_with(serde_json::json!({"media": "x"}))).is_none());
        // each required member absent or the wrong shape
        for (member, bad) in [
            ("derived_from", serde_json::Value::Null),
            ("derived_from", serde_json::json!(orig.to_ascii_uppercase())),
            ("derived_from", serde_json::json!(&orig[..63])),
            ("digest", serde_json::Value::Null),
            ("digest", serde_json::json!("zz")),
            ("size", serde_json::Value::Null),
            ("size", serde_json::json!(0)),
            ("size", serde_json::json!(-4)),
            ("size", serde_json::json!("12")),
            ("format", serde_json::Value::Null),
            ("format", serde_json::json!(7)),
        ] {
            let mut m = good.clone();
            if bad.is_null() {
                m.as_object_mut().unwrap().remove(member);
            } else {
                m[member] = bad.clone();
            }
            assert!(
                rendition_of_row(&row_with(serde_json::json!({"media": m}))).is_none(),
                "{member} = {bad} must not project"
            );
        }
    }

    #[test]
    fn the_digest_argument_decodes_or_is_an_invalid_argument() {
        let h = hex64("x");
        assert_eq!(hex::encode(decode_sha256_hex(&h).unwrap()), h);
        assert_eq!(
            hex::encode(decode_sha256_hex(&h.to_ascii_uppercase()).unwrap()),
            h,
            "hex is case-insensitive on the way in"
        );
        for bad in ["", "zz", &h[..62], &format!("{h}00")] {
            assert!(
                matches!(decode_sha256_hex(bad), Err(Error::InvalidArgument(_))),
                "{bad:?}"
            );
        }
    }
}
