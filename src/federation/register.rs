//! v62: the key-record outcome vocabulary the kept `apply_replicated_key_record` still returns (the rest of this module was deleted: the kernel replaced it).

/// v24.2.0 (CIRISPersist#565) — **WHICH policy branch refused** a replicated
/// Key-plane apply.
///
/// Before this existed, [`ReplicatedKeyOutcome::Refused`] was a unit variant,
/// so the most a receiver could honestly print was the whole disjunction —
/// *"pubkey swap / downgrade / re-scrub / ambiguous owner / unverifiable
/// sig"*. #565 is the bill for that: a day spent inside that disjunction on a
/// production canonical, over twenty refusals of one content hash. A refusal
/// is a verdict, and a verdict without its evidence sends the reader to the
/// wrong layer.
///
/// **Closed**, and every variant corresponds to exactly ONE condition in the
/// code — there is deliberately no `Other`/`Unspecified` catch-all, because a
/// catch-all reintroduces the disjunction one name deeper. Serde tokens are
/// snake_case and [`Self::as_str`] returns the SAME token, so a consumer keys
/// on a program constant and never on a message string (the explicit ask in
/// #565: persist owns this taxonomy, and a second copy of it downstream is the
/// two-lists-that-disagree class).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyRefusalReason {
    /// A hybrid pubkey half (Ed25519 OR ML-DSA-65) differs from the stored
    /// row's. A different pubkey is a different identity, whatever the scrub
    /// says — replication may never swap an identity's keys.
    PubkeySwap,
    /// The stored row is **anchor-scrubbed** and the incoming record is
    /// **self-signed**: a downgrade. Monotonic — never demote an anchored row.
    Downgrade,
    /// The stored row and the incoming record are BOTH self-signed for the
    /// same identity but are not the same record: a conflicting second
    /// version. First-seen wins.
    ConflictingVersion,
    /// Both rows are anchor-scrubbed and the incoming one is not an admissible
    /// **canonical supersede** (not canonical-scoped, or its SIGNED envelope
    /// `valid_from` is not strictly newer, or the m-of-n quorum re-verify /
    /// withdrawal-wins check failed). The historical anchor-A→anchor-B
    /// re-scrub hijack guard.
    ReScrub,
    /// Both rows are anchor-scrubbed and the incoming record asserts the
    /// **anchoring this node already holds** — same `registration_envelope`,
    /// same `scrub_key_id` — differing only in unsigned decoration or
    /// signature bytes.
    ///
    /// This is a *duplicate*, not a rejection: the receiver already has
    /// exactly what was offered. It exists because every node now ships the
    /// baked genesis seed, so a canonical replicating its own record meets a
    /// receiver that already holds it; reporting that as a re-scrub hijack
    /// sends the reader hunting for an attack that is not there. A
    /// BYTE-identical re-offer never reaches here — it resolves
    /// [`ReplicatedKeyOutcome::Unchanged`] at the `persist_row_hash`
    /// comparison, which is the correct outcome and stays unchanged.
    AlreadyAnchoredIdentical,
    /// The incoming record's scrub-signature did not clear the Strict
    /// [`verify_key_registration`] gate (malformed record, canonicalizer
    /// disagreement, or a bad hybrid signature). **Terminal**: re-offering
    /// the same bytes cannot succeed. v54.1.0 (CIRISPersist#1042): an
    /// UNREGISTERED signer is no longer this reason but
    /// [`Self::AttesterKeyUnknown`] (retryable).
    UnverifiableSignature,
    /// v44.7.0 (CIRISPersist#864) — a **rebind** that would change the
    /// claim, not just its binding: `identity_type`, `identity_ref`,
    /// `valid_from`, `valid_until`, `roles` or `attestation_evidence` of the
    /// incoming self-signed record differ from the stored row's. A rebind
    /// replaces an unbound registration envelope with a bound one over the
    /// SAME pubkeys and the SAME claim; anything else is a different record.
    RebindChangesRecord,
    /// v44.7.0 (#864) — `rebind_key_record` was asked to rebind a `key_id`
    /// this node holds no row for. A rebind heals a stored record; a missing
    /// record is registered through `register_federation_key`.
    RecordAbsent,
    /// v44.7.0 (#864) — `rebind_key_record` was handed a record whose
    /// `scrub_key_id` is not its `key_id`. Only the holder rebinds a key;
    /// an anchor-scrubbed record enters through the replication plane's
    /// `Upgrade` / `Supersede` arms, never through the rebind door.
    NotSelfSigned,
    /// [`owner_of`](super::admission::owner_of) resolved **no** owner for the
    /// key: the row is not inside any single-owner node set, so replication
    /// may not auto-upgrade it (fail-closed).
    OwnerAbsent,
    /// [`owner_of`](super::admission::owner_of) resolved **more than one**
    /// owner ([`Error::AmbiguousNodeOwner`]): the owner scope is not
    /// well-defined, so replication may not auto-upgrade it (fail-closed).
    OwnerAmbiguous,
    /// The store step returned [`Error::Conflict`]: the row present at WRITE
    /// time is not the row the decision was made against. On a planning
    /// backend that is a lost race between plan and act; on a plan-free
    /// backend (the default [`FederationDirectory::apply_replicated_key_record`]
    /// body) it is a differing row already held. Either way: fail-closed, the
    /// existing row is untouched, and the record is safe to re-offer.
    StoreConflict,
    /// v50.0.0 (CIRISPersist#925 review H3/M5) — a replicated `Upgrade` or
    /// `Supersede` would store a record whose `identity_type` fuses `node`
    /// with `agent`/`user` (CC 3.4.7.3 Clause A refuses the local rewrite).
    /// Typed, so the replication cursor advances past it; the stored row is
    /// untouched and the key re-mints.
    NodeIdentityFused,
    /// v50.0.0 (review H3) — a replicated `Upgrade` or `Supersede` would add or
    /// remove `node` from the stored `identity_type`; `node` is fixed at mint.
    NodeIdentityChanged,
    /// v54.1.0 (CIRISPersist#1042) — the record is scrubbed by a key this node
    /// holds no Key row for YET ([`Error::AttesterKeyUnknown`]): an ordering
    /// gap, not a bad signature. **Retryable** — re-offer after the scrubber's
    /// Key row lands; nothing was stored or marked. Its terminal sibling is
    /// [`Self::UnverifiableSignature`] (the signer IS known and the record
    /// does not verify against it), which before v54.1.0 also covered this case.
    AttesterKeyUnknown,
    /// v62.0.0 (CC rc20 3.4.7.1 / 2.4.1.1, CIRISPersist#1274) — the record's
    /// `identity_type` set holds `user` or `accord_holder` with `node` or
    /// `agent` (outside the `node` case [`Self::NodeIdentityFused`] names):
    /// malformed wherever it arrives, the replicated `Insert` included. Typed,
    /// so the cursor advances; nothing is stored.
    IdentitySetMixed,
}

impl KeyRefusalReason {
    /// The **stable program token** for this reason — identical to the serde
    /// token, so a consumer that reads the wire and a consumer that holds the
    /// typed value key on the same constant.
    ///
    /// This is the half of #565 that makes string-matching unnecessary rather
    /// than merely discouraged. [`tests::refusal_reason_tokens_match_serde`]
    /// binds the two spellings together so they cannot drift.
    ///
    /// **The token set is the downstream contract, and this mapping is
    /// APPEND-ONLY.** CIRISEdge keys its apply seam on these constants, so a
    /// rename here costs them a release — which is the whole cost #565 exists
    /// to stop paying. Add variants; never re-spell one.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::PubkeySwap => "pubkey_swap",
            Self::Downgrade => "downgrade",
            Self::ConflictingVersion => "conflicting_version",
            Self::ReScrub => "re_scrub",
            Self::AlreadyAnchoredIdentical => "already_anchored_identical",
            Self::UnverifiableSignature => "unverifiable_signature",
            Self::RebindChangesRecord => "rebind_changes_record",
            Self::RecordAbsent => "record_absent",
            Self::NotSelfSigned => "not_self_signed",
            Self::OwnerAbsent => "owner_absent",
            Self::OwnerAmbiguous => "owner_ambiguous",
            Self::StoreConflict => "store_conflict",
            Self::NodeIdentityFused => "node_identity_fused",
            Self::NodeIdentityChanged => "node_identity_changed",
            Self::AttesterKeyUnknown => "attester_key_unknown",
            Self::IdentitySetMixed => "identity_set_mixed",
        }
    }

    /// Every variant, in declaration order — the closed set, for exhaustive
    /// gates and for a consumer enumerating the taxonomy it must handle.
    pub const ALL: &'static [Self] = &[
        Self::PubkeySwap,
        Self::Downgrade,
        Self::ConflictingVersion,
        Self::ReScrub,
        Self::AlreadyAnchoredIdentical,
        Self::UnverifiableSignature,
        Self::RebindChangesRecord,
        Self::RecordAbsent,
        Self::NotSelfSigned,
        Self::OwnerAbsent,
        Self::OwnerAmbiguous,
        Self::StoreConflict,
        Self::NodeIdentityFused,
        Self::NodeIdentityChanged,
        Self::AttesterKeyUnknown,
        Self::IdentitySetMixed,
    ];
}

impl std::fmt::Display for KeyRefusalReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// v62.0.0 (CIRISPersist#1274) — why a key-record store step refused to
/// replace the stored row ([`Error::KeyRecordConflict`]). Each was an untyped
/// `Error::Conflict` until v62. APPEND-ONLY tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyRecordConflictReason {
    /// The offered record carries other pubkeys than the stored row: a
    /// different identity under the same `key_id`.
    PubkeyChange,
    /// The offered record carries the stored row's pubkeys but differs from
    /// it: the same key registered again with another record. Not a swap.
    SameKeyDifferentRecord,
    /// The stored row is anchor-scrubbed; the holder's rebind door does not
    /// replace it.
    AnchorScrubbed,
    /// A field of the claim (`identity_type`, `identity_ref`, `valid_from`,
    /// `valid_until`, `roles`, `attestation_evidence`) differs from the stored
    /// claim; the field is named in the detail.
    ClaimDiffers,
    /// The offered record's signer or role is not one this door replaces
    /// (`invalid_replace_admissible`).
    NotReplaceableHere,
    /// The stored record verifies; only a record that fails
    /// `verify_key_registration` is replaced.
    StoredRecordVerifies,
}

impl KeyRecordConflictReason {
    /// The reason token (APPEND-ONLY).
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::PubkeyChange => "pubkey_change",
            Self::SameKeyDifferentRecord => "same_key_different_record",
            Self::AnchorScrubbed => "anchor_scrubbed",
            Self::ClaimDiffers => "claim_differs",
            Self::NotReplaceableHere => "not_replaceable_here",
            Self::StoredRecordVerifies => "stored_record_verifies",
        }
    }

    /// The stable `kind()` token of [`Error::KeyRecordConflict`] with this
    /// reason.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::PubkeyChange => "federation_key_record_conflict_pubkey_change",
            Self::SameKeyDifferentRecord => {
                "federation_key_record_conflict_same_key_different_record"
            }
            Self::AnchorScrubbed => "federation_key_record_conflict_anchor_scrubbed",
            Self::ClaimDiffers => "federation_key_record_conflict_claim_differs",
            Self::NotReplaceableHere => "federation_key_record_conflict_not_replaceable_here",
            Self::StoredRecordVerifies => "federation_key_record_conflict_stored_record_verifies",
        }
    }

    /// Every variant, in declaration order.
    pub const ALL: &'static [Self] = &[
        Self::PubkeyChange,
        Self::SameKeyDifferentRecord,
        Self::AnchorScrubbed,
        Self::ClaimDiffers,
        Self::NotReplaceableHere,
        Self::StoredRecordVerifies,
    ];
}

impl std::fmt::Display for KeyRecordConflictReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// v13.0.0 (CIRISPersist#371) — outcome of an
/// [`apply_replicated_key_record`](crate::engine::Engine::apply_replicated_key_record),
/// the **upgrade-aware replicated Key-plane apply**. Serde tokens are
/// snake_case strings (`"inserted"` / `"upgraded"` / `"unchanged"` /
/// `"superseded"` / `"scrubs_rehydrated"`), the deleted `AdoptScrubOutcome`'s wire shape;
/// `Refused` carries its reason as `{"refused":{"reason":"<token>"}}`, the
/// same shape the sibling route plane's
/// [`TransportDestinationApplyOutcome`](crate::federation::self_at_login::TransportDestinationApplyOutcome)
/// already uses.
///
/// A `Refused` is a *policy* outcome, not an error: the anti-entropy Key
/// plane receives unsolicited records, so every gate failure that means
/// "this record is not admitted against the current row" resolves to
/// `Refused` (fail-closed, deterministic, safe to re-offer on the next
/// anti-entropy round) rather than aborting the apply loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicatedKeyOutcome {
    /// New `key_id` — stored via `put_public_key` (exactly the direct
    /// registration path, including its admission gates).
    Inserted,
    /// Existing **self-signed** row replaced by the incoming
    /// **anchor-scrubbed** record for the same identity (the #351
    /// `adopt_scrub_upgrade`, now riding replication).
    Upgraded,
    /// v44.7.0 (#864) — the stored unbound registration was replaced by the
    /// holder's bound one over the same pubkeys; the previous bytes are in
    /// `federation_key_registration_history`.
    Rebound,
    /// The row already carries this exact record — idempotent no-op.
    Unchanged,
    /// The record was NOT applied and the existing row is untouched.
    ///
    /// v24.2.0 (CIRISPersist#565): `reason` names the branch that fired. It
    /// used to be a bare variant, which forced every receiver to print the
    /// whole disjunction — see [`KeyRefusalReason`] for why that cost a day.
    Refused {
        /// WHICH policy branch refused. A closed enum, not a message string.
        reason: KeyRefusalReason,
    },
    /// v13.7.0 (CIRISPersist#405) — an existing **canonical** (anchor-scrubbed)
    /// row was replaced in place by a **strictly-newer, same-pubkey, m-of-n
    /// quorum-re-verified** record — the CEG-native runtime address move (a
    /// re-scrubbed canonical whose `valid_from` is newer supersedes the older).
    /// APPEND-ONLY (crosses the directory capsule ABI). Distinct from
    /// `Upgraded` (self→scrubbed): `Superseded` is scrubbed→newer-scrubbed.
    Superseded,
    /// v54.0.0 (CIRISPersist#995 row 2) — the held row's `persist_row_hash`
    /// binds this exact record, but its `additional_scrubs` column is empty: a
    /// pre-v53.1.4 UPDATE door hashed the full record and dropped every scrub
    /// but #1. The record's scrubs were written back; nothing else moved.
    /// APPEND-ONLY.
    ScrubsRehydrated,
    /// v54.1.0 (CIRISPersist#1044, CIRISEdge#858) — the stored record FAILED
    /// [`verify_key_registration`] (structurally: a signature or envelope that
    /// does not verify against a signer this node holds) and the incoming
    /// record with the SAME pubkeys and the SAME claim PASSES it. The row was
    /// replaced in place, `mutated_at` moved so peers re-serve it, and the
    /// replaced bytes are in `federation_key_registration_history` with
    /// `replacement = invalid_replaced` and `replaced_row_hash` = the replaced
    /// row's `persist_row_hash`. APPEND-ONLY.
    InvalidReplaced,
}
