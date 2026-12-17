//! A second device of a person, seated on a store by the person's own
//! occurrence row, and removed again: the scene the device-versus-person
//! tests share. Only what each test file needs of its own `Person` is passed.

#![allow(dead_code)]

use ciris_crypto::composite::CompositePublicKey;
use ciris_persist::ask::produce::{
    evict_device, further_voice, key_record, occurrence, BindingScope, Eviction, GrantPlacement,
    KeyRecord, Occurrence, OccurrenceKind, Pen,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::Engine;

/// Seat `dev` (its engine, pen and key) under `owner` on `held`: the device's
/// key record issued by the owner, the owner's occurrence row adding it, and
/// the device's own voice on it. Returns the device's record row and the row
/// of the owner's list that adds it. `owner_record` must be held on `held` already.
#[allow(clippy::too_many_arguments)]
pub async fn seat(
    held: &Engine,
    owner_engine: &Engine,
    owner: &Pen,
    owner_record: &[u8],
    dev_engine: &Engine,
    dev: &Pen,
    dev_key: &CompositePublicKey,
    at: u64,
) -> (RowId, RowId) {
    let rec = key_record(&KeyRecord {
        key: dev_key,
        identity_types: &["user"],
        asserted_at_ms: at,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&owner.iss),
    })
    .expect("device record draft");
    let rec = dev_engine.sign_draft(&rec).await.expect("device signs");
    held.put_edition2_statement(&rec, None)
        .await
        .expect("the device's record is held");
    let rec_row = RowId::of_statement(&rec).expect("row id");
    let head = RowId::of_statement(owner_record).expect("row id");
    let occ = occurrence(
        owner,
        &Occurrence {
            kind: OccurrenceKind::DeviceUnderPerson {
                bound_key_types: &["user"],
            },
            identity_key_id: &owner.iss,
            occurrence_key_id: &dev.iss,
            device_class: "phone",
            asserted_at_ms: at + 1_000,
            valid_until_ms: None,
            hardware_attestation: None,
            encryption_pubkeys: None,
            transport: None,
            dial_hints: &[],
            head: &head.0,
            further_heads: &[],
            cites: &[rec_row.0],
            room_binding_xwing_pubkey: None,
            for_key_id: None,
            at: BindingScope::SelfScope,
        },
    )
    .expect("occurrence draft");
    let by_owner = owner_engine
        .sign_draft(&occ)
        .await
        .expect("the owner signs");
    let by_dev = dev_engine
        .sign_draft(&further_voice(&by_owner, dev).expect("voice"))
        .await
        .expect("the device signs");
    let added = RowId::of_statement(&by_owner).expect("row id");
    held.put_edition2_statement(&by_owner, None)
        .await
        .expect("the add is held");
    held.put_edition2_statement(&by_dev, None)
        .await
        .expect("the device's voice is held");
    (rec_row, added)
}

/// The owner removes `dev` from its list at `at`, standing on `added` (the
/// row that added it) and citing the device's record and that add.
#[allow(clippy::too_many_arguments)]
pub async fn remove(
    held: &Engine,
    owner_engine: &Engine,
    owner: &Pen,
    dev: &Pen,
    record: &RowId,
    added: &RowId,
    further: &[[u8; 32]],
    at: u64,
) -> RowId {
    let removal = evict_device(
        owner,
        &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &owner.iss,
            occurrence_key_id: &dev.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: at,
            effective_at_ms: at,
            head: &added.0,
            further_heads: further,
            cites: &[record.0, added.0],
            trusted_through: &[],
            asserted_at_ms: at,
        },
    )
    .expect("eviction");
    let st = owner_engine
        .sign_draft(&removal)
        .await
        .expect("the owner signs");
    held.put_edition2_statement(&st, None)
        .await
        .expect("the removal is held");
    RowId::of_statement(&st).expect("row id")
}

/// The person's other device `by` agrees to `removal` (63.1.0: while the
/// person has another device, a removal by the person alone does not land).
pub async fn agree(
    held: &Engine,
    by_engine: &Engine,
    by: &Pen,
    owner: &Pen,
    removal: &RowId,
    at: u64,
) {
    let dir = held.federation_directory();
    let d = ciris_persist::ask::moderation::roster_vote(
        dir.as_ref(),
        by,
        ciris_persist::ask::moderation::VoteState::Assent,
        &owner.iss,
        &removal.0,
        &owner.iss,
        None,
        at,
    )
    .await
    .expect("vote draft");
    let st = by_engine.sign_draft(&d).await.expect("the device signs");
    held.put_edition2_statement(&st, None)
        .await
        .expect("the agreement is held");
}
