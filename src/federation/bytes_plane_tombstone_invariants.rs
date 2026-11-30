//! v47.2.0 (CIRISPersist#853, #862, `FSD/BYTES_PLANE_TOMBSTONE.md` §4) —
//! **CC 2.3 at the bytes plane**: a withdrawn reference stops the bytes on
//! every door that reads them, the stored admission rule is never consulted,
//! one live binding keeps the bytes, the resolver sees the pointer shape, and
//! `evict_blob` retracts before it deletes, and (v53.0.1, I149b) a custody
//! report is a holding fact, never a binding.

/// The I149–I153 bodies, one per backend runner (sqlite + postgres: the
/// memory backend has no blob storage).
#[cfg(all(
    any(test, feature = "test-anchor"),
    any(feature = "sqlite", feature = "postgres")
))]
pub mod bodies {
    use crate::federation::edition2::fixture_switch as e2;
    use crate::federation::tier_ingest::test_support as ts;
    use crate::federation::types::attestation_type;
    use crate::federation::{BlobError, BlobStorage, FederationDirectory};

    fn kind_of(r: &Result<Vec<u8>, BlobError>) -> &'static str {
        match r {
            Ok(_) => "ok",
            Err(e) => e.kind(),
        }
    }

    // v62 (E4): I150 ("the stored rule is not consulted") is deleted. Its
    // premise is a `withdraws` admitted AHEAD of its target and stored with
    // rule None; an edition-2 composer names its target by `refs.target` and
    // carries the target's family, so it waits until the target is held and
    // is never stored ahead of it. The fold's re-derivation is still
    // witnessed by I149 (a subject's withdraws) and I151.

    /// A federation-tier `custody:ack:v1` `here` by `device` for `sha`: the
    /// row node B holds once a device's report reaches it (CIRISEdge#763).
    /// v55.0.0 (CIRISPersist#989, CC 3.1.3.3 rule 1) — placed at the
    /// content's scope: [`seal_blob`] writes Commons content, so `federation`.
    #[cfg(test)]
    async fn custody_here<B>(b: &B, id: &str, device: &str, sha: &[u8; 32])
    where
        B: FederationDirectory + Sync,
    {
        let mut env = crate::federation::custody_ack::custody_ack_envelope(
            sha,
            crate::federation::custody_ack::CustodyState::Here,
            Some(4096),
            crate::federation::types::cohort_scope::FEDERATION,
            None,
        )
        .expect("custody envelope");
        env["id"] = serde_json::json!(id);
        let mut row = ts::bare_attestation(id, device, device, &env);
        row.attestation_type = attestation_type::SCORES.into();
        row.cohort_scope = crate::federation::types::cohort_scope::FEDERATION.into();
        ts::seal_row_in_place(device, &mut row);
        b.put_attestation(crate::federation::SignedAttestation { attestation: row })
            .await
            .unwrap_or_else(|e| panic!("custody_here {id}: {e}"));
    }

    /// **I149b — a custody report is a holding fact, never a binding**
    /// (v53.0.1; CC 2.3 + CC 3.1.3.3; found by CIRISEdge#763). A device that
    /// filed `here` for a file kept it Live after its author withdrew it, read
    /// it and served it, and was counted a subject of it.
    ///
    /// - (a) the file row withdrawn, the device's `here` standing: Withdrawn,
    ///   and every door refuses;
    /// - (b) the report does not make the device a subject (or duty holder)
    ///   of the content;
    /// - (d) a GENUINE second referencing row still keeps the bytes Live, so
    ///   the exclusion is the custody family only.
    #[cfg(test)]
    pub async fn i149b_a_custody_report_is_not_a_binding<B>(b: &B, engine: &crate::Engine, s: &str)
    where
        B: BlobStorage + FederationDirectory + Sync,
    {
        let device = crate::federation::custody_ack_invariants::bodies::device(
            b as &dyn FederationDirectory,
            &format!("i149b-{s}"),
        )
        .await;
        let (sha, author) = seal_blob(b, &format!("i149b-author-{s}"), b"alice's self file").await;
        let hx = hex::encode(sha);
        let file = bind_row(
            b,
            &format!("i149b-file-{s}"),
            &author,
            &[&author],
            &hx,
            false,
        )
        .await;
        custody_here(b, &format!("i149b-ack-{s}"), &device, &sha).await;

        let mut ids: Vec<String> = b
            .attestations_binding_content(&hx)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.attestation_id)
            .collect();
        ids.sort();
        assert_eq!(
            ids,
            vec![file.clone()],
            "I149b: the resolver returns the file row only — a custody report binds nothing"
        );
        // (b)
        let subjects =
            crate::federation::admission::subject_of_content(b as &dyn FederationDirectory, &hx)
                .await
                .unwrap();
        assert!(
            !subjects.contains(&device),
            "I149b(b): the reporting device is not a subject of the content: {subjects:?}"
        );

        // (a)
        withdraw(b, &format!("i149b-w-{s}"), &author, &file)
            .await
            .unwrap();
        assert!(
            matches!(
                binding_state(b as &dyn FederationDirectory, &sha)
                    .await
                    .unwrap(),
                BindingState::Withdrawn { .. }
            ),
            "I149b(a): the author withdrew the only binding; the device's `here` keeps nothing Live"
        );
        assert_eq!(
            kind_of(&engine.read_blob_as(&sha, &author, None).await),
            "blob_withdrawn",
            "I149b(a): the read door refuses"
        );
        assert!(
            engine.serve_blob_to_peer(&sha, "peer").await.is_err(),
            "I149b(a): the serve door refuses"
        );

        // (d) — a genuine second reference keeps a second blob Live.
        let (sha2, a2) = seal_blob(b, &format!("i149b-a2-{s}"), b"quoted twice").await;
        let hx2 = hex::encode(sha2);
        let r1 = bind_row(b, &format!("i149b-r1-{s}"), &a2, &[&a2], &hx2, false).await;
        bind_row(b, &format!("i149b-r2-{s}"), &a2, &[&a2], &hx2, true).await;
        custody_here(b, &format!("i149b-ack2-{s}"), &device, &sha2).await;
        withdraw(b, &format!("i149b-w1-{s}"), &a2, &r1)
            .await
            .unwrap();
        assert_eq!(
            binding_state(b as &dyn FederationDirectory, &sha2)
                .await
                .unwrap(),
            BindingState::Live,
            "I149b(d): one genuine reference still stands — the exclusion is custody only"
        );
        assert_eq!(kind_of(&engine.read_blob_as(&sha2, &a2, None).await), "ok");
    }

    /// The at-rest sha of a plaintext body is its sha256 (the storage floor
    /// stores plaintext bytes verbatim).
    fn blake_free_sha(body: &[u8]) -> Box<[u8; 32]> {
        use sha2::{Digest, Sha256};
        let d = Sha256::digest(body);
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        Box::new(out)
    }
}

#[cfg(all(test, any(feature = "sqlite", feature = "postgres")))]
mod run {
    fn suffix() -> String {
        uuid::Uuid::new_v4().simple().to_string()
    }

    macro_rules! runners {
        ($modname:ident, $fresh:expr) => {
            mod $modname {
                #[tokio::test]
                async fn i149() {
                    let Some((engine, b)) = $fresh.await else {
                        return;
                    };
                    super::super::bodies::i149_a_withdrawn_reference_stops_the_bytes(
                        &*b,
                        &engine,
                        &super::suffix(),
                    )
                    .await
                }
                #[tokio::test]
                async fn i151() {
                    let Some((engine, b)) = $fresh.await else {
                        return;
                    };
                    super::super::bodies::i151_one_live_binding_keeps_the_bytes(
                        &*b,
                        &engine,
                        &super::suffix(),
                    )
                    .await
                }
                #[tokio::test]
                async fn i152() {
                    let Some((_engine, b)) = $fresh.await else {
                        return;
                    };
                    super::super::bodies::i152_the_resolver_sees_the_pointer_shape(
                        &*b,
                        &super::suffix(),
                    )
                    .await
                }
                #[tokio::test]
                async fn i149b() {
                    let Some((engine, b)) = $fresh.await else {
                        return;
                    };
                    super::super::bodies::i149b_a_custody_report_is_not_a_binding(
                        &*b,
                        &engine,
                        &super::suffix(),
                    )
                    .await
                }
                #[tokio::test]
                async fn i153() {
                    let Some((engine, b)) = $fresh.await else {
                        return;
                    };
                    super::super::bodies::i153_evict_blob_retracts_then_deletes(
                        &*b,
                        &engine,
                        &super::suffix(),
                    )
                    .await
                }
            }
        };
    }

    #[cfg(feature = "sqlite")]
    runners!(sqlite, async {
        let signer = crate::federation::tier_ingest::test_support::local_signer("node-tomb");
        let engine = crate::Engine::with_signer(signer, "sqlite::memory:")
            .await
            .unwrap();
        let b = engine.sqlite_backend().expect("sqlite").clone();
        Some((engine, b))
    });

    #[cfg(feature = "postgres")]
    runners!(postgres, async {
        let dsn = crate::test_pg::empty_dsn()?;
        let signer = crate::federation::tier_ingest::test_support::local_signer("node-tomb");
        let engine = crate::Engine::with_signer(signer, &dsn).await.unwrap();
        let b = engine.postgres_backend().expect("postgres").clone();
        Some((engine, b))
    });
}
