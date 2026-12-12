//! v62.8.0 — a manifest blob through the directory
//! ([`crate::federation::blobs::ManifestBlobs`]), for the backends that hold
//! both the statements and the bytes.

#[cfg(any(feature = "sqlite", feature = "postgres"))]
async fn inline<B: crate::federation::BlobStorage + ?Sized>(
    b: &B,
    sha256: &[u8; 32],
) -> Result<Option<Vec<u8>>, crate::federation::Error> {
    match b.get_blob(sha256).await {
        Ok(Some(crate::federation::BlobBody::Inline(bytes))) => Ok(Some(bytes)),
        Ok(_) => Ok(None),
        Err(e) => Err(crate::federation::Error::Backend(format!(
            "manifest blob: {e}"
        ))),
    }
}

#[cfg(feature = "sqlite")]
#[async_trait::async_trait]
impl crate::federation::blobs::ManifestBlobs for super::sqlite::SqliteBackend {
    async fn manifest_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, crate::federation::Error> {
        inline(self, sha256).await
    }
}

#[cfg(feature = "postgres")]
#[async_trait::async_trait]
impl crate::federation::blobs::ManifestBlobs for super::postgres::PostgresBackend {
    async fn manifest_blob(
        &self,
        sha256: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, crate::federation::Error> {
        inline(self, sha256).await
    }
}
