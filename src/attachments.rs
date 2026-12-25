//! Runtime-neutral attachment source and upload-commitment boundaries.
//!
//! File pickers, storage media, and previews remain in the host application.
//! Garth owns the canonical segment sizing, idempotent upload key derivation,
//! and ciphertext commitment verification invariants.

use std::future::Future;

use arkret_wire::BlobRef;

use crate::{Error, Result};

/// Protocol segment size for streaming encrypted attachments (256 KiB).
pub const ATTACHMENT_SEGMENT_BYTES: u32 = 262_144;

/// Maximum attachment object size supported by the client pipeline (64 MiB).
pub const MAX_ATTACHMENT_OBJECT_BYTES: u64 = 64 * 1024 * 1024;

#[cfg(not(target_arch = "wasm32"))]
pub type BoxAttachmentFuture<'a, T> =
    std::pin::Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
pub type BoxAttachmentFuture<'a, T> = std::pin::Pin<Box<dyn Future<Output = Result<T>> + 'a>>;

/// A selected host resource backed by a stable snapshot rather than an ambient path.
pub trait AttachmentSource {
    fn size(&self) -> u64;
    fn read_range(&self, offset: u64, length: usize) -> BoxAttachmentFuture<'_, Vec<u8>>;
    fn verify_snapshot(&self) -> BoxAttachmentFuture<'_, ()>;
}

/// Derive a deterministic upload idempotency key from a durable attachment intent id.
pub fn attachment_upload_idempotency_key(intent_id: &str) -> Result<String> {
    if intent_id.trim().is_empty() {
        return Err(Error::Protocol(
            "missing durable attachment intent".to_owned(),
        ));
    }
    let digest = arkret_canonical::sha256_digest(intent_id.as_bytes());
    Ok(format!(
        "inkson-attachment-{}",
        digest.trim_start_matches("sha256:")
    ))
}

/// Verify that an uploaded Blob outcome matches the frozen local commitment.
pub fn verify_attachment_upload_commitment(
    expected_blob_ref: &BlobRef,
    expected_ciphertext_size: u64,
    actual_blob_ref: &BlobRef,
    actual_size_bytes: u64,
) -> Result<()> {
    if actual_blob_ref != expected_blob_ref || actual_size_bytes != expected_ciphertext_size {
        return Err(Error::Protocol(
            "attachment upload outcome differs from the frozen commitment".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_idempotency_key_is_stable_unique_and_rejects_empty() {
        let a1 = attachment_upload_idempotency_key("upload-a").unwrap();
        let a2 = attachment_upload_idempotency_key("upload-a").unwrap();
        let b = attachment_upload_idempotency_key("upload-b").unwrap();
        assert_eq!(a1, a2);
        assert_ne!(a1, b);
        assert!(attachment_upload_idempotency_key("").is_err());
        assert!(attachment_upload_idempotency_key("   ").is_err());
    }

    #[test]
    fn upload_commitment_rejects_ref_or_size_mismatch() {
        let expected_ref = BlobRef::from_bytes(b"ciphertext");
        let wrong_ref = BlobRef::from_bytes(b"tampered");
        assert!(verify_attachment_upload_commitment(&expected_ref, 10, &expected_ref, 10).is_ok());
        assert!(verify_attachment_upload_commitment(&expected_ref, 10, &wrong_ref, 10).is_err());
        assert!(verify_attachment_upload_commitment(&expected_ref, 10, &expected_ref, 9).is_err());
    }
}
