//! Big payloads: deflated, and offloaded to encrypted media when they
//! still don't fit a to-device message.
//!
//! A Welcome carries the ratchet tree, so it grows with the room; a commit
//! with many Adds carries their KeyPackages. Both ride in one encrypted
//! to-device message, which the server caps at 64 KiB.

use std::{
    io::Read as _,
    sync::atomic::{AtomicUsize, Ordering},
};

use ruma::{
    events::room::{EncryptedFile, MediaSource},
    serde::Base64,
};
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::{
    media::{MediaFormat, MediaRequestParameters},
    photon::{Photon, Result},
};

/// A payload: deflated and inline if small enough, else an encrypted file
/// whose key travels in the (encrypted) message. Externally tagged.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Blob {
    /// The deflated bytes.
    Deflated(Base64),
    /// An encrypted media upload of the deflated bytes.
    File(Box<EncryptedFile>),
}

/// The most deflated bytes a [`Blob`] carries inline: base64 makes them
/// 32 KiB and Olm another third, under the 64 KiB to-device limit.
pub const MAX_INLINE_BYTES: usize = 24 * 1024;

/// The most a blob may inflate to.
const MAX_INFLATED_BYTES: u64 = 64 * 1024 * 1024;

/// The inline limit in force, lowered by tests to force an upload.
pub(crate) struct InlineLimit(pub(super) AtomicUsize);

impl Default for InlineLimit {
    fn default() -> Self {
        Self(AtomicUsize::new(MAX_INLINE_BYTES))
    }
}

pub(super) fn deflate(bytes: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut encoder = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut encoder, bytes)?;
    encoder.finish()
}

pub(super) fn inflate(bytes: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::DeflateDecoder::new(bytes).take(MAX_INFLATED_BYTES + 1).read_to_end(&mut out)?;
    if out.len() as u64 > MAX_INFLATED_BYTES {
        return Err(std::io::Error::other("blob inflates past the limit"));
    }
    Ok(out)
}

impl Photon {
    /// Deflate `bytes`, uploading them as an encrypted file if still too big
    /// to inline.
    // Shortcut: uploads are never deleted; expire them server-side if they
    // pile up.
    pub(crate) async fn pack(&self, bytes: &[u8]) -> Result<Blob> {
        let deflated = deflate(bytes).map_err(crate::Error::from)?;
        // A portable transport has no media repository: always inline.
        #[cfg(feature = "experimental-portable")]
        let inline = self.is_portable();
        #[cfg(not(feature = "experimental-portable"))]
        let inline = false;
        if inline || deflated.len() <= self.state().fermion.inline_limit.0.load(Ordering::Relaxed)
        {
            return Ok(Blob::Deflated(Base64::new(deflated)));
        }
        // Encrypted here, so it can be kept as nobody where the server
        // has axion: an upload by our account, fetched by theirs, says who
        // invited whom and who shares a room.
        let mut reader = deflated.as_slice();
        let mut encryptor = matrix_sdk_base::crypto::AttachmentEncryptor::new(&mut reader);
        let mut sealed = Vec::new();
        encryptor.read_to_end(&mut sealed).map_err(crate::Error::from)?;
        let kept = self.put_file(&sealed).await;
        let url = match kept {
            Some(url) => url,
            None => {
                self.client
                    .media()
                    .upload(&mime::APPLICATION_OCTET_STREAM, sealed, None)
                    .await?
                    .content_uri
            }
        };
        let keys = encryptor.finish();
        let file = EncryptedFile::new(url, keys.encryption_info, keys.hashes);
        info!(bytes = deflated.len(), url = %file.url, "fermion: uploaded a payload");
        Ok(Blob::File(Box::new(file)))
    }

    /// Undo [`Self::pack`].
    pub(crate) async fn unpack(&self, blob: Blob) -> Result<Vec<u8>> {
        let deflated = match blob {
            Blob::Deflated(bytes) => bytes.into_inner(),
            Blob::File(file) => {
                let fetched = self.get_file(&file.url).await?;
                match fetched {
                    Some(sealed) => {
                        let mut cursor = std::io::Cursor::new(sealed);
                        let mut reader = matrix_sdk_base::crypto::AttachmentDecryptor::new(
                            &mut cursor,
                            (*file).into(),
                        )
                        .map_err(crate::Error::from)?;
                        let mut opened = Vec::new();
                        reader.read_to_end(&mut opened).map_err(crate::Error::from)?;
                        opened
                    }
                    None => {
                        let request = MediaRequestParameters {
                            source: MediaSource::Encrypted(file),
                            format: MediaFormat::File,
                        };
                        self.client.media().get_media_content(&request, false).await?
                    }
                }
            }
        };
        Ok(inflate(&deflated).map_err(crate::Error::from)?)
    }

    /// Lower the inline limit, so a test's small payload is uploaded.
    #[cfg(any(test, feature = "testing"))]
    pub fn set_inline_limit_for_testing(&self, bytes: usize) {
        self.state().fermion.inline_limit.0.store(bytes, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deflate_round_trips_and_shrinks_repetition() {
        let bytes: Vec<u8> = (0..20_000u32).map(|i| (i % 7) as u8).collect();
        let deflated = deflate(&bytes).unwrap();
        assert!(deflated.len() * 10 < bytes.len());
        assert_eq!(inflate(&deflated).unwrap(), bytes);
    }
}
