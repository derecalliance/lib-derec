// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use super::versions;
use crate::protocol::types::Secret;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SecretError {
    #[error("empty encoded secret")]
    Empty,
    #[error("unsupported secret encoding version: {0}")]
    UnsupportedVersion(u8),
    #[error("failed to decompress the encoded secret")]
    Decompression,
    #[error("malformed encoded secret")]
    Json(#[from] serde_json::Error),
}

/// Encode `secret` to its recoverable bytes, `[major] · payload`, always at
/// the latest major: the bytes placed in `DeRecSecret.secret_data` (see the
/// [module documentation](super) for the format).
///
/// Not the `prost::Message` encoding (`encode_to_vec`), which yields the
/// protobuf form used only for the internal replica-sync message.
pub fn encode_secret(secret: &Secret) -> Vec<u8> {
    let payload = versions::encode(secret);
    let mut out = Vec::with_capacity(payload.len() + 1);
    out.push(versions::LATEST);
    out.extend_from_slice(&payload);
    out
}

/// Decode a [`Secret`] from recoverable bytes written at any supported major.
///
/// Not `prost::Message::decode`, which reads the protobuf form.
///
/// # Errors
///
/// [`SecretError`] when the bytes are empty, name an unsupported major, or do
/// not hold a well-formed payload.
pub fn decode_secret(bytes: &[u8]) -> Result<Secret, SecretError> {
    let (&major, payload) = bytes.split_first().ok_or(SecretError::Empty)?;
    versions::decode(major, payload)
}
