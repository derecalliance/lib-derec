// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use derec_cryptography::{channel::DerecChannelError, pairing::DerecEncryptionError};
use thiserror::Error;

/// Why an envelope could not be built, or its payload not opened.
#[derive(Debug, Error)]
pub enum DeRecMessageBuilderError {
    /// The builder was not given a channel id.
    #[error("missing channel_id")]
    MissingChannelId,

    /// The builder was not given a timestamp.
    #[error("missing timestamp")]
    MissingTimestamp,

    /// The builder was not given a message.
    #[error("missing message")]
    MissingMessage,

    /// A channel payload did not encrypt, or did not decrypt under the
    /// channel key.
    #[error(transparent)]
    Encryption(#[from] DerecChannelError),

    /// A pairing payload did not encrypt under the pairing keys.
    #[error(transparent)]
    PairingEncryption(#[from] DerecEncryptionError),
}
