// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The Postgres implementations of the DeRec store traits.

use std::error::Error;

use derec_types::models::{ChannelStoreError, SecretStoreError, ShareStoreError, StateStoreError};

pub mod channel;
pub mod secret;
pub mod share;
pub mod state;
pub mod user_secret;

/// Wraps any failure of the channel store's backend: a query, a decode or
/// the schema version check.
pub(crate) fn channel_backend<E: Into<Box<dyn Error + Send + Sync>>>(
    error: E,
) -> ChannelStoreError {
    ChannelStoreError::Backend(error.into())
}

/// Wraps any failure of the share or user-secret store's backend: a query,
/// a decode or the schema version check.
pub(crate) fn share_backend<E: Into<Box<dyn Error + Send + Sync>>>(error: E) -> ShareStoreError {
    ShareStoreError::Backend(error.into())
}

/// Wraps any failure of the secret store's backend: a query, a decode or the
/// schema version check.
pub(crate) fn secret_backend<E: Into<Box<dyn Error + Send + Sync>>>(error: E) -> SecretStoreError {
    SecretStoreError::Backend(error.into())
}

/// Wraps any failure of the state store's backend: a query, a decode or the
/// schema version check.
pub(crate) fn state_backend<E: Into<Box<dyn Error + Send + Sync>>>(error: E) -> StateStoreError {
    StateStoreError::Backend(error.into())
}
