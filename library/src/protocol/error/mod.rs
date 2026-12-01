// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Errors of the protocol layer: [`ProcessError`], and the store and
//! transport errors defined in [`derec_types::models`] and re-exported here.

mod process;
mod refusal;

#[cfg(test)]
mod tests;

pub use derec_types::models::{
    ChannelStoreError, Refusal, SecretStoreError, ShareStoreError, StateStoreError, TransportError,
};
pub use process::ProcessError;
pub(crate) use refusal::RefusalReply;
