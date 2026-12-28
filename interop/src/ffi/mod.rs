// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

pub mod channel_key;
pub mod common;
pub mod discovery;
pub mod envelope;
pub mod error;
pub mod error_names;
pub(crate) mod guard;
pub mod message_json;
pub mod pairing;
pub mod protocol;
pub mod protocol_names;
pub mod protocol_version;
pub mod recovery;
pub mod replica_id;
pub mod reserved_keys;
pub mod sharing;
pub mod unpairing;
pub mod verification;

#[cfg(test)]
mod tests;
