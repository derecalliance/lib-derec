// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The shape a [`DeRecCommunicationInfoValidator`] crosses the binding boundary in.
//!
//! Both bindings hand the application the same object and read the same
//! answer back, so the FFI and the WASM bridge cannot disagree on either:
//!
//! - what the validator is given: `{ "channel_id": "<u64>", "peer_kind": <i32>,
//!   "origin": "pair_request" | "pair_response" | "update_channel_info",
//!   "entries": { "<key>": "<value>", … } }`, with `channel_id` a decimal
//!   string and `peer_kind` the `SenderKind` discriminant, as events carry
//!   them;
//! - what it answers: `{ "entries": { … } }` to keep those entries, or
//!   `{ "rejected": "<reason>" }` to refuse the peer.
//!
//! An answer that is neither, or a validator that fails, refuses the peer:
//! the library cannot tell which entries the application meant to keep.
//!
//! [`DeRecCommunicationInfoValidator`]: derec_library::protocol::DeRecCommunicationInfoValidator

use std::collections::HashMap;

use derec_library::protocol::{
    CommunicationInfoOrigin, CommunicationInfoRejected, ReceivedCommunicationInfo,
};

/// The reason sent to a peer whose communication info the application's
/// validator could not judge.
pub(crate) const VALIDATOR_FAILED: &str = "communication info could not be validated";

/// What a validator is given.
#[derive(serde::Serialize)]
pub(crate) struct ReceivedWire {
    channel_id: String,
    peer_kind: i32,
    origin: &'static str,
    entries: HashMap<String, String>,
}

impl From<ReceivedCommunicationInfo> for ReceivedWire {
    fn from(received: ReceivedCommunicationInfo) -> Self {
        Self {
            channel_id: received.channel_id.0.to_string(),
            peer_kind: received.peer_kind as i32,
            origin: origin_name(received.origin),
            entries: received.entries,
        }
    }
}

/// The wire name of `origin`.
pub(crate) fn origin_name(origin: CommunicationInfoOrigin) -> &'static str {
    match origin {
        CommunicationInfoOrigin::PairRequest => "pair_request",
        CommunicationInfoOrigin::PairResponse => "pair_response",
        CommunicationInfoOrigin::UpdateChannelInfo => "update_channel_info",
    }
}

/// What a validator answers.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerdictWire {
    #[serde(default)]
    entries: Option<HashMap<String, String>>,
    #[serde(default)]
    rejected: Option<String>,
}

impl VerdictWire {
    /// The entries to keep, or the refusal. An answer carrying both or
    /// neither is a failed validation.
    pub(crate) fn into_verdict(self) -> Result<HashMap<String, String>, CommunicationInfoRejected> {
        match (self.entries, self.rejected) {
            (Some(entries), None) => Ok(entries),
            (None, Some(reason)) => Err(CommunicationInfoRejected::new(reason)),
            _ => Err(CommunicationInfoRejected::new(VALIDATOR_FAILED)),
        }
    }
}

/// Read a validator's JSON answer; an unreadable one is a failed validation.
#[cfg(all(not(target_arch = "wasm32"), feature = "ffi"))]
pub(crate) fn verdict_from_json(
    bytes: &[u8],
) -> Result<HashMap<String, String>, CommunicationInfoRejected> {
    serde_json::from_slice::<VerdictWire>(bytes)
        .map_err(|_| CommunicationInfoRejected::new(VALIDATOR_FAILED))?
        .into_verdict()
}

#[cfg(test)]
mod tests;
