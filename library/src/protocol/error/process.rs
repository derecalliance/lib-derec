// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use crate::Error;
use crate::protocol::events::DeRecEvent;
use crate::types::ChannelId;

/// Error returned by [`DeRecProtocol::process`](crate::protocol::DeRecProtocol::process).
///
/// Wraps the underlying [`crate::Error`] with the `channel_id` extracted from
/// the inbound message envelope, so consumers always know which channel
/// produced the error.
///
/// `channel_id` is `None` only when the envelope itself could not be decoded
/// (i.e. the raw bytes are not a valid protobuf `DeRecMessage`).
///
/// `events` holds what the call produced before it failed, such as sharing
/// round and unpair timeouts. Their state changes are already saved and are
/// not reported again, so handle them exactly as a successful call's events.
/// When `source` is a state store failure raised while the message's answers
/// were recorded on the open sharing rounds, processing the same message
/// again records them and repeats only the message's own events.
#[derive(Debug, thiserror::Error)]
#[error("{source}")]
pub struct ProcessError {
    /// The channel that produced the error, if the envelope was decodable.
    pub channel_id: Option<ChannelId>,
    /// The underlying error.
    #[source]
    pub source: Error,
    /// Events produced before the failure.
    pub events: Vec<DeRecEvent>,
}

impl ProcessError {
    /// Convenience: extract `(status, memo)` if the underlying error is a
    /// `NonOkStatus` from any primitive.
    pub fn as_non_ok_status(&self) -> Option<(i32, &str)> {
        self.source.as_non_ok_status()
    }
}
