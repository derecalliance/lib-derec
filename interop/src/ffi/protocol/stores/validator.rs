// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! A [`DeRecCommunicationInfoValidator`] that delegates to a C function pointer
//! supplied by the foreign caller.

use std::collections::HashMap;
use std::os::raw::c_void;

use derec_library::protocol::{
    CommunicationInfoFuture, CommunicationInfoRejected, DeRecCommunicationInfoValidator,
    ReceivedCommunicationInfo,
};

use super::fetch_callback_bytes;
use crate::communication_info_wire::{ReceivedWire, VALIDATOR_FAILED, verdict_from_json};

/// Caller-supplied callbacks for a `DeRecCommunicationInfoValidator`.
///
/// Installed with
/// [`derec_protocol_set_communication_info_validator`](crate::ffi::protocol::handle::config::derec_protocol_set_communication_info_validator).
#[repr(C)]
pub struct CommunicationInfoValidatorCallbacks {
    pub user_data: *mut c_void,
    /// Judge a peer's communication info.
    ///
    /// `received` is the UTF-8 JSON object `{ "channel_id": "<u64>",
    /// "peer_kind": <i32>, "origin": "pair_request" | "pair_response" |
    /// "update_channel_info", "entries": { … } }`. Write the answer into
    /// `out_ptr`/`out_len` as UTF-8 JSON: `{ "entries": { … } }` to keep
    /// those entries, or `{ "rejected": "<reason>" }` to refuse the peer, and
    /// return `0`. A non-zero return, or any other answer, refuses the peer:
    /// the library cannot tell which entries were meant to be kept.
    pub validate: extern "C" fn(
        user_data: *mut c_void,
        received_ptr: *const u8,
        received_len: usize,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32,
    /// Release a buffer `validate` wrote.
    pub free_buffer: extern "C" fn(user_data: *mut c_void, ptr: *mut u8, len: usize),
}

pub(crate) struct DotnetCommunicationInfoValidator {
    pub(crate) cb: CommunicationInfoValidatorCallbacks,
}

unsafe impl Send for DotnetCommunicationInfoValidator {}
unsafe impl Sync for DotnetCommunicationInfoValidator {}

impl DeRecCommunicationInfoValidator for DotnetCommunicationInfoValidator {
    fn validate(&self, received: ReceivedCommunicationInfo) -> CommunicationInfoFuture<'_> {
        let verdict = judge(&self.cb, received);
        Box::pin(async move { verdict })
    }
}

fn judge(
    cb: &CommunicationInfoValidatorCallbacks,
    received: ReceivedCommunicationInfo,
) -> Result<HashMap<String, String>, CommunicationInfoRejected> {
    let failed = || CommunicationInfoRejected::new(VALIDATOR_FAILED);
    let json = serde_json::to_vec(&ReceivedWire::from(received)).map_err(|_| failed())?;
    let answer = fetch_callback_bytes(
        cb.user_data,
        cb.free_buffer,
        "communication info validator",
        |p, l| (cb.validate)(cb.user_data, json.as_ptr(), json.len(), p, l),
    );
    match answer {
        Ok(Some(bytes)) if !bytes.is_empty() => verdict_from_json(&bytes),
        _ => Err(failed()),
    }
}
