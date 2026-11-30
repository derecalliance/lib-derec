// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use crate::{
    interop::wasm::{
        primitives::helpers::{parse_shared_key, parse_transport_protocol_list, to_js},
        ts_bindings_utils::{js_error_from_lib, u32_arg, u64_arg},
    },
    primitives::unpairing::request,
};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

/// Shared with the C FFI boundary — see [`crate::interop::dto`], which
/// owns these definitions so the two SDK families cannot drift.
pub use crate::interop::dto::UnpairRequestMessage;

#[derive(Serialize, Deserialize)]
pub struct ProduceResult {
    #[serde(with = "serde_bytes")]
    pub envelope: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
pub struct ExtractResult {
    pub request: UnpairRequestMessage,
}

#[wasm_bindgen(js_name = "unpairing_request_produce")]
pub fn produce(
    channel_id: i128,
    memo: &str,
    shared_key: &[u8],
    // The epoch of `shared_key` in the channel's key chain, stamped into
    // the envelope's `sequence` so the receiver can pick the key.
    epoch: f64,
    // Optional `TransportProtocol`. Pass null/undefined for no override.
    reply_to: JsValue,
    // The channel to unpair: `channel_id` for an ordinary unpair, or a
    // channel linked to it for a linked unpair.
    unpair_channel_id: i128,
) -> Result<JsValue, JsValue> {
    let channel_id = u64_arg(channel_id, "channel_id")?;
    let epoch = u32_arg(epoch, "epoch")?;
    let unpair_channel_id = u64_arg(unpair_channel_id, "unpair_channel_id")?;
    let shared_key = parse_shared_key(shared_key)?;
    let reply_to_proto = parse_transport_protocol_list(reply_to)?;
    // Helper path. Replica-group removal is orchestrated through the
    // `UnpairReplica` flow, which names the departing member itself.
    let result = request::produce(
        channel_id.into(),
        memo,
        &crate::types::ChannelKey::new(epoch, shared_key),
        &reply_to_proto,
        None,
        unpair_channel_id.into(),
    )
    .map_err(js_error_from_lib)?;
    to_js(&ProduceResult {
        envelope: result.envelope,
    })
}

#[wasm_bindgen(js_name = "unpairing_request_extract")]
pub fn extract(envelope_bytes: &[u8], shared_key: &[u8]) -> Result<JsValue, JsValue> {
    let shared_key = parse_shared_key(shared_key)?;
    let result = request::extract(envelope_bytes, &shared_key).map_err(js_error_from_lib)?;
    to_js(&ExtractResult {
        request: result.request.into(),
    })
}
