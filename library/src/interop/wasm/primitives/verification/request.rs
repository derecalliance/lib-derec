// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use crate::{
    interop::wasm::{
        primitives::helpers::{parse_shared_key, parse_transport_protocol_list, to_js},
        ts_bindings_utils::{js_error_from_lib, u32_arg, u64_arg},
    },
    primitives::verification::request,
};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

/// Shared with the C FFI boundary — see [`crate::interop::dto`], which
/// owns these definitions so the two SDK families cannot drift.
pub use crate::interop::dto::VerifyShareRequestMessage;

#[derive(Serialize, Deserialize)]
pub struct ProduceResult {
    #[serde(with = "serde_bytes")]
    pub envelope: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
pub struct ExtractResult {
    pub request: VerifyShareRequestMessage,
}

#[wasm_bindgen(js_name = "verification_request_produce")]
pub fn produce(
    channel_id: i128,
    secret_id: i128,
    version: f64,
    shared_key: &[u8],
    // The epoch of `shared_key` in the channel's key chain, stamped into
    // the envelope's `sequence` so the receiver can pick the key.
    epoch: f64,
    // Optional `TransportProtocol`. Pass null/undefined for no override.
    reply_to: JsValue,
) -> Result<JsValue, JsValue> {
    let channel_id = u64_arg(channel_id, "channel_id")?;
    let secret_id = u64_arg(secret_id, "secret_id")?;
    let version = u32_arg(version, "version")?;
    let epoch = u32_arg(epoch, "epoch")?;
    let shared_key = parse_shared_key(shared_key)?;
    let reply_to_proto = parse_transport_protocol_list(reply_to)?;
    let result = request::produce(
        channel_id.into(),
        secret_id,
        version,
        &crate::types::ChannelKey::new(epoch, shared_key),
        &reply_to_proto,
    )
    .map_err(js_error_from_lib)?;
    to_js(&ProduceResult {
        envelope: result.envelope,
    })
}

#[wasm_bindgen(js_name = "verification_request_extract")]
pub fn extract(envelope_bytes: &[u8], shared_key: &[u8]) -> Result<JsValue, JsValue> {
    let shared_key = parse_shared_key(shared_key)?;
    let result = request::extract(envelope_bytes, &shared_key).map_err(js_error_from_lib)?;
    to_js(&ExtractResult {
        request: result.request.into(),
    })
}
