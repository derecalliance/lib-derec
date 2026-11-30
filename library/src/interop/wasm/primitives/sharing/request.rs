// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use crate::{
    interop::wasm::{
        primitives::helpers::{from_js, parse_shared_key, parse_transport_protocol_list, to_js},
        protocol::parse_weighted_channels,
        ts_bindings_utils::{js_error_from_lib, u32_arg, u64_arg},
    },
    primitives::sharing::request,
    types::ChannelId,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use wasm_bindgen::prelude::*;

/// Shared with the C FFI boundary — see [`crate::interop::dto`], which
/// owns these definitions so the two SDK families cannot drift.
pub use crate::interop::dto::{CommittedDeRecShare, SiblingHash, StoreShareRequestMessage};

#[derive(Serialize, Deserialize)]
pub struct SplitResult {
    pub shares: HashMap<u64, CommittedDeRecShare>,
}

#[derive(Serialize, Deserialize)]
pub struct ProduceResult {
    #[serde(with = "serde_bytes")]
    pub envelope: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
pub struct ExtractResult {
    pub request: StoreShareRequestMessage,
}

/// `channels` is an array of `[channelId, weight]` tuples, one per channel:
/// `channelId` is a `bigint`, `number` or decimal string, and `weight` is the
/// number of subshares that channel's share carries (`1` for an ordinary
/// Helper). See [`request::split`] for the weight and threshold rules.
#[wasm_bindgen(js_name = "sharing_request_split")]
pub fn split(
    channels: JsValue,
    secret_id: i128,
    version: f64,
    secret_data: &[u8],
    threshold: f64,
) -> Result<JsValue, JsValue> {
    let secret_id = u64_arg(secret_id, "secret_id")?;
    let version = u32_arg(version, "version")?;
    let threshold = u32_arg(threshold, "threshold")?;
    let channels = parse_weighted_channels(channels)?;

    let request::SplitResult { shares } = request::split(
        &channels,
        secret_id,
        version,
        secret_data,
        threshold as usize,
    )
    .map_err(js_error_from_lib)?;

    let shares: HashMap<u64, CommittedDeRecShare> = shares
        .into_iter()
        .map(|(channel_id, share)| (channel_id.into(), share.into()))
        .collect();

    to_js(&SplitResult { shares })
}

#[wasm_bindgen(js_name = "sharing_request_produce")]
#[allow(clippy::too_many_arguments)]
pub fn produce(
    channel_id: i128,
    version: f64,
    secret_id: i128,
    committed_share: JsValue,
    keep_version: f64,
    description: String,
    shared_key: &[u8],
    // The epoch of `shared_key` in the channel's key chain, stamped into
    // the envelope's `sequence` so the receiver can pick the key.
    epoch: f64,
    // Optional `TransportProtocol` (serialized JS object) telling the
    // responder where to send the response. Pass `null`/`undefined` to
    // leave it absent (the responder routes to the channel's stored peer
    // endpoint).
    reply_to: JsValue,
) -> Result<JsValue, JsValue> {
    let channel_id = u64_arg(channel_id, "channel_id")?;
    let version = u32_arg(version, "version")?;
    let secret_id = u64_arg(secret_id, "secret_id")?;
    let keep_version = u32_arg(keep_version, "keep_version")?;
    let epoch = u32_arg(epoch, "epoch")?;
    let shared_key = parse_shared_key(shared_key)?;
    let committed_share: CommittedDeRecShare = from_js(committed_share)?;
    let committed_share_proto: derec_proto::CommittedDeRecShare = committed_share.into();
    let reply_to_proto = parse_transport_protocol_list(reply_to)?;
    let result = request::produce(
        ChannelId(channel_id),
        version,
        secret_id,
        &committed_share_proto,
        keep_version,
        description,
        &crate::types::ChannelKey::new(epoch, shared_key),
        &reply_to_proto,
    )
    .map_err(js_error_from_lib)?;

    to_js(&ProduceResult {
        envelope: result.envelope,
    })
}

#[wasm_bindgen(js_name = "sharing_request_extract")]
pub fn extract(envelope_bytes: &[u8], shared_key: &[u8]) -> Result<JsValue, JsValue> {
    let shared_key = parse_shared_key(shared_key)?;
    let result = request::extract(envelope_bytes, &shared_key).map_err(js_error_from_lib)?;
    to_js(&ExtractResult {
        request: result.request.into(),
    })
}
