// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! WASM bindings for envelope-level helpers that operate on raw
//! `DeRecMessage` bytes. Mirrors the FFI shape in `crate::interop::ffi::envelope`.

use crate::derec_message;
use crate::interop::wasm::ts_bindings_utils::{js_error, u64_arg};
use wasm_bindgen::prelude::*;

/// Overwrite `trace_id` on a primitive-produced envelope and return the
/// re-encoded bytes. The outer envelope is plaintext, so this does no
/// crypto work.
///
/// Useful for consumers driving the protocol through primitives directly
/// (the orchestrator-level `DeRecProtocol` already handles trace_id
/// end-to-end on its own).
#[wasm_bindgen(js_name = "envelope_apply_trace_id")]
pub fn apply_trace_id(envelope_bytes: &[u8], trace_id: i128) -> Result<Vec<u8>, JsValue> {
    let trace_id = u64_arg(trace_id, "trace_id")?;
    derec_message::apply_trace_id(envelope_bytes, trace_id)
        .map_err(|e| js_error("envelope_decode_error", e.to_string()))
}

/// Read `trace_id` off an inbound envelope without touching the encrypted
/// inner payload. Returns `0` when the sender didn't set one — the protobuf
/// default is indistinguishable from an explicit zero.
#[wasm_bindgen(js_name = "envelope_read_trace_id")]
pub fn read_trace_id(envelope_bytes: &[u8]) -> Result<u64, JsValue> {
    derec_message::read_trace_id(envelope_bytes)
        .map_err(|e| js_error("envelope_decode_error", e.to_string()))
}

/// Read `sequence` off an inbound envelope without touching the encrypted
/// inner payload: the epoch of the channel key that encrypted it. A caller
/// driving the protocol through primitives reads it to pick the key to pass
/// to an `*_extract` call, deriving it forward with `channel_key_derive` when
/// the epoch is newer than the key it holds.
#[wasm_bindgen(js_name = "envelope_read_sequence")]
pub fn read_sequence(envelope_bytes: &[u8]) -> Result<u32, JsValue> {
    derec_message::read_sequence(envelope_bytes)
        .map_err(|e| js_error("envelope_decode_error", e.to_string()))
}

/// Read the encrypted `message` field off an envelope, without the channel
/// key: the part of an envelope the application's duplicate detection can
/// key on. Mirrors [`derec_message::encrypted_payload`].
#[wasm_bindgen(js_name = "envelope_encrypted_payload")]
pub fn encrypted_payload(envelope_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    derec_message::encrypted_payload(envelope_bytes)
        .map_err(|e| js_error("envelope_decode_error", e.to_string()))
}
