// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use crate::integer_arg::{i32_from_f64, u32_from_f64, u64_from_i128};
use derec_library::Error;
use derec_library::interop_support::classify;

use crate::error_message::with_sources;
use derec_library::protocol::RestoreError;
use derec_library::{RecoveryError, SharingError};
use js_sys::Reflect;
use serde::Serialize;
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;

#[derive(Serialize)]
struct TsError {
    category: &'static str,
    code: &'static str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    got: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    channel_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    channel_ids: Option<Vec<String>>,
}

pub(crate) fn js_error(code: &'static str, message: impl Into<String>) -> JsValue {
    let payload = TsError {
        category: "wasm",
        code,
        message: message.into(),
        status: None,
        memo: None,
        expected: None,
        got: None,
        channel_id: None,
        channel_ids: None,
    };
    serde_wasm_bindgen::to_value(&payload)
        .unwrap_or_else(|_| JsValue::from_str("failed to serialize error"))
}

/// A JS `number` argument as a `u32`, refused with `invalid_input` unless it
/// is an integer in `0..=4294967295`. The argument crosses as `f64` because
/// wasm-bindgen converts a `u32` parameter modulo 2^32, so `-1` would arrive
/// as `4294967295`.
pub(crate) fn u32_arg(value: f64, name: &str) -> Result<u32, JsValue> {
    u32_from_f64(value, name).map_err(|message| js_error("invalid_input", message))
}

/// A JS `number` enum argument as an `i32`, refused with `invalid_input`
/// unless it is an integer in `-2147483648..=2147483647`; the value itself is
/// then judged as the enum it names.
pub(crate) fn i32_arg(value: f64, name: &str) -> Result<i32, JsValue> {
    i32_from_f64(value, name).map_err(|message| js_error("invalid_input", message))
}

/// A JS `bigint` argument as a `u64`, refused with `invalid_input` unless it
/// is in `0..=18446744073709551615`. The argument crosses as `i128` because
/// wasm-bindgen converts a `u64` parameter modulo 2^64, so `-1n` would arrive
/// as `18446744073709551615`.
pub(crate) fn u64_arg(value: i128, name: &str) -> Result<u64, JsValue> {
    u64_from_i128(value, name).map_err(|message| js_error("invalid_input", message))
}

/// A [`derec_library::Error`], or a primitive's error by way of it, as the error
/// object the TypeScript bindings throw.
pub(crate) fn js_error_from_lib(err: impl Into<Error>) -> JsValue {
    let err = err.into();
    let (category, code) = categorize(&err);
    let message = with_sources(&err);
    let (status, memo) = err
        .as_non_ok_status()
        .map(|(s, m)| (Some(s), Some(m.to_owned())))
        .unwrap_or((None, None));
    let (expected, got) = match &err {
        Error::Sharing(SharingError::VersionMismatch { expected, got })
        | Error::Recovery(RecoveryError::VersionMismatch { expected, got }) => {
            (Some(*expected), Some(*got))
        }
        _ => (None, None),
    };
    let channel_ids = match &err {
        Error::Restore(RestoreError::Conflict(ids)) => {
            Some(ids.iter().map(|c| c.to_string()).collect())
        }
        _ => None,
    };
    let channel_id = err.channel_id().map(|id| id.to_string());
    let payload = TsError {
        category,
        code,
        message,
        status,
        memo,
        expected,
        got,
        channel_id,
        channel_ids,
    };
    serde_wasm_bindgen::to_value(&payload)
        .unwrap_or_else(|_| JsValue::from_str("failed to serialize error"))
}

#[wasm_bindgen(start)]
pub fn wasm_start() {
    console_error_panic_hook::set_once();
}

/// Wire strings a `ShareStore`'s `save`/`recordVerification` may tag a
/// thrown or rejected `Error`'s `refusal` property with. Read back into a
/// [`derec_library::protocol::Refusal`] by `refusal_from_js` in the WASM store bridge.
const SHARE_STORE_REFUSAL_REASONS: [&str; 3] = ["too_frequent", "size_limit_exceeded", "rejected"];

/// Build the `Error` a JS `ShareStore` throws, or rejects its promise with,
/// to refuse a `save`/`recordVerification` call: `reason` tagged onto the
/// error's `refusal` property, message `"share store refused: <reason>"`.
///
/// `reason` must be one of `"too_frequent"`, `"size_limit_exceeded"`,
/// `"rejected"`; any other value is an error.
#[wasm_bindgen(js_name = shareStoreRefusal)]
pub fn share_store_refusal(reason: &str) -> Result<js_sys::Error, JsValue> {
    if !SHARE_STORE_REFUSAL_REASONS.contains(&reason) {
        return Err(js_error(
            "invalid_refusal_reason",
            format!(
                "unknown share store refusal reason {reason:?}; expected one of {SHARE_STORE_REFUSAL_REASONS:?}"
            ),
        ));
    }
    let error = js_sys::Error::new(&format!("share store refused: {reason}"));
    Reflect::set(
        &error,
        &JsValue::from_str("refusal"),
        &JsValue::from_str(reason),
    )
    .map_err(|_| js_error("internal", "failed to tag share store refusal error"))?;
    Ok(error)
}

fn categorize(err: &Error) -> (&'static str, &'static str) {
    let (category, code) = classify(err);
    (category.name(), code.name())
}
