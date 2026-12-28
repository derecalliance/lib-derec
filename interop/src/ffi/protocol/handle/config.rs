// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Runtime-mutable configuration entry points — counterpart to the
//! `DeRecProtocol::set_*` methods.

use std::collections::HashMap;
use std::{ptr, slice};

use super::DeRecProtocolHandle;
use crate::ffi::common::{DeRecBuffer, empty_buffer, vec_into_buffer};
use crate::ffi::error::{
    DEREC_CODE_FFI_BAD_PROTO, DEREC_CODE_FFI_NULL_PTR, DeRecError, ffi_error, from_lib_error,
    success,
};
use crate::ffi::guard::guard;
use crate::ffi::protocol::stores::{
    CommunicationInfoValidatorCallbacks, DotnetCommunicationInfoValidator,
};
use crate::ffi::protocol_version::DeRecProtocolVersionResult;
use derec_library::protocol::DeRecCommunicationInfoValidator;

/// Replace this node's local `communication_info` map. Does not contact
/// peers — follow up with `start(FlowKind::UpdateChannelInfo)` to
/// propagate. The body is the same JSON wire shape used elsewhere on
/// the FFI: a UTF-8 JSON object with string keys + string values.
///
/// # Safety
///
/// `handle` must be a valid pointer returned by
/// [`super::derec_protocol_new`]. `info_json_ptr`/`info_json_len` must
/// describe a readable byte range. Concurrent calls on the same
/// handle from different threads are safe: the handle's internal
/// mutex serializes them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn derec_protocol_set_communication_info(
    handle: *mut DeRecProtocolHandle,
    info_json_ptr: *const u8,
    info_json_len: usize,
) -> DeRecError {
    guard(|| {
        if handle.is_null() {
            return ffi_error(DEREC_CODE_FFI_NULL_PTR, "handle is null");
        }
        let info: HashMap<String, String> = if info_json_len == 0 {
            HashMap::new()
        } else if info_json_ptr.is_null() {
            return ffi_error(DEREC_CODE_FFI_NULL_PTR, "info_json_ptr null with len > 0");
        } else {
            let bytes = unsafe { slice::from_raw_parts(info_json_ptr, info_json_len) };
            match serde_json::from_slice(bytes) {
                Ok(m) => m,
                Err(e) => {
                    return ffi_error(
                        DEREC_CODE_FFI_BAD_PROTO,
                        format!("invalid communication_info JSON: {e}"),
                    );
                }
            }
        };
        let h = unsafe { &*handle };
        let mut inner = h.lock_inner();
        inner.set_communication_info(info);
        success()
    })
}

/// Install, replace or, with a null `callbacks`, remove the check on the
/// communication info every peer sends. See
/// [`CommunicationInfoValidatorCallbacks`] for the JSON it is given and
/// answers, and
/// [`derec_library::protocol::DeRecCommunicationInfoValidator`] for when it is
/// called and what its answer does.
///
/// # Safety
///
/// `handle` must be a valid pointer returned by
/// [`super::derec_protocol_new`]. `callbacks` is null, or valid for reads of
/// a [`CommunicationInfoValidatorCallbacks`]; it is copied, and its
/// `user_data` must stay valid until the validator is replaced, removed or
/// the handle freed. Concurrent calls on the same handle from different
/// threads are safe: the handle's internal mutex serializes them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn derec_protocol_set_communication_info_validator(
    handle: *mut DeRecProtocolHandle,
    callbacks: *const CommunicationInfoValidatorCallbacks,
) -> DeRecError {
    guard(|| {
        if handle.is_null() {
            return ffi_error(DEREC_CODE_FFI_NULL_PTR, "handle is null");
        }
        let validator: Option<Box<dyn DeRecCommunicationInfoValidator>> = if callbacks.is_null() {
            None
        } else {
            Some(Box::new(DotnetCommunicationInfoValidator {
                cb: unsafe { ptr::read(callbacks) },
            }))
        };
        let h = unsafe { &*handle };
        h.lock_inner().set_communication_info_validator(validator);
        success()
    })
}

/// Replace every endpoint this node advertises, in preference order.
///
/// The runtime counterpart to the `own_transports` array accepted by
/// [`super::derec_protocol_new`]. A device serves at most one endpoint per
/// protocol, so this list is a preference order over distinct protocols and
/// two entries of the same protocol are rejected. Body is the same JSON
/// shape that config array uses — `[{"uri": "...", "protocol": "https"}, ...]`,
/// with `protocol` as its name or its `derec_proto::Protocol` discriminant.
///
/// Every entry is validated before any is stored, so a malformed URI
/// leaves the previous set intact rather than half-applied.
///
/// # Safety
///
/// `handle` must be a valid pointer returned by
/// [`super::derec_protocol_new`]. `json_ptr`/`json_len` must describe a
/// readable byte range. Concurrent calls on the same handle from
/// different threads are safe: the handle's internal mutex serializes
/// them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn derec_protocol_set_own_transports(
    handle: *mut DeRecProtocolHandle,
    json_ptr: *const u8,
    json_len: usize,
) -> DeRecError {
    guard(|| {
        if handle.is_null() {
            return ffi_error(DEREC_CODE_FFI_NULL_PTR, "handle is null");
        }
        if json_len == 0 || json_ptr.is_null() {
            return ffi_error(DEREC_CODE_FFI_NULL_PTR, "json_ptr null or len == 0");
        }
        let bytes = unsafe { slice::from_raw_parts(json_ptr, json_len) };
        let entries: Vec<OwnTransportEntry> = match serde_json::from_slice(bytes) {
            Ok(v) => v,
            Err(e) => {
                return ffi_error(
                    DEREC_CODE_FFI_BAD_PROTO,
                    format!("invalid own_transports JSON: {e}"),
                );
            }
        };
        let mut validated = Vec::with_capacity(entries.len());
        for entry in entries {
            match super::validate_transport(&entry.uri, entry.protocol) {
                Ok(tp) => validated.push(tp),
                Err(e) => return e,
            }
        }
        let h = unsafe { &*handle };
        let mut inner = h.lock_inner();
        match inner.set_own_transports(validated) {
            Ok(()) => success(),
            Err(e) => from_lib_error(e),
        }
    })
}

/// One entry of the array [`derec_protocol_set_own_transports`] accepts.
/// Same `{uri, protocol}` shape as the `own_transports` config array.
#[derive(serde::Deserialize)]
struct OwnTransportEntry {
    uri: String,
    #[serde(
        deserialize_with = "derec_library::interop_support::protocol_from_name_or_discriminant"
    )]
    protocol: i32,
}

/// The lowest protocol version this device advertises as its minimum. See
/// [`derec_library::protocol::DeRecProtocol::effective_min_protocol_version`].
///
/// # Safety
///
/// `handle` must be a valid pointer returned by
/// [`super::derec_protocol_new`]. Concurrent calls on the same handle
/// from different threads are safe: the handle's internal mutex
/// serializes them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn derec_protocol_effective_min_protocol_version(
    handle: *mut DeRecProtocolHandle,
) -> DeRecProtocolVersionResult {
    guard(|| {
        if handle.is_null() {
            return ffi_error(DEREC_CODE_FFI_NULL_PTR, "handle is null").into();
        }
        let h = unsafe { &*handle };
        let inner = h.lock_inner();
        DeRecProtocolVersionResult {
            error: success(),
            version: inner.effective_min_protocol_version().into(),
        }
    })
}

/// Result type for [`derec_protocol_remove_expired_channels`].
#[repr(C)]
pub struct DeRecRemovedChannelsResult {
    pub error: DeRecError,
    /// On success, a heap-owned UTF-8 JSON array of removed channel ids as
    /// decimal strings — e.g. `["12","4096"]`. Decimal strings rather than
    /// JSON numbers because `u64` ids exceed `Number.MAX_SAFE_INTEGER`;
    /// this matches every other id crossing this boundary. Caller releases
    /// via [`crate::ffi::common::derec_free_buffer`].
    pub channels: DeRecBuffer,
}

impl From<DeRecError> for DeRecRemovedChannelsResult {
    fn from(error: DeRecError) -> Self {
        Self {
            error,
            channels: empty_buffer(),
        }
    }
}

/// Remove `Pending` channels older than `older_than_secs`. See
/// [`derec_library::protocol::DeRecProtocol::remove_expired_channels`] for the
/// semantics, including the strict `>` age boundary.
///
/// # Safety
///
/// `handle` must be a valid pointer returned by
/// [`super::derec_protocol_new`]. Concurrent calls on the same handle
/// from different threads are safe: the handle's internal mutex
/// serializes them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn derec_protocol_remove_expired_channels(
    handle: *mut DeRecProtocolHandle,
    older_than_secs: u64,
) -> DeRecRemovedChannelsResult {
    guard(|| {
        if handle.is_null() {
            return ffi_error(DEREC_CODE_FFI_NULL_PTR, "handle is null").into();
        }
        let h = unsafe { &*handle };
        let mut inner = h.lock_inner();
        match h
            .runtime
            .block_on(inner.remove_expired_channels(older_than_secs))
        {
            Ok(ids) => {
                let decimal: Vec<String> = ids.iter().map(|c| c.to_string()).collect();
                match serde_json::to_vec(&decimal) {
                    Ok(bytes) => DeRecRemovedChannelsResult {
                        error: success(),
                        channels: vec_into_buffer(bytes),
                    },
                    Err(e) => ffi_error(
                        DEREC_CODE_FFI_BAD_PROTO,
                        format!("failed to encode removed channel ids: {e}"),
                    )
                    .into(),
                }
            }
            Err(e) => from_lib_error(e).into(),
        }
    })
}
