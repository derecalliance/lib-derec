// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Pairing-flow entry points: contact creation and the
//! fingerprint accessors that gate replica channel transitions.

use std::ffi::CString;
use std::os::raw::c_char;
use std::ptr;

use derec_proto::ContactMode;
use prost::Message as _;

use super::DeRecProtocolHandle;
use crate::ffi::common::{DeRecBuffer, empty_buffer, utf8_arg, vec_into_buffer};
use crate::ffi::error::{
    DEREC_CODE_FFI_BAD_PROTO, DEREC_CODE_FFI_INVALID_ENUM, DEREC_CODE_FFI_NULL_PTR, DeRecError,
    ffi_error, from_lib_error, success,
};
use crate::ffi::guard::guard;
use derec_library::types::ChannelId;

/// Result type for fingerprint accessors.
#[repr(C)]
pub struct DeRecProtocolFingerprintResult {
    pub error: DeRecError,
    /// On success, owned C string (heap-allocated). Caller releases via
    /// [`crate::ffi::common::derec_free_string`].
    pub fingerprint: *mut c_char,
}

impl From<DeRecError> for DeRecProtocolFingerprintResult {
    fn from(error: DeRecError) -> Self {
        Self {
            error,
            fingerprint: ptr::null_mut(),
        }
    }
}

/// Derive the human-readable fingerprint for a paired channel. See
/// [`derec_library::protocol::DeRecProtocol::get_fingerprint`].
///
/// # Safety
///
/// `handle` must be a valid pointer returned by
/// [`super::derec_protocol_new`]. Concurrent calls on the same handle
/// from different threads are safe: the handle's internal mutex
/// serializes them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn derec_protocol_get_fingerprint(
    handle: *mut DeRecProtocolHandle,
    channel_id: u64,
) -> DeRecProtocolFingerprintResult {
    guard(|| {
        if handle.is_null() {
            return ffi_error(DEREC_CODE_FFI_NULL_PTR, "handle is null").into();
        }
        let h = unsafe { &*handle };
        let inner = h.lock_inner();
        let result = h
            .runtime
            .block_on(inner.get_fingerprint(ChannelId(channel_id)));
        match result {
            Ok(s) => match CString::new(s) {
                Ok(c) => DeRecProtocolFingerprintResult {
                    error: success(),
                    fingerprint: c.into_raw(),
                },
                Err(_) => {
                    ffi_error(DEREC_CODE_FFI_BAD_PROTO, "fingerprint contains NUL byte").into()
                }
            },
            Err(e) => from_lib_error(e).into(),
        }
    })
}

/// Verify a fingerprint against the channel's locally-derived one. See
/// [`derec_library::protocol::DeRecProtocol::verify_fingerprint`].
///
/// Success means the comparison matched and the channel is confirmed. Every
/// other outcome is an error envelope; a mismatch is
/// [`DEREC_CODE_FINGERPRINT_MISMATCH`](crate::ffi::error::DEREC_CODE_FINGERPRINT_MISMATCH),
/// after which a `Pending` pairing has been revoked. There is no verdict to
/// read apart from the envelope, so a caller cannot mistake a failure for a
/// match.
///
/// The fingerprint is the `fingerprint_len` UTF-8 bytes at
/// `fingerprint_ptr`. The whole buffer is compared, so an embedded NUL byte
/// is part of the fingerprint and never shortens it to a match. A null
/// `fingerprint_ptr` with a non-zero `fingerprint_len` is
/// `DEREC_CODE_FFI_NULL_PTR`; bytes that are not UTF-8 are
/// `DEREC_CODE_FFI_BAD_UTF8`.
///
/// # Safety
///
/// `handle` must be a valid pointer. `fingerprint_ptr`/`fingerprint_len`
/// must describe a readable byte range; `fingerprint_ptr` may be null when
/// `fingerprint_len` is zero. Concurrent calls on the same handle from
/// different threads are safe: the handle's internal mutex serializes them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn derec_protocol_verify_fingerprint(
    handle: *mut DeRecProtocolHandle,
    channel_id: u64,
    fingerprint_ptr: *const u8,
    fingerprint_len: usize,
) -> DeRecError {
    guard(|| {
        if handle.is_null() {
            return ffi_error(DEREC_CODE_FFI_NULL_PTR, "handle is null");
        }
        let fingerprint =
            match unsafe { utf8_arg(fingerprint_ptr, fingerprint_len, "fingerprint_ptr") } {
                Ok(fingerprint) => fingerprint,
                Err(error) => return error,
            };
        let h = unsafe { &*handle };
        let mut inner = h.lock_inner();
        match h
            .runtime
            .block_on(inner.verify_fingerprint(ChannelId(channel_id), fingerprint))
        {
            Ok(()) => success(),
            Err(e) => from_lib_error(e),
        }
    })
}

/// Result type for [`derec_protocol_create_contact`].
#[repr(C)]
pub struct DeRecProtocolCreateContactResult {
    pub error: DeRecError,
    /// prost-encoded [`derec_proto::ContactMessage`] on success.
    /// Caller releases via [`derec_free_buffer`](crate::ffi::common::derec_free_buffer).
    pub contact_wire_bytes: DeRecBuffer,
}

impl From<DeRecError> for DeRecProtocolCreateContactResult {
    fn from(error: DeRecError) -> Self {
        Self {
            error,
            contact_wire_bytes: empty_buffer(),
        }
    }
}

/// Generate an out-of-band contact message used to bootstrap pairing.
/// See [`derec_library::protocol::DeRecProtocol::create_contact`].
///
/// `has_channel_id == 0` lets the library mint the channel id; `1`
/// supplies it via `channel_id`.
///
/// # Safety
///
/// `handle` must be a valid pointer returned by
/// [`super::derec_protocol_new`]. Concurrent calls on the same handle
/// from different threads are safe: the handle's internal mutex
/// serializes them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn derec_protocol_create_contact(
    handle: *mut DeRecProtocolHandle,
    has_channel_id: u32,
    channel_id: u64,
    contact_mode: i32,
    has_nonce: u32,
    nonce: u64,
) -> DeRecProtocolCreateContactResult {
    guard(|| {
        if handle.is_null() {
            return ffi_error(DEREC_CODE_FFI_NULL_PTR, "handle is null").into();
        }
        let mode = match ContactMode::try_from(contact_mode) {
            Ok(m) => m,
            Err(_) => {
                return ffi_error(
                    DEREC_CODE_FFI_INVALID_ENUM,
                    format!("invalid ContactMode: {contact_mode}"),
                )
                .into();
            }
        };
        let id_arg: Option<ChannelId> = if has_channel_id != 0 {
            Some(ChannelId(channel_id))
        } else {
            None
        };
        let nonce_arg: Option<u64> = if has_nonce != 0 { Some(nonce) } else { None };
        let h = unsafe { &*handle };
        let mut inner = h.lock_inner();
        match h
            .runtime
            .block_on(inner.create_contact(id_arg, mode, nonce_arg))
        {
            Ok(contact) => DeRecProtocolCreateContactResult {
                error: success(),
                contact_wire_bytes: vec_into_buffer(contact.encode_to_vec()),
            },
            Err(e) => from_lib_error(e).into(),
        }
    })
}
