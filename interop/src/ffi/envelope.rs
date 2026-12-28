// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! C FFI for envelope-level helpers that operate on raw DeRecMessage bytes.
//!
//! The outer `DeRecMessage` envelope is plaintext, so a handful of metadata
//! fields can be read or rewritten without touching the encrypted inner
//! payload: `trace_id`, the opaque correlation token described on
//! `DeRecMessage.traceId`, `sequence`, the epoch of the channel key that
//! encrypted the payload, and the encrypted `message` field the application's
//! duplicate detection can key on.

use std::slice;

use crate::ffi::common::{DeRecBuffer, empty_buffer, vec_into_buffer};
use crate::ffi::error::{
    DEREC_CODE_FFI_BAD_PROTO, DEREC_CODE_FFI_NULL_PTR, DeRecError, ffi_error, success,
};
use crate::ffi::guard::guard;
use derec_library::derec_message::{
    apply_trace_id, encrypted_payload, read_sequence, read_trace_id,
};

#[repr(C)]
pub struct ApplyTraceIdResult {
    pub error: DeRecError,
    /// Re-encoded envelope bytes with `trace_id` overwritten. Empty on error.
    pub wire_bytes: DeRecBuffer,
}

impl From<DeRecError> for ApplyTraceIdResult {
    fn from(error: DeRecError) -> Self {
        Self {
            error,
            wire_bytes: empty_buffer(),
        }
    }
}

#[repr(C)]
pub struct EncryptedPayloadResult {
    pub error: DeRecError,
    /// The envelope's encrypted `message` field. Empty on error.
    pub payload: DeRecBuffer,
}

impl From<DeRecError> for EncryptedPayloadResult {
    fn from(error: DeRecError) -> Self {
        Self {
            error,
            payload: empty_buffer(),
        }
    }
}

#[repr(C)]
pub struct ReadTraceIdResult {
    pub error: DeRecError,
    /// Trace id read off the envelope. Zero on error (also zero if the
    /// sender did not set one — the protobuf default is indistinguishable).
    pub trace_id: u64,
}

impl From<DeRecError> for ReadTraceIdResult {
    fn from(error: DeRecError) -> Self {
        Self { error, trace_id: 0 }
    }
}

#[repr(C)]
pub struct ReadSequenceResult {
    pub error: DeRecError,
    /// Epoch of the channel key that encrypted the payload. Zero on error.
    pub sequence: u32,
}

impl From<DeRecError> for ReadSequenceResult {
    fn from(error: DeRecError) -> Self {
        Self { error, sequence: 0 }
    }
}

/// Overwrite `trace_id` on an already-produced envelope and return the
/// re-encoded bytes.
///
/// Mirrors [`derec_library::derec_message::apply_trace_id`]. Useful for FFI consumers
/// using primitives directly: the `produce_*_request_message` family emits
/// envelopes with `trace_id = 0`, so callers who want correlation produce +
/// then call this. The orchestrator does this automatically end-to-end.
///
/// # Safety
///
/// `envelope_ptr` must point to a readable byte range of length `envelope_len`.
#[unsafe(no_mangle)]
pub extern "C" fn apply_trace_id_to_envelope(
    envelope_ptr: *const u8,
    envelope_len: usize,
    trace_id: u64,
) -> ApplyTraceIdResult {
    guard(|| {
        let with_err = |error| ApplyTraceIdResult {
            error,
            wire_bytes: empty_buffer(),
        };

        if envelope_ptr.is_null() && envelope_len > 0 {
            return with_err(ffi_error(DEREC_CODE_FFI_NULL_PTR, "envelope_ptr is null"));
        }
        let bytes = if envelope_len == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(envelope_ptr, envelope_len) }
        };

        match apply_trace_id(bytes, trace_id) {
            Ok(out) => ApplyTraceIdResult {
                error: success(),
                wire_bytes: vec_into_buffer(out),
            },
            Err(_) => with_err(ffi_error(
                DEREC_CODE_FFI_BAD_PROTO,
                "failed to decode DeRecMessage envelope",
            )),
        }
    })
}

/// Read `trace_id` off an envelope without touching the encrypted inner
/// payload. Pair with [`apply_trace_id_to_envelope`] for primitive-level
/// request/response correlation.
///
/// # Safety
///
/// `envelope_ptr` must point to a readable byte range of length `envelope_len`.
#[unsafe(no_mangle)]
pub extern "C" fn read_trace_id_from_envelope(
    envelope_ptr: *const u8,
    envelope_len: usize,
) -> ReadTraceIdResult {
    guard(|| {
        if envelope_ptr.is_null() && envelope_len > 0 {
            return ReadTraceIdResult {
                error: ffi_error(DEREC_CODE_FFI_NULL_PTR, "envelope_ptr is null"),
                trace_id: 0,
            };
        }
        let bytes = if envelope_len == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(envelope_ptr, envelope_len) }
        };

        match read_trace_id(bytes) {
            Ok(trace_id) => ReadTraceIdResult {
                error: success(),
                trace_id,
            },
            Err(_) => ReadTraceIdResult {
                error: ffi_error(
                    DEREC_CODE_FFI_BAD_PROTO,
                    "failed to decode DeRecMessage envelope",
                ),
                trace_id: 0,
            },
        }
    })
}

/// Read `sequence` off an envelope without touching the encrypted inner
/// payload: the epoch of the channel key that encrypted it.
///
/// Mirrors [`derec_library::derec_message::read_sequence`]. A caller using primitives
/// directly reads it to pick the key to pass to an `extract_*` call, deriving
/// it forward with `derive_channel_key` when the epoch is newer than the key
/// it holds.
///
/// # Safety
///
/// `envelope_ptr` must point to a readable byte range of length `envelope_len`.
#[unsafe(no_mangle)]
pub extern "C" fn read_sequence_from_envelope(
    envelope_ptr: *const u8,
    envelope_len: usize,
) -> ReadSequenceResult {
    guard(|| {
        if envelope_ptr.is_null() && envelope_len > 0 {
            return ReadSequenceResult {
                error: ffi_error(DEREC_CODE_FFI_NULL_PTR, "envelope_ptr is null"),
                sequence: 0,
            };
        }
        let bytes = if envelope_len == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(envelope_ptr, envelope_len) }
        };

        match read_sequence(bytes) {
            Ok(sequence) => ReadSequenceResult {
                error: success(),
                sequence,
            },
            Err(_) => ReadSequenceResult {
                error: ffi_error(
                    DEREC_CODE_FFI_BAD_PROTO,
                    "failed to decode DeRecMessage envelope",
                ),
                sequence: 0,
            },
        }
    })
}

/// Read the encrypted `message` field off an envelope, without the channel
/// key: the part of an envelope the application's duplicate detection can
/// key on.
///
/// Mirrors [`derec_library::derec_message::encrypted_payload`].
///
/// # Safety
///
/// `envelope_ptr` must point to a readable byte range of length `envelope_len`.
#[unsafe(no_mangle)]
pub extern "C" fn encrypted_payload_from_envelope(
    envelope_ptr: *const u8,
    envelope_len: usize,
) -> EncryptedPayloadResult {
    guard(|| {
        let with_err = |error| EncryptedPayloadResult {
            error,
            payload: empty_buffer(),
        };

        if envelope_ptr.is_null() && envelope_len > 0 {
            return with_err(ffi_error(DEREC_CODE_FFI_NULL_PTR, "envelope_ptr is null"));
        }
        let bytes = if envelope_len == 0 {
            &[][..]
        } else {
            unsafe { slice::from_raw_parts(envelope_ptr, envelope_len) }
        };

        match encrypted_payload(bytes) {
            Ok(payload) => EncryptedPayloadResult {
                error: success(),
                payload: vec_into_buffer(payload),
            },
            Err(_) => with_err(ffi_error(
                DEREC_CODE_FFI_BAD_PROTO,
                "failed to decode DeRecMessage envelope",
            )),
        }
    })
}
