// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.
#![allow(dead_code)]

//! Typed error envelope for the DeRec C FFI.
//!
//! Every fallible FFI function returns a [`DeRecError`] embedded in its result
//! struct. A successful call has `category == DEREC_CATEGORY_OK`; any other
//! value indicates failure.
//!
//! Reading the error:
//!
//! 1. Check `category` to identify the protocol phase or layer that failed
//!    (`DEREC_CATEGORY_*`).
//! 2. Inspect `code` for the specific reason (`DEREC_CODE_*`). Codes are
//!    global — the same value means the same thing across categories.
//! 3. Read structured fields conditionally: `peer_status` / `peer_memo` are
//!    valid when `code == DEREC_CODE_NON_OK_STATUS`; `expected` / `got` are
//!    valid when `code == DEREC_CODE_VERSION_MISMATCH`.
//! 4. Treat `message` as human-readable only — never parse it.
//!
//! Call [`derec_free_error`] exactly once per error returned by the SDK to
//! release the owned strings (no-op on success errors).

use std::ffi::CString;
use std::os::raw::c_char;
use std::{mem, ptr};

use crate::ffi::guard::guard_or;
use derec_library::Error;
use derec_library::interop_support::classify;
use derec_library::protocol::RestoreError;
use derec_library::{RecoveryError, SharingError};

use crate::error_message::with_sources;

#[repr(C)]
pub struct DeRecError {
    pub category: i32,
    pub code: i32,
    /// Owned C string. Null on success. Released by [`derec_free_error`].
    pub message: *mut c_char,
    /// Valid when `code == DEREC_CODE_NON_OK_STATUS`.
    pub peer_status: i32,
    /// Owned C string. Null when not applicable. Released by [`derec_free_error`].
    pub peer_memo: *mut c_char,
    /// Valid when `code == DEREC_CODE_VERSION_MISMATCH`.
    pub expected: u32,
    /// Valid when `code == DEREC_CODE_VERSION_MISMATCH`.
    pub got: u32,
    /// Whether `channel_id` is set: the error names the channel it is about.
    pub has_channel_id: bool,
    /// The channel the error is about. Valid when `has_channel_id`.
    pub channel_id: u64,
}

pub const DEREC_CATEGORY_OK: i32 = 0;
pub const DEREC_CATEGORY_FFI: i32 = 1;
pub const DEREC_CATEGORY_PAIRING: i32 = 2;
pub const DEREC_CATEGORY_SHARING: i32 = 3;
pub const DEREC_CATEGORY_RECOVERY: i32 = 4;
pub const DEREC_CATEGORY_VERIFICATION: i32 = 5;
pub const DEREC_CATEGORY_DISCOVERY: i32 = 6;
pub const DEREC_CATEGORY_UNPAIRING: i32 = 7;
pub const DEREC_CATEGORY_DEREC_MESSAGE: i32 = 8;
pub const DEREC_CATEGORY_SECRET_STORE: i32 = 9;
pub const DEREC_CATEGORY_CHANNEL_STORE: i32 = 10;
pub const DEREC_CATEGORY_SHARE_STORE: i32 = 11;
pub const DEREC_CATEGORY_INVALID_INPUT: i32 = 12;
pub const DEREC_CATEGORY_PROTOBUF: i32 = 13;
pub const DEREC_CATEGORY_INVARIANT: i32 = 14;
pub const DEREC_CATEGORY_STATE_STORE: i32 = 15;
pub const DEREC_CATEGORY_TRANSPORT: i32 = 16;

pub const DEREC_CODE_OK: i32 = 0;
pub const DEREC_CODE_NON_OK_STATUS: i32 = 1;
pub const DEREC_CODE_VERSION_MISMATCH: i32 = 2;
pub const DEREC_CODE_INVARIANT: i32 = 3;
pub const DEREC_CODE_INVALID_INPUT: i32 = 4;
pub const DEREC_CODE_PROTOBUF_DECODE: i32 = 5;
pub const DEREC_CODE_PROTOBUF_ENCODE: i32 = 6;
pub const DEREC_CODE_PROTOCOL_VIOLATION: i32 = 7;
pub const DEREC_CODE_STORE_ERROR: i32 = 8;
pub const DEREC_CODE_BUILDER_ERROR: i32 = 9;
/// `SecretStore::load_many(.., MissingPolicy::Fail)` returned because one or
/// more channels had no `SharedKey` entry. The formatted `message` carries
/// the missing channel ids (e.g. `"secret store: missing SharedKey entries
/// for channel(s): [42, 7]"`). `category` is
/// [`DEREC_CATEGORY_SECRET_STORE`].
pub const DEREC_CODE_MISSING_SHARED_KEY: i32 = 10;

/// Flow or inbound message attempted against a channel where this node holds
/// the wrong [`derec_proto::SenderKind`]. Surfaced as
/// [`DEREC_CATEGORY_INVALID_INPUT`].
pub const DEREC_CODE_ROLE_MISMATCH: i32 = 11;

/// The protocol was constructed without `with_replica_id(..)` but a
/// replica-mode flow was attempted. Returned by every entry point that
/// requires local replica identity. `DEREC_CATEGORY_INVALID_INPUT`.
pub const DEREC_CODE_REPLICA_ID_NOT_CONFIGURED: i32 = 12;

/// `start(Pairing)` was called for a `channel_id` that already has a
/// `Paired` channel record. Returned by both the inline-keys and
/// hashed-keys branches of `start`. `DEREC_CATEGORY_INVALID_INPUT`.
pub const DEREC_CODE_CHANNEL_ALREADY_PAIRED: i32 = 13;

/// `derec_protocol_restore` precondition: a `UserSecrets` snapshot
/// already exists for the protocol's `secret_id`. The application must
/// clear it before retrying. `DEREC_CATEGORY_INVALID_INPUT`.
pub const DEREC_CODE_ALREADY_RESTORED: i32 = 14;

/// `derec_protocol_restore` precondition: one or more channels live at
/// canonical helper / replica ids carried by the recovered `Secret`.
/// `DeRecError::message` formats the collision list as
/// `"restore conflict: channel(s) [a, b, ...]"`.
/// `DEREC_CATEGORY_INVALID_INPUT`.
pub const DEREC_CODE_RESTORE_CONFLICT: i32 = 15;

/// A replica pairing named a `replica_id` already held by another member of
/// the group, this device included. Assignment is the application's, so this
/// is a configuration fault: assign a distinct id and pair again.
/// `DEREC_CATEGORY_INVALID_INPUT`.
pub const DEREC_CODE_REPLICA_ID_CONFLICT: i32 = 16;

/// `derec_protocol_verify_fingerprint`: the fingerprint compared out of band
/// does not match the channel key — a possible man-in-the-middle. A `Pending`
/// pairing has been revoked; pair again. `DEREC_CATEGORY_PAIRING`.
pub const DEREC_CODE_FINGERPRINT_MISMATCH: i32 = 17;

/// The peer's protocol major version is outside the range this device
/// accepts. A request from it was answered with
/// `INCOMPATIBLE_PROTOCOL_VERSION`; a response from it is not answered.
/// `DEREC_CATEGORY_INVALID_INPUT`.
pub const DEREC_CODE_INCOMPATIBLE_PROTOCOL_VERSION: i32 = 18;

/// The peer speaks a protocol version older than 1.0 and cannot carry the
/// requested operation (a linked unpair), so it was refused before anything
/// was sent. The error names the channel. `DEREC_CATEGORY_INVALID_INPUT`.
pub const DEREC_CODE_UNSUPPORTED_BY_PEER: i32 = 19;

pub const DEREC_CODE_ENCRYPTION: i32 = 20;
pub const DEREC_CODE_KEYGEN: i32 = 21;
pub const DEREC_CODE_FINISH_PAIRING_INITIATOR: i32 = 22;
pub const DEREC_CODE_FINISH_PAIRING_RESPONDER: i32 = 23;

/// `start(Pairing)` was given a contact whose `channel_id` is the one this
/// device's own unfinished contact uses; nothing is written or sent. Ask the
/// peer for a fresh contact. `DEREC_CATEGORY_INVALID_INPUT`.
pub const DEREC_CODE_CONTACT_IN_USE: i32 = 24;

/// The application's communication-info validator refused what a peer sent;
/// the peer was told so with status `REJECTED` and the validator's reason.
/// `DEREC_CATEGORY_INVALID_INPUT`.
pub const DEREC_CODE_COMMUNICATION_INFO_REJECTED: i32 = 25;

pub const DEREC_CODE_EMPTY_TRANSPORT_URI: i32 = 40;
pub const DEREC_CODE_INVALID_CONTACT_MESSAGE: i32 = 41;
pub const DEREC_CODE_INVALID_PAIR_REQUEST_MESSAGE: i32 = 42;
pub const DEREC_CODE_INVALID_PAIR_RESPONSE_MESSAGE: i32 = 43;
/// `HashedKeys` pairing — the scanner recomputed the SHA-384 binding hash
/// over the public keys published in `PrePairResponseMessage` and got a
/// digest that doesn't match `ContactMessage.contactBindingHash`. Surfaced
/// as [`DEREC_CATEGORY_PAIRING`]. Distinct from a generic
/// [`DEREC_CODE_PROTOCOL_VIOLATION`] so applications can flag this with
/// the security-relevant framing it deserves (the contact the user
/// scanned does not match the keys they would pair with).
pub const DEREC_CODE_PREPAIR_HASH_MISMATCH: i32 = 44;

/// A replica-mode pairing arrived without the reserved
/// `derec.replica_id` key in `CommunicationInfo`.
/// `DEREC_CATEGORY_PAIRING`.
pub const DEREC_CODE_MISSING_REPLICA_ID: i32 = 45;

/// A non-replica pairing carried the reserved `derec.replica_id` key in
/// `CommunicationInfo`. `DEREC_CATEGORY_PAIRING`.
pub const DEREC_CODE_UNEXPECTED_REPLICA_ID: i32 = 46;

/// The peer's [`derec_proto::ParameterRange`] does not overlap the
/// locally-configured one on some field (e.g. `local.minShareSize >
/// peer.maxShareSize`). `DEREC_CATEGORY_PAIRING`. The
/// [`DeRecError::message`](DeRecError) carries the field name and
/// both `(min, max)` pairs.
pub const DEREC_CODE_INCOMPATIBLE_PARAMETER_RANGE: i32 = 47;
/// The fingerprint nonce in a `PairResponseMessage` does not open the
/// commitment the contact creator published with its keys. Surfaced as
/// [`DEREC_CATEGORY_PAIRING`]; the pairing does not complete. Either the
/// response or the keys did not come from the party that made the
/// commitment, so applications can treat it as a possible
/// man-in-the-middle.
pub const DEREC_CODE_FINGERPRINT_COMMITMENT_MISMATCH: i32 = 48;
/// The pairing outlived `Timeouts::pairing`: the scanner refuses a contact
/// older than it, and the contact's creator refuses to accept a request
/// that arrives after it. Surfaced as [`DEREC_CATEGORY_PAIRING`]; nothing is
/// sent to the peer, and a fresh contact starts a new pairing.
pub const DEREC_CODE_PAIRING_EXPIRED: i32 = 49;

/// This device requires key rotation and the peer cannot follow it, or the
/// peer is a replica that predates key rotation (below 1.0) and this device
/// holds a channel key past epoch 0. The pairing is refused or abandoned.
/// `DEREC_CATEGORY_PAIRING`.
pub const DEREC_CODE_INCOMPATIBLE_KEY_ROTATION: i32 = 50;

pub const DEREC_CODE_EMPTY_CHANNELS: i32 = 60;
pub const DEREC_CODE_DUPLICATE_CHANNEL_ID: i32 = 61;
pub const DEREC_CODE_INVALID_THRESHOLD: i32 = 62;
pub const DEREC_CODE_EMPTY_SECRET_DATA: i32 = 63;
pub const DEREC_CODE_VSS_SHARE_FAILED: i32 = 64;
pub const DEREC_CODE_INVALID_WEIGHT: i32 = 65;
pub const DEREC_CODE_TOO_MANY_SUBSHARES: i32 = 66;
pub const DEREC_CODE_INVALID_KEEP_VERSION: i32 = 67;
pub const DEREC_CODE_VERSION_EXHAUSTED: i32 = 68;

pub const DEREC_CODE_EMPTY_RESPONSES: i32 = 80;
pub const DEREC_CODE_EMPTY_COMMITTED_DEREC_SHARE: i32 = 81;
pub const DEREC_CODE_DECODE_COMMITTED_DEREC_SHARE: i32 = 82;
pub const DEREC_CODE_DECODE_DEREC_SHARE: i32 = 83;
pub const DEREC_CODE_SECRET_ID_MISMATCH: i32 = 84;
pub const DEREC_CODE_RECONSTRUCTION_FAILED: i32 = 85;

/// VSS reconstruction succeeded but the resulting bytes did not decode as
/// the canonical `DeRecSecret` / `Secret` protobuf. Almost always a sign
/// of share corruption.
pub const DEREC_CODE_MALFORMED_RECOVERED_SECRET: i32 = 86;

pub const DEREC_CODE_FFI_NULL_PTR: i32 = 100;
pub const DEREC_CODE_FFI_BAD_LENGTH: i32 = 101;
pub const DEREC_CODE_FFI_BAD_UTF8: i32 = 102;
pub const DEREC_CODE_FFI_BAD_PROTO: i32 = 103;
pub const DEREC_CODE_FFI_INVALID_ENUM: i32 = 104;
pub const DEREC_CODE_FFI_BAD_SHARED_KEY: i32 = 105;
pub const DEREC_CODE_FFI_NUL_IN_STRING: i32 = 106;

/// Transport URI/protocol pair failed [`TransportProtocol::validate`](derec_library::transport::TransportProtocol::validate):
/// length cap, control character, unknown protocol discriminant, or
/// URI scheme that doesn't match the declared `Protocol`. Surfaced
/// as [`DEREC_CATEGORY_INVALID_INPUT`]. The
/// [`DeRecError::message`](DeRecError) carries the specific reason.
pub const DEREC_CODE_TRANSPORT_INVALID: i32 = 120;

/// No transport is shared with the peer — its offered endpoints and this
/// application's served endpoints intersect to nothing. Always a local,
/// terminal error: push-only delivery means an unreachable peer also
/// cannot be told. `DEREC_CATEGORY_INVALID_INPUT`.
pub const DEREC_CODE_NO_USABLE_ENDPOINT: i32 = 121;

// 122 is retired (formerly the conflicting plaintext opt-in); never reassign it.

/// The application's transport delivered a message to none of the peer's
/// endpoints: the `send` callback returned non-zero.
/// `DEREC_CATEGORY_TRANSPORT`.
pub const DEREC_CODE_TRANSPORT_SEND_FAILED: i32 = 123;

/// Return codes for [`crate::ffi::protocol::stores::ShareStoreCallbacks::save`]
/// and `ShareStoreCallbacks::record_verification`: `0` is success, each of
/// these three refuses the write/verification with the matching
/// [`derec_library::protocol::Refusal`] variant, and any other non-zero value is an
/// ordinary backend failure. The values are the `StatusEnum` numbers the
/// helper answers the owner with, not FFI-local codes.
pub const DEREC_SHARE_STORE_REFUSED_SIZE_LIMIT_EXCEEDED: i32 = 3;
pub const DEREC_SHARE_STORE_REFUSED_TOO_FREQUENT: i32 = 4;
pub const DEREC_SHARE_STORE_REFUSED_REJECTED: i32 = 10;

pub(crate) fn success() -> DeRecError {
    DeRecError {
        category: DEREC_CATEGORY_OK,
        code: DEREC_CODE_OK,
        message: ptr::null_mut(),
        peer_status: 0,
        peer_memo: ptr::null_mut(),
        expected: 0,
        got: 0,
        has_channel_id: false,
        channel_id: 0,
    }
}

pub(crate) fn ffi_error(code: i32, msg: impl AsRef<str>) -> DeRecError {
    DeRecError {
        category: DEREC_CATEGORY_FFI,
        code,
        message: to_owned_cstring(msg.as_ref()),
        peer_status: 0,
        peer_memo: ptr::null_mut(),
        expected: 0,
        got: 0,
        has_channel_id: false,
        channel_id: 0,
    }
}

/// Maps a [`derec_library::Error`], or a primitive's error by way of it, into a typed
/// FFI error. Single source of truth for category/code mapping — extend the
/// arms here when adding new variants.
pub(crate) fn from_lib_error(err: impl Into<Error>) -> DeRecError {
    let err = err.into();
    // Restore errors carry richer per-variant messages (e.g. the
    // colliding channel-id list on `Conflict`); delegate so callers
    // see the formatted detail instead of the bare thiserror string.
    if let Error::Restore(e) = err {
        return from_restore_error(e);
    }
    let (category, code) = categorize(&err);
    let message = to_owned_cstring(&with_sources(&err));

    let (peer_status, peer_memo) = err
        .as_non_ok_status()
        .map(|(s, m)| (s, to_owned_cstring(m)))
        .unwrap_or((0, ptr::null_mut()));

    let (expected, got) = match &err {
        Error::Sharing(SharingError::VersionMismatch { expected, got })
        | Error::Recovery(RecoveryError::VersionMismatch { expected, got }) => (*expected, *got),
        _ => (0, 0),
    };

    let channel_id = err.channel_id();

    DeRecError {
        category,
        code,
        message,
        peer_status,
        peer_memo,
        expected,
        got,
        has_channel_id: channel_id.is_some(),
        channel_id: channel_id.map_or(0, |id| id.0),
    }
}

/// Map a [`derec_library::protocol::RestoreError`] to a typed FFI error.
pub(crate) fn from_restore_error(err: RestoreError) -> DeRecError {
    let message = match &err {
        RestoreError::Conflict(ids) => {
            let id_list: Vec<String> = ids.iter().map(|c| c.to_string()).collect();
            format!("restore conflict: channel(s) [{}]", id_list.join(", "))
        }
        RestoreError::Invariant(msg) => msg.to_string(),
        RestoreError::AlreadyRestored | RestoreError::InvalidKeptChannel(_) => err.to_string(),
        _ => err.to_string(),
    };
    let (category, code) = categorize(&Error::Restore(err));
    DeRecError {
        category,
        code,
        message: to_owned_cstring(&message),
        peer_status: 0,
        peer_memo: ptr::null_mut(),
        expected: 0,
        got: 0,
        has_channel_id: false,
        channel_id: 0,
    }
}

/// Releases the owned strings carried by a [`DeRecError`]. After
/// returning, `error.message` and `error.peer_memo` are both null —
/// an accidental second call is a safe no-op.
///
/// # Safety
///
/// `error` must either be null (in which case this function is a
/// no-op) or point to a fully-initialized [`DeRecError`] produced by
/// the DeRec SDK. The function takes the value by pointer so it can
/// null out `message` and `peer_memo` after freeing them, neutralizing
/// the obvious double-free vector that a by-value signature creates
/// — callers that re-invoke `derec_free_error` on the same struct
/// then see a null-pointer no-op instead of corrupting the heap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn derec_free_error(error: *mut DeRecError) {
    guard_or(
        || {
            if error.is_null() {
                return;
            }
            // SAFETY: the caller's contract requires `error` to point to a
            // fully-initialized `DeRecError`; we reborrow it mutably so the
            // pointer-nulling step below propagates back to the caller's
            // struct.
            let error = unsafe { &mut *error };
            if !error.message.is_null() {
                let message = mem::replace(&mut error.message, ptr::null_mut());
                // SAFETY: `message` was produced by `CString::into_raw` in
                // `to_owned_cstring`. We swapped in null above so even if a
                // future caller invokes us again on the same struct, the
                // null check above prevents a second `from_raw`.
                unsafe { drop(CString::from_raw(message)) };
            }
            if !error.peer_memo.is_null() {
                let peer_memo = mem::replace(&mut error.peer_memo, ptr::null_mut());
                // SAFETY: same as `message`.
                unsafe { drop(CString::from_raw(peer_memo)) };
            }
        },
        |_message| (),
    )
}

fn categorize(err: &Error) -> (i32, i32) {
    let (category, code) = classify(err);
    (category as i32, code as i32)
}

fn to_owned_cstring(s: &str) -> *mut c_char {
    CString::new(s)
        .unwrap_or_else(|_| CString::new("internal error: string contains NUL").unwrap())
        .into_raw()
}
