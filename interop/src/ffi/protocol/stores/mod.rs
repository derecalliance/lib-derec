// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Managed-callback adapters that satisfy the protocol's store and
//! transport traits ([`DeRecChannelStore`], [`DeRecSecretStore`],
//! [`DeRecShareStore`], [`DeRecUserSecretStore`], [`DeRecStateStore`],
//! [`DeRecTransport`]) by delegating to C function pointers supplied by
//! the foreign caller.
//!
//! The wire format for complex types (Channel, Share, SecretValue) is
//! JSON. `Channel` rides serde directly — its derives produce a stable
//! shape with a top-level `id` (decimal-serialized u64), a nested
//! `transport: { uri, protocol }` object, and variant-name strings for
//! `status` and `peer_role`. `Share` and `SecretValue` keep dedicated record
//! wrappers because their on-wire shapes differ from their in-memory
//! ones (e.g. `secret_id` is stringified for JS interop). The same
//! schema is consumed by the WASM bridge so a single C# / TS
//! deserializer covers both.

use std::os::raw::c_void;
use std::{error, fmt, ptr, slice};

use prost::Message as _;
use prost::encoding::{decode_varint, encode_varint};
use serde::de::DeserializeOwned;

use crate::ffi::message_json::DeRecMessageJsonResult;
use crate::secret_batch;
use derec_library::interop_support::protocol_discriminant_to_name;
use derec_library::protocol::{
    ChannelStoreError, ChannelStoreFuture, DeRecChannelStore, DeRecSecretStore, DeRecShareStore,
    DeRecStateStore, DeRecTransport, DeRecUserSecretStore, MissingPolicy, Refusal, SecretKind,
    SecretStoreError, SecretStoreFuture, SecretValue, Share, ShareStoreError, ShareStoreFuture,
    StateItem, StateKey, StateKind, StateStoreError, StateStoreFuture, TransportError,
    TransportFuture,
};

use derec_library::protocol::types::{UserSecret, UserSecrets};
use derec_types::models::{StateItemRecord, StateKeyRecord};

/// Lightweight error wrapper so we can put owned strings into the
/// trait-object `Backend` variants — matches the WASM bridge's pattern.
#[derive(Debug)]
struct CallbackError(String);

impl fmt::Display for CallbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl error::Error for CallbackError {}

fn boxed_err(msg: String) -> Box<dyn error::Error + Send + Sync + 'static> {
    Box::new(CallbackError(msg))
}

/// Maps a [`ShareStoreCallbacks::save`] / `record_verification` return code
/// to the [`Refusal`] it names, or `None` for a code that isn't one of the
/// three refusal constants (including `0`, success).
fn refusal_from_rc(rc: i32) -> Option<Refusal> {
    use crate::ffi::error::{
        DEREC_SHARE_STORE_REFUSED_REJECTED, DEREC_SHARE_STORE_REFUSED_SIZE_LIMIT_EXCEEDED,
        DEREC_SHARE_STORE_REFUSED_TOO_FREQUENT,
    };
    match rc {
        DEREC_SHARE_STORE_REFUSED_SIZE_LIMIT_EXCEEDED => Some(Refusal::SizeLimitExceeded),
        DEREC_SHARE_STORE_REFUSED_TOO_FREQUENT => Some(Refusal::TooFrequent),
        DEREC_SHARE_STORE_REFUSED_REJECTED => Some(Refusal::Rejected),
        _ => None,
    }
}

/// Drives a load-style C callback that writes its result to
/// `(*out_ptr, *out_len)` and returns a status code, then copies the
/// bytes into a Rust `Vec` and releases the caller's buffer via
/// `free_buffer`. Return-code convention is the one documented on
/// every load callback in this module: `0` = success, `1` = not found,
/// anything else = backend failure. `label` is the store kind name
/// (e.g. `"channel store"`) used to disambiguate the error message.
fn fetch_callback_bytes(
    user_data: *mut c_void,
    free_buffer: extern "C" fn(user_data: *mut c_void, ptr: *mut u8, len: usize),
    label: &str,
    f: impl FnOnce(*mut *mut u8, *mut usize) -> i32,
) -> Result<Option<Vec<u8>>, String> {
    let mut ptr: *mut u8 = ptr::null_mut();
    let mut len: usize = 0;
    let rc = f(&mut ptr as *mut _, &mut len as *mut _);
    if rc == 0 {
        if ptr.is_null() || len == 0 {
            return Ok(Some(Vec::new()));
        }
        let bytes = unsafe { slice::from_raw_parts(ptr, len).to_vec() };
        free_buffer(user_data, ptr, len);
        Ok(Some(bytes))
    } else if rc == 1 {
        if !ptr.is_null() && len != 0 {
            free_buffer(user_data, ptr, len);
        }
        Ok(None)
    } else {
        if !ptr.is_null() && len != 0 {
            free_buffer(user_data, ptr, len);
        }
        Err(format!("{label} callback failed (rc={rc})"))
    }
}
use derec_library::protocol::types::{
    ChannelQuery, ChannelRecord, ChannelStatus, HelperChannel, HelperFilter, ReplicaFilter,
    ReplicaMember,
};
use derec_library::types::ChannelId;

/// Flatten a query into the `(channel_id, replica_id)` pair the vtable takes.
/// `replica_id == 0` addresses the helper channel; see [`ChannelStoreCallbacks`].
fn query_key(query: ChannelQuery) -> (u64, u64) {
    match query {
        ChannelQuery::Helper { channel_id } => (channel_id.0, 0),
        ChannelQuery::Replica {
            channel_id,
            replica_id,
        } => (channel_id.0, replica_id.0),
    }
}

/// The address a record is stored at, derived from the record itself so a
/// caller cannot save one under the wrong key.
fn record_key(record: &ChannelRecord) -> (u64, u64) {
    match record {
        ChannelRecord::Helper(h) => (h.channel_id.0, 0),
        ChannelRecord::Replica(r) => (r.channel_id.0, r.replica_id.0),
    }
}

/// Decode a listing callback's JSON array; an absent or empty buffer is an
/// empty list, not an error.
fn decode_list<T: DeserializeOwned>(
    bytes_res: Result<Option<Vec<u8>>, String>,
    label: &str,
) -> Result<Vec<T>, ChannelStoreError> {
    let bytes = match bytes_res {
        Err(e) => return Err(ChannelStoreError::Backend(boxed_err(e))),
        Ok(None) => return Ok(Vec::new()),
        Ok(Some(b)) => b,
    };
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_slice(&bytes)
        .map_err(|e| ChannelStoreError::Backend(format!("{label} JSON: {e}").into()))
}

/// The wire shape of a listing filter.
///
/// Ids are **decimal strings**, not JSON numbers. `ChannelId` and `ReplicaId`
/// are transparent `u64`s, so serialising the filter directly emits numbers —
/// which is lossless for the .NET and Go bindings but not for React Native,
/// whose bridge parses this JSON with JavaScript's `JSON.parse`. Every id
/// above 2^53 is silently rounded there: a channel id of
/// `12528301489426105160` reaches the store as `12528301489426104320`, so a
/// by-id filter matches nothing and the flow fans out to no one.
///
/// Stringifying downstream cannot repair it — by then the value is already a
/// rounded double — so the ids have to be strings before `JSON.parse` sees
/// them. Same reasoning, and same shape, as `encode_filter` on the WASM
/// bridge.
#[derive(serde::Serialize)]
struct ChannelFilterWire<'a, Role: serde::Serialize> {
    ids: Vec<String>,
    status: &'a [ChannelStatus],
    role: Option<&'a Role>,
    exclude: Vec<String>,
}

/// The `[channel_id, replica_id]` pair one [`ChannelQuery`] travels as to
/// `ChannelStoreCallbacks::remove_many`. Ids are decimal strings because a
/// JavaScript host cannot hold a `u64` in a JSON number.
fn query_pair(query: ChannelQuery) -> [String; 2] {
    let (channel_id, replica_id) = query_key(query);
    [channel_id.to_string(), replica_id.to_string()]
}

/// Encode a listing filter for the callback that will apply it.
fn encode_filter<Role: serde::Serialize>(
    ids: &[u64],
    status: &[ChannelStatus],
    role: Option<&Role>,
    exclude: &[u64],
    label: &str,
) -> Result<Vec<u8>, ChannelStoreError> {
    let wire = ChannelFilterWire {
        ids: ids.iter().map(u64::to_string).collect(),
        status,
        role,
        exclude: exclude.iter().map(u64::to_string).collect(),
    };
    serde_json::to_vec(&wire)
        .map_err(|e| ChannelStoreError::Backend(format!("{label} filter JSON: {e}").into()))
}
use derec_proto::TransportProtocol;

/// JSON-on-the-wire shape of a [`Share`] consumed by
/// [`DotnetShareStore`].
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct ShareRecord {
    pub secret_id: String,
    pub version: u32,
    pub bytes: Vec<u8>,
    /// [`Share::subshares`]: omitted when `None`; absent or `null` reads as
    /// `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subshares: Option<u32>,
    /// [`Share::threshold`]: omitted when `None`; absent or `null` reads as
    /// `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<u32>,
}

impl From<&Share> for ShareRecord {
    fn from(s: &Share) -> Self {
        Self {
            secret_id: s.secret_id.to_string(),
            version: s.version,
            bytes: s.bytes.clone(),
            subshares: s.subshares,
            threshold: s.threshold,
        }
    }
}

impl ShareRecord {
    pub(crate) fn into_share(self) -> Result<Share, String> {
        let secret_id = self
            .secret_id
            .parse::<u64>()
            .map_err(|e| format!("share secret_id is not a decimal u64: {e}"))?;
        Ok(Share {
            secret_id,
            version: self.version,
            bytes: self.bytes,
            subshares: self.subshares,
            threshold: self.threshold,
        })
    }
}

/// JSON-on-the-wire shape of [`SecretValue`]. `kind` matches
/// [`SecretKind`]:
/// - `0` = SharedKey — `bytes` is the 32-byte symmetric key
/// - `1` = PairingSecret — `bytes` is the opaque
///   [`PairingKeyMaterial`](derec_library::protocol::PairingKeyMaterial) blob
/// - `2` = PairingContact — `bytes` is the prost-encoded
///   [`derec_proto::ContactMessage`]
/// - `3` = KeyRing — `bytes` is the [`KeyRing`](derec_library::protocol::KeyRing)
///   encoding, variable-length
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct SecretValueRecord {
    pub kind: u32,
    pub bytes: Vec<u8>,
}

impl TryFrom<&SecretValue> for SecretValueRecord {
    type Error = String;

    fn try_from(v: &SecretValue) -> Result<Self, Self::Error> {
        match v {
            SecretValue::SharedKey(k) => Ok(Self {
                kind: 0,
                bytes: k.as_bytes().to_vec(),
            }),
            SecretValue::PairingSecret(sk) => Ok(Self {
                kind: 1,
                bytes: sk.as_bytes().to_vec(),
            }),
            SecretValue::PairingContact(c) => Ok(Self {
                kind: 2,
                bytes: c.encode_to_vec(),
            }),
            SecretValue::KeyRing(r) => Ok(Self {
                kind: 3,
                bytes: r
                    .as_bytes()
                    .map_err(|e| format!("failed to encode KeyRing: {e}"))?,
            }),
        }
    }
}

impl SecretValueRecord {
    pub(crate) fn into_value(self) -> Result<SecretValue, String> {
        let kind = match self.kind {
            0 => SecretKind::SharedKey,
            1 => SecretKind::PairingSecret,
            2 => SecretKind::PairingContact,
            3 => SecretKind::KeyRing,
            other => return Err(format!("unknown SecretKind: {other}")),
        };
        crate::secret_value::decode(kind, &self.bytes)
    }
}

#[cfg(test)]
mod tests;

fn secret_kind_to_u32(kind: SecretKind) -> u32 {
    match kind {
        SecretKind::SharedKey => 0,
        SecretKind::PairingSecret => 1,
        SecretKind::PairingContact => 2,
        SecretKind::KeyRing => 3,
    }
}

fn state_kind_to_u32(kind: StateKind) -> u32 {
    match kind {
        StateKind::PendingVerification => 0,
        StateKind::PendingRecovery => 1,
        StateKind::PendingUnpair => 2,
        StateKind::SharingRound => 3,
        StateKind::PendingReplicaDiscovery => 4,
    }
}

/// Caller-supplied callbacks for channel persistence.
///
/// All function pointers are invoked synchronously from the protocol's
/// async core (the FFI shim drives futures with `block_on`). Buffer
/// ownership for any byte payload returned via out-parameters belongs
/// to the caller; the shim copies into a Rust `Vec` and then calls
/// [`Self::free_buffer`] to release the original allocation.
///
/// Return code convention:
/// - `0` on success
/// - `1` on "not found" (only meaningful for `load`)
/// - any other value indicates a backend failure; the shim wraps it as
///   [`ChannelStoreError::Backend`]
///
/// # Addressing a record
///
/// `load`, `save` and `remove` take a `(channel_id, replica_id)` pair. A
/// `replica_id` of `0` — the value [`derec_library::types::ReplicaId`] reserves as
/// "absent" — addresses the helper channel at `channel_id`.
///
/// Any other value addresses that member of the replica group, and the member
/// is keyed by **`replica_id` alone**. The accompanying `channel_id` is
/// context, not part of the key: a member moves between channels during an
/// admission handover while remaining the same member, and a lookup that
/// required both to match would miss it exactly when the move needs to be
/// observed. Backends therefore keep two maps — helpers by `channel_id`,
/// members by `replica_id` — not one keyed by the pair.
///
/// The `bytes` payload of `save`, and the buffer `load` returns, are a
/// JSON-encoded [`derec_library::protocol::types::ChannelRecord`]. `list_helpers` and
/// `list_replicas` return a JSON array of
/// [`derec_library::protocol::types::HelperChannel`] and
/// [`derec_library::protocol::types::ReplicaMember`] respectively.
///
/// Both listing callbacks receive a `filter` buffer holding a JSON-encoded
/// [`derec_library::protocol::types::HelperFilter`] or
/// [`derec_library::protocol::types::ReplicaFilter`] — an object with `ids`, `status`,
/// `role` and `exclude`, where an empty array or a null `role` restricts
/// nothing. A backend should apply it in its query rather than by listing
/// everything and discarding rows; see
/// [`derec_library::protocol::types::ChannelFilter`]. The library re-applies it to
/// whatever comes back, so ignoring it is slow rather than wrong — but
/// returning fewer rows than it selects is wrong, and undetectable. The buffer is owned
/// by the caller and valid only for the duration of the call.
///
/// `save_many` receives a JSON array of `[channel_id, replica_id, record]`
/// triples, one per record to save: the ids as decimal strings, addressed
/// the way `save`'s arguments are, and `record` the JSON text `save` receives
/// as its bytes, as a string. The buffer is owned by the caller and valid
/// only for the duration of the call.
///
/// `remove_many` receives a JSON array of `[channel_id, replica_id]` pairs,
/// the ids as decimal strings, each addressing one record the way `remove`'s
/// arguments do (`replica_id` `"0"` for a helper channel). An entry
/// that names no record is skipped. The buffer is owned by the caller and
/// valid only for the duration of the call.
///
/// The order `list_replicas` returns is significant in exactly one situation —
/// it selects the successor when the group's source is removed. See
/// [`derec_library::protocol::DeRecChannelStore::replicas`] for the full contract.
#[repr(C)]
pub struct ChannelStoreCallbacks {
    pub user_data: *mut c_void,
    pub load: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        channel_id: u64,
        replica_id: u64,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32,
    pub save: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        channel_id: u64,
        replica_id: u64,
        bytes: *const u8,
        len: usize,
    ) -> i32,
    pub save_many: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        records: *const u8,
        records_len: usize,
    ) -> i32,
    pub remove: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        channel_id: u64,
        replica_id: u64,
        out_existed: *mut u32,
    ) -> i32,
    pub remove_many: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        queries: *const u8,
        queries_len: usize,
    ) -> i32,
    pub list_helpers: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        filter: *const u8,
        filter_len: usize,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32,
    pub list_replicas: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        filter: *const u8,
        filter_len: usize,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32,
    pub link_channel: extern "C" fn(user_data: *mut c_void, secret_id: u64, a: u64, b: u64) -> i32,
    pub linked_channels: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        channel_id: u64,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32,
    pub free_buffer: extern "C" fn(user_data: *mut c_void, ptr: *mut u8, len: usize),
}

/// Caller-supplied callbacks for secret persistence.
///
/// `load_many` receives the requested channel ids as a JSON array of
/// numbers and returns a JSON array with exactly one entry per requested id,
/// in the same order: the same `{kind, bytes}` record `load` returns, or
/// `null` when nothing of `kind` is stored for that channel. Whether a
/// missing entry is an error is decided by the library, not the callback.
///
/// `save_many` receives a JSON array of `[channel_id, kind, record]`
/// triples, one per secret to save: the channel id as a decimal string, the
/// kind as the number `save` takes, and `record` the JSON text `save`
/// receives as its bytes, as a string. The buffer is owned by the caller and
/// valid only for the duration of the call.
///
/// `remove_many` receives a JSON array of `[channel_id, kind]` pairs, the
/// channel id as a decimal string and the kind as the number `remove` takes,
/// each naming one secret to remove. An entry with nothing stored is skipped.
/// The buffer is owned by the caller and valid only for the duration of the
/// call.
#[repr(C)]
pub struct SecretStoreCallbacks {
    pub user_data: *mut c_void,
    pub load: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        channel_id: u64,
        kind: u32,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32,
    pub load_many: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        channel_ids_json_ptr: *const u8,
        channel_ids_json_len: usize,
        kind: u32,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32,
    pub save: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        channel_id: u64,
        kind: u32,
        bytes: *const u8,
        len: usize,
    ) -> i32,
    pub save_many: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        entries: *const u8,
        entries_len: usize,
    ) -> i32,
    pub remove:
        extern "C" fn(user_data: *mut c_void, secret_id: u64, channel_id: u64, kind: u32) -> i32,
    pub remove_many: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        entries: *const u8,
        entries_len: usize,
    ) -> i32,
    pub free_buffer: extern "C" fn(user_data: *mut c_void, ptr: *mut u8, len: usize),
}

/// Caller-supplied callbacks for share persistence. Variable-length
/// arrays (`channel_ids[]`, `versions[]`) cross the FFI as JSON
/// strings, matching the `Vec<u8>` ↔ JSON-array convention used for
/// every other wire-format buffer in this module.
///
/// A share crosses as the JSON object
/// `{ "secret_id": "<u64>", "version": <u32>, "bytes": [..], "subshares": <u32>, "threshold": <u32> }`.
/// `subshares` is the owner-side subshare count
/// ([`derec_library::protocol::types::Share::subshares`]) and `threshold` the
/// owner-side threshold the version was split with
/// ([`derec_library::protocol::types::Share::threshold`]). Each is omitted when there
/// is none, and absent or `null` reads as none. Store them as given and return
/// them unchanged.
///
/// `load` and `load_all` return a JSON array of those objects. `load_many`
/// returns a JSON array of `[channel_id, share]` pairs, `channel_id` the
/// decimal string of the channel the share is stored under, so the caller can
/// tell which channel each share came from.
///
/// `save_many` receives a JSON array of `[channel_id, share]` pairs, the
/// same pairs `load_many` returns: `channel_id` the decimal string of the
/// channel to store the share under, `share` the object above. The buffer is
/// owned by the caller and valid only for the duration of the call.
///
/// `remove_versions_many` receives a JSON array of `[channel_id, versions]`
/// pairs, `channel_id` a decimal string and `versions` an array of numbers,
/// each naming the versions to remove on that channel. A version that is not
/// stored is skipped. The buffer is owned by the caller and valid only for the
/// duration of the call.
///
/// `keep_version` writes the application's answer to `out_version`: the one
/// version, other than `version`, every helper keeps, or `0` to keep no
/// other version. Any non-zero return code is a backend failure.
///
/// `save`, `save_many` and `record_verification` share a return-code
/// convention: `0` is success; `3`/`4`/`10` (the
/// [`DEREC_SHARE_STORE_REFUSED_SIZE_LIMIT_EXCEEDED`](crate::ffi::error::DEREC_SHARE_STORE_REFUSED_SIZE_LIMIT_EXCEEDED) /
/// [`DEREC_SHARE_STORE_REFUSED_TOO_FREQUENT`](crate::ffi::error::DEREC_SHARE_STORE_REFUSED_TOO_FREQUENT) /
/// [`DEREC_SHARE_STORE_REFUSED_REJECTED`](crate::ffi::error::DEREC_SHARE_STORE_REFUSED_REJECTED)
/// constants) refuse the call with the matching
/// [`derec_library::protocol::Refusal`] variant; any other non-zero value is an
/// ordinary backend failure. `record_verification` is called once per
/// accepted verification challenge, after the challenged share is found and
/// before the helper answers — see
/// [`derec_library::protocol::DeRecShareStore::record_verification`].
#[repr(C)]
pub struct ShareStoreCallbacks {
    pub user_data: *mut c_void,
    pub load: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        channel_id: u64,
        versions_json_ptr: *const u8,
        versions_json_len: usize,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32,
    pub load_many: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        channel_ids_json_ptr: *const u8,
        channel_ids_json_len: usize,
        versions_json_ptr: *const u8,
        versions_json_len: usize,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32,
    pub load_all: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        channel_ids_json_ptr: *const u8,
        channel_ids_json_len: usize,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32,
    pub latest_version: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        out_has_version: *mut u32,
        out_version: *mut u32,
    ) -> i32,
    pub save: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        channel_id: u64,
        share_json_ptr: *const u8,
        share_json_len: usize,
    ) -> i32,
    pub save_many: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        entries_json_ptr: *const u8,
        entries_json_len: usize,
    ) -> i32,
    pub remove_channel:
        extern "C" fn(user_data: *mut c_void, secret_id: u64, channel_id: u64) -> i32,
    pub remove_versions: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        channel_id: u64,
        versions_json_ptr: *const u8,
        versions_json_len: usize,
    ) -> i32,
    pub remove_versions_many: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        entries: *const u8,
        entries_len: usize,
    ) -> i32,
    pub keep_version: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        version: u32,
        out_version: *mut u32,
    ) -> i32,
    pub record_verification:
        extern "C" fn(user_data: *mut c_void, secret_id: u64, channel_id: u64, version: u32) -> i32,
    pub free_buffer: extern "C" fn(user_data: *mut c_void, ptr: *mut u8, len: usize),
}

/// Caller-supplied callbacks for the user-secret store. Methods cross
/// the FFI keyed by `secret_id`; the `UserSecrets` payload travels as a
/// JSON buffer matching [`UserSecretsRecord`]. Its `threshold` is the
/// recorded threshold ([`derec_library::protocol::types::UserSecrets::threshold`]),
/// omitted when there is none; store the buffer as given.
#[repr(C)]
pub struct UserSecretStoreCallbacks {
    pub user_data: *mut c_void,
    /// `load_latest(secret_id, out_ptr, out_len)` — writes the JSON
    /// payload (or `out_len = 0` if absent). Caller releases the buffer
    /// via `free_buffer`.
    pub load_latest: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32,
    /// `save_latest(secret_id, value_json_ptr, value_json_len)`.
    pub save_latest: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        value_json_ptr: *const u8,
        value_json_len: usize,
    ) -> i32,
    /// `remove(secret_id)` — idempotent.
    pub remove: extern "C" fn(user_data: *mut c_void, secret_id: u64) -> i32,
    pub free_buffer: extern "C" fn(user_data: *mut c_void, ptr: *mut u8, len: usize),
}

/// JSON-on-the-wire shape of [`UserSecrets`] consumed by
/// [`DotnetUserSecretStore`].
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct UserSecretsRecord {
    pub version: u32,
    pub secrets: Vec<UserSecretRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Decimal-encoded publisher of `version`, like every other `u64` id in
    /// these records. Absent when the snapshot records no author.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_replica_id: Option<String>,
    /// [`UserSecrets::threshold`]: omitted when `None`; absent or `null`
    /// reads as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<u32>,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct UserSecretRecord {
    pub id: Vec<u8>,
    pub name: String,
    pub data: Vec<u8>,
}

impl From<&UserSecrets> for UserSecretsRecord {
    fn from(v: &UserSecrets) -> Self {
        Self {
            version: v.version,
            secrets: v
                .secrets
                .iter()
                .map(|s| UserSecretRecord {
                    id: s.id.clone(),
                    name: s.name.clone(),
                    data: s.data.clone(),
                })
                .collect(),
            description: v.description.clone(),
            author_replica_id: v.author_replica_id.map(|id| id.to_string()),
            threshold: v.threshold,
        }
    }
}

impl TryFrom<UserSecretsRecord> for UserSecrets {
    type Error = String;

    fn try_from(r: UserSecretsRecord) -> Result<Self, String> {
        let author_replica_id = r
            .author_replica_id
            .map(|id| {
                id.parse::<u64>()
                    .map_err(|_| format!("author_replica_id is not a decimal u64: {id}"))
            })
            .transpose()?;
        Ok(Self {
            version: r.version,
            secrets: r
                .secrets
                .into_iter()
                .map(|s| UserSecret {
                    id: s.id,
                    name: s.name,
                    data: s.data,
                })
                .collect(),
            description: r.description,
            author_replica_id,
            threshold: r.threshold,
        })
    }
}

/// Caller-supplied callbacks for orchestrator in-flight state
/// ([`DeRecStateStore`]). The item and key travel as JSON buffers
/// matching [`StateItemRecord`] / [`StateKeyRecord`].
///
/// # Return codes
///
/// - `load`: `0` = found (record written), `1` = not found (empty
///   payload), other = backend failure.
/// - `remove`: `0` = ok (`*out_removed` set to `0` or `1`), other =
///   backend failure.
/// - `save` / `load_all`: `0` = ok, other = backend failure.
/// - `save_many`: `0` = ok, other = backend failure. The items arrive as a
///   JSON array of the [`StateItemRecord`]s `save` takes one at a time.
/// - `remove_many`: `0` = ok, other = backend failure. The keys arrive as a
///   JSON array of the [`StateKeyRecord`]s `remove` takes one at a time; a
///   key with no row is skipped.
#[repr(C)]
pub struct StateStoreCallbacks {
    pub user_data: *mut c_void,
    pub save: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        item_json_ptr: *const u8,
        item_json_len: usize,
    ) -> i32,
    pub save_many: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        items_json_ptr: *const u8,
        items_json_len: usize,
    ) -> i32,
    pub load: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        key_json_ptr: *const u8,
        key_json_len: usize,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32,
    pub remove: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        key_json_ptr: *const u8,
        key_json_len: usize,
        out_removed: *mut u32,
    ) -> i32,
    pub remove_many: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        keys_json_ptr: *const u8,
        keys_json_len: usize,
    ) -> i32,
    pub load_all: extern "C" fn(
        user_data: *mut c_void,
        secret_id: u64,
        kind: u32,
        out_ptr: *mut *mut u8,
        out_len: *mut usize,
    ) -> i32,
    pub free_buffer: extern "C" fn(user_data: *mut c_void, ptr: *mut u8, len: usize),
}

/// Caller-supplied transport callback.
#[repr(C)]
pub struct TransportCallbacks {
    pub user_data: *mut c_void,
    /// Deliver `bytes` to a peer reachable at any of `endpoints`.
    ///
    /// `endpoints` is a length-delimited sequence of encoded
    /// `TransportProtocol` messages — each entry preceded by its protobuf
    /// varint byte length, the same framing protobuf uses for a repeated
    /// embedded message field. They are the endpoints that peer advertised,
    /// in the order it offered them, already filtered to those the library
    /// will record.
    ///
    /// The library does not rank them. Which endpoint to dial, and whether
    /// to fall back to another when one is unreachable, is the
    /// implementation's choice. Return `0` once the message has reached any
    /// one of them; non-zero only when it reached none.
    pub send: extern "C" fn(
        user_data: *mut c_void,
        endpoints_ptr: *const u8,
        endpoints_len: usize,
        bytes: *const u8,
        len: usize,
    ) -> i32,
}

/// Decode the `endpoints` buffer a [`TransportCallbacks::send`] call
/// receives into a UTF-8 JSON array of `{"protocol": "...", "uri": "..."}`
/// objects, order preserved. `protocol` is the name
/// [`crate::ffi::protocol_names::derec_transport_protocol_name`] gives the
/// discriminant, the same endpoint shape the WASM SDKs hand to their
/// transport's `send`. An entry with an unknown protocol discriminant, or a
/// malformed buffer, is an error rather than a guessed name.
///
/// Release `bytes` with [`crate::ffi::common::derec_free_buffer`].
///
/// # Safety
///
/// `endpoints_ptr` must be valid for reads of `endpoints_len` bytes when
/// `endpoints_len` is non-zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn derec_transport_endpoints_json(
    endpoints_ptr: *const u8,
    endpoints_len: usize,
) -> DeRecMessageJsonResult {
    use crate::ffi::common::{empty_buffer, vec_into_buffer};
    use crate::ffi::error::{
        DEREC_CODE_FFI_BAD_PROTO, DEREC_CODE_FFI_NULL_PTR, ffi_error, success,
    };

    let fail = |code, message: &str| DeRecMessageJsonResult {
        error: ffi_error(code, message),
        bytes: empty_buffer(),
    };
    let mut framed: &[u8] = if endpoints_len == 0 {
        &[]
    } else if endpoints_ptr.is_null() {
        return fail(DEREC_CODE_FFI_NULL_PTR, "endpoints_ptr is null");
    } else {
        unsafe { slice::from_raw_parts(endpoints_ptr, endpoints_len) }
    };

    let mut endpoints = Vec::new();
    while !framed.is_empty() {
        let Ok(len) = decode_varint(&mut framed) else {
            return fail(
                DEREC_CODE_FFI_BAD_PROTO,
                "endpoint length prefix is malformed",
            );
        };
        let Some(entry) = usize::try_from(len).ok().filter(|l| *l <= framed.len()) else {
            return fail(
                DEREC_CODE_FFI_BAD_PROTO,
                "endpoint entry runs past the buffer",
            );
        };
        let (bytes, rest) = framed.split_at(entry);
        framed = rest;
        let Ok(endpoint) = TransportProtocol::decode(bytes) else {
            return fail(
                DEREC_CODE_FFI_BAD_PROTO,
                "endpoint is not a valid TransportProtocol",
            );
        };
        let Some(protocol) = protocol_discriminant_to_name(endpoint.protocol) else {
            return fail(
                DEREC_CODE_FFI_BAD_PROTO,
                "unknown transport protocol discriminant",
            );
        };
        endpoints.push(serde_json::json!({ "protocol": protocol, "uri": endpoint.uri }));
    }

    match serde_json::to_vec(&endpoints) {
        Ok(bytes) => DeRecMessageJsonResult {
            error: success(),
            bytes: vec_into_buffer(bytes),
        },
        Err(_) => fail(
            DEREC_CODE_FFI_BAD_PROTO,
            "failed to encode endpoints as JSON",
        ),
    }
}

pub struct DotnetChannelStore {
    pub(crate) cb: ChannelStoreCallbacks,
}

/// SAFETY: the foreign caller is responsible for ensuring `user_data`
/// and the function pointers it hands over satisfy `Send + Sync`.
unsafe impl Send for DotnetChannelStore {}
unsafe impl Sync for DotnetChannelStore {}

impl DotnetChannelStore {
    fn fetch_bytes(
        &self,
        f: impl FnOnce(*mut *mut u8, *mut usize) -> i32,
    ) -> Result<Option<Vec<u8>>, String> {
        fetch_callback_bytes(self.cb.user_data, self.cb.free_buffer, "channel store", f)
    }
}

impl DeRecChannelStore for DotnetChannelStore {
    fn load(
        &self,
        secret_id: u64,
        query: ChannelQuery,
    ) -> ChannelStoreFuture<'_, Option<ChannelRecord>> {
        let (channel_id, replica_id) = query_key(query);
        let bytes_res = self.fetch_bytes(|p, l| {
            (self.cb.load)(self.cb.user_data, secret_id, channel_id, replica_id, p, l)
        });
        Box::pin(async move {
            match bytes_res {
                Err(e) => Err(ChannelStoreError::Backend(e.into())),
                Ok(None) => Ok(None),
                Ok(Some(bytes)) if bytes.is_empty() => Ok(None),
                Ok(Some(bytes)) => {
                    let record: ChannelRecord = serde_json::from_slice(&bytes).map_err(|e| {
                        ChannelStoreError::Backend(
                            format!("invalid ChannelRecord JSON: {e}").into(),
                        )
                    })?;
                    Ok(Some(record))
                }
            }
        })
    }

    fn save(&mut self, secret_id: u64, record: ChannelRecord) -> ChannelStoreFuture<'_, ()> {
        let (channel_id, replica_id) = record_key(&record);
        let cb = &self.cb;
        let res = (|| -> Result<(), ChannelStoreError> {
            let bytes = serde_json::to_vec(&record).map_err(|e| {
                ChannelStoreError::Backend(format!("ChannelRecord JSON: {e}").into())
            })?;
            let rc = (cb.save)(
                cb.user_data,
                secret_id,
                channel_id,
                replica_id,
                bytes.as_ptr(),
                bytes.len(),
            );
            if rc != 0 {
                return Err(ChannelStoreError::Backend(
                    format!("channel store save failed (rc={rc})").into(),
                ));
            }
            Ok(())
        })();
        Box::pin(async move { res })
    }

    fn save_many(
        &mut self,
        secret_id: u64,
        records: Vec<ChannelRecord>,
    ) -> ChannelStoreFuture<'_, ()> {
        let cb = &self.cb;
        let res = (|| -> Result<(), ChannelStoreError> {
            let wire = records
                .iter()
                .map(|record| {
                    let (channel_id, replica_id) = record_key(record);
                    let json = serde_json::to_string(record).map_err(|e| {
                        ChannelStoreError::Backend(format!("ChannelRecord JSON: {e}").into())
                    })?;
                    Ok((channel_id.to_string(), replica_id.to_string(), json))
                })
                .collect::<Result<Vec<_>, ChannelStoreError>>()?;
            let bytes = serde_json::to_vec(&wire)
                .map_err(|e| ChannelStoreError::Backend(format!("save_many JSON: {e}").into()))?;
            let rc = (cb.save_many)(cb.user_data, secret_id, bytes.as_ptr(), bytes.len());
            if rc != 0 {
                return Err(ChannelStoreError::Backend(
                    format!("channel store save_many failed (rc={rc})").into(),
                ));
            }
            Ok(())
        })();
        Box::pin(async move { res })
    }

    fn remove(&mut self, secret_id: u64, query: ChannelQuery) -> ChannelStoreFuture<'_, bool> {
        let (channel_id, replica_id) = query_key(query);
        let cb = &self.cb;
        let res = (|| -> Result<bool, ChannelStoreError> {
            let mut existed: u32 = 0;
            let rc = (cb.remove)(
                cb.user_data,
                secret_id,
                channel_id,
                replica_id,
                &mut existed as *mut _,
            );
            if rc != 0 {
                return Err(ChannelStoreError::Backend(
                    format!("channel store remove failed (rc={rc})").into(),
                ));
            }
            Ok(existed != 0)
        })();
        Box::pin(async move { res })
    }

    fn remove_many(
        &mut self,
        secret_id: u64,
        queries: &[ChannelQuery],
    ) -> ChannelStoreFuture<'_, ()> {
        let cb = &self.cb;
        let res = (|| -> Result<(), ChannelStoreError> {
            let wire: Vec<[String; 2]> = queries.iter().copied().map(query_pair).collect();
            let bytes = serde_json::to_vec(&wire)
                .map_err(|e| ChannelStoreError::Backend(format!("remove_many JSON: {e}").into()))?;
            let rc = (cb.remove_many)(cb.user_data, secret_id, bytes.as_ptr(), bytes.len());
            if rc != 0 {
                return Err(ChannelStoreError::Backend(
                    format!("channel store remove_many failed (rc={rc})").into(),
                ));
            }
            Ok(())
        })();
        Box::pin(async move { res })
    }

    fn helpers(
        &self,
        secret_id: u64,
        filter: HelperFilter,
    ) -> ChannelStoreFuture<'_, Vec<HelperChannel>> {
        let ids: Vec<u64> = filter.ids.iter().map(|c| c.0).collect();
        let exclude: Vec<u64> = filter.exclude.iter().map(|c| c.0).collect();
        let encoded = match encode_filter(
            &ids,
            &filter.status,
            filter.role.as_ref(),
            &exclude,
            "list_helpers",
        ) {
            Ok(bytes) => bytes,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        let bytes_res = self.fetch_bytes(|p, l| {
            (self.cb.list_helpers)(
                self.cb.user_data,
                secret_id,
                encoded.as_ptr(),
                encoded.len(),
                p,
                l,
            )
        });
        Box::pin(async move { decode_list(bytes_res, "list_helpers") })
    }

    fn replicas(
        &self,
        secret_id: u64,
        filter: ReplicaFilter,
    ) -> ChannelStoreFuture<'_, Vec<ReplicaMember>> {
        let ids: Vec<u64> = filter.ids.iter().map(|r| r.0).collect();
        let exclude: Vec<u64> = filter.exclude.iter().map(|r| r.0).collect();
        let encoded = match encode_filter(
            &ids,
            &filter.status,
            filter.role.as_ref(),
            &exclude,
            "list_replicas",
        ) {
            Ok(bytes) => bytes,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        let bytes_res = self.fetch_bytes(|p, l| {
            (self.cb.list_replicas)(
                self.cb.user_data,
                secret_id,
                encoded.as_ptr(),
                encoded.len(),
                p,
                l,
            )
        });
        Box::pin(async move { decode_list(bytes_res, "list_replicas") })
    }

    fn link_channel(
        &mut self,
        secret_id: u64,
        a: ChannelId,
        b: ChannelId,
    ) -> ChannelStoreFuture<'_, ()> {
        let cb = &self.cb;
        let rc = (cb.link_channel)(cb.user_data, secret_id, a.0, b.0);
        Box::pin(async move {
            if rc != 0 {
                Err(ChannelStoreError::Backend(
                    format!("link_channel failed (rc={rc})").into(),
                ))
            } else {
                Ok(())
            }
        })
    }

    fn linked_channels(
        &self,
        secret_id: u64,
        channel_id: ChannelId,
    ) -> ChannelStoreFuture<'_, Vec<ChannelId>> {
        let bytes_res = self.fetch_bytes(|p, l| {
            (self.cb.linked_channels)(self.cb.user_data, secret_id, channel_id.0, p, l)
        });
        Box::pin(async move {
            let bytes = match bytes_res {
                Err(e) => return Err(ChannelStoreError::Backend(boxed_err(e))),
                Ok(None) => Vec::new(),
                Ok(Some(b)) => b,
            };
            if bytes.is_empty() {
                return Ok(vec![channel_id]);
            }
            let ids: Vec<u64> = serde_json::from_slice(&bytes).map_err(|e| {
                ChannelStoreError::Backend(boxed_err(format!("linked_channels JSON: {e}")))
            })?;
            Ok(ids.into_iter().map(ChannelId).collect())
        })
    }
}

pub struct DotnetSecretStore {
    pub(crate) cb: SecretStoreCallbacks,
}

unsafe impl Send for DotnetSecretStore {}
unsafe impl Sync for DotnetSecretStore {}

impl DotnetSecretStore {
    fn fetch_bytes(
        &self,
        f: impl FnOnce(*mut *mut u8, *mut usize) -> i32,
    ) -> Result<Option<Vec<u8>>, String> {
        fetch_callback_bytes(self.cb.user_data, self.cb.free_buffer, "secret store", f)
    }
}

impl DeRecSecretStore for DotnetSecretStore {
    fn load(
        &self,
        secret_id: u64,
        channel_id: ChannelId,
        kind: SecretKind,
    ) -> SecretStoreFuture<'_, Option<SecretValue>> {
        let kind_u32 = secret_kind_to_u32(kind);
        let bytes_res = self.fetch_bytes(|p, l| {
            (self.cb.load)(self.cb.user_data, secret_id, channel_id.0, kind_u32, p, l)
        });
        Box::pin(async move {
            match bytes_res {
                Err(e) => Err(SecretStoreError::Backend(e.into())),
                Ok(None) => Ok(None),
                Ok(Some(bytes)) if bytes.is_empty() => Ok(None),
                Ok(Some(bytes)) => {
                    let record: SecretValueRecord =
                        serde_json::from_slice(&bytes).map_err(|e| {
                            SecretStoreError::Backend(format!("SecretValue JSON: {e}").into())
                        })?;
                    let value = record.into_value().map_err(|e| {
                        SecretStoreError::Backend(format!("SecretValue: {e}").into())
                    })?;
                    Ok(Some(value))
                }
            }
        })
    }

    fn load_many(
        &self,
        secret_id: u64,
        channel_ids: &[ChannelId],
        kind: SecretKind,
        missing_policy: MissingPolicy,
    ) -> SecretStoreFuture<'_, Vec<(ChannelId, SecretValue)>> {
        let ids_json: Vec<u64> = channel_ids.iter().map(|c| c.0).collect();
        let ids_bytes = serde_json::to_vec(&ids_json).unwrap_or_default();
        let kind_u32 = secret_kind_to_u32(kind);
        let bytes_res = self.fetch_bytes(|p, l| {
            (self.cb.load_many)(
                self.cb.user_data,
                secret_id,
                ids_bytes.as_ptr(),
                ids_bytes.len(),
                kind_u32,
                p,
                l,
            )
        });
        let res = bytes_res
            .map_err(|e| SecretStoreError::Backend(e.into()))
            .and_then(|bytes| {
                let entries: Vec<Option<SecretValueRecord>> = match bytes {
                    Some(bytes) if !bytes.is_empty() => {
                        serde_json::from_slice(&bytes).map_err(|e| {
                            SecretStoreError::Backend(format!("SecretValue list JSON: {e}").into())
                        })?
                    }
                    _ => Vec::new(),
                };
                secret_batch::collect(channel_ids, entries, kind, missing_policy, |record| {
                    record.into_value()
                })
            });
        Box::pin(async move { res })
    }

    fn save(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        value: SecretValue,
    ) -> SecretStoreFuture<'_, ()> {
        let cb = &self.cb;
        let res = (|| -> Result<(), SecretStoreError> {
            let record = SecretValueRecord::try_from(&value)
                .map_err(|e| SecretStoreError::Backend(boxed_err(e)))?;
            let bytes = serde_json::to_vec(&record).map_err(|e| {
                SecretStoreError::Backend(boxed_err(format!("SecretValue JSON: {e}")))
            })?;
            let rc = (cb.save)(
                cb.user_data,
                secret_id,
                channel_id.0,
                record.kind,
                bytes.as_ptr(),
                bytes.len(),
            );
            if rc != 0 {
                return Err(SecretStoreError::Backend(boxed_err(format!(
                    "secret store save failed (rc={rc})"
                ))));
            }
            Ok(())
        })();
        Box::pin(async move { res })
    }

    fn save_many(
        &mut self,
        secret_id: u64,
        entries: Vec<(ChannelId, SecretValue)>,
    ) -> SecretStoreFuture<'_, ()> {
        let cb = &self.cb;
        let res = (|| -> Result<(), SecretStoreError> {
            let wire = entries
                .iter()
                .map(|(channel_id, value)| {
                    let record = SecretValueRecord::try_from(value)
                        .map_err(|e| SecretStoreError::Backend(boxed_err(e)))?;
                    let json = serde_json::to_string(&record).map_err(|e| {
                        SecretStoreError::Backend(boxed_err(format!("SecretValue JSON: {e}")))
                    })?;
                    Ok((channel_id.to_string(), record.kind, json))
                })
                .collect::<Result<Vec<_>, SecretStoreError>>()?;
            let bytes = serde_json::to_vec(&wire)
                .map_err(|e| SecretStoreError::Backend(format!("save_many JSON: {e}").into()))?;
            let rc = (cb.save_many)(cb.user_data, secret_id, bytes.as_ptr(), bytes.len());
            if rc != 0 {
                return Err(SecretStoreError::Backend(
                    format!("secret store save_many failed (rc={rc})").into(),
                ));
            }
            Ok(())
        })();
        Box::pin(async move { res })
    }

    fn remove(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        kind: SecretKind,
    ) -> SecretStoreFuture<'_, ()> {
        let kind_u32 = secret_kind_to_u32(kind);
        let cb = &self.cb;
        let rc = (cb.remove)(cb.user_data, secret_id, channel_id.0, kind_u32);
        Box::pin(async move {
            if rc != 0 {
                Err(SecretStoreError::Backend(
                    format!("secret store remove failed (rc={rc})").into(),
                ))
            } else {
                Ok(())
            }
        })
    }

    fn remove_many(
        &mut self,
        secret_id: u64,
        entries: &[(ChannelId, SecretKind)],
    ) -> SecretStoreFuture<'_, ()> {
        let cb = &self.cb;
        let res = (|| -> Result<(), SecretStoreError> {
            let wire: Vec<(String, u32)> = entries
                .iter()
                .map(|&(channel_id, kind)| (channel_id.to_string(), secret_kind_to_u32(kind)))
                .collect();
            let bytes = serde_json::to_vec(&wire)
                .map_err(|e| SecretStoreError::Backend(format!("remove_many JSON: {e}").into()))?;
            let rc = (cb.remove_many)(cb.user_data, secret_id, bytes.as_ptr(), bytes.len());
            if rc != 0 {
                return Err(SecretStoreError::Backend(
                    format!("secret store remove_many failed (rc={rc})").into(),
                ));
            }
            Ok(())
        })();
        Box::pin(async move { res })
    }
}

/// Real DotnetShareStore — bridges to managed C# callbacks via the
/// function pointers in [`ShareStoreCallbacks`].
pub struct DotnetShareStore {
    pub(crate) cb: ShareStoreCallbacks,
}

unsafe impl Send for DotnetShareStore {}
unsafe impl Sync for DotnetShareStore {}

impl DotnetShareStore {
    fn fetch_share_list(
        &self,
        bytes: Result<Option<Vec<u8>>, String>,
    ) -> Result<Vec<Share>, ShareStoreError> {
        let bytes = match bytes {
            Err(e) => return Err(ShareStoreError::Backend(boxed_err(e))),
            Ok(None) => return Ok(Vec::new()),
            Ok(Some(b)) => b,
        };
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        let records: Vec<ShareRecord> = serde_json::from_slice(&bytes)
            .map_err(|e| ShareStoreError::Backend(boxed_err(format!("ShareRecord JSON: {e}"))))?;
        records
            .into_iter()
            .map(|r| {
                r.into_share()
                    .map_err(|e| ShareStoreError::Backend(boxed_err(e)))
            })
            .collect()
    }

    fn fetch_share_pairs(
        &self,
        bytes: Result<Option<Vec<u8>>, String>,
    ) -> Result<Vec<(ChannelId, Share)>, ShareStoreError> {
        let bytes = match bytes {
            Err(e) => return Err(ShareStoreError::Backend(boxed_err(e))),
            Ok(None) => return Ok(Vec::new()),
            Ok(Some(b)) => b,
        };
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        let pairs: Vec<(String, ShareRecord)> = serde_json::from_slice(&bytes).map_err(|e| {
            ShareStoreError::Backend(boxed_err(format!("[channel_id, ShareRecord] JSON: {e}")))
        })?;
        pairs
            .into_iter()
            .map(|(channel_id, record)| {
                let channel_id = channel_id.parse::<ChannelId>().map_err(|e| {
                    ShareStoreError::Backend(boxed_err(format!(
                        "load_many channel_id must be a decimal u64: {e}"
                    )))
                })?;
                let share = record
                    .into_share()
                    .map_err(|e| ShareStoreError::Backend(boxed_err(e)))?;
                Ok((channel_id, share))
            })
            .collect()
    }

    fn fetch_bytes(
        &self,
        f: impl FnOnce(*mut *mut u8, *mut usize) -> i32,
    ) -> Result<Option<Vec<u8>>, String> {
        fetch_callback_bytes(self.cb.user_data, self.cb.free_buffer, "share store", f)
    }
}

impl DeRecShareStore for DotnetShareStore {
    fn load(
        &self,
        secret_id: u64,
        channel_id: ChannelId,
        versions: &[u32],
    ) -> ShareStoreFuture<'_, Vec<Share>> {
        let versions_json = serde_json::to_vec(versions).unwrap_or_else(|_| b"[]".to_vec());
        let result = self.fetch_bytes(|p, l| {
            (self.cb.load)(
                self.cb.user_data,
                secret_id,
                channel_id.0,
                versions_json.as_ptr(),
                versions_json.len(),
                p,
                l,
            )
        });
        let res = self.fetch_share_list(result);
        Box::pin(async move { res })
    }

    fn load_many(
        &self,
        secret_id: u64,
        channel_ids: &[ChannelId],
        versions: &[u32],
    ) -> ShareStoreFuture<'_, Vec<(ChannelId, Share)>> {
        let channel_ids_json: Vec<u64> = channel_ids.iter().map(|c| c.0).collect();
        let channel_ids_bytes = serde_json::to_vec(&channel_ids_json).unwrap_or_default();
        let versions_json = serde_json::to_vec(versions).unwrap_or_else(|_| b"[]".to_vec());
        let result = self.fetch_bytes(|p, l| {
            (self.cb.load_many)(
                self.cb.user_data,
                secret_id,
                channel_ids_bytes.as_ptr(),
                channel_ids_bytes.len(),
                versions_json.as_ptr(),
                versions_json.len(),
                p,
                l,
            )
        });
        let res = self.fetch_share_pairs(result);
        Box::pin(async move { res })
    }

    fn load_all(
        &self,
        secret_id: u64,
        channel_ids: &[ChannelId],
    ) -> ShareStoreFuture<'_, Vec<Share>> {
        let channel_ids_json: Vec<u64> = channel_ids.iter().map(|c| c.0).collect();
        let channel_ids_bytes = serde_json::to_vec(&channel_ids_json).unwrap_or_default();
        let result = self.fetch_bytes(|p, l| {
            (self.cb.load_all)(
                self.cb.user_data,
                secret_id,
                channel_ids_bytes.as_ptr(),
                channel_ids_bytes.len(),
                p,
                l,
            )
        });
        let res = self.fetch_share_list(result);
        Box::pin(async move { res })
    }

    fn latest_version(&self, secret_id: u64) -> ShareStoreFuture<'_, Option<u32>> {
        let cb = &self.cb;
        let mut has: u32 = 0;
        let mut version: u32 = 0;
        let rc = (cb.latest_version)(
            cb.user_data,
            secret_id,
            &mut has as *mut _,
            &mut version as *mut _,
        );
        Box::pin(async move {
            if rc != 0 {
                Err(ShareStoreError::Backend(boxed_err(format!(
                    "latest_version failed (rc={rc})"
                ))))
            } else if has != 0 {
                Ok(Some(version))
            } else {
                Ok(None)
            }
        })
    }

    fn save(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        share: Share,
    ) -> ShareStoreFuture<'_, ()> {
        let cb = &self.cb;
        let res = (|| -> Result<(), ShareStoreError> {
            let record = ShareRecord::from(&share);
            let bytes = serde_json::to_vec(&record)
                .map_err(|e| ShareStoreError::Backend(boxed_err(format!("Share JSON: {e}"))))?;
            let rc = (cb.save)(
                cb.user_data,
                secret_id,
                channel_id.0,
                bytes.as_ptr(),
                bytes.len(),
            );
            if rc != 0 {
                return Err(match refusal_from_rc(rc) {
                    Some(refusal) => ShareStoreError::Refused(refusal),
                    None => ShareStoreError::Backend(boxed_err(format!(
                        "share store save failed (rc={rc})"
                    ))),
                });
            }
            Ok(())
        })();
        Box::pin(async move { res })
    }

    fn save_many(
        &mut self,
        secret_id: u64,
        entries: Vec<(ChannelId, Share)>,
    ) -> ShareStoreFuture<'_, ()> {
        let cb = &self.cb;
        let res = (|| -> Result<(), ShareStoreError> {
            let wire: Vec<(String, ShareRecord)> = entries
                .iter()
                .map(|(channel_id, share)| (channel_id.to_string(), ShareRecord::from(share)))
                .collect();
            let bytes = serde_json::to_vec(&wire)
                .map_err(|e| ShareStoreError::Backend(boxed_err(format!("save_many JSON: {e}"))))?;
            let rc = (cb.save_many)(cb.user_data, secret_id, bytes.as_ptr(), bytes.len());
            if rc != 0 {
                return Err(match refusal_from_rc(rc) {
                    Some(refusal) => ShareStoreError::Refused(refusal),
                    None => ShareStoreError::Backend(boxed_err(format!(
                        "share store save_many failed (rc={rc})"
                    ))),
                });
            }
            Ok(())
        })();
        Box::pin(async move { res })
    }

    fn remove_channel(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
    ) -> ShareStoreFuture<'_, ()> {
        let cb = &self.cb;
        let rc = (cb.remove_channel)(cb.user_data, secret_id, channel_id.0);
        Box::pin(async move {
            if rc != 0 {
                Err(ShareStoreError::Backend(boxed_err(format!(
                    "share store remove_channel failed (rc={rc})"
                ))))
            } else {
                Ok(())
            }
        })
    }

    fn remove_versions(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        versions: &[u32],
    ) -> ShareStoreFuture<'_, ()> {
        let cb = &self.cb;
        let versions_json = serde_json::to_vec(versions).unwrap_or_else(|_| b"[]".to_vec());
        let rc = (cb.remove_versions)(
            cb.user_data,
            secret_id,
            channel_id.0,
            versions_json.as_ptr(),
            versions_json.len(),
        );
        Box::pin(async move {
            if rc != 0 {
                Err(ShareStoreError::Backend(boxed_err(format!(
                    "share store remove_versions failed (rc={rc})"
                ))))
            } else {
                Ok(())
            }
        })
    }

    fn remove_versions_many(
        &mut self,
        secret_id: u64,
        entries: &[(ChannelId, Vec<u32>)],
    ) -> ShareStoreFuture<'_, ()> {
        let cb = &self.cb;
        let res = (|| -> Result<(), ShareStoreError> {
            let wire: Vec<(String, &[u32])> = entries
                .iter()
                .map(|(channel_id, versions)| (channel_id.to_string(), versions.as_slice()))
                .collect();
            let bytes = serde_json::to_vec(&wire).map_err(|e| {
                ShareStoreError::Backend(boxed_err(format!("remove_versions_many JSON: {e}")))
            })?;
            let rc =
                (cb.remove_versions_many)(cb.user_data, secret_id, bytes.as_ptr(), bytes.len());
            if rc != 0 {
                return Err(ShareStoreError::Backend(boxed_err(format!(
                    "share store remove_versions_many failed (rc={rc})"
                ))));
            }
            Ok(())
        })();
        Box::pin(async move { res })
    }

    fn keep_version(&self, secret_id: u64, version: u32) -> ShareStoreFuture<'_, u32> {
        let cb = &self.cb;
        let mut keep_version: u32 = 0;
        let rc = (cb.keep_version)(
            cb.user_data,
            secret_id,
            version,
            &mut keep_version as *mut _,
        );
        Box::pin(async move {
            if rc != 0 {
                Err(ShareStoreError::Backend(boxed_err(format!(
                    "keep_version failed (rc={rc})"
                ))))
            } else {
                Ok(keep_version)
            }
        })
    }

    fn record_verification(
        &mut self,
        secret_id: u64,
        channel_id: ChannelId,
        version: u32,
    ) -> ShareStoreFuture<'_, ()> {
        let cb = &self.cb;
        let rc = (cb.record_verification)(cb.user_data, secret_id, channel_id.0, version);
        Box::pin(async move {
            if rc != 0 {
                Err(match refusal_from_rc(rc) {
                    Some(refusal) => ShareStoreError::Refused(refusal),
                    None => ShareStoreError::Backend(boxed_err(format!(
                        "share store record_verification failed (rc={rc})"
                    ))),
                })
            } else {
                Ok(())
            }
        })
    }
}

/// User-secret store adapter for the FFI bridge.
pub struct DotnetUserSecretStore {
    pub(crate) cb: UserSecretStoreCallbacks,
}

unsafe impl Send for DotnetUserSecretStore {}
unsafe impl Sync for DotnetUserSecretStore {}

impl DotnetUserSecretStore {
    fn fetch_bytes(
        &self,
        f: impl FnOnce(*mut *mut u8, *mut usize) -> i32,
    ) -> Result<Option<Vec<u8>>, String> {
        fetch_callback_bytes(
            self.cb.user_data,
            self.cb.free_buffer,
            "user secret store",
            f,
        )
    }
}

impl DeRecUserSecretStore for DotnetUserSecretStore {
    fn load_latest(&self, secret_id: u64) -> ShareStoreFuture<'_, Option<UserSecrets>> {
        let result =
            self.fetch_bytes(|p, l| (self.cb.load_latest)(self.cb.user_data, secret_id, p, l));
        let res = match result {
            Err(e) => Err(ShareStoreError::Backend(boxed_err(e))),
            Ok(None) => Ok(None),
            Ok(Some(bytes)) if bytes.is_empty() => Ok(None),
            Ok(Some(bytes)) => serde_json::from_slice::<UserSecretsRecord>(&bytes)
                .map_err(|e| format!("UserSecrets JSON: {e}"))
                .and_then(UserSecrets::try_from)
                .map(Some)
                .map_err(|e| ShareStoreError::Backend(boxed_err(e))),
        };
        Box::pin(async move { res })
    }

    fn save_latest(&mut self, secret_id: u64, value: UserSecrets) -> ShareStoreFuture<'_, ()> {
        let cb = &self.cb;
        let res = (|| -> Result<(), ShareStoreError> {
            let record = UserSecretsRecord::from(&value);
            let bytes = serde_json::to_vec(&record).map_err(|e| {
                ShareStoreError::Backend(boxed_err(format!("UserSecrets JSON: {e}")))
            })?;
            let rc = (cb.save_latest)(cb.user_data, secret_id, bytes.as_ptr(), bytes.len());
            if rc != 0 {
                return Err(ShareStoreError::Backend(boxed_err(format!(
                    "user secret store save_latest failed (rc={rc})"
                ))));
            }
            Ok(())
        })();
        Box::pin(async move { res })
    }

    fn remove(&mut self, secret_id: u64) -> ShareStoreFuture<'_, ()> {
        let cb = &self.cb;
        let rc = (cb.remove)(cb.user_data, secret_id);
        Box::pin(async move {
            if rc != 0 {
                Err(ShareStoreError::Backend(boxed_err(format!(
                    "user secret store remove failed (rc={rc})"
                ))))
            } else {
                Ok(())
            }
        })
    }
}

/// Transport adapter for the FFI bridge — `send` invokes the
/// foreign callback directly with no buffering.
pub struct DotnetTransport {
    pub(crate) cb: TransportCallbacks,
}

unsafe impl Send for DotnetTransport {}
unsafe impl Sync for DotnetTransport {}

impl DeRecTransport for DotnetTransport {
    fn send(&self, endpoints: &[TransportProtocol], message: Vec<u8>) -> TransportFuture<'_> {
        use prost::Message as _;

        let cb = &self.cb;
        // Length-delimited framing: one varint length per entry, then its
        // encoded bytes. Keeps the C ABI a single (ptr, len) pair however
        // many endpoints a peer advertised.
        let mut framed = Vec::new();
        for endpoint in endpoints {
            let entry = endpoint.encode_to_vec();
            encode_varint(entry.len() as u64, &mut framed);
            framed.extend_from_slice(&entry);
        }

        let rc = (cb.send)(
            cb.user_data,
            framed.as_ptr(),
            framed.len(),
            message.as_ptr(),
            message.len(),
        );
        Box::pin(async move {
            if rc != 0 {
                // The dynamic rc is not carried in the surface error —
                // callers can log it through the transport callback's own
                // side channel.
                Err(TransportError::SendFailed)
            } else {
                Ok(())
            }
        })
    }
}

/// Managed-callback adapter for the orchestrator state store. Wire
/// format matches [`StateItemRecord`] / [`StateKeyRecord`] — JSON
/// buffers with protobuf-encoded payloads inside byte arrays.
pub struct DotnetStateStore {
    pub(crate) cb: StateStoreCallbacks,
}

unsafe impl Send for DotnetStateStore {}
unsafe impl Sync for DotnetStateStore {}

impl DeRecStateStore for DotnetStateStore {
    fn save(&mut self, secret_id: u64, item: StateItem) -> StateStoreFuture<'_, ()> {
        let cb = &self.cb;
        let res = (|| -> Result<(), StateStoreError> {
            let record = StateItemRecord::from(&item);
            let bytes = serde_json::to_vec(&record)
                .map_err(|e| StateStoreError::Backend(boxed_err(format!("StateItem JSON: {e}"))))?;
            let rc = (cb.save)(cb.user_data, secret_id, bytes.as_ptr(), bytes.len());
            if rc != 0 {
                return Err(StateStoreError::Backend(boxed_err(format!(
                    "state store save failed (rc={rc})"
                ))));
            }
            Ok(())
        })();
        Box::pin(async move { res })
    }

    fn save_many(&mut self, secret_id: u64, items: Vec<StateItem>) -> StateStoreFuture<'_, ()> {
        let cb = &self.cb;
        let res = (|| -> Result<(), StateStoreError> {
            let records: Vec<StateItemRecord> = items.iter().map(StateItemRecord::from).collect();
            let bytes = serde_json::to_vec(&records)
                .map_err(|e| StateStoreError::Backend(boxed_err(format!("save_many JSON: {e}"))))?;
            let rc = (cb.save_many)(cb.user_data, secret_id, bytes.as_ptr(), bytes.len());
            if rc != 0 {
                return Err(StateStoreError::Backend(boxed_err(format!(
                    "state store save_many failed (rc={rc})"
                ))));
            }
            Ok(())
        })();
        Box::pin(async move { res })
    }

    fn load(&self, secret_id: u64, key: StateKey) -> StateStoreFuture<'_, Option<StateItem>> {
        let cb = &self.cb;
        let res = (|| -> Result<Option<StateItem>, StateStoreError> {
            let key_record = StateKeyRecord::from(&key);
            let key_bytes = serde_json::to_vec(&key_record)
                .map_err(|e| StateStoreError::Backend(boxed_err(format!("StateKey JSON: {e}"))))?;
            let bytes =
                fetch_callback_bytes(cb.user_data, cb.free_buffer, "state store", |p, l| {
                    (cb.load)(
                        cb.user_data,
                        secret_id,
                        key_bytes.as_ptr(),
                        key_bytes.len(),
                        p,
                        l,
                    )
                })
                .map_err(|e| StateStoreError::Backend(boxed_err(e)))?;
            let Some(bytes) = bytes else { return Ok(None) };
            if bytes.is_empty() {
                return Ok(None);
            }
            let record: StateItemRecord = serde_json::from_slice(&bytes)
                .map_err(|e| StateStoreError::Backend(boxed_err(format!("StateItem JSON: {e}"))))?;
            let item = record
                .into_item()
                .map_err(|e| StateStoreError::Backend(boxed_err(e)))?;
            Ok(Some(item))
        })();
        Box::pin(async move { res })
    }

    fn remove(&mut self, secret_id: u64, key: StateKey) -> StateStoreFuture<'_, bool> {
        let cb = &self.cb;
        let res = (|| -> Result<bool, StateStoreError> {
            let key_record = StateKeyRecord::from(&key);
            let key_bytes = serde_json::to_vec(&key_record)
                .map_err(|e| StateStoreError::Backend(boxed_err(format!("StateKey JSON: {e}"))))?;
            let mut removed: u32 = 0;
            let rc = (cb.remove)(
                cb.user_data,
                secret_id,
                key_bytes.as_ptr(),
                key_bytes.len(),
                &mut removed as *mut _,
            );
            if rc != 0 {
                return Err(StateStoreError::Backend(boxed_err(format!(
                    "state store remove failed (rc={rc})"
                ))));
            }
            Ok(removed != 0)
        })();
        Box::pin(async move { res })
    }

    fn remove_many(&mut self, secret_id: u64, keys: &[StateKey]) -> StateStoreFuture<'_, ()> {
        let cb = &self.cb;
        let res = (|| -> Result<(), StateStoreError> {
            let records: Vec<StateKeyRecord> = keys.iter().map(StateKeyRecord::from).collect();
            let bytes = serde_json::to_vec(&records)
                .map_err(|e| StateStoreError::Backend(boxed_err(format!("StateKey JSON: {e}"))))?;
            let rc = (cb.remove_many)(cb.user_data, secret_id, bytes.as_ptr(), bytes.len());
            if rc != 0 {
                return Err(StateStoreError::Backend(boxed_err(format!(
                    "state store remove_many failed (rc={rc})"
                ))));
            }
            Ok(())
        })();
        Box::pin(async move { res })
    }

    fn load_all(&self, secret_id: u64, kind: StateKind) -> StateStoreFuture<'_, Vec<StateItem>> {
        let cb = &self.cb;
        let kind_u32 = state_kind_to_u32(kind);
        let res = (|| -> Result<Vec<StateItem>, StateStoreError> {
            let bytes =
                fetch_callback_bytes(cb.user_data, cb.free_buffer, "state store", |p, l| {
                    (cb.load_all)(cb.user_data, secret_id, kind_u32, p, l)
                })
                .map_err(|e| StateStoreError::Backend(boxed_err(e)))?;
            let Some(bytes) = bytes else {
                return Ok(Vec::new());
            };
            if bytes.is_empty() {
                return Ok(Vec::new());
            }
            let records: Vec<StateItemRecord> = serde_json::from_slice(&bytes).map_err(|e| {
                StateStoreError::Backend(boxed_err(format!("StateItem list JSON: {e}")))
            })?;
            let mut out = Vec::with_capacity(records.len());
            for r in records {
                out.push(
                    r.into_item()
                        .map_err(|e| StateStoreError::Backend(boxed_err(e)))?,
                );
            }
            Ok(out)
        })();
        Box::pin(async move { res })
    }
}

#[cfg(test)]
mod filter_wire_tests {
    use super::*;
    use derec_library::protocol::types::{ChannelStatus, HelperFilter};
    use derec_library::types::ChannelId;

    /// Ids cross as decimal strings, so a u64 beyond `Number.MAX_SAFE_INTEGER`
    /// survives the React Native bridge's `JSON.parse`.
    ///
    /// As a number this id comes back as `12528301489426104320` — 840 short —
    /// and a by-id filter then matches nothing, which is how a discovery
    /// fan-out reached zero peers with every other suite green. Nothing
    /// downstream can repair it: by then the value is a rounded double.
    #[test]
    fn ids_are_encoded_as_decimal_strings() {
        const WIDE: u64 = 12_528_301_489_426_105_160;
        assert!(
            WIDE as f64 as u64 != WIDE,
            "this id must be one a double cannot hold, or the test proves nothing"
        );

        let filter = HelperFilter {
            ids: vec![ChannelId(WIDE)],
            status: vec![ChannelStatus::Paired],
            role: None,
            exclude: vec![ChannelId(u64::MAX)],
        };
        let ids: Vec<u64> = filter.ids.iter().map(|c| c.0).collect();
        let exclude: Vec<u64> = filter.exclude.iter().map(|c| c.0).collect();
        let json = encode_filter(&ids, &filter.status, filter.role.as_ref(), &exclude, "test")
            .expect("filter encodes");
        let text = String::from_utf8(json).expect("utf8");

        assert!(
            text.contains(&format!("\"{WIDE}\"")),
            "id must be quoted, got {text}"
        );
        assert!(
            text.contains(&format!("\"{}\"", u64::MAX)),
            "exclude must be quoted, got {text}"
        );
        assert!(
            !text.contains(&format!(":[{WIDE}")) && !text.contains(&format!(",{WIDE}")),
            "no bare numeric id may appear, got {text}"
        );
    }
}

#[cfg(test)]
mod user_secrets_record_tests {
    use super::*;

    fn snapshot(author_replica_id: Option<u64>) -> UserSecrets {
        UserSecrets {
            version: 3,
            secrets: Vec::new(),
            description: None,
            author_replica_id,
            threshold: None,
        }
    }

    #[test]
    fn a_threshold_round_trips_and_is_omitted_when_none() {
        let with = UserSecrets {
            threshold: Some(3),
            ..snapshot(None)
        };
        let json = serde_json::to_value(UserSecretsRecord::from(&with)).expect("serializes");
        assert_eq!(json["threshold"], 3);
        let back: UserSecretsRecord = serde_json::from_value(json).expect("deserializes");
        assert_eq!(UserSecrets::try_from(back).expect("converts"), with);

        let json =
            serde_json::to_value(UserSecretsRecord::from(&snapshot(None))).expect("serializes");
        assert!(json.get("threshold").is_none());
        for raw in [
            r#"{"version":3,"secrets":[]}"#,
            r#"{"version":3,"secrets":[],"threshold":null}"#,
        ] {
            let back: UserSecretsRecord = serde_json::from_str(raw).expect("deserializes");
            assert_eq!(
                UserSecrets::try_from(back).expect("converts").threshold,
                None
            );
        }
    }

    /// The author is a `u64`, so it crosses as a decimal string like every
    /// other id: a host whose numbers are doubles must read it exactly.
    #[test]
    fn the_author_round_trips_as_a_decimal_string() {
        let json = serde_json::to_value(UserSecretsRecord::from(&snapshot(Some(u64::MAX))))
            .expect("serializes");
        assert_eq!(json["author_replica_id"], u64::MAX.to_string());

        let back: UserSecretsRecord = serde_json::from_value(json).expect("deserializes");
        assert_eq!(
            UserSecrets::try_from(back).expect("converts"),
            snapshot(Some(u64::MAX))
        );
    }

    #[test]
    fn an_absent_author_stays_absent() {
        let json =
            serde_json::to_value(UserSecretsRecord::from(&snapshot(None))).expect("serializes");
        assert!(json.get("author_replica_id").is_none());
        let back: UserSecretsRecord = serde_json::from_value(json).expect("deserializes");
        assert_eq!(
            UserSecrets::try_from(back).expect("converts"),
            snapshot(None)
        );
    }

    #[test]
    fn a_malformed_author_is_refused() {
        let back: UserSecretsRecord = serde_json::from_str(
            r#"{"version":3,"secrets":[],"author_replica_id":"not-a-number"}"#,
        )
        .expect("deserializes");
        assert!(UserSecrets::try_from(back).is_err());
    }
}

#[cfg(test)]
mod record_validation_tests {
    use derec_library::types::SharedKey;

    use super::*;

    /// Bindings forward stored secret values verbatim, so the per-kind
    /// payload rules are enforced here.
    #[test]
    fn a_secret_value_breaking_its_kind_is_refused() {
        let short_key = SecretValueRecord {
            kind: 0,
            bytes: vec![0; 31],
        };
        assert!(short_key.into_value().is_err());

        let unknown_kind = SecretValueRecord {
            kind: 9,
            bytes: Vec::new(),
        };
        assert!(unknown_kind.into_value().is_err());

        let key = SecretValueRecord {
            kind: 0,
            bytes: vec![7; 32],
        };
        assert!(
            matches!(key.into_value(), Ok(SecretValue::SharedKey(k)) if k == SharedKey::new([7; 32]))
        );
    }

    /// A channel record must carry exactly one variant; bindings marshal
    /// whatever the application set, and the decode here refuses the rest.
    #[test]
    fn a_channel_record_without_exactly_one_variant_is_refused() {
        let helper = r#"{"schema_version":3,"channel_id":1,"transports":[{"uri":"https://h.example","protocol":0}],"communication_info":{},"peer_role":"Owner","status":"Paired","created_at":0}"#;
        let member = r#"{"schema_version":3,"channel_id":1,"replica_id":2,"transports":[{"uri":"https://r.example","protocol":0}],"communication_info":{},"role":"Source","status":"Paired","created_at":0}"#;

        assert!(
            serde_json::from_str::<ChannelRecord>(&format!(r#"{{"Helper":{helper}}}"#)).is_ok()
        );
        assert!(serde_json::from_str::<ChannelRecord>("{}").is_err());
        assert!(
            serde_json::from_str::<ChannelRecord>(&format!(
                r#"{{"Helper":{helper},"Replica":{member}}}"#
            ))
            .is_err()
        );
    }
}

#[cfg(test)]
mod transport_endpoints_json_tests {
    use super::*;
    use crate::ffi::common::derec_free_buffer;
    use crate::ffi::error::{DEREC_CODE_FFI_BAD_PROTO, derec_free_error};
    use derec_proto::Protocol;

    fn frame(entries: &[TransportProtocol]) -> Vec<u8> {
        let mut framed = Vec::new();
        for entry in entries {
            let bytes = entry.encode_to_vec();
            encode_varint(bytes.len() as u64, &mut framed);
            framed.extend_from_slice(&bytes);
        }
        framed
    }

    fn decode(framed: &[u8]) -> Result<serde_json::Value, i32> {
        let mut result = unsafe { derec_transport_endpoints_json(framed.as_ptr(), framed.len()) };
        if result.error.code != 0 {
            let code = result.error.code;
            unsafe { derec_free_error(&mut result.error) };
            return Err(code);
        }
        let bytes = unsafe { slice::from_raw_parts(result.bytes.ptr, result.bytes.len) }.to_vec();
        derec_free_buffer(result.bytes.ptr, result.bytes.len);
        Ok(serde_json::from_slice(&bytes).expect("output is JSON"))
    }

    /// Every endpoint comes back in order, named rather than numbered.
    #[test]
    fn decodes_the_send_framing_into_named_endpoints() {
        let framed = frame(&[
            TransportProtocol {
                uri: "grpcs://b.example".to_owned(),
                protocol: Protocol::Grpc.into(),
            },
            TransportProtocol {
                uri: "https://a.example/derec".to_owned(),
                protocol: Protocol::Https.into(),
            },
        ]);
        assert_eq!(
            decode(&framed).unwrap(),
            serde_json::json!([
                { "protocol": "grpc", "uri": "grpcs://b.example" },
                { "protocol": "https", "uri": "https://a.example/derec" },
            ])
        );
        assert_eq!(decode(&[]).unwrap(), serde_json::json!([]));
    }

    /// An unknown discriminant or a truncated buffer is refused.
    #[test]
    fn rejects_unknown_protocols_and_truncated_buffers() {
        let unknown = frame(&[TransportProtocol {
            uri: "x://y".to_owned(),
            protocol: 99,
        }]);
        assert_eq!(decode(&unknown), Err(DEREC_CODE_FFI_BAD_PROTO));

        let mut truncated = frame(&[TransportProtocol {
            uri: "https://a.example".to_owned(),
            protocol: 0,
        }]);
        truncated.pop();
        assert_eq!(decode(&truncated), Err(DEREC_CODE_FFI_BAD_PROTO));
    }
}

/// The share record's `subshares` and `threshold` fields: absent and `null`
/// both read as none, and a value survives a round trip.
#[cfg(test)]
mod share_record_tests {
    use super::*;

    fn decoded(json: &str) -> Share {
        serde_json::from_str::<ShareRecord>(json)
            .expect("record parses")
            .into_share()
            .expect("record converts")
    }

    #[test]
    fn an_absent_count_reads_as_none() {
        let share = decoded(r#"{"secret_id":"7","version":2,"bytes":[1,2]}"#);
        assert_eq!(share.subshares, None);
    }

    #[test]
    fn a_null_count_reads_as_none() {
        let share = decoded(r#"{"secret_id":"7","version":2,"bytes":[1,2],"subshares":null}"#);
        assert_eq!(share.subshares, None);
    }

    #[test]
    fn a_count_round_trips() {
        let share = decoded(r#"{"secret_id":"7","version":2,"bytes":[1,2],"subshares":3}"#);
        assert_eq!(share.subshares, Some(3));
        let json = serde_json::to_string(&ShareRecord::from(&share)).expect("serializes");
        assert_eq!(
            json,
            r#"{"secret_id":"7","version":2,"bytes":[1,2],"subshares":3}"#
        );
    }

    #[test]
    fn no_count_is_omitted() {
        let share = Share {
            secret_id: 7,
            version: 2,
            bytes: vec![1, 2],
            subshares: None,
            threshold: None,
        };
        let json = serde_json::to_string(&ShareRecord::from(&share)).expect("serializes");
        assert_eq!(json, r#"{"secret_id":"7","version":2,"bytes":[1,2]}"#);
    }

    #[test]
    fn an_absent_or_null_threshold_reads_as_none() {
        let share = decoded(r#"{"secret_id":"7","version":2,"bytes":[1,2]}"#);
        assert_eq!(share.threshold, None);
        let share = decoded(r#"{"secret_id":"7","version":2,"bytes":[1,2],"threshold":null}"#);
        assert_eq!(share.threshold, None);
    }

    #[test]
    fn a_threshold_round_trips() {
        let json = r#"{"secret_id":"7","version":2,"bytes":[1,2],"subshares":2,"threshold":3}"#;
        let share = decoded(json);
        assert_eq!(share.threshold, Some(3));
        let back = serde_json::to_string(&ShareRecord::from(&share)).expect("serializes");
        assert_eq!(back, json);
    }
}

#[cfg(test)]
mod share_store_refusal_tests {
    use super::*;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    /// Polls an already-resolved [`ShareStoreFuture`] to completion. Every
    /// future `DotnetShareStore` returns computes its result synchronously
    /// before wrapping it in `Box::pin(async move { res })`, so one poll is
    /// always enough — this just avoids pulling in an async runtime for it.
    fn block_on<T>(mut fut: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        loop {
            if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    extern "C" fn unused_load(
        _user_data: *mut c_void,
        _secret_id: u64,
        _channel_id: u64,
        _versions_json_ptr: *const u8,
        _versions_json_len: usize,
        _out_ptr: *mut *mut u8,
        _out_len: *mut usize,
    ) -> i32 {
        1
    }

    extern "C" fn unused_load_many(
        _user_data: *mut c_void,
        _secret_id: u64,
        _channel_ids_json_ptr: *const u8,
        _channel_ids_json_len: usize,
        _versions_json_ptr: *const u8,
        _versions_json_len: usize,
        _out_ptr: *mut *mut u8,
        _out_len: *mut usize,
    ) -> i32 {
        1
    }

    extern "C" fn unused_load_all(
        _user_data: *mut c_void,
        _secret_id: u64,
        _channel_ids_json_ptr: *const u8,
        _channel_ids_json_len: usize,
        _out_ptr: *mut *mut u8,
        _out_len: *mut usize,
    ) -> i32 {
        1
    }

    extern "C" fn unused_latest_version(
        _user_data: *mut c_void,
        _secret_id: u64,
        _out_has_version: *mut u32,
        _out_version: *mut u32,
    ) -> i32 {
        0
    }

    extern "C" fn unused_remove_channel(
        _user_data: *mut c_void,
        _secret_id: u64,
        _channel_id: u64,
    ) -> i32 {
        0
    }

    extern "C" fn unused_remove_versions(
        _user_data: *mut c_void,
        _secret_id: u64,
        _channel_id: u64,
        _versions_json_ptr: *const u8,
        _versions_json_len: usize,
    ) -> i32 {
        0
    }

    extern "C" fn unused_remove_versions_many(
        _user_data: *mut c_void,
        _secret_id: u64,
        _entries: *const u8,
        _entries_len: usize,
    ) -> i32 {
        0
    }

    extern "C" fn unused_keep_version(
        _user_data: *mut c_void,
        _secret_id: u64,
        _version: u32,
        _out_version: *mut u32,
    ) -> i32 {
        1
    }

    extern "C" fn noop_free_buffer(_user_data: *mut c_void, _ptr: *mut u8, _len: usize) {}

    /// `save`'s return code, stashed in `user_data` so the stub can answer
    /// with whatever a test configures without any shared mutable state.
    extern "C" fn stub_save(
        user_data: *mut c_void,
        _secret_id: u64,
        _channel_id: u64,
        _share_json_ptr: *const u8,
        _share_json_len: usize,
    ) -> i32 {
        user_data as i32
    }

    extern "C" fn stub_save_many(
        user_data: *mut c_void,
        _secret_id: u64,
        _entries_json_ptr: *const u8,
        _entries_json_len: usize,
    ) -> i32 {
        user_data as i32
    }

    extern "C" fn stub_record_verification(
        user_data: *mut c_void,
        _secret_id: u64,
        _channel_id: u64,
        _version: u32,
    ) -> i32 {
        user_data as i32
    }

    fn callbacks_with_rc(rc: i32) -> ShareStoreCallbacks {
        ShareStoreCallbacks {
            user_data: rc as usize as *mut c_void,
            load: unused_load,
            load_many: unused_load_many,
            load_all: unused_load_all,
            latest_version: unused_latest_version,
            save: stub_save,
            save_many: stub_save_many,
            remove_channel: unused_remove_channel,
            remove_versions: unused_remove_versions,
            remove_versions_many: unused_remove_versions_many,
            keep_version: unused_keep_version,
            record_verification: stub_record_verification,
            free_buffer: noop_free_buffer,
        }
    }

    fn sample_share() -> Share {
        Share {
            secret_id: 1,
            version: 1,
            bytes: vec![1, 2, 3],
            subshares: None,
            threshold: None,
        }
    }

    /// `save`'s return code maps to the matching [`Refusal`] for 3/4/10, and
    /// to an ordinary backend failure for anything else non-zero.
    #[test]
    fn ffi_save_rc_maps_to_refusal() {
        for (rc, expected) in [
            (3, Refusal::SizeLimitExceeded),
            (4, Refusal::TooFrequent),
            (10, Refusal::Rejected),
        ] {
            let mut store = DotnetShareStore {
                cb: callbacks_with_rc(rc),
            };
            let err = block_on(store.save(1, ChannelId(2), sample_share()))
                .expect_err("non-zero rc must error");
            assert!(
                matches!(err, ShareStoreError::Refused(r) if r == expected),
                "rc={rc} should map to {expected:?}, got {err:?}"
            );
        }

        let mut store = DotnetShareStore {
            cb: callbacks_with_rc(7),
        };
        let err =
            block_on(store.save(1, ChannelId(2), sample_share())).expect_err("rc=7 must error");
        assert!(
            matches!(err, ShareStoreError::Backend(_)),
            "an unrecognized rc must be a backend failure, got {err:?}"
        );
    }

    /// `save_many` shares `save`'s return-code mapping.
    #[test]
    fn ffi_save_many_rc_maps_to_refusal() {
        for (rc, expected) in [
            (3, Refusal::SizeLimitExceeded),
            (4, Refusal::TooFrequent),
            (10, Refusal::Rejected),
        ] {
            let mut store = DotnetShareStore {
                cb: callbacks_with_rc(rc),
            };
            let err = block_on(store.save_many(1, vec![(ChannelId(2), sample_share())]))
                .expect_err("non-zero rc must error");
            assert!(
                matches!(err, ShareStoreError::Refused(r) if r == expected),
                "rc={rc} should map to {expected:?}, got {err:?}"
            );
        }

        let mut store = DotnetShareStore {
            cb: callbacks_with_rc(7),
        };
        let err = block_on(store.save_many(1, vec![(ChannelId(2), sample_share())]))
            .expect_err("rc=7 must error");
        assert!(
            matches!(err, ShareStoreError::Backend(_)),
            "an unrecognized rc must be a backend failure, got {err:?}"
        );
    }

    /// `record_verification` shares `save`'s return-code mapping.
    #[test]
    fn ffi_record_verification_rc_maps_to_refusal() {
        for (rc, expected) in [
            (3, Refusal::SizeLimitExceeded),
            (4, Refusal::TooFrequent),
            (10, Refusal::Rejected),
        ] {
            let mut store = DotnetShareStore {
                cb: callbacks_with_rc(rc),
            };
            let err = block_on(store.record_verification(1, ChannelId(2), 1))
                .expect_err("non-zero rc must error");
            assert!(
                matches!(err, ShareStoreError::Refused(r) if r == expected),
                "rc={rc} should map to {expected:?}, got {err:?}"
            );
        }

        let mut store = DotnetShareStore {
            cb: callbacks_with_rc(7),
        };
        let err =
            block_on(store.record_verification(1, ChannelId(2), 1)).expect_err("rc=7 must error");
        assert!(
            matches!(err, ShareStoreError::Backend(_)),
            "an unrecognized rc must be a backend failure, got {err:?}"
        );
    }
}
