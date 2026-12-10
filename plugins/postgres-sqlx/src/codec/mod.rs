// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! How the stores' values are laid out in their columns.
//!
//! Channel records and protocol state are JSON, secret values are a kind tag
//! byte followed by the value's own bytes, the user-secret list is protobuf,
//! and `u64` identifiers are `BIGINT`s holding the same bit pattern. Decoding never
//! panics: a value that does not decode is a [`CodecError`].

use std::array::TryFromSliceError;

use derec_proto::{ContactMessage, SenderKind};
use derec_types::models::{
    ChannelRecord, ChannelStatus, HelperChannel, KeyRing, KeyRingError, PairingKeyMaterial,
    ReplicaMember, ReplicaRole, SecretKind, SecretValue, SharedKey, StateItem, StateItemRecord,
    StateKey, StateKind, UserSecret, UserSecrets,
};
use prost::Message;

/// Why a stored value could not be encoded or decoded.
#[derive(Debug, thiserror::Error)]
pub(crate) enum CodecError {
    /// A channel record or state row is not valid JSON for its type.
    #[error("stored JSON value does not decode")]
    Json(#[from] serde_json::Error),

    /// A state row is a well-formed record that does not describe a
    /// [`StateItem`].
    #[error("stored state record is invalid: {0}")]
    StateRecord(String),

    /// A protobuf value does not decode.
    #[error("stored protobuf value does not decode")]
    Protobuf(#[from] prost::DecodeError),

    /// A row in one record table holds the other kind of record.
    #[error("{found} record found in the {table} table")]
    WrongRecordKind {
        /// The table the row was read from.
        table: &'static str,
        /// The kind of record the row holds.
        found: &'static str,
    },

    /// A secret value blob is empty, so it has no kind tag.
    #[error("stored secret value has no kind tag byte")]
    MissingSecretTag,

    /// A secret value blob starts with a tag no [`SecretKind`] uses.
    #[error("stored secret value has unknown kind tag {0}")]
    UnknownSecretTag(u8),

    /// A shared key blob is not 32 bytes.
    #[error("stored shared key is not 32 bytes")]
    SharedKeyLength(#[from] TryFromSliceError),

    /// A key ring does not encode or decode.
    #[error("stored key ring does not encode or decode")]
    KeyRing(#[from] KeyRingError),

    /// A count column holds a value outside `u32`.
    #[error("{column} column holds {value}, outside the u32 range")]
    OutOfRange {
        /// The column the value was read from.
        column: &'static str,
        /// The value read.
        value: i64,
    },
}

/// A channel record as stored in the `data` column.
pub(crate) fn encode_channel(record: &ChannelRecord) -> Result<Vec<u8>, CodecError> {
    Ok(serde_json::to_vec(record)?)
}

/// The channel record stored in a `data` column.
pub(crate) fn decode_channel(bytes: &[u8]) -> Result<ChannelRecord, CodecError> {
    Ok(serde_json::from_slice(bytes)?)
}

/// A row of the `channels` table, which holds helper channels only.
pub(crate) fn decode_helper(bytes: &[u8]) -> Result<HelperChannel, CodecError> {
    match decode_channel(bytes)? {
        ChannelRecord::Helper(helper) => Ok(helper),
        ChannelRecord::Replica(_) => Err(CodecError::WrongRecordKind {
            table: "channels",
            found: "replica member",
        }),
    }
}

/// A row of the `replica_members` table, which holds replica members only.
pub(crate) fn decode_member(bytes: &[u8]) -> Result<ReplicaMember, CodecError> {
    match decode_channel(bytes)? {
        ChannelRecord::Replica(member) => Ok(member),
        ChannelRecord::Helper(_) => Err(CodecError::WrongRecordKind {
            table: "replica_members",
            found: "helper channel",
        }),
    }
}

/// A secret value as `[kind tag] · value bytes`.
pub(crate) fn encode_secret_value(value: &SecretValue) -> Result<Vec<u8>, CodecError> {
    let (kind, payload) = match value {
        SecretValue::SharedKey(key) => (SecretKind::SharedKey, key.as_bytes().to_vec()),
        SecretValue::PairingSecret(material) => {
            (SecretKind::PairingSecret, material.as_bytes().to_vec())
        }
        SecretValue::PairingContact(contact) => {
            (SecretKind::PairingContact, contact.encode_to_vec())
        }
        SecretValue::KeyRing(ring) => (SecretKind::KeyRing, ring.as_bytes()?),
    };
    let mut out = Vec::with_capacity(1 + payload.len());
    out.push(kind as u8);
    out.extend_from_slice(&payload);
    Ok(out)
}

/// The secret value in a `[kind tag] · value bytes` blob.
pub(crate) fn decode_secret_value(bytes: &[u8]) -> Result<SecretValue, CodecError> {
    let (&tag, payload) = bytes.split_first().ok_or(CodecError::MissingSecretTag)?;
    match tag {
        t if t == SecretKind::SharedKey as u8 => {
            Ok(SecretValue::SharedKey(SharedKey::try_from(payload)?))
        }
        t if t == SecretKind::PairingSecret as u8 => Ok(SecretValue::PairingSecret(
            PairingKeyMaterial::from_bytes(payload.to_vec()),
        )),
        t if t == SecretKind::PairingContact as u8 => Ok(SecretValue::PairingContact(
            ContactMessage::decode(payload)?,
        )),
        t if t == SecretKind::KeyRing as u8 => {
            Ok(SecretValue::KeyRing(KeyRing::from_bytes(payload)?))
        }
        other => Err(CodecError::UnknownSecretTag(other)),
    }
}

/// The `kind` column value for a [`SecretKind`].
pub(crate) fn secret_kind_tag(kind: SecretKind) -> i32 {
    kind as i32
}

/// The [`SecretKind`] a [`SecretValue`] is stored under.
pub(crate) fn secret_value_kind(value: &SecretValue) -> SecretKind {
    match value {
        SecretValue::SharedKey(_) => SecretKind::SharedKey,
        SecretValue::PairingSecret(_) => SecretKind::PairingSecret,
        SecretValue::PairingContact(_) => SecretKind::PairingContact,
        SecretValue::KeyRing(_) => SecretKind::KeyRing,
    }
}

/// A state item as stored in the `data` column: its [`StateItemRecord`] as
/// JSON, the encoding every DeRec state backend shares.
pub(crate) fn encode_state(item: &StateItem) -> Result<Vec<u8>, CodecError> {
    Ok(serde_json::to_vec(&StateItemRecord::from(item))?)
}

/// The state item stored in a `data` column.
pub(crate) fn decode_state(bytes: &[u8]) -> Result<StateItem, CodecError> {
    let record: StateItemRecord = serde_json::from_slice(bytes)?;
    record.into_item().map_err(CodecError::StateRecord)
}

/// The `kind` column value for a [`StateKind`]: its stable discriminant,
/// the same number [`StateItemRecord::kind`] carries.
pub(crate) fn state_kind_tag(kind: StateKind) -> i64 {
    kind as i64
}

/// The `(kind, sub_a, sub_b)` columns a [`StateKey`] is stored under.
///
/// Kinds without a secondary key use zeroes, and `kind` keeps the two
/// channel-keyed kinds apart. A sharing round is keyed by its version,
/// since several rounds can be open at once.
pub(crate) fn state_key_columns(key: &StateKey) -> (i64, i64, i64) {
    let kind = state_kind_tag(key.kind());
    match key {
        StateKey::PendingVerification { channel_id } | StateKey::PendingUnpair { channel_id } => {
            (kind, u64_to_sql(channel_id.0), 0)
        }
        StateKey::PendingRecovery { secret_id, version } => {
            (kind, u64_to_sql(*secret_id), i64::from(*version))
        }
        StateKey::SharingRound { version } => (kind, i64::from(*version), 0),
        StateKey::PendingReplicaDiscovery => (kind, 0, 0),
    }
}

/// The protobuf wrapper the user-secret list is stored in.
#[derive(Clone, PartialEq, Message)]
struct UserSecretsPayload {
    #[prost(message, repeated, tag = "1")]
    pub secrets: Vec<UserSecret>,
}

/// The user-secret list as stored in the `payload` column.
pub(crate) fn encode_user_secrets_payload(secrets: &[UserSecret]) -> Vec<u8> {
    UserSecretsPayload {
        secrets: secrets.to_vec(),
    }
    .encode_to_vec()
}

/// The user-secret list stored in a `payload` column.
pub(crate) fn decode_user_secrets_payload(bytes: &[u8]) -> Result<Vec<UserSecret>, CodecError> {
    Ok(UserSecretsPayload::decode(bytes)?.secrets)
}

/// A [`UserSecrets`] from the columns of a `user_secrets` row.
pub(crate) fn assemble_user_secrets(
    version: u32,
    description: Option<String>,
    payload: &[u8],
    author_replica_id: Option<u64>,
    threshold: Option<u32>,
) -> Result<UserSecrets, CodecError> {
    Ok(UserSecrets {
        version,
        description,
        secrets: decode_user_secrets_payload(payload)?,
        author_replica_id,
        threshold,
    })
}

/// `Share::subshares` as the nullable `subshares` column; `None` is NULL.
pub(crate) fn subshares_to_sql(value: Option<u32>) -> Option<i64> {
    value.map(i64::from)
}

/// The nullable `subshares` column as `Share::subshares`.
pub(crate) fn sql_to_subshares(value: Option<i64>) -> Result<Option<u32>, CodecError> {
    value.map(|count| to_u32("subshares", count)).transpose()
}

/// `Share::threshold` or `UserSecrets::threshold` as the nullable
/// `threshold` column; `None` is NULL.
pub(crate) fn threshold_to_sql(value: Option<u32>) -> Option<i64> {
    value.map(i64::from)
}

/// The nullable `threshold` column as `Share::threshold` or
/// `UserSecrets::threshold`.
pub(crate) fn sql_to_threshold(value: Option<i64>) -> Result<Option<u32>, CodecError> {
    value.map(|t| to_u32("threshold", t)).transpose()
}

/// A share or user-secret version as the `version` column.
pub(crate) fn version_to_sql(version: u32) -> i64 {
    i64::from(version)
}

/// The `version` column as a share or user-secret version.
pub(crate) fn sql_to_version(value: i64) -> Result<u32, CodecError> {
    to_u32("version", value)
}

fn to_u32(column: &'static str, value: i64) -> Result<u32, CodecError> {
    u32::try_from(value).map_err(|_| CodecError::OutOfRange { column, value })
}

/// The `status` column value for a [`ChannelStatus`].
///
/// The mapping is this store's own; nothing on the wire depends on it. It
/// only has to stay stable against rows already written, so the values are
/// spelled out rather than derived from the variant order.
pub(crate) fn channel_status_tag(status: ChannelStatus) -> i64 {
    match status {
        ChannelStatus::Pending => 0,
        ChannelStatus::Paired => 1,
        ChannelStatus::Unpairing => 2,
    }
}

/// The `role` column value for a [`ReplicaRole`], stable for the same reason
/// as [`channel_status_tag`].
pub(crate) fn replica_role_tag(role: ReplicaRole) -> i64 {
    match role {
        ReplicaRole::Source => 0,
        ReplicaRole::Destination => 1,
    }
}

/// The `peer_role` column value for a [`SenderKind`]: its protobuf number.
pub(crate) fn sender_kind_tag(kind: SenderKind) -> i64 {
    kind as i64
}

/// A `u64` as a Postgres `BIGINT`, keeping the bit pattern, so values with
/// the high bit set are stored as negative numbers and read back unchanged.
pub(crate) fn u64_to_sql(value: u64) -> i64 {
    value as i64
}

/// A `BIGINT` written by [`u64_to_sql`] as the original `u64`.
pub(crate) fn sql_to_u64(value: i64) -> u64 {
    value as u64
}

#[cfg(test)]
mod tests;
