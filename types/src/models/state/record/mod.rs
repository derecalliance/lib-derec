// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Serializable projections of [`StateKey`] and [`StateItem`].
//!
//! [`StateItem`] holds prost message types ([`derec_proto::VerifyShareRequestMessage`],
//! [`derec_proto::GetShareResponseMessage`]) that carry no serde impls, so it
//! cannot itself be serialized. These records are the projection that can:
//! prost-encode the embedded messages into byte fields and stringify every
//! `u64` so JSON consumers do not silently round ids above 2^53.
//!
//! This is the **one** encoding of orchestrator state. The FFI store shim, the
//! WASM store shim and any out-of-process backend (the `sqlite` and `postgres`
//! bindings, for instance) all go through it, so a row written by one backend
//! is readable by another and the contract cannot drift between them.
//!
//! Gated on `serde` because it exists only to be serialized.

use super::{CollectedShare, SharingRoundState, StateItem, StateKey};
use crate::models::{ChannelId, ReplicaId};
use derec_proto::GetShareResponseMessage;
use derec_proto::VerifyShareRequestMessage;
use prost::Message;
use std::collections::HashMap;
use std::collections::HashSet;

/// JSON-on-the-wire shape of a [`StateKey`]. `kind` matches
/// [`StateKind`](super::StateKind):
/// - `0` = PendingVerification — `channel_id` present (stringified u64)
/// - `1` = PendingRecovery — `secret_id` (stringified u64, the secret
///   being recovered) and `version` present
/// - `2` = PendingUnpair — `channel_id` present (stringified u64)
/// - `3` = SharingRound — `version` present (the round's version, which is
///   its secondary key)
///
/// Absent fields are serialized as JSON `null` on outbound and are
/// required-per-kind on inbound.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct StateKeyRecord {
    pub kind: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
}

impl From<&StateKey> for StateKeyRecord {
    fn from(k: &StateKey) -> Self {
        match k {
            StateKey::PendingVerification { channel_id } => Self {
                kind: 0,
                channel_id: Some(channel_id.to_string()),
                secret_id: None,
                version: None,
            },
            StateKey::PendingRecovery { secret_id, version } => Self {
                kind: 1,
                channel_id: None,
                secret_id: Some(secret_id.to_string()),
                version: Some(*version),
            },
            StateKey::PendingUnpair { channel_id } => Self {
                kind: 2,
                channel_id: Some(channel_id.to_string()),
                secret_id: None,
                version: None,
            },
            StateKey::PendingReplicaDiscovery => Self {
                kind: 4,
                channel_id: None,
                secret_id: None,
                version: None,
            },
            StateKey::SharingRound { version } => Self {
                kind: 3,
                channel_id: None,
                secret_id: None,
                version: Some(*version),
            },
        }
    }
}

/// JSON-on-the-wire shape of a [`StateItem`]. `kind` matches
/// [`StateKind`](super::StateKind) (identical numbering to [`StateKeyRecord::kind`]):
/// - `0` = PendingVerification — `channel_id`, `bytes` (prost-encoded
///   [`derec_proto::VerifyShareRequestMessage`])
/// - `1` = PendingRecovery — `secret_id` (stringified u64, the secret
///   being recovered), `version`, `shares` (each entry is a
///   prost-encoded [`derec_proto::GetShareResponseMessage`]),
///   `share_channels` (the channel each share arrived on, stringified
///   u64, index-aligned with `shares`), `pending` (the Helpers still to
///   answer, stringified u64s), `started_at` (stringified u64 unix-seconds
///   at which the requests went out). A row without `pending` or
///   `started_at` decodes as none pending, sent at `0`, so the next sweep
///   settles it on the shares it holds. This is deliberate: such a row is
///   one written by 0.0.10, or one the application's store damaged, and
///   settling it ends that one recovery with an event the application
///   handles, after which the user can start it again. Refusing the row
///   would fail every load of open recoveries, so none of them could time
///   out
/// - `2` = PendingUnpair — `channel_id`, `started_at` (stringified u64
///   unix-seconds), `drop_on_rejection` (`true` when the channel is dropped
///   whatever the Helper answers; absent when `false`, so an absent flag
///   always reads as `false`)
/// - `3` = SharingRound — `version`, `pending`, `confirmed`, `failed`
///   (each channel-id set is stringified u64s), `started_at`
///   (stringified u64 unix-seconds), `keep_version` (the older version every
///   Helper was told to keep, a plain number; absent when the round sent no
///   share), `threshold` (the threshold the
///   round split at, a plain number; absent when not recorded),
///   `threshold_met` (the round's outcome, a boolean; absent while the
///   round is open)
/// - `4` = PendingReplicaDiscovery — `local_version`, `started_at`,
///   `pending_replicas`, `reported`
///
/// The fields a [`StateKeyRecord`] carries (`channel_id`, `secret_id`,
/// `version`) are present on an item exactly when its key has them, with the
/// same values, so a store can derive the row key from either.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct StateItemRecord {
    pub kind: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    /// PendingReplicaDiscovery only: the version this device held when the
    /// catch-up started. Kept out of `version`, which is a key field, because
    /// the catch-up's key has none. Rows written before 0.0.6 carry it in
    /// `version`, which is still read when this field is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shares: Option<Vec<Vec<u8>>>,
    /// PendingRecovery only: the channel each entry of `shares` arrived on
    /// (stringified u64), index-aligned with `shares`. Rows written before
    /// 0.0.7 lack it; their collected shares cannot be attributed to a
    /// helper and decode as none collected, so the recovery re-collects them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_channels: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<Vec<String>>,
    /// Replica-leg accounting, keyed by `replica_id`. Absent on rows written
    /// before the leg existed, which decode as empty rather than failing —
    /// an in-flight round predating the split simply has no member state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_replicas: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_replicas: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behind_replicas: Option<Vec<String>>,
    /// Catch-up accounting: members still to answer, and what those that
    /// have answered reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported: Option<Vec<ReplicaDiscoveryReport>>,
    /// SharingRound only: the `keepVersion` every Helper received. Absent
    /// when the round sent no share. A row written before the field existed
    /// lacks it, and any `keep_list` it carries is ignored: the round then
    /// removes no owner proof when its Helpers confirm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_version: Option<u32>,
    /// SharingRound only: the threshold the round split at. Absent on a row
    /// written before 0.0.9, or by a round with no recorded threshold; such a
    /// round is judged against the builder's threshold. A round never splits
    /// below 2, so a value below 2 means the row was altered after it was
    /// written: that round closes as not met, whatever its Helpers answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<u32>,
    /// SharingRound only: the outcome of a closed round. Absent while the
    /// round is open, and on rows written before 1.0.0-alpha.5, which were
    /// all open: closed rounds were removed then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold_met: Option<bool>,
    /// PendingUnpair only: `true` when the channel is dropped whatever the
    /// Helper answers. Absent when `false`, and on rows written before 0.1.0,
    /// which decode as `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_on_rejection: Option<bool>,
}

impl StateItemRecord {
    pub fn into_item(self) -> Result<StateItem, String> {
        match self.kind {
            0 => {
                let channel_id_str = self
                    .channel_id
                    .ok_or_else(|| "PendingVerification requires channel_id".to_string())?;
                let channel_id = channel_id_str
                    .parse::<ChannelId>()
                    .map_err(|e| format!("channel_id not a decimal u64: {e}"))?;
                let bytes = self
                    .bytes
                    .ok_or_else(|| "PendingVerification requires bytes".to_string())?;
                let request = VerifyShareRequestMessage::decode(bytes.as_slice())
                    .map_err(|e| format!("VerifyShareRequestMessage decode: {e}"))?;
                Ok(StateItem::PendingVerification {
                    channel_id,
                    request,
                })
            }
            1 => {
                let secret_id = self
                    .secret_id
                    .ok_or_else(|| "PendingRecovery requires secret_id".to_string())?
                    .parse::<u64>()
                    .map_err(|e| format!("secret_id not a decimal u64: {e}"))?;
                let version = self
                    .version
                    .ok_or_else(|| "PendingRecovery requires version".to_string())?;
                let raw_shares = self
                    .shares
                    .ok_or_else(|| "PendingRecovery requires shares".to_string())?;
                let mut shares = Vec::with_capacity(raw_shares.len());
                if let Some(channels) = self.share_channels {
                    if channels.len() != raw_shares.len() {
                        return Err(format!(
                            "PendingRecovery has {} shares but {} share_channels",
                            raw_shares.len(),
                            channels.len()
                        ));
                    }
                    for (i, (blob, channel)) in raw_shares.into_iter().zip(channels).enumerate() {
                        let response = GetShareResponseMessage::decode(blob.as_slice())
                            .map_err(|e| format!("GetShareResponseMessage[{i}] decode: {e}"))?;
                        let channel_id = channel
                            .parse::<ChannelId>()
                            .map_err(|e| format!("share_channels[{i}] not a decimal u64: {e}"))?;
                        shares.push(CollectedShare {
                            channel_id,
                            response,
                        });
                    }
                }
                let pending = self
                    .pending
                    .unwrap_or_default()
                    .iter()
                    .map(|c| c.parse::<ChannelId>())
                    .collect::<Result<_, _>>()
                    .map_err(|e| format!("pending not a decimal u64: {e}"))?;
                let started_at = self
                    .started_at
                    .map(|s| s.parse::<u64>())
                    .transpose()
                    .map_err(|e| format!("started_at not a decimal u64: {e}"))?
                    .unwrap_or(0);
                Ok(StateItem::PendingRecovery {
                    secret_id,
                    version,
                    shares,
                    pending,
                    started_at,
                })
            }
            2 => {
                let channel_id_str = self
                    .channel_id
                    .ok_or_else(|| "PendingUnpair requires channel_id".to_string())?;
                let channel_id = channel_id_str
                    .parse::<ChannelId>()
                    .map_err(|e| format!("channel_id not a decimal u64: {e}"))?;
                let started_at_str = self
                    .started_at
                    .ok_or_else(|| "PendingUnpair requires started_at".to_string())?;
                let started_at = started_at_str
                    .parse::<u64>()
                    .map_err(|e| format!("started_at not a decimal u64: {e}"))?;
                Ok(StateItem::PendingUnpair {
                    channel_id,
                    started_at,
                    drop_on_rejection: self.drop_on_rejection.unwrap_or(false),
                })
            }
            3 => {
                let version = self
                    .version
                    .ok_or_else(|| "SharingRound requires version".to_string())?;
                let started_at_str = self
                    .started_at
                    .ok_or_else(|| "SharingRound requires started_at".to_string())?;
                let started_at = started_at_str
                    .parse::<u64>()
                    .map_err(|e| format!("started_at not a decimal u64: {e}"))?;
                let pending = parse_channel_id_set(self.pending, "pending")?;
                let confirmed = parse_channel_id_set(self.confirmed, "confirmed")?;
                let failed = parse_channel_id_set(self.failed, "failed")?;
                let pending_replicas =
                    parse_replica_id_set(self.pending_replicas, "pending_replicas")?;
                let synced_replicas =
                    parse_replica_id_set(self.synced_replicas, "synced_replicas")?;
                let behind_replicas =
                    parse_replica_id_set(self.behind_replicas, "behind_replicas")?;
                Ok(StateItem::SharingRound(Box::new(SharingRoundState {
                    version,
                    pending,
                    confirmed,
                    failed,
                    pending_replicas,
                    synced_replicas,
                    behind_replicas,
                    started_at,
                    keep_version: self.keep_version,
                    threshold: self.threshold,
                    threshold_met: self.threshold_met,
                })))
            }
            4 => {
                let local_version = self
                    .local_version
                    .or(self.version)
                    .ok_or_else(|| "PendingReplicaDiscovery requires local_version".to_string())?;
                let started_at = self
                    .started_at
                    .ok_or_else(|| "PendingReplicaDiscovery requires started_at".to_string())?
                    .parse::<u64>()
                    .map_err(|e| format!("started_at not a decimal u64: {e}"))?;
                let pending = parse_replica_id_set(self.pending_replicas, "pending_replicas")?;
                let mut reported = HashMap::new();
                for entry in self.reported.unwrap_or_default() {
                    let id = entry
                        .replica_id
                        .parse::<ReplicaId>()
                        .map_err(|e| format!("reported.replica_id: {e}"))?;
                    reported.insert(id, entry.version);
                }
                Ok(StateItem::PendingReplicaDiscovery {
                    local_version,
                    pending,
                    reported,
                    started_at,
                })
            }
            other => Err(format!("unknown StateKind: {other}")),
        }
    }
}

/// One member's answer in an in-flight catch-up. A nested record rather than
/// a packed string so the pair stays self-describing for every binding.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct ReplicaDiscoveryReport {
    pub replica_id: String,
    pub version: u32,
}

impl From<&StateItem> for StateItemRecord {
    fn from(v: &StateItem) -> Self {
        match v {
            StateItem::PendingVerification {
                channel_id,
                request,
            } => Self {
                kind: 0,
                channel_id: Some(channel_id.to_string()),
                secret_id: None,
                version: None,
                started_at: None,
                local_version: None,
                bytes: Some(request.encode_to_vec()),
                shares: None,
                share_channels: None,
                pending: None,
                confirmed: None,
                failed: None,
                pending_replicas: None,
                synced_replicas: None,
                behind_replicas: None,
                reported: None,
                keep_version: None,
                threshold: None,
                threshold_met: None,
                drop_on_rejection: None,
            },
            StateItem::PendingRecovery {
                secret_id,
                version,
                shares,
                pending,
                started_at,
            } => Self {
                kind: 1,
                channel_id: None,
                secret_id: Some(secret_id.to_string()),
                version: Some(*version),
                started_at: Some(started_at.to_string()),
                local_version: None,
                bytes: None,
                shares: Some(shares.iter().map(|s| s.response.encode_to_vec()).collect()),
                share_channels: Some(shares.iter().map(|s| s.channel_id.to_string()).collect()),
                pending: Some(pending.iter().map(|c| c.to_string()).collect()),
                confirmed: None,
                failed: None,
                pending_replicas: None,
                synced_replicas: None,
                behind_replicas: None,
                reported: None,
                keep_version: None,
                threshold: None,
                threshold_met: None,
                drop_on_rejection: None,
            },
            StateItem::PendingUnpair {
                channel_id,
                started_at,
                drop_on_rejection,
            } => Self {
                kind: 2,
                channel_id: Some(channel_id.to_string()),
                secret_id: None,
                version: None,
                started_at: Some(started_at.to_string()),
                local_version: None,
                bytes: None,
                shares: None,
                share_channels: None,
                pending: None,
                confirmed: None,
                failed: None,
                pending_replicas: None,
                synced_replicas: None,
                behind_replicas: None,
                reported: None,
                keep_version: None,
                threshold: None,
                threshold_met: None,
                drop_on_rejection: drop_on_rejection.then_some(true),
            },
            StateItem::PendingReplicaDiscovery {
                local_version,
                pending,
                reported,
                started_at,
            } => Self {
                kind: 4,
                channel_id: None,
                secret_id: None,
                version: None,
                started_at: Some(started_at.to_string()),
                local_version: Some(*local_version),
                bytes: None,
                shares: None,
                share_channels: None,
                pending: None,
                confirmed: None,
                failed: None,
                pending_replicas: Some(pending.iter().map(|r| r.to_string()).collect()),
                synced_replicas: None,
                behind_replicas: None,
                reported: Some(
                    reported
                        .iter()
                        .map(|(id, version)| ReplicaDiscoveryReport {
                            replica_id: id.to_string(),
                            version: *version,
                        })
                        .collect(),
                ),
                keep_version: None,
                threshold: None,
                threshold_met: None,
                drop_on_rejection: None,
            },
            StateItem::SharingRound(round) => Self {
                kind: 3,
                channel_id: None,
                secret_id: None,
                version: Some(round.version),
                started_at: Some(round.started_at.to_string()),
                local_version: None,
                bytes: None,
                shares: None,
                share_channels: None,
                pending: Some(round.pending.iter().map(|c| c.to_string()).collect()),
                confirmed: Some(round.confirmed.iter().map(|c| c.to_string()).collect()),
                failed: Some(round.failed.iter().map(|c| c.to_string()).collect()),
                pending_replicas: Some(
                    round
                        .pending_replicas
                        .iter()
                        .map(|r| r.to_string())
                        .collect(),
                ),
                synced_replicas: Some(
                    round
                        .synced_replicas
                        .iter()
                        .map(|r| r.to_string())
                        .collect(),
                ),
                behind_replicas: Some(
                    round
                        .behind_replicas
                        .iter()
                        .map(|r| r.to_string())
                        .collect(),
                ),
                reported: None,
                keep_version: round.keep_version,
                threshold: round.threshold,
                threshold_met: round.threshold_met,
                drop_on_rejection: None,
            },
        }
    }
}

fn parse_replica_id_set(
    raw: Option<Vec<String>>,
    field: &str,
) -> Result<HashSet<ReplicaId>, String> {
    raw.unwrap_or_default()
        .into_iter()
        .map(|s| {
            s.parse::<ReplicaId>()
                .map_err(|e| format!("{field} entry: {e}"))
        })
        .collect()
}

fn parse_channel_id_set(
    raw: Option<Vec<String>>,
    field: &str,
) -> Result<HashSet<ChannelId>, String> {
    raw.ok_or_else(|| format!("SharingRound requires {field}"))?
        .into_iter()
        .map(|s| {
            s.parse::<ChannelId>()
                .map_err(|e| format!("{field} entry not a decimal u64: {e}"))
        })
        .collect()
}

#[cfg(test)]
mod tests;
