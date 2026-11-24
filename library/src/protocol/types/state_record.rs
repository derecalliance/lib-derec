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
//! Gated on `serde` because it exists only to be serialized; `wasm32` gets it
//! unconditionally since the WASM store shim always needs it.

use super::{CollectedShare, StateItem, StateKey};
use crate::protocol::types::SharingRoundState;
use crate::types::{ChannelId, ReplicaId};
use derec_proto::GetShareResponseMessage;
use derec_proto::VerifyShareRequestMessage;
use prost::Message;
use std::collections::HashMap;
use std::collections::HashSet;

/// JSON-on-the-wire shape of a [`StateKey`]. `kind` matches
/// [`crate::protocol::StateKind`]:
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
                channel_id: Some(channel_id.0.to_string()),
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
                channel_id: Some(channel_id.0.to_string()),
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
/// [`crate::protocol::StateKind`] (identical numbering to [`StateKeyRecord::kind`]):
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
///   settles it on the shares it holds
/// - `2` = PendingUnpair — `channel_id`, `started_at` (stringified u64
///   unix-seconds), `drop_on_rejection` (`true` when the channel is dropped
///   whatever the Helper answers; absent when `false`)
/// - `3` = SharingRound — `version`, `pending`, `confirmed`, `failed`
///   (each channel-id set is stringified u64s), `started_at`
///   (stringified u64 unix-seconds), `keep_version` (the older version every
///   Helper was told to keep, a plain number; absent when the round sent no
///   share), `threshold` (the threshold the
///   round split at, a plain number; absent when not recorded)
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
    /// round is judged against the builder's threshold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<u32>,
    /// PendingUnpair only: `true` when the channel is dropped whatever the
    /// Helper answers. Absent when `false`, and on rows written before 0.1.0,
    /// which decode as `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_on_rejection: Option<bool>,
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
                channel_id: Some(channel_id.0.to_string()),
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
                share_channels: Some(shares.iter().map(|s| s.channel_id.0.to_string()).collect()),
                pending: Some(pending.iter().map(|c| c.0.to_string()).collect()),
                confirmed: None,
                failed: None,
                pending_replicas: None,
                synced_replicas: None,
                behind_replicas: None,
                reported: None,
                keep_version: None,
                threshold: None,
                drop_on_rejection: None,
            },
            StateItem::PendingUnpair {
                channel_id,
                started_at,
                drop_on_rejection,
            } => Self {
                kind: 2,
                channel_id: Some(channel_id.0.to_string()),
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
                pending_replicas: Some(pending.iter().map(|r| r.0.to_string()).collect()),
                synced_replicas: None,
                behind_replicas: None,
                reported: Some(
                    reported
                        .iter()
                        .map(|(id, version)| ReplicaDiscoveryReport {
                            replica_id: id.0.to_string(),
                            version: *version,
                        })
                        .collect(),
                ),
                keep_version: None,
                threshold: None,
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
                pending: Some(round.pending.iter().map(|c| c.0.to_string()).collect()),
                confirmed: Some(round.confirmed.iter().map(|c| c.0.to_string()).collect()),
                failed: Some(round.failed.iter().map(|c| c.0.to_string()).collect()),
                pending_replicas: Some(
                    round
                        .pending_replicas
                        .iter()
                        .map(|r| r.0.to_string())
                        .collect(),
                ),
                synced_replicas: Some(
                    round
                        .synced_replicas
                        .iter()
                        .map(|r| r.0.to_string())
                        .collect(),
                ),
                behind_replicas: Some(
                    round
                        .behind_replicas
                        .iter()
                        .map(|r| r.0.to_string())
                        .collect(),
                ),
                reported: None,
                keep_version: round.keep_version,
                threshold: round.threshold,
                drop_on_rejection: None,
            },
        }
    }
}

/// Decode a replica-id set. An absent field is an empty set, not an error:
/// the replica leg postdates the helper one, so a row written by an older
/// build carries no member state and has none to recover.
fn parse_replica_id_set(
    raw: Option<Vec<String>>,
    field: &str,
) -> Result<HashSet<ReplicaId>, String> {
    raw.unwrap_or_default()
        .into_iter()
        .map(|s| {
            s.parse::<u64>()
                .map_err(|e| format!("{field} entry not a decimal u64: {e}"))
                .and_then(|v| {
                    ReplicaId::try_from(v)
                        .map_err(|e| format!("{field} entry is not a valid replica_id: {e}"))
                })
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
            s.parse::<u64>()
                .map(ChannelId)
                .map_err(|e| format!("{field} entry not a decimal u64: {e}"))
        })
        .collect()
}

impl StateItemRecord {
    pub fn into_item(self) -> Result<StateItem, String> {
        match self.kind {
            0 => {
                let channel_id_str = self
                    .channel_id
                    .ok_or_else(|| "PendingVerification requires channel_id".to_string())?;
                let channel_id = channel_id_str
                    .parse::<u64>()
                    .map(ChannelId)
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
                            .parse::<u64>()
                            .map(ChannelId)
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
                    .map(|c| c.parse::<u64>().map(ChannelId))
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
                    .parse::<u64>()
                    .map(ChannelId)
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
                        .parse::<u64>()
                        .map_err(|e| format!("reported.replica_id not a decimal u64: {e}"))
                        .and_then(|v| {
                            ReplicaId::try_from(v)
                                .map_err(|e| format!("reported.replica_id invalid: {e}"))
                        })?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ChannelId, ReplicaId};

    fn every_kind() -> Vec<StateItem> {
        vec![
            StateItem::PendingVerification {
                channel_id: ChannelId(7),
                request: VerifyShareRequestMessage::default(),
            },
            StateItem::PendingRecovery {
                secret_id: 11,
                version: 3,
                shares: Vec::new(),
                pending: [ChannelId(4)].into_iter().collect(),
                started_at: 100,
            },
            StateItem::PendingUnpair {
                channel_id: ChannelId(9),
                started_at: 100,
                drop_on_rejection: false,
            },
            StateItem::PendingReplicaDiscovery {
                local_version: 5,
                pending: [ReplicaId(21)].into_iter().collect(),
                reported: [(ReplicaId(22), 6)].into_iter().collect(),
                started_at: 100,
            },
            StateItem::SharingRound(Box::new(SharingRoundState {
                version: 4,
                pending: Default::default(),
                confirmed: Default::default(),
                failed: Default::default(),
                pending_replicas: Default::default(),
                synced_replicas: Default::default(),
                behind_replicas: Default::default(),
                started_at: 100,
                keep_version: None,
                threshold: None,
            })),
            StateItem::PendingUnpair {
                channel_id: ChannelId(10),
                started_at: 100,
                drop_on_rejection: true,
            },
        ]
    }

    #[test]
    fn an_item_carries_exactly_its_keys_fields() {
        for item in every_kind() {
            let record = StateItemRecord::from(&item);
            let key = StateKeyRecord::from(&item.key());
            assert_eq!(record.kind, key.kind, "{item:?}");
            assert_eq!(record.channel_id, key.channel_id, "channel_id of {item:?}");
            assert_eq!(record.secret_id, key.secret_id, "secret_id of {item:?}");
            assert_eq!(record.version, key.version, "version of {item:?}");
        }
    }

    #[test]
    fn a_recovery_row_round_trips_with_the_channel_of_each_share() {
        let response = |version| GetShareResponseMessage {
            secret_id: 11,
            version,
            ..Default::default()
        };
        let item = StateItem::PendingRecovery {
            secret_id: 11,
            version: 3,
            shares: vec![
                CollectedShare {
                    channel_id: ChannelId(u64::MAX),
                    response: response(3),
                },
                CollectedShare {
                    channel_id: ChannelId(5),
                    response: response(3),
                },
            ],
            pending: [ChannelId(6), ChannelId(u64::MAX - 1)]
                .into_iter()
                .collect(),
            started_at: 1_700_000_000,
        };
        let json = serde_json::to_string(&StateItemRecord::from(&item)).expect("encodes");
        let back: StateItemRecord = serde_json::from_str(&json).expect("decodes");
        match back.into_item().expect("valid row") {
            StateItem::PendingRecovery {
                shares,
                pending,
                started_at,
                ..
            } => {
                let channels: Vec<ChannelId> = shares.iter().map(|s| s.channel_id).collect();
                assert_eq!(channels, vec![ChannelId(u64::MAX), ChannelId(5)]);
                assert!(shares.iter().all(|s| s.response == response(3)));
                assert_eq!(
                    pending,
                    [ChannelId(6), ChannelId(u64::MAX - 1)]
                        .into_iter()
                        .collect()
                );
                assert_eq!(started_at, 1_700_000_000);
            }
            other => panic!("decoded as {other:?}"),
        }
    }

    #[test]
    fn a_recovery_row_without_share_channels_decodes_as_nothing_collected() {
        let blob = GetShareResponseMessage::default().encode_to_vec();
        let record: StateItemRecord = serde_json::from_value(serde_json::json!({
            "kind": 1,
            "secret_id": "11",
            "version": 3,
            "shares": [blob],
        }))
        .expect("a row written before share_channels existed parses");
        match record.into_item().expect("valid row") {
            StateItem::PendingRecovery { shares, .. } => assert!(shares.is_empty()),
            other => panic!("decoded as {other:?}"),
        }
    }

    /// A row written before a recovery tracked who was asked decodes as none
    /// pending, sent at `0`: the next sweep settles it on the shares it holds.
    #[test]
    fn a_recovery_row_without_pending_decodes_as_due() {
        let record: StateItemRecord = serde_json::from_value(serde_json::json!({
            "kind": 1,
            "secret_id": "11",
            "version": 3,
            "shares": [],
            "share_channels": [],
        }))
        .expect("a row written before pending existed parses");
        match record.into_item().expect("valid row") {
            StateItem::PendingRecovery {
                pending,
                started_at,
                ..
            } => {
                assert!(pending.is_empty());
                assert_eq!(started_at, 0);
            }
            other => panic!("decoded as {other:?}"),
        }
    }

    #[test]
    fn a_recovery_row_whose_channels_do_not_match_its_shares_is_rejected() {
        let blob = GetShareResponseMessage::default().encode_to_vec();
        let record: StateItemRecord = serde_json::from_value(serde_json::json!({
            "kind": 1,
            "secret_id": "11",
            "version": 3,
            "shares": [blob.clone(), blob],
            "share_channels": ["1"],
        }))
        .expect("parses");
        assert!(record.into_item().is_err());
    }

    #[test]
    fn a_catch_up_row_round_trips() {
        let item = &every_kind()[3];
        let json = serde_json::to_string(&StateItemRecord::from(item)).expect("encodes");
        let back: StateItemRecord = serde_json::from_str(&json).expect("decodes");
        match back.into_item().expect("valid row") {
            StateItem::PendingReplicaDiscovery {
                local_version,
                pending,
                reported,
                started_at,
            } => {
                assert_eq!(local_version, 5);
                assert!(pending.contains(&ReplicaId(21)));
                assert_eq!(reported.get(&ReplicaId(22)), Some(&6));
                assert_eq!(started_at, 100);
            }
            other => panic!("decoded as {other:?}"),
        }
    }

    #[test]
    fn a_catch_up_row_from_before_0_0_6_still_decodes() {
        let json =
            r#"{"kind":4,"version":5,"started_at":"100","pending_replicas":["21"],"reported":[]}"#;
        let row: StateItemRecord = serde_json::from_str(json).expect("decodes");
        assert!(matches!(
            row.into_item(),
            Ok(StateItem::PendingReplicaDiscovery {
                local_version: 5,
                ..
            })
        ));
    }

    #[test]
    fn a_sharing_round_row_round_trips_its_keep_version() {
        let round = SharingRoundState {
            version: 4,
            pending: [ChannelId(u64::MAX)].into_iter().collect(),
            confirmed: Default::default(),
            failed: Default::default(),
            pending_replicas: Default::default(),
            synced_replicas: Default::default(),
            behind_replicas: Default::default(),
            started_at: 100,
            keep_version: Some(2),
            threshold: None,
        };
        let item = StateItem::SharingRound(Box::new(round.clone()));
        let json = serde_json::to_string(&StateItemRecord::from(&item)).expect("encodes");
        let back: StateItemRecord = serde_json::from_str(&json).expect("decodes");
        match back.into_item().expect("valid row") {
            StateItem::SharingRound(decoded) => assert_eq!(*decoded, round),
            other => panic!("decoded as {other:?}"),
        }
    }

    #[test]
    fn a_sharing_round_row_with_a_keep_list_decodes_without_a_keep_version() {
        let json = r#"{"kind":3,"version":4,"started_at":"100","pending":["7"],"confirmed":[],"failed":[],"pending_replicas":[],"synced_replicas":[],"behind_replicas":[],"keep_list":[2,4]}"#;
        let row: StateItemRecord = serde_json::from_str(json).expect("decodes");
        match row.into_item().expect("valid row") {
            StateItem::SharingRound(round) => {
                assert_eq!(round.keep_version, None);
                assert!(round.pending.contains(&ChannelId(7)));
            }
            other => panic!("decoded as {other:?}"),
        }
    }

    #[test]
    fn a_pending_unpair_row_carries_drop_on_rejection_only_when_set() {
        let item = |drop_on_rejection| StateItem::PendingUnpair {
            channel_id: ChannelId(9),
            started_at: 100,
            drop_on_rejection,
        };
        let set = serde_json::to_value(StateItemRecord::from(&item(true))).expect("encodes");
        assert_eq!(set["drop_on_rejection"], true, "{set}");
        let unset = serde_json::to_value(StateItemRecord::from(&item(false))).expect("encodes");
        assert!(unset.get("drop_on_rejection").is_none(), "{unset}");

        let older: StateItemRecord =
            serde_json::from_str(r#"{"kind":2,"channel_id":"9","started_at":"100"}"#)
                .expect("decodes");
        assert!(matches!(
            older.into_item().expect("valid row"),
            StateItem::PendingUnpair {
                drop_on_rejection: false,
                ..
            }
        ));
    }

    #[test]
    fn a_sharing_round_row_round_trips_its_threshold() {
        let round = SharingRoundState {
            version: 4,
            pending: [ChannelId(7)].into_iter().collect(),
            confirmed: Default::default(),
            failed: Default::default(),
            pending_replicas: Default::default(),
            synced_replicas: Default::default(),
            behind_replicas: Default::default(),
            started_at: 100,
            keep_version: None,
            threshold: Some(3),
        };
        let item = StateItem::SharingRound(Box::new(round.clone()));
        let json = serde_json::to_value(StateItemRecord::from(&item)).expect("encodes");
        assert_eq!(json["threshold"], 3, "{json}");
        let back: StateItemRecord = serde_json::from_value(json).expect("decodes");
        match back.into_item().expect("valid row") {
            StateItem::SharingRound(decoded) => assert_eq!(*decoded, round),
            other => panic!("decoded as {other:?}"),
        }
    }

    #[test]
    fn a_sharing_round_row_without_a_threshold_decodes_as_none() {
        let json = r#"{"kind":3,"version":4,"started_at":"100","pending":["7"],"confirmed":[],"failed":[]}"#;
        let row: StateItemRecord = serde_json::from_str(json).expect("decodes");
        match row.into_item().expect("valid row") {
            StateItem::SharingRound(round) => assert_eq!(round.threshold, None),
            other => panic!("decoded as {other:?}"),
        }
        let round = SharingRoundState {
            version: 4,
            pending: Default::default(),
            confirmed: Default::default(),
            failed: Default::default(),
            pending_replicas: Default::default(),
            synced_replicas: Default::default(),
            behind_replicas: Default::default(),
            started_at: 100,
            keep_version: None,
            threshold: None,
        };
        let json = serde_json::to_value(StateItemRecord::from(&StateItem::SharingRound(Box::new(
            round,
        ))))
        .expect("encodes");
        assert!(json.get("threshold").is_none(), "{json}");
    }

    #[test]
    fn a_pending_unpair_row_round_trips_drop_on_rejection() {
        for drop_on_rejection in [false, true] {
            let item = StateItem::PendingUnpair {
                channel_id: ChannelId(u64::MAX),
                started_at: 100,
                drop_on_rejection,
            };
            let json = serde_json::to_value(StateItemRecord::from(&item)).expect("encodes");
            assert_eq!(
                json.get("drop_on_rejection").is_some(),
                drop_on_rejection,
                "written only when set: {json}"
            );
            let back: StateItemRecord = serde_json::from_value(json).expect("decodes");
            assert!(matches!(
                back.into_item(),
                Ok(StateItem::PendingUnpair { drop_on_rejection: d, .. }) if d == drop_on_rejection
            ));
        }
    }

    #[test]
    fn a_pending_unpair_row_without_the_flag_keeps_the_channel_on_rejection() {
        let json = r#"{"kind":2,"channel_id":"9","started_at":"100"}"#;
        let row: StateItemRecord = serde_json::from_str(json).expect("decodes");
        assert!(matches!(
            row.into_item(),
            Ok(StateItem::PendingUnpair {
                drop_on_rejection: false,
                ..
            })
        ));
    }

    /// Bindings forward state rows verbatim, so every per-kind requirement
    /// is enforced here: a missing required field or an unknown kind is
    /// refused, never defaulted.
    #[test]
    fn a_row_missing_what_its_kind_requires_is_refused() {
        for json in [
            r#"{"kind":0,"bytes":[]}"#,
            r#"{"kind":0,"channel_id":"7"}"#,
            r#"{"kind":1,"version":3,"shares":[]}"#,
            r#"{"kind":1,"secret_id":"11","shares":[]}"#,
            r#"{"kind":1,"secret_id":"11","version":3}"#,
            r#"{"kind":2,"started_at":"100"}"#,
            r#"{"kind":2,"channel_id":"9"}"#,
            r#"{"kind":3,"started_at":"100","pending":[],"confirmed":[],"failed":[]}"#,
            r#"{"kind":3,"version":2,"started_at":"100","confirmed":[],"failed":[]}"#,
            r#"{"kind":4,"started_at":"100"}"#,
            r#"{"kind":4,"local_version":5}"#,
            r#"{"kind":9}"#,
        ] {
            let row: StateItemRecord = serde_json::from_str(json).expect("parses");
            assert!(row.into_item().is_err(), "{json} must be refused");
        }
    }
}
