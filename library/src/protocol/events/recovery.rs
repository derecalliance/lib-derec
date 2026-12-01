// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use std::collections::HashMap;

#[cfg(doc)]
use super::DeRecEvent;
use crate::protocol::types::Secret;
use crate::types::ChannelId;

/// A Helper as the recovering owner knows it, named in
/// [`DeRecEvent::RecoveryConflict`] and [`DeRecEvent::RecoveryDisputed`] so
/// the application can tell the owner who is on which side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryHelper {
    /// The channel the Helper answered on.
    pub channel_id: ChannelId,
    /// What the Helper advertised about itself when it paired, as stored on
    /// its channel. Empty when the channel is no longer stored.
    pub communication_info: HashMap<String, String>,
}

/// One secret a recovery reconstructed, reported in
/// [`DeRecEvent::RecoveryConflict`].
#[derive(Clone, Debug, PartialEq)]
pub struct RecoveryCandidate {
    /// The reconstructed secret, decoded as [`DeRecEvent::SecretRecovered`]
    /// would carry it.
    pub secret: Secret,
    /// The Helpers whose shares reconstruct it, in the order their shares
    /// were collected.
    pub supported_by: Vec<RecoveryHelper>,
}

/// Why [`DeRecEvent::RecoverSecretFailed`] reports a Helper that will not
/// contribute a share to the recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecoverFailureReason {
    /// The secret store holds no usable key for the channel, so no request
    /// could be encrypted to the Helper, and nothing is sent.
    NoSharedKey,
    /// A local store or transport failure while preparing or sending the
    /// request; `error` names the cause.
    DispatchFailed,
    /// The Helper did not answer within
    /// [`Timeouts::get_share_response`](crate::protocol::types::Timeouts::get_share_response).
    TimedOut,
}

/// Why [`DeRecEvent::PeerNotRestored`] left a roster entry without a channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NotRestoredReason {
    /// The recovered roster names no endpoint for the peer, so a channel to
    /// it would have nothing to send to. A legacy roster whose single URI had
    /// a scheme this library does not serve decodes this way.
    NoTransports,
    /// The entry is a member of the recovered replica group, and restore
    /// never carries a group forward. Restoring means the owner lost its
    /// devices; any it still has join this one again by pairing, and the
    /// rest are cut off from the helpers when the old helper channels are
    /// retired. The member's name and role are in the recovered
    /// [`Secret`]'s `replicas`, from the
    /// `communication_info` it advertised when it paired.
    ReplicaGroupDropped,
}

/// Why [`DeRecEvent::RecoveryShareCorrupted`] set a helper's share aside.
///
/// Every case means the helper answered with an OK status but a share that
/// cannot be part of the recovered secret. An honest helper never sends one,
/// so each is a sign of storage or transport damage on that helper — or of a
/// compromised helper.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CorruptionReason {
    /// The response carries no decodable share for the requested secret and
    /// version: the share bytes are missing or undecodable, or the share is
    /// bound to another secret or version. Judged on arrival.
    ///
    /// Also covers a share whose committed bytes exceed this device's own
    /// configured `parameter_range.max_share_size` (`0` or no range means
    /// unbounded): it is set aside on size alone, before being parsed, since
    /// the owner holds no proofs to validate it against during recovery.
    Malformed,
    /// The share decodes but its Merkle proof does not open to its own
    /// commitment root — for example a share whose value was altered after it
    /// was split. Judged on arrival.
    InvalidProof,
    /// The share belongs to a group of shares that reconstructs under one
    /// key, but what it reconstructs is not a secret: it does not decode, or
    /// it does not fit the threshold it declares. An honest split never
    /// produces that, so every Helper in the group is reported. Only
    /// judgeable against the other shares, so it is reported with the
    /// recovery's decision.
    Forged,
}
