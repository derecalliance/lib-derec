// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! What a handler needs to know beyond the stores: who this device is, and
//! which exchange it is answering.
//!
//! Three groupings, split by how long each stays true rather than by which
//! flow uses it. [`Local`] is fixed for the life of a protocol instance,
//! [`Exchange`] describes one request/response pair on one channel, and
//! [`PairingConfig`] carries what a peer is told at pairing time and is
//! meaningless outside it.

use crate::protocol::KeyRotation;
use crate::protocol::obligation::Obligation;
use crate::protocol::types::Transports;
use crate::protocol::utils::reserved_keys::{is_reserved_key, strip_reserved};
use crate::protocol_version::ProtocolVersion;
use crate::transport::TransportPolicy;
use crate::types::ChannelId;
use crate::types::ReplicaId;
use crate::{Error, Result};
use derec_proto::ParameterRange;
use derec_proto::SenderKind;
use derec_proto::TransportProtocol;
use derec_types::traits::{
    CommunicationInfoOrigin, DeRecCommunicationInfoValidator, ReceivedCommunicationInfo,
};
use std::collections::HashMap;
use std::time::Duration;

/// Identity and configuration constant for the lifetime of a protocol
/// instance.
///
/// Every handler takes this whether or not it reads all of its fields, for the
/// same reason it takes every store: the shape of a signature should not
/// encode which values a flow happens to need today.
pub(crate) struct Local<'a> {
    /// The single secret this protocol instance manages.
    ///
    /// `recovery::start` is the one flow this does not settle: it recovers a
    /// *different* instance's secret, so it reads this for the local side and
    /// takes the target id separately.
    pub(crate) secret_id: u64,
    /// This device's group identity, or `None` when replica flows are off.
    ///
    /// Handlers previously spelled this `local_replica_id` on the group paths
    /// and `replica_id` on the pairing paths; both were always
    /// `DeRecProtocol::replica_id`.
    pub(crate) replica_id: Option<ReplicaId>,
    /// Every endpoint this device advertises, in preference order. Never
    /// empty — `build()` refuses a builder with none, and
    /// `set_own_transports` refuses an empty list.
    pub(crate) own_transports: &'a [TransportProtocol],
    /// Which peer-supplied endpoint schemes this device will accept.
    pub(crate) policy: TransportPolicy,
    /// The free-form contact details this device advertises: told to a peer
    /// at pairing, and published as this device's own row in the replica
    /// roster.
    pub(crate) communication_info: &'a HashMap<String, String>,
    /// The limits this device enforces as a helper.
    ///
    /// `None` means no check: every share size is accepted. `Some(range)`
    /// is this device's own configured [`derec_proto::ParameterRange`];
    /// only its `min_share_size`/`max_share_size` fields are enforced here,
    /// against the bytes of an incoming `StoreShareRequest`. The frequency
    /// fields are checked for overlap at pairing but enforced by the
    /// application's share store, not read from this field.
    pub(crate) parameter_range: Option<&'a ParameterRange>,
    /// Whether this device advances channel keys: helper channels in each
    /// sharing round that reaches the threshold, the group channel on each
    /// publish to replicas.
    pub(crate) key_rotation: KeyRotation,
    /// The lowest protocol version this device advertises: the higher of the
    /// supported floor and the application's own floor.
    pub(crate) min_protocol_version: ProtocolVersion,
    /// The application's check on the communication info a peer sends, or
    /// `None` to store every peer's entries as received.
    pub(crate) communication_info_validator: Option<&'a dyn DeRecCommunicationInfoValidator>,
}

impl Local<'_> {
    /// This device's primary endpoint — the one a peer is told to answer on
    /// when only a single address fits the wire field.
    pub(crate) fn primary(&self) -> &TransportProtocol {
        &self.own_transports[0]
    }

    /// This device's endpoints, as a channel record holds them.
    pub(crate) fn own_endpoints(&self) -> Result<Transports> {
        Transports::new(self.own_transports.to_vec())
            .map_err(|_| Error::Invariant("this device's own transports are never empty"))
    }

    /// This device's own row, as a
    /// [`ReplicaFilter::exclude`](crate::protocol::types::ChannelFilter::exclude)
    /// list.
    ///
    /// Empty when replica flows are off, which excludes nothing — correctly,
    /// since a device with no group identity holds no row to leave out.
    pub(crate) fn exclude_self(&self) -> Vec<ReplicaId> {
        self.replica_id.into_iter().collect()
    }

    /// Hold a peer's communication info to the application's
    /// [`DeRecCommunicationInfoValidator`], when one is set.
    ///
    /// `info` is what is about to be stored for the peer. Its free-form
    /// entries are what the validator judges, and its answer replaces them;
    /// the reserved `derec.*` entries are kept as they are, and any reserved
    /// key in the answer is dropped. A refusal is
    /// [`Error::CommunicationInfoRejected`].
    pub(crate) async fn judge_peer_info(
        &self,
        channel_id: ChannelId,
        peer_kind: SenderKind,
        origin: CommunicationInfoOrigin,
        info: HashMap<String, String>,
    ) -> Result<HashMap<String, String>> {
        let Some(validator) = self.communication_info_validator else {
            return Ok(info);
        };
        let (reserved, entries): (HashMap<_, _>, HashMap<_, _>) =
            info.into_iter().partition(|(k, _)| is_reserved_key(k));
        let received = ReceivedCommunicationInfo {
            channel_id,
            peer_kind,
            origin,
            entries,
        };
        let kept = validator.validate(received).await.map_err(|rejected| {
            Error::CommunicationInfoRejected {
                channel_id,
                reason: rejected.reason,
            }
        })?;
        let mut judged = strip_reserved(&kept);
        judged.extend(reserved);
        Ok(judged)
    }
}

/// One request/response exchange on one channel.
///
/// Split from [`Local`] because a channel is not instance-wide: the flows
/// that open one (`start`, `restore`, `tear_down`) have no channel or key
/// yet, and folding these in would make all three fields `Option` and lie
/// about every one of them.
pub(crate) struct Exchange<'a> {
    pub(crate) channel_id: ChannelId,
    /// The key this exchange's messages are encrypted under, with its epoch.
    pub(crate) key: &'a crate::protocol::ChannelKey,
    /// The correlation token for this exchange.
    ///
    /// One field for what handlers spelled two ways: `inbound_trace_id` when
    /// echoing a request's token back, `trace_id` when stamping one on an
    /// outbound envelope. It is the same token either way, and carrying it
    /// here is what stops a new call site from forgetting it.
    pub(crate) trace_id: u64,
    /// The response the exchange's request is owed, when it is a request.
    /// Every response to it is sent through
    /// [`deliver`](crate::protocol::obligation::deliver) with this, so it is
    /// answered once.
    pub(crate) obligation: Option<&'a Obligation>,
}

/// What one [`DeRecProtocol::start`](crate::protocol::DeRecProtocol::start)
/// call needs to address and identify itself.
///
/// A round is every request a single `start` dispatches. Both fields are
/// properties of the round rather than of any one request in it, which is why
/// they travel together: every target is told the same place to reply, and
/// every target is sent the same token.
///
/// Split from [`Exchange`] because that describes an exchange already under
/// way — it has a `channel_id` and a key. A round has neither when it begins,
/// and a fan-out never has just one.
pub(crate) struct Round<'a> {
    /// The endpoints a peer should answer on, or empty to let it use the
    /// endpoints recorded at pairing. Governed by
    /// [`with_auto_reply_to`](crate::protocol::DeRecProtocolBuilder::with_auto_reply_to);
    /// pairing ignores it, carrying its endpoints in its own field instead.
    pub(crate) reply_to: &'a [TransportProtocol],
    /// The correlation token every request in this round carries, and that
    /// each peer echoes on its response. Drawn once per `start`, so a
    /// fan-out is one trace rather than one per target.
    pub(crate) trace_id: u64,
}

/// What a peer is validated against at pairing time.
///
/// Separate from [`Local`] because it is read by the pairing entry points
/// alone; the other flows would carry a field they can never use.
pub(crate) struct PairingConfig<'a> {
    pub(crate) parameter_range: Option<&'a ParameterRange>,
    /// How old a contact or a pairing request may be and still pair. See
    /// [`Timeouts::pairing`](crate::protocol::types::Timeouts::pairing).
    pub(crate) lifetime: Duration,
}

/// Borrow a [`DeRecProtocol`]'s identity into a [`Local`].
///
/// Reads `unsafe_connection` directly rather than calling `transport_policy()`:
/// that method borrows the whole protocol, which would collide with the
/// store borrows [`borrow_stores!`](crate::protocol::stores::borrow_stores)
/// takes in the same call. Copying one `bool` field keeps the two disjoint.
///
/// [`DeRecProtocol`]: crate::protocol::DeRecProtocol
macro_rules! local {
    ($protocol:expr) => {
        $crate::protocol::context::Local {
            secret_id: $protocol.secret_id,
            replica_id: $protocol.replica_id,
            own_transports: &$protocol.own_transports,
            policy: $crate::transport::TransportPolicy::new($protocol.unsafe_connection),
            communication_info: &$protocol.communication_info,
            parameter_range: $protocol.parameter_range.as_ref(),
            key_rotation: $protocol.key_rotation,
            min_protocol_version: $crate::protocol_version::at_least_min_supported(
                $protocol.min_protocol_version,
            ),
            communication_info_validator: $protocol.communication_info_validator.as_deref(),
        }
    };
}

/// Borrow a [`DeRecProtocol`]'s pairing-time configuration.
///
/// [`DeRecProtocol`]: crate::protocol::DeRecProtocol
macro_rules! pairing_config {
    ($protocol:expr) => {
        $crate::protocol::context::PairingConfig {
            parameter_range: $protocol.parameter_range.as_ref(),
            lifetime: $protocol.timeouts.pairing,
        }
    };
}

pub(crate) use local;
pub(crate) use pairing_config;
