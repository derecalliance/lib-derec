// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Pairing handshake: contact → pair request → pair response, plus the
//! PrePair leg used by [`derec_proto::ContactMode::HashedKeys`] contacts.
//!
//! # The two legs
//!
//! [`pair`] is the handshake proper; [`pre_pair`] is the round that fetches
//! key material a contact did not carry. Which one a contact takes is decided
//! by [`handle`] and [`start`] here, not by whoever asked to pair, and the
//! helpers both legs share stay in this module.
//!
//! The legs answer the same questions, so they use the same names —
//! [`pair::accept`] and [`pre_pair::accept`] both accept what arrived on their
//! leg. Callers name the leg they mean rather than reading a suffix.
//!
//! [`handle`] below covers both legs, because a `PrePairRequest` can arrive
//! encrypted like any other body. It is not the only way into [`pre_pair`]:
//! PrePair normally travels in **plaintext**, and that path is dispatched by
//! [`DeRecProtocol::process`](crate::protocol::DeRecProtocol::process) before
//! any decryption is attempted, straight into
//! [`pre_pair::on_request`] and [`pre_pair::on_response`].
//!
//! # Reserved `CommunicationInfo` handling
//!
//! Outbound envelopes carry the local `replica_id` under the reserved
//! `derec.replica_id` key on replica-mode pairings only; any entry the
//! application supplied under the `derec.*` namespace is silently
//! dropped before serialization, since the namespace belongs to the
//! library. Inbound, the reserved entry is pulled out as a typed
//! `Option<u64>` and **stripped from the map handed to the application**
//! so it can neither be observed nor re-transmitted by accident.
//!
//! Presence is validated against the peer's kind:
//!
//! - replica kinds (`ReplicaSource`, `ReplicaDestination`) MUST carry the
//!   key and it MUST parse as a hex `u64` —
//!   [`PairingError::MissingReplicaId`] or [`Error::InvalidInput`]
//!   otherwise.
//! - non-replica kinds (`Owner`, `Helper`) MUST NOT carry it —
//!   [`PairingError::UnexpectedReplicaId`] otherwise. A non-replica
//!   pairing has no business carrying replica identity.
//!
//! Every outbound `PairRequest` / `PairResponse` also carries the four
//! capability keys (`derec.min_protocol_version`, `derec.protocol_version`,
//! `derec.deprecated_below`, `derec.key_rotation`). Inbound, the peer's four
//! keys are kept on the channel record in normalised form, with defaults for
//! any it omitted, so a peer that sent none reads as a 0.x peer. Every other
//! `derec.*` entry is dropped.
//!
//! Absent `CommunicationInfo` implies no reserved entries; replica
//! pairings are refused up-front by the missing-id check.

use super::super::{DeRecEvent, IgnoreReason, SecretKind, SecretValue, now_secs};
use crate::error_codes::classify;
use crate::extensions::advertised_endpoints::AdvertisedEndpoints as _;
use crate::extensions::channel_store::ChannelStoreExt as _;
use crate::extensions::contact_message::ContactMessageExt as _;
use crate::extensions::secret_store::SecretStoreExt as _;
use crate::extensions::sender_kind::SenderKindExt as _;
use crate::primitives::pairing::request::check_parameter_range;
use crate::protocol::context::{Local, PairingConfig};
use crate::protocol::peer_capabilities::{
    Advertisement, PeerCapabilities, rotation_refusal, version_refusal,
};
use crate::protocol::stores::{StoreSet, Stores};
use crate::protocol::types::Transports;
use crate::protocol::types::{
    ChannelQuery, ChannelStatus, HelperFilter, MissingPolicy, ReplicaFilter, ReplicaRole,
};
use crate::protocol::{
    CommunicationInfoOrigin, DeRecChannelStore, DeRecSecretStore, PendingActionKind, obligation,
};
use crate::protocol_version::{self, ProtocolVersion};
use crate::types::ReplicaId;
use crate::{
    Error, PairingError, Result,
    protocol::utils::reserved_keys::{self, is_reserved_key, strip_reserved},
    types::ChannelId,
};
use derec_cryptography::pairing::PairingSecretKeyMaterial;
use derec_proto::communication_info_key_value::Value;
use derec_proto::{
    CommunicationInfo, CommunicationInfoKeyValue, ContactMessage, MessageBody, PairRequestMessage,
    PrePairRequestMessage, SenderKind, StatusEnum,
};
use prost_types::Timestamp;
use std::collections::HashMap;
use std::time::Duration;

pub(in crate::protocol) mod pair;
pub(in crate::protocol) mod pre_pair;
#[cfg(test)]
mod tests;

#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(trace_id = inbound_trace_id, channel_id = channel_id.0))
)]
#[allow(clippy::too_many_arguments)]
pub(in crate::protocol) async fn handle<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    pairing: &PairingConfig<'_>,
    message: &MessageBody,
    channel_id: ChannelId,
    pairing_secret: &PairingSecretKeyMaterial,
    inbound_trace_id: u64,
    peer_version: ProtocolVersion,
) -> Result<Vec<DeRecEvent>> {
    let incompatible = (!protocol_version::accepts(peer_version.major)).then_some(
        Error::IncompatibleProtocolVersion {
            peer_major: peer_version.major,
            peer_minor: peer_version.minor,
        },
    );
    match message {
        MessageBody::PairRequest(request) => {
            if let Some(events) = ignored_if_expired(
                stores,
                local,
                pairing,
                channel_id,
                request.timestamp.as_ref(),
                inbound_trace_id,
            )
            .await?
            {
                return Ok(events);
            }
            require_contact_nonce(stores, local, channel_id, request.nonce).await?;
            if let Some(error) = &incompatible {
                return refuse(
                    stores,
                    local,
                    channel_id,
                    request,
                    StatusEnum::IncompatibleProtocolVersion,
                    obligation::INCOMPATIBLE_VERSION_MEMO,
                    error,
                    inbound_trace_id,
                )
                .await;
            }
            if let Err(err) = check_parameter_range(request, pairing.parameter_range) {
                let err = PairingError::from(err);
                let memo = parameter_range_memo(&err);
                return refuse(
                    stores,
                    local,
                    channel_id,
                    request,
                    StatusEnum::IncompatibleParameterRange,
                    &memo,
                    &Error::from(err),
                    inbound_trace_id,
                )
                .await;
            }
            let peer_kind = request_sender_kind(request)?;
            let (peer_info, peer_replica_id) =
                extract_communication_info(&request.communication_info, peer_kind)?;
            let peer_capabilities = PeerCapabilities::from(&peer_info);
            if let Some(refusal) =
                capability_refusal(stores, local, peer_kind, &peer_capabilities).await?
            {
                return refuse(
                    stores,
                    local,
                    channel_id,
                    request,
                    refusal.status,
                    refusal.memo,
                    &refusal.error,
                    inbound_trace_id,
                )
                .await;
            }
            // A colliding id is refused before the application is asked to
            // confirm anything: the pairing cannot complete, so surfacing an
            // ActionRequired for it would only waste a user's decision.
            if let Some(peer_replica_id) = peer_replica_id
                && replica_id_is_taken(stores, local, peer_replica_id).await?
            {
                return refuse(
                    stores,
                    local,
                    channel_id,
                    request,
                    StatusEnum::ReplicaIdConflict,
                    "replica id already in use by a member of this group",
                    &Error::ReplicaIdConflict {
                        replica_id: peer_replica_id,
                    },
                    inbound_trace_id,
                )
                .await;
            }
            let peer_info = match local
                .judge_peer_info(
                    channel_id,
                    peer_kind,
                    CommunicationInfoOrigin::PairRequest,
                    peer_info,
                )
                .await
            {
                Ok(info) => info,
                Err(error) => {
                    return refuse_rejected_info(
                        stores,
                        local,
                        channel_id,
                        request,
                        error,
                        inbound_trace_id,
                    )
                    .await;
                }
            };
            pair::on_request(local, channel_id, request, peer_info, inbound_trace_id)
        }
        MessageBody::PairResponse(response) => {
            if let Some(error) = incompatible {
                return Err(error);
            }
            pair::on_response(
                stores,
                local,
                pairing,
                channel_id,
                response,
                pairing_secret,
                inbound_trace_id,
            )
            .await
        }
        MessageBody::PrePairRequest(request) => {
            if let Some(events) = ignored_if_expired(
                stores,
                local,
                pairing,
                channel_id,
                request.timestamp.as_ref(),
                inbound_trace_id,
            )
            .await?
            {
                return Ok(events);
            }
            require_contact_nonce(stores, local, channel_id, request.nonce).await?;
            if let Some(error) = &incompatible {
                return refuse_pre_pair(
                    stores,
                    local,
                    channel_id,
                    request,
                    error,
                    inbound_trace_id,
                )
                .await;
            }
            pre_pair::on_request(channel_id, request, inbound_trace_id)
        }
        _ => Err(Error::Invariant(
            "unexpected MessageBody variant in pairing message",
        )),
    }
}

/// Why a pairing on `channel_id` can no longer go on, or `None` while it can.
///
/// The contact is judged by the timestamp this device wrote into it, read
/// from its own stored copy, so its age is measured on this device's clock
/// alone. The request is judged by its own timestamp. A missing timestamp,
/// or no stored contact, cannot show the pairing is fresh and counts as
/// expired.
///
/// An expired contact can never pair again, so its material is dropped here.
/// An expired request leaves the contact in place: the scanner may start
/// again on it.
pub(in crate::protocol) async fn expiry<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    pairing: &PairingConfig<'_>,
    channel_id: ChannelId,
    request_timestamp: Option<&Timestamp>,
) -> Result<Option<PairingError>> {
    let contact_timestamp = match stores
        .secrets
        .load(local.secret_id, channel_id, SecretKind::PairingContact)
        .await?
    {
        Some(SecretValue::PairingContact(contact)) => contact.timestamp,
        _ => None,
    };
    if outlived(contact_timestamp.as_ref(), pairing.lifetime) {
        stores
            .secrets
            .remove_pairing_material(local.secret_id, channel_id)
            .await?;
        return Ok(Some(PairingError::Expired(
            "the contact is older than the pairing lifetime",
        )));
    }
    if outlived(request_timestamp, pairing.lifetime) {
        return Ok(Some(PairingError::Expired(
            "the pairing request is older than the pairing lifetime",
        )));
    }
    Ok(None)
}

/// Refuse a request whose nonce is not the one in the contact this device
/// created on `channel_id`.
///
/// The scanner copies the contact's nonce into every request it sends, so a
/// request carrying another one comes from someone who never saw the contact,
/// such as a party that learned only the channel id from the wire. It is
/// refused before anything is sent or recorded, and the contact stays usable.
/// Without a stored contact there is nothing to compare against; [`expiry`]
/// treats that as an expired pairing.
pub(in crate::protocol) async fn require_contact_nonce<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel_id: ChannelId,
    nonce: u64,
) -> Result<()> {
    if let Some(SecretValue::PairingContact(contact)) = stores
        .secrets
        .load(local.secret_id, channel_id, SecretKind::PairingContact)
        .await?
        && contact.nonce != nonce
    {
        #[cfg(feature = "logging")]
        tracing::warn!(
            channel_id = channel_id.0,
            "pairing request nonce does not match the contact; refusing"
        );
        return Err(PairingError::ProtocolViolation(
            "the request's nonce does not match the contact",
        )
        .into());
    }
    Ok(())
}

/// [`expiry`] for a request that just arrived: an expired one is reported as
/// ignored, before the application is asked anything, and is not answered.
pub(in crate::protocol) async fn ignored_if_expired<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    pairing: &PairingConfig<'_>,
    channel_id: ChannelId,
    request_timestamp: Option<&Timestamp>,
    trace_id: u64,
) -> Result<Option<Vec<DeRecEvent>>> {
    let Some(_reason) = expiry(stores, local, pairing, channel_id, request_timestamp).await? else {
        return Ok(None);
    };
    #[cfg(feature = "logging")]
    tracing::warn!(
        channel_id = channel_id.0,
        reason = %_reason,
        "pairing request ignored"
    );
    Ok(Some(vec![DeRecEvent::MessageIgnored {
        channel_id,
        reason: IgnoreReason::Expired,
        trace_id,
    }]))
}

/// Whether `timestamp` is missing or more than `lifetime` in the past.
fn outlived(timestamp: Option<&Timestamp>, lifetime: Duration) -> bool {
    timestamp.is_none_or(|ts| {
        let created = u64::try_from(ts.seconds).unwrap_or(0);
        now_secs().saturating_sub(created) > lifetime.as_secs()
    })
}

/// The memo sent with an `INCOMPATIBLE_PARAMETER_RANGE` refusal.
///
/// The requester reads it, so its own range (`peer` here) is named first and
/// this device's range is the accepted one.
fn parameter_range_memo(err: &PairingError) -> String {
    match err {
        PairingError::IncompatibleParameterRange {
            field,
            local_min,
            local_max,
            peer_min,
            peer_max,
        } => format!(
            "`{field}` range [{peer_min}, {peer_max}] does not overlap \
             the accepted range [{local_min}, {local_max}]"
        ),
        _ => "parameter range does not overlap the accepted range".to_owned(),
    }
}

/// Answer a `PairRequest` whose communication info the application's
/// validator refused with `REJECTED` and the validator's reason as memo. Any
/// other error is returned as it is.
pub(super) async fn refuse_rejected_info<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel_id: ChannelId,
    request: &PairRequestMessage,
    error: Error,
    trace_id: u64,
) -> Result<Vec<DeRecEvent>> {
    let Error::CommunicationInfoRejected { reason, .. } = &error else {
        return Err(error);
    };
    let memo = reason.clone();
    refuse(
        stores,
        local,
        channel_id,
        request,
        StatusEnum::Rejected,
        &memo,
        &error,
        trace_id,
    )
    .await
}

/// Refuse a `PairRequest` under a protocol rule: send the requester a
/// `PairResponse` carrying `status` and `memo`, and report the refusal as
/// [`DeRecEvent::PairingRefused`]. No channel is created.
///
/// The contact stays open. A pairing request is not authenticated, so
/// anyone holding the contact can send one that is refused; dropping the
/// pairing secret here would leave the intended peer's request undecryptable.
/// The contact still closes when a pairing on it completes, when the
/// application rejects a request on it, or when it outlives
/// [`Timeouts::pairing`](crate::protocol::types::Timeouts::pairing).
///
/// `error` is the local reason for the refusal. Its code and description
/// are reported on the event and never sent to the requester.
///
/// Once the refusal was handed to the transport it is reported as sent. A
/// failure of that send follows as a [`DeRecEvent::RequestFailed`] with
/// `responded: true`.
#[allow(clippy::too_many_arguments)]
async fn refuse<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel_id: ChannelId,
    request: &PairRequestMessage,
    status: StatusEnum,
    memo: &str,
    error: &Error,
    trace_id: u64,
) -> Result<Vec<DeRecEvent>> {
    let after =
        pair::send_refusal(stores, local, channel_id, request, status, memo, trace_id).await?;
    let mut events = vec![DeRecEvent::PairingRefused {
        channel_id,
        status: status as i32,
        memo: memo.to_owned(),
        error_code: classify(error).1.name().to_owned(),
        message: error.to_string(),
    }];
    if let Some(error) = after {
        events.push(obligation::request_failed(
            channel_id,
            PendingActionKind::Pairing,
            true,
            status as i32,
            memo,
            &error,
            None,
        ));
    }
    Ok(events)
}

/// Refuse a `PrePairRequest` from a peer whose protocol version this device
/// does not accept: answer it with a `PrePairResponse` carrying
/// `INCOMPATIBLE_PROTOCOL_VERSION` and report it as
/// [`DeRecEvent::PairingRefused`].
pub(in crate::protocol) async fn refuse_pre_pair<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel_id: ChannelId,
    request: &PrePairRequestMessage,
    error: &Error,
    trace_id: u64,
) -> Result<Vec<DeRecEvent>> {
    let status = StatusEnum::IncompatibleProtocolVersion;
    let memo = obligation::INCOMPATIBLE_VERSION_MEMO;
    pre_pair::reject(stores, local, channel_id, request, status, memo, trace_id).await?;
    Ok(vec![DeRecEvent::PairingRefused {
        channel_id,
        status: status as i32,
        memo: memo.to_owned(),
        error_code: classify(error).1.name().to_owned(),
        message: error.to_string(),
    }])
}

#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(trace_id = trace_id, channel_id = contact.channel_id))
)]
pub(in crate::protocol) async fn start<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    pairing: &PairingConfig<'_>,
    kind: SenderKind,
    contact: ContactMessage,
    peer_communication_info: HashMap<String, String>,
    trace_id: u64,
) -> Result<u64> {
    let replica_id_to_inject = require_replica_id_for_kind(kind, local.replica_id)?;

    if contact.timestamp.is_none() {
        return Err(PairingError::InvalidContactMessage("contact carries no timestamp").into());
    }
    if outlived(contact.timestamp.as_ref(), pairing.lifetime) {
        return Err(PairingError::Expired("the contact is older than the pairing lifetime").into());
    }

    let channel_id = ChannelId(contact.channel_id);

    let endpoints = local
        .policy
        .admit_peer_endpoints(contact.advertised_endpoints())?;

    if contact.requires_pre_pair() {
        pre_pair::start(
            stores,
            local,
            channel_id,
            contact,
            peer_communication_info,
            endpoints,
            kind,
            trace_id,
        )
        .await
    } else {
        pair::start(
            stores,
            local,
            pairing,
            channel_id,
            contact,
            peer_communication_info,
            endpoints,
            kind,
            replica_id_to_inject,
            trace_id,
        )
        .await
    }
}

fn build_communication_info(
    info: &HashMap<String, String>,
    replica_id_to_inject: Option<u64>,
    advertisement: Advertisement,
) -> CommunicationInfo {
    let mut entries: Vec<_> = info
        .iter()
        .filter(|(k, _)| !is_reserved_key(k))
        .filter(|(_, v)| !v.trim().is_empty())
        .map(|(k, v)| CommunicationInfoKeyValue {
            key: k.to_owned(),
            value: Some(Value::StringValue(v.to_owned())),
        })
        .collect();

    if let Some(id) = replica_id_to_inject {
        entries.push(CommunicationInfoKeyValue {
            key: reserved_keys::DEREC_REPLICA_ID_KEY.to_owned(),
            value: Some(Value::StringValue(reserved_keys::encode_replica_id(id))),
        });
    }

    entries.extend(CommunicationInfo::from(advertisement).communication_info_entries);

    CommunicationInfo {
        communication_info_entries: entries,
    }
}

/// What a peer advertised in a pairing message, read from its reserved
/// entries alone.
///
/// The scanner needs the contact creator's version before it derives the
/// channel key, which comes before the rest of the response is judged by
/// [`extract_communication_info`]; both read the same entries the same way.
fn advertised_capabilities(info: &Option<CommunicationInfo>) -> PeerCapabilities {
    let entries: HashMap<String, String> = info
        .iter()
        .flat_map(|info| &info.communication_info_entries)
        .filter_map(|e| match &e.value {
            Some(Value::StringValue(s)) => Some((e.key.to_owned(), s.trim().to_owned())),
            _ => None,
        })
        .collect();
    PeerCapabilities::from(&entries)
}

fn extract_communication_info(
    info: &Option<CommunicationInfo>,
    peer_kind: SenderKind,
) -> Result<(HashMap<String, String>, Option<u64>)> {
    let Some(info) = info.as_ref() else {
        if peer_kind.is_replica() {
            return Err(PairingError::MissingReplicaId {
                sender_kind: peer_kind,
            }
            .into());
        }
        return Ok((PeerCapabilities::default().into(), None));
    };

    let mut free_form: HashMap<String, String> = HashMap::new();
    let mut capabilities: HashMap<String, String> = HashMap::new();
    let mut peer_replica_id: Option<u64> = None;

    for e in &info.communication_info_entries {
        let Some(Value::StringValue(s)) = &e.value else {
            continue;
        };
        let trimmed = s.trim();
        if trimmed.is_empty() {
            continue;
        }

        if e.key == reserved_keys::DEREC_REPLICA_ID_KEY {
            peer_replica_id = Some(reserved_keys::decode_replica_id(trimmed)?);
            continue;
        }
        if is_reserved_key(&e.key) {
            capabilities.insert(e.key.to_owned(), trimmed.to_owned());
            continue;
        }
        free_form.insert(e.key.to_owned(), trimmed.to_owned());
    }

    // The peer's four capability entries are kept in normalised form, with
    // defaults for whatever it did not state or stated unreadably.
    free_form.extend(PeerCapabilities::from(&capabilities));

    match (peer_kind.is_replica(), peer_replica_id.is_some()) {
        (true, false) => Err(PairingError::MissingReplicaId {
            sender_kind: peer_kind,
        }
        .into()),
        (false, true) => Err(PairingError::UnexpectedReplicaId {
            sender_kind: peer_kind,
        }
        .into()),
        _ => Ok((free_form, peer_replica_id)),
    }
}

/// This device's `communication_info` as its own roster row carries it.
///
/// The same entries a peer keeps after [`extract_communication_info`]: the
/// reserved keys and blank values a peer would drop never reach the roster.
pub(in crate::protocol) fn own_communication_info(local: &Local<'_>) -> HashMap<String, String> {
    local
        .communication_info
        .iter()
        .filter(|(k, v)| !is_reserved_key(k) && !v.trim().is_empty())
        .map(|(k, v)| (k.to_owned(), v.trim().to_owned()))
        .collect()
}

/// Record a pairing this device *initiates*, until its response arrives.
///
/// Every kind writes the same `Pending` [`HelperChannel`](crate::protocol::types::HelperChannel) placeholder at the
/// contact's channel, carrying the peer's role, the endpoints and the
/// `communication_info` to record for it. That is all the response handler
/// needs: the local kind is the counterpart of the peer's, and a replica
/// peer's `replica_id`, unknown until the response, goes on the row written
/// then. Nothing is put in the replica roster: a pairing in flight is not
/// group membership, and this device's own row is written only when a
/// replica pairing is confirmed (see [`claim_own_member`]).
async fn persist_start_record<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel_id: ChannelId,
    peer_endpoints: Transports,
    peer_communication_info: HashMap<String, String>,
    own_kind: SenderKind,
) -> Result<()> {
    use crate::protocol::types::{ChannelRecord, HelperChannel};
    stores
        .channels
        .save(
            local.secret_id,
            ChannelRecord::Helper(HelperChannel {
                channel_id,
                transports: peer_endpoints,
                communication_info: strip_reserved(&peer_communication_info),
                peer_role: own_kind.counterparty(),
                status: ChannelStatus::Pending,
                created_at: now_secs(),
                weight: 1,
            }),
        )
        .await?;
    Ok(())
}

/// Write this device's own row into the replica roster, on the group channel
/// `channel_id`, as `role`.
///
/// Called when a replica pairing is confirmed: the first confirmed pairing
/// fixes the group's channel. A device that already holds a `Paired` own row
/// is in a group, and keeps that row — a later pairing admits a joiner on an
/// ephemeral channel, and moving this row onto it would redefine the group's
/// channel, and with it the group key, on every admission. Any other own row
/// is replaced.
pub(in crate::protocol) async fn claim_own_member<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel_id: ChannelId,
    role: ReplicaRole,
) -> Result<()> {
    use crate::protocol::types::{ChannelRecord, ReplicaMember};
    let replica_id = local.replica_id.ok_or(Error::ReplicaIdNotConfigured)?;

    let holds_a_group = stores
        .channels
        .replicas_matching(
            local.secret_id,
            ReplicaFilter {
                ids: vec![replica_id],
                status: vec![ChannelStatus::Paired],
                ..Default::default()
            },
        )
        .await?
        .into_iter()
        .next()
        .is_some();
    if holds_a_group {
        return Ok(());
    }

    stores
        .channels
        .save(
            local.secret_id,
            ChannelRecord::Replica(ReplicaMember {
                channel_id,
                replica_id,
                transports: local.own_endpoints()?,
                communication_info: own_communication_info(local),
                role,
                status: ChannelStatus::Paired,
                created_at: now_secs(),
                handover_channel: None,
            }),
        )
        .await?;
    Ok(())
}

/// Refuse to start a pairing on a channel this device already uses.
///
/// The channel identifier is chosen by whoever created the contact, and a
/// replica group's identifier travels in the clear on every envelope of the
/// group. A channel is in use while it holds a key, while any replica member
/// is recorded on it, or while a helper record on it is past `Pending`. A
/// `Pending` helper record alone is an unfinished pairing on the same
/// contact, which a new start replaces.
///
/// A start also refuses a channel this device created a contact on, with
/// [`Error::ContactInUse`]. The contact a device created and the contact it
/// scanned are stored in the same slot, under the contact's channel, and
/// only a scan writes a helper record there. Pairing material with no helper
/// record is therefore this device's own contact, and scanning over it would
/// replace that contact, and with it the mode and the timestamp its pairing
/// is judged by.
async fn reject_start_on_channel_in_use<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel_id: ChannelId,
) -> Result<()> {
    let helper_record = stores
        .channels
        .load(local.secret_id, ChannelQuery::Helper { channel_id })
        .await?;
    let helper_in_use = helper_record
        .as_ref()
        .is_some_and(|record| record.status() != ChannelStatus::Pending);
    let replica_in_use = stores
        .channels
        .replicas_matching(local.secret_id, ReplicaFilter::default())
        .await?
        .iter()
        .any(|member| member.channel_id == channel_id);
    let key_in_use = stores
        .secrets
        .load(local.secret_id, channel_id, SecretKind::SharedKey)
        .await?
        .is_some();

    if helper_in_use || replica_in_use || key_in_use {
        return Err(Error::ChannelAlreadyPaired { channel_id });
    }
    if helper_record.is_none() && holds_pairing_material(stores, local, channel_id).await? {
        return Err(Error::ContactInUse { channel_id });
    }
    Ok(())
}

/// Whether a contact or its key material is stored under `channel_id`.
async fn holds_pairing_material<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel_id: ChannelId,
) -> Result<bool> {
    for kind in [SecretKind::PairingContact, SecretKind::PairingSecret] {
        if stores
            .secrets
            .load(local.secret_id, channel_id, kind)
            .await?
            .is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn require_replica_id_for_kind(
    local_kind: SenderKind,
    configured_replica_id: Option<ReplicaId>,
) -> Result<Option<u64>> {
    if !local_kind.is_replica() {
        return Ok(None);
    }
    configured_replica_id
        .map(|id| Some(id.get()))
        .ok_or(Error::ReplicaIdNotConfigured)
}

/// Whether `candidate` is already held in this group: by this device itself
/// or by a member it knows.
///
/// This device's own id is compared directly, because its own row may not be
/// stored yet: a device writes it only once a pairing is confirmed, so on a
/// first pairing the roster is empty on both ends. A peer announcing our own
/// id is the common collision, since both ends are usually configured by the
/// same person.
async fn replica_id_is_taken<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    candidate: u64,
) -> Result<bool> {
    if local.replica_id.is_some_and(|own| own.get() == candidate) {
        return Ok(true);
    }
    Ok(!stores
        .channels
        .replicas_matching(
            local.secret_id,
            ReplicaFilter {
                ids: vec![ReplicaId::new(candidate).expect("non-zero replica id")],
                ..Default::default()
            },
        )
        .await?
        .is_empty())
}

/// A pairing refused under a capability rule: the status and memo the peer is
/// sent, and the local reason reported to the application.
pub(super) struct CapabilityRefusal {
    pub(super) status: StatusEnum,
    pub(super) memo: &'static str,
    pub(super) error: Error,
}

/// Why this device cannot pair with a peer of `peer_kind` that advertised
/// `peer`, or `None` while it can.
///
/// The protocol minimum is judged first (`INCOMPATIBLE_PROTOCOL_VERSION`),
/// then key rotation, including a peer below 1.0 joining a group whose keys
/// have moved (`INCOMPATIBLE_KEY_ROTATION`). The same judgement runs when a
/// `PairRequest` arrives, again when the application accepts it, since a
/// publication in between can move the group's keys, and when the
/// `PairResponse` arrives on the initiator.
pub(super) async fn capability_refusal<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    peer_kind: SenderKind,
    peer: &PeerCapabilities,
) -> Result<Option<CapabilityRefusal>> {
    if let Some(error) = version_refusal(peer) {
        return Ok(Some(CapabilityRefusal {
            status: StatusEnum::IncompatibleProtocolVersion,
            memo: obligation::INCOMPATIBLE_VERSION_MEMO,
            error,
        }));
    }
    let group_rotated = joins_rotated_group(stores, local, peer_kind, peer).await?;
    Ok(
        rotation_refusal(local.key_rotation, peer, group_rotated).map(|error| CapabilityRefusal {
            status: StatusEnum::IncompatibleKeyRotation,
            memo: obligation::INCOMPATIBLE_KEY_ROTATION_MEMO,
            error: Error::from(error),
        }),
    )
}

/// Whether a peer that predates key rotation is joining a group whose keys
/// have already moved: a replica below 1.0 pairing while this device holds a
/// key ring past epoch 0 on any channel of the secret. Such a peer drops the
/// epoch it is sent, so it could never take part. A 1.0 peer follows the epoch
/// whatever its own setting.
async fn joins_rotated_group<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    peer_kind: SenderKind,
    peer: &PeerCapabilities,
) -> Result<bool> {
    if !peer_kind.is_replica() || peer.is_1_0_or_later() {
        return Ok(false);
    }
    let secret_id = local.secret_id;
    let mut channel_ids: Vec<ChannelId> = stores
        .channels
        .helpers_matching(secret_id, HelperFilter::default())
        .await?
        .into_iter()
        .map(|helper| helper.channel_id)
        .collect();
    channel_ids.extend(
        stores
            .channels
            .replicas_matching(secret_id, ReplicaFilter::default())
            .await?
            .into_iter()
            .map(|member| member.channel_id),
    );
    channel_ids.sort_unstable();
    channel_ids.dedup();
    let rings = stores
        .secrets
        .key_rings_many(secret_id, &channel_ids, MissingPolicy::Skip)
        .await?;
    Ok(rings
        .iter()
        .any(|(_, ring)| ring.as_ref().is_some_and(|ring| ring.epoch() > 0)))
}

fn request_sender_kind(request: &PairRequestMessage) -> Result<SenderKind> {
    SenderKind::try_from(request.sender_kind).map_err(|_| {
        PairingError::InvalidPairRequestMessage("unknown sender_kind on PairRequest").into()
    })
}
