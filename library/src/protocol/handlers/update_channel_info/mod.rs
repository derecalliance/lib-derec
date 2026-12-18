// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use super::super::{ChannelKey, ChannelRequest, DeRecEvent, KeyRing, MissingPolicy, PendingAction};
use crate::derec_message::{DeRecMessageBuilder, current_timestamp};
use crate::extensions::advertised_endpoints::AdvertisedEndpoints as _;
use crate::extensions::channel_store::ChannelStoreExt as _;
use crate::extensions::communication_info::CommunicationInfoExt as _;
use crate::extensions::derec_result::DeRecResultExt as _;
use crate::extensions::message_body::MessageBodyExt as _;
use crate::extensions::secret_store::SecretStoreExt as _;
use crate::extensions::transport_protocol::TransportProtocolExt as _;
use crate::protocol::context::{Exchange, Local};
use crate::protocol::keychain::KeyRingChain;
use crate::protocol::obligation::{deliver, reported};
use crate::protocol::peer_capabilities::announced_info;
use crate::protocol::stores::{StoreSet, Stores};
use crate::protocol::types::{ChannelQuery, ChannelRecord};
use crate::protocol::utils::reserved_keys::{is_reserved_key, strip_reserved};
use crate::protocol::{CommunicationInfoOrigin, DeRecChannelStore, DeRecTransport};
use crate::{Error, Result, protocol::types::Target, types::ChannelId};
use derec_proto::{
    CommunicationInfo, DeRecResult, MessageBody, StatusEnum, TransportProtocol,
    UpdateChannelInfoRequestMessage, UpdateChannelInfoResponseMessage,
};
use prost::Message;
use std::collections::HashMap;

/// Why an update carrying neither field is refused. Sent to the peer as is:
/// it names the rule the request broke, not a local fault.
const EMPTY_UPDATE: &str =
    "UpdateChannelInfo requires at least one of communication_info or supported_transports";

const EMPTY_UPDATE_ERROR: Error = Error::InvalidInput(EMPTY_UPDATE);

#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(trace_id = exchange.trace_id, channel_id = exchange.channel_id.0))
)]
pub(in crate::protocol) async fn handle<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    exchange: &Exchange<'_>,
    inner: MessageBody,
) -> Result<Vec<DeRecEvent>> {
    match inner {
        MessageBody::UpdateChannelInfoRequest(request) => {
            on_request(stores, local, exchange, request).await
        }
        MessageBody::UpdateChannelInfoResponse(response) => on_response(exchange, &response),
        _ => Err(Error::Invariant(
            "unexpected MessageBody variant in update_channel_info handler",
        )),
    }
}

#[cfg_attr(feature = "logging", tracing::instrument(skip_all, fields(trace_id = trace_id)))]
pub(in crate::protocol) async fn start<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    target: Target,
    communication_info: Option<HashMap<String, String>>,
    own_transports: Vec<TransportProtocol>,
    trace_id: u64,
) -> Result<Vec<DeRecEvent>> {
    if communication_info.is_none() && own_transports.is_empty() {
        return Err(EMPTY_UPDATE_ERROR);
    }

    let channel_ids = stores
        .channels
        .resolve_target(local.secret_id, target)
        .await?;
    if channel_ids.is_empty() {
        return Ok(Vec::new());
    }

    let keys = stores
        .secrets
        .key_rings_many(local.secret_id, &channel_ids, MissingPolicy::Fail)
        .await?;

    let comm_info_proto = communication_info
        .as_ref()
        .map(|info| outgoing_info(local, info));

    let events = dispatch_all(
        stores,
        local,
        keys,
        comm_info_proto,
        own_transports,
        trace_id,
    )
    .await;

    #[cfg(feature = "logging")]
    tracing::info!("update_channel_info requests dispatched");

    Ok(events)
}

#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(trace_id = exchange.trace_id, channel_id = exchange.channel_id.0))
)]
pub(in crate::protocol) async fn accept<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    exchange: &Exchange<'_>,
    request: &UpdateChannelInfoRequestMessage,
) -> Result<Vec<DeRecEvent>> {
    let channel_id = exchange.channel_id;
    let secret_id = local.secret_id;
    let channel = stores
        .channels
        .load(secret_id, ChannelQuery::Helper { channel_id })
        .await?
        .ok_or(Error::InvalidInput(
            "channel id not present in channel store",
        ))?;

    #[cfg(feature = "logging")]
    let communication_info_updated = request.communication_info.is_some();
    #[cfg(feature = "logging")]
    let transport_protocol_updated = !request.supported_transports.is_empty();

    let incoming = match request.communication_info.as_ref() {
        None => None,
        Some(info) => match judge(local, channel_id, &channel, info).await {
            Ok(judged) => Some(judged),
            Err(error) => {
                if let Error::CommunicationInfoRejected { reason, .. } = &error {
                    reject(stores, local, exchange, StatusEnum::Rejected, reason).await?;
                }
                return Err(error);
            }
        },
    };
    let advertised = request.advertised_endpoints();
    let new_transport = if advertised.is_empty() {
        // An update that changes only `communication_info` says nothing
        // about transports, so the stored set is left alone.
        None
    } else {
        Some(local.policy.admit_peer_endpoints(advertised)?)
    };

    // Either record kind can carry an endpoint change; the fields live on the
    // variants rather than the enum.
    let channel = match channel {
        ChannelRecord::Helper(mut h) => {
            if let Some(ci) = &incoming {
                h.communication_info = received_info(&h.communication_info, ci);
            }
            if let Some(tps) = new_transport.clone() {
                h.transports = tps;
            }
            ChannelRecord::Helper(h)
        }
        ChannelRecord::Replica(mut r) => {
            if let Some(ci) = &incoming {
                r.communication_info = received_info(&r.communication_info, ci);
            }
            if let Some(tps) = new_transport {
                r.transports = tps;
            }
            ChannelRecord::Replica(r)
        }
    };

    stores.channels.save(secret_id, channel).await?;

    let timestamp = current_timestamp();
    let response = UpdateChannelInfoResponseMessage {
        result: Some(DeRecResult::ok()),
        timestamp: Some(timestamp),
    };

    let envelope = DeRecMessageBuilder::channel()
        .channel_id(channel_id)
        .timestamp(timestamp)
        .message_body(MessageBody::UpdateChannelInfoResponse(response))
        .trace_id(exchange.trace_id)
        .encrypt(exchange.key)?
        .build()?
        .encode_to_vec();

    let endpoint = stores
        .channels
        .peer_endpoints(secret_id, channel_id)
        .await?;
    let sent = deliver(
        exchange.obligation,
        stores.transport,
        &endpoint,
        envelope,
        StatusEnum::Ok,
        "",
    )
    .await;

    #[cfg(feature = "logging")]
    tracing::info!(
        channel_id = channel_id.0,
        communication_info_updated,
        transport_protocol_updated,
        "update_channel_info applied; Ok response sent"
    );

    reported(
        exchange.obligation,
        vec![DeRecEvent::ChannelInfoUpdated { channel_id }],
        sent,
    )
}

/// The `communication_info` an update carries: the application's free-form
/// entries, without any reserved `derec.` key, and this device's own
/// advertisement, so the peer learns the device's current capabilities.
fn outgoing_info(local: &Local<'_>, info: &HashMap<String, String>) -> CommunicationInfo {
    let mut entries = strip_reserved(info);
    entries.extend(HashMap::<String, String>::from(local.advertisement()));
    CommunicationInfo::from_map(&entries)
}

/// The entries of an update's `info` that can change what is stored for the
/// peer on `channel` (see [`announced_info`]), as the application's validator
/// leaves them.
async fn judge(
    local: &Local<'_>,
    channel_id: ChannelId,
    channel: &ChannelRecord,
    info: &CommunicationInfo,
) -> Result<HashMap<String, String>> {
    let peer_kind = match channel {
        ChannelRecord::Helper(h) => h.peer_role,
        ChannelRecord::Replica(r) => r.role.to_sender_kind(),
    };
    local
        .judge_peer_info(
            channel_id,
            peer_kind,
            CommunicationInfoOrigin::UpdateChannelInfo,
            announced_info(&info.to_map()),
        )
        .await
}

/// The `communication_info` to store for a peer whose update carries
/// `incoming`, given what is `stored` for it.
///
/// The free-form entries are replaced by the update's. The reserved entries
/// are the stored ones, except that those the update states readably (see
/// [`announced_info`]) replace them. The peer's version is never taken from an
/// update: it is raised only by what the peer's authenticated envelopes show.
fn received_info(
    stored: &HashMap<String, String>,
    incoming: &HashMap<String, String>,
) -> HashMap<String, String> {
    let mut info: HashMap<String, String> = stored
        .iter()
        .filter(|(k, _)| is_reserved_key(k))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    info.extend(announced_info(incoming));
    info
}

#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(trace_id = exchange.trace_id, channel_id = exchange.channel_id.0, status = status as i32))
)]
pub(in crate::protocol) async fn reject<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    exchange: &Exchange<'_>,
    status: StatusEnum,
    memo: &str,
) -> Result<()> {
    let timestamp = current_timestamp();
    let mut body = failure_response(status, memo);
    body.set_timestamp(timestamp);
    let envelope = DeRecMessageBuilder::channel()
        .channel_id(exchange.channel_id)
        .timestamp(timestamp)
        .message_body(body)
        .trace_id(exchange.trace_id)
        .encrypt(exchange.key)?
        .build()?
        .encode_to_vec();

    let endpoint = stores
        .channels
        .peer_endpoints(local.secret_id, exchange.channel_id)
        .await?;
    deliver(
        exchange.obligation,
        stores.transport,
        &endpoint,
        envelope,
        status,
        memo,
    )
    .await?;

    #[cfg(feature = "logging")]
    tracing::info!("update_channel_info rejected");

    Ok(())
}

/// The `UpdateChannelInfoResponse` that answers an update with a non-`Ok`
/// `status`; the stored channel is left unchanged.
pub(in crate::protocol) fn failure_response(status: StatusEnum, memo: &str) -> MessageBody {
    MessageBody::UpdateChannelInfoResponse(UpdateChannelInfoResponseMessage {
        result: Some(DeRecResult {
            status: status as i32,
            memo: memo.to_owned(),
        }),
        timestamp: Some(current_timestamp()),
    })
}

/// Receives a peer's update and asks the application to accept it.
///
/// Every announced endpoint must be well-formed. Which of them this device
/// records is decided on acceptance by the transport policy, as in pairing:
/// a peer's endpoints say where the peer listens, not what this device must
/// serve.
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(trace_id = exchange.trace_id, channel_id = exchange.channel_id.0))
)]
async fn on_request<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    exchange: &Exchange<'_>,
    mut request: UpdateChannelInfoRequestMessage,
) -> Result<Vec<DeRecEvent>> {
    if request.communication_info.is_none() && request.supported_transports.is_empty() {
        if let Some(obligation) = exchange.obligation {
            obligation.fail_with(StatusEnum::Fail, EMPTY_UPDATE);
        }
        return Err(EMPTY_UPDATE_ERROR);
    }

    for tp in &request.supported_transports {
        tp.validate()?;
    }

    // The application is offered the entries as its validator left them,
    // which is also what accepting the update stores.
    if let Some(info) = &request.communication_info {
        let channel_id = exchange.channel_id;
        let channel = stores
            .channels
            .load(local.secret_id, ChannelQuery::Helper { channel_id })
            .await?
            .ok_or(Error::InvalidInput(
                "channel id not present in channel store",
            ))?;
        match judge(local, channel_id, &channel, info).await {
            Ok(judged) => request.communication_info = Some(CommunicationInfo::from_map(&judged)),
            Err(error) => {
                // The validator is the application's own decision, so the
                // refusal is sent now rather than left to
                // `auto_respond_on_failure`; it is reported as an answered
                // `RequestFailed`.
                if let Error::CommunicationInfoRejected { reason, .. } = &error {
                    reject(stores, local, exchange, StatusEnum::Rejected, reason).await?;
                }
                return Err(error);
            }
        }
    }

    Ok(vec![DeRecEvent::ActionRequired {
        channel_id: exchange.channel_id,
        action: PendingAction::request(
            exchange.channel_id,
            exchange.trace_id,
            ChannelRequest::UpdateChannelInfo(request),
        )
        .sealed_with(exchange.key),
    }])
}

#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(trace_id = exchange.trace_id, channel_id = exchange.channel_id.0))
)]
fn on_response(
    exchange: &Exchange<'_>,
    response: &UpdateChannelInfoResponseMessage,
) -> Result<Vec<DeRecEvent>> {
    let result = response.result.as_ref().ok_or(Error::Invariant(
        "update_channel_info response missing result",
    ))?;

    if result.status == StatusEnum::Ok as i32 {
        #[cfg(feature = "logging")]
        tracing::info!(
            exchange.channel_id = exchange.channel_id.0,
            "update_channel_info acknowledged"
        );
        Ok(vec![DeRecEvent::ChannelInfoUpdated {
            channel_id: exchange.channel_id,
        }])
    } else {
        #[cfg(feature = "logging")]
        tracing::warn!(
            exchange.channel_id = exchange.channel_id.0,
            status = result.status,
            memo = %result.memo,
            "update_channel_info rejected by peer"
        );
        Ok(vec![DeRecEvent::ChannelInfoUpdateRejected {
            channel_id: exchange.channel_id,
            status: result.status,
            memo: result.memo.clone(),
        }])
    }
}

/// Send an update to every resolved channel, reporting each outcome.
///
/// One event per target, in the order the targets were resolved. A failure is
/// isolated to its own target: it becomes an `UpdateChannelInfoFailed` and the
/// fan-out continues.
async fn dispatch_all<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    keys: Vec<(ChannelId, Option<KeyRing>)>,
    comm_info_proto: Option<CommunicationInfo>,
    own_transports: Vec<TransportProtocol>,
    trace_id: u64,
) -> Vec<DeRecEvent> {
    let mut events = Vec::with_capacity(keys.len());
    for (channel_id, ring) in keys {
        let Some(ring) = ring else {
            events.push(DeRecEvent::UpdateChannelInfoFailed {
                channel_id,
                error: super::NO_USABLE_KEY.to_owned(),
            });
            continue;
        };
        match dispatch_one(
            stores,
            local,
            channel_id,
            &ring.current(),
            comm_info_proto.clone(),
            own_transports.clone(),
            trace_id,
        )
        .await
        {
            Ok(()) => {
                events.push(DeRecEvent::UpdateChannelInfoStarted {
                    channel_id,
                    trace_id,
                });
                #[cfg(feature = "logging")]
                tracing::debug!(
                    channel_id = channel_id.0,
                    has_communication_info = comm_info_proto.is_some(),
                    advertised_transports = own_transports.len(),
                    "update_channel_info request sent"
                );
            }
            Err(e) => {
                events.push(DeRecEvent::UpdateChannelInfoFailed {
                    channel_id,
                    error: e.to_string(),
                });
                #[cfg(feature = "logging")]
                tracing::warn!(
                    channel_id = channel_id.0,
                    error = %e,
                    "update_channel_info dispatch failed"
                );
            }
        }
    }
    events
}

async fn dispatch_one<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel_id: ChannelId,
    key: &ChannelKey,
    communication_info: Option<CommunicationInfo>,
    own_transports: Vec<TransportProtocol>,
    trace_id: u64,
) -> Result<()> {
    let timestamp = current_timestamp();
    let request = UpdateChannelInfoRequestMessage {
        communication_info,
        supported_transports: own_transports,
        timestamp: Some(timestamp),
    };
    let envelope = DeRecMessageBuilder::channel()
        .channel_id(channel_id)
        .timestamp(timestamp)
        .message_body(MessageBody::UpdateChannelInfoRequest(request))
        .trace_id(trace_id)
        .encrypt(key)?
        .build()?
        .encode_to_vec();

    let endpoint = stores
        .channels
        .peer_endpoints(local.secret_id, channel_id)
        .await?;
    stores.transport.send(&endpoint, envelope).await?;
    Ok(())
}

#[cfg(test)]
mod tests;
