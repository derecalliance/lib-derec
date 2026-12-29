// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The pairing leg: `PairRequest` → `PairResponse`.
//!
//! Reached directly by an [`InlineKeys`](derec_proto::ContactMode::InlineKeys)
//! contact, whose key material is already in hand, and by a
//! [`HashedKeys`](derec_proto::ContactMode::HashedKeys) or
//! [`NoKeys`](derec_proto::ContactMode::NoKeys) contact once
//! [`pre_pair`](super::pre_pair) has fetched it. Both arrive here the
//! same way, so nothing below reads the contact mode.

use crate::derec_message::apply_trace_id;
use crate::extensions::advertised_endpoints::AdvertisedEndpoints as _;
use crate::extensions::channel_store::ChannelStoreExt as _;
use crate::extensions::secret_store::SecretStoreExt as _;
use crate::extensions::sender_kind::SenderKindExt as _;
use crate::primitives::unpairing::request::produce as produce_unpair_request;
use crate::protocol::context::{Local, PairingConfig};
use crate::protocol::peer_capabilities::PeerCapabilities;
use crate::protocol::stores::{StoreSet, Stores};
use crate::protocol::types::PairingKeyMaterialExt;
use crate::protocol::types::Transports;
use crate::protocol::types::{ChannelQuery, ChannelStatus, ReplicaFilter};
use crate::protocol::utils::reserved_keys::strip_reserved;
use crate::protocol::{
    ChannelKey, CommunicationInfoOrigin, DeRecChannelStore, DeRecEvent, DeRecSecretStore,
    DeRecTransport, PairingKeyMaterial, PendingAction, PendingActionKind, SecretKind, SecretValue,
    now_secs, obligation,
};
use crate::types::ReplicaId;
use crate::{
    Error, Result,
    derec_message::{DeRecMessageBuilder, current_timestamp},
    primitives::pairing::{request, response},
    types::ChannelId,
};
use derec_cryptography::pairing::PairingSecretKeyMaterial;
use derec_proto::{
    ContactMessage, ContactMode, DeRecResult, MessageBody, PairRequestMessage, PairResponseMessage,
    SenderKind, StatusEnum, TransportProtocol,
};
use prost::Message;
use std::collections::HashMap;

/// The memo of the unpair that closes a pairing refused because the sender's
/// protocol minimum is above what the recipient speaks.
const REFUSED_VERSION_MEMO: &str =
    "the sender requires a newer protocol version than this device's";

/// The memo of the unpair that closes a pairing refused because the sender
/// requires key rotation and the recipient cannot follow it.
const REFUSED_ROTATION_MEMO: &str =
    "the sender requires key rotation, which this device cannot follow";

/// Accept an inbound `PairRequest`: answer it and keep the peer's record.
///
/// The peer's capabilities are judged again first, as on arrival; a peer this
/// device can no longer pair with is refused with the same status, reported
/// as [`DeRecEvent::PairingRefused`], and no record of it is kept.
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(trace_id = trace_id, channel_id = channel_id.0))
)]
pub(in crate::protocol) async fn accept<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    pairing: &PairingConfig<'_>,
    channel_id: ChannelId,
    request: &PairRequestMessage,
    kind: SenderKind,
    trace_id: u64,
) -> Result<Vec<DeRecEvent>> {
    if let Some(expired) = super::expiry(
        stores,
        local,
        pairing,
        channel_id,
        request.timestamp.as_ref(),
    )
    .await?
    {
        return Err(expired.into());
    }
    super::require_contact_nonce(stores, local, channel_id, request.nonce).await?;

    let secret_id = local.secret_id;
    let replica_id_to_inject = super::require_replica_id_for_kind(kind, local.replica_id)?;

    let peer_sender_kind = super::request_sender_kind(request)?;
    let (peer_communication_info, peer_replica_id) =
        super::extract_communication_info(&request.communication_info, peer_sender_kind)?;

    // The peer was judged when its request arrived, but a publication since
    // then may have moved the group's keys, so it is judged again before it
    // is admitted.
    let peer_capabilities = PeerCapabilities::from(&peer_communication_info);
    if let Some(refusal) =
        super::capability_refusal(stores, local, peer_sender_kind, &peer_capabilities).await?
    {
        return super::refuse(
            stores,
            local,
            channel_id,
            request,
            refusal.status,
            refusal.memo,
            &refusal.error,
            trace_id,
        )
        .await;
    }

    // Judged again for the same reason: the stored record follows the
    // validator as it stands when the pairing is admitted.
    let peer_communication_info = match local
        .judge_peer_info(
            channel_id,
            peer_sender_kind,
            CommunicationInfoOrigin::PairRequest,
            peer_communication_info,
        )
        .await
    {
        Ok(info) => info,
        Err(error) => {
            return super::refuse_rejected_info(
                stores, local, channel_id, request, error, trace_id,
            )
            .await;
        }
    };

    let Some(SecretValue::PairingSecret(pairing_secret)) = stores
        .secrets
        .load(secret_id, channel_id, SecretKind::PairingSecret)
        .await?
    else {
        return Err(Error::Invariant(
            "Pair accept: missing PairingSecret (initiator state lost)",
        ));
    };
    let pairing_secret = pairing_secret.to_secret()?;

    let comm_info = Some(super::build_communication_info(
        local.communication_info,
        replica_id_to_inject,
        local.advertisement(),
    ));
    let resp = if peer_capabilities.binds_pairing_ciphertexts() {
        response::produce(
            channel_id,
            request,
            &pairing_secret,
            comm_info,
            pairing.parameter_range.cloned(),
            local.policy,
        )?
    } else {
        #[allow(deprecated)]
        let legacy = response::produce_legacy(
            channel_id,
            request,
            &pairing_secret,
            comm_info,
            pairing.parameter_range.cloned(),
            local.policy,
        )?;
        legacy
    };

    let new_channel_id = resp.channel_id;

    stores
        .secrets
        .save(
            secret_id,
            new_channel_id,
            SecretValue::SharedKey(resp.shared_key),
        )
        .await?;

    let peer_transport = Transports::new(resp.peer_transports.clone()).map_err(|_| {
        Error::Invariant("a pairing response always admits at least one peer endpoint")
    })?;

    // The contact is still stored at this point — the transient material is
    // dropped further down — so the mode this pairing ran under is readable
    // here.
    let contact_mode = match stores
        .secrets
        .load(secret_id, channel_id, SecretKind::PairingContact)
        .await?
    {
        Some(SecretValue::PairingContact(contact)) => Some(contact.contact_mode),
        _ => None,
    };

    let status = completed_pairing_status(kind, contact_mode);

    persist_peer_record(
        stores,
        local,
        new_channel_id,
        peer_transport,
        peer_communication_info.clone(),
        peer_sender_kind,
        peer_replica_id,
        status,
    )
    .await?;

    let envelope = apply_trace_id(&resp.envelope, trace_id)?;
    let sent = stores
        .transport
        .send(&resp.peer_transports, envelope)
        .await
        .map_err(Error::from);

    // The response was handed to the transport, so the peer may already hold
    // the pairing. The responder's side is already persisted; what follows
    // only drops the transient material, and a failure in it, or in the send
    // itself, is reported after the completion events rather than surfacing
    // as an error the application could answer with a second response.
    let cleaned = drop_transient_material(stores, local, channel_id).await;

    #[cfg(feature = "logging")]
    tracing::info!(
        old_channel_id = channel_id.0,
        new_channel_id = new_channel_id.0,
        "pairing complete (responder side); rotated to long-term channel_id"
    );

    let mut events = pair_completion_events(
        new_channel_id,
        channel_id,
        kind,
        peer_communication_info,
        peer_replica_id,
    );
    if let Err(error) = sent.and(cleaned) {
        events.push(obligation::request_failed(
            new_channel_id,
            PendingActionKind::Pairing,
            true,
            StatusEnum::Ok as i32,
            "",
            &error,
            None,
        ));
    }
    Ok(events)
}

/// Drop what only the handshake on `channel_id` needed: the pairing secret,
/// the contact, and the transient channel row.
async fn drop_transient_material<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel_id: ChannelId,
) -> Result<()> {
    let secret_id = local.secret_id;
    stores
        .secrets
        .remove_pairing_material(secret_id, channel_id)
        .await?;
    stores
        .channels
        .remove(secret_id, ChannelQuery::Helper { channel_id })
        .await?;
    Ok(())
}

#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(trace_id = trace_id, channel_id = channel_id.0))
)]
/// Refuse an inbound `PairRequest` the application rejected, then drop the
/// pairing secret: the application declined this contact, so no later
/// request on it is answered.
///
/// The response carries no `communication_info`: this device is declining the
/// pairing, so disclosing its own identity details to the peer would give away
/// more than the refusal itself.
pub(in crate::protocol) async fn reject<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel_id: ChannelId,
    request: &PairRequestMessage,
    status: StatusEnum,
    memo: &str,
    trace_id: u64,
) -> Result<()> {
    let sent = send_refusal(stores, local, channel_id, request, status, memo, trace_id).await?;
    let cleaned = stores
        .secrets
        .remove(local.secret_id, channel_id, SecretKind::PairingSecret)
        .await
        .map_err(Error::from);
    match sent {
        None => cleaned,
        Some(error) => Err(error),
    }
}

/// Send the refusal of an inbound `PairRequest`. The pairing secret is kept.
///
/// `Err` when the refusal was never handed to the transport. Once it was, the
/// requester may already hold the answer, so a failure of the send itself is
/// returned as `Ok(Some(error))`, for the caller to report after the refusal
/// rather than as an error the application could answer with a second
/// response.
pub(super) async fn send_refusal<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel_id: ChannelId,
    request: &PairRequestMessage,
    status: StatusEnum,
    memo: &str,
    trace_id: u64,
) -> Result<Option<Error>> {
    let peer_transports = local
        .policy
        .admit_peer_endpoints(request.advertised_endpoints())?;

    let timestamp = current_timestamp();

    let response = PairResponseMessage {
        result: Some(DeRecResult {
            status: status as i32,
            memo: memo.to_owned(),
        }),
        nonce: request.nonce,
        communication_info: None,
        parameter_range: None,
        timestamp: Some(timestamp),
        channel_id: 0,
        fingerprint_nonce: None,
    };

    let envelope = DeRecMessageBuilder::pairing()
        .channel_id(channel_id)
        .timestamp(timestamp)
        .message_body(MessageBody::PairResponse(response))
        .trace_id(trace_id)
        .encrypt_pairing(&request.ecies_public_key)?
        .build()?
        .encode_to_vec();

    let sent = stores
        .transport
        .send(&peer_transports, envelope)
        .await
        .map_err(Error::from);

    #[cfg(feature = "logging")]
    tracing::info!("pairing request rejected");

    Ok(sent.err())
}

#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(trace_id = trace_id, channel_id = channel_id.0))
)]
/// Offer an inbound `PairRequest` to the application.
///
/// `peer_communication_info` is the peer's, as the application's validator
/// left it: what the action shows is what accepting it stores.
pub(super) fn on_request(
    local: &Local<'_>,
    channel_id: ChannelId,
    request: &PairRequestMessage,
    peer_communication_info: HashMap<String, String>,
    trace_id: u64,
) -> Result<Vec<DeRecEvent>> {
    let peer_kind = super::request_sender_kind(request)?;

    let kind = peer_kind.counterparty();
    // Called for its error alone: a replica pairing this device cannot
    // complete is refused now rather than after the application has been
    // asked to confirm it. The id it returns is injected at send time, and
    // nothing is sent here. Bound to `_` because `Option` is `must_use`.
    let _ = super::require_replica_id_for_kind(kind, local.replica_id)?;

    let action = PendingAction::pairing(
        channel_id,
        trace_id,
        request.clone(),
        kind,
        strip_reserved(&peer_communication_info),
    );

    Ok(vec![DeRecEvent::ActionRequired { channel_id, action }])
}

/// Completes a pairing this device initiated.
///
/// In a replica pairing, the rekeyed channel becomes the group's channel only
/// when this device is joining its first group. A device already in a group
/// keeps its own roster row on the group's channel: the new channel belongs to
/// the joiner alone, and moving the row would change the group's channel, and
/// with it the group key, on every admission.
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(channel_id = channel_id.0))
)]
pub(super) async fn on_response<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    pairing: &PairingConfig<'_>,
    channel_id: ChannelId,
    response: &PairResponseMessage,
    pairing_secret: &PairingSecretKeyMaterial,
    trace_id: u64,
) -> Result<Vec<DeRecEvent>> {
    let replica_id = local.replica_id;
    let secret_id = local.secret_id;

    let contact = match stores
        .secrets
        .load(secret_id, channel_id, SecretKind::PairingContact)
        .await?
    {
        Some(SecretValue::PairingContact(c)) => c,
        _ => {
            return Err(Error::InvalidInput(
                "no pairing contact stored for channel — start must be called first",
            ));
        }
    };

    // Responder material stored before 1.0 can finish a pairing only through
    // XOR; a contact creator that combined otherwise fails the rekeyed
    // channel id check.
    #[allow(deprecated)]
    let stored_before_1_0 = matches!(pairing_secret, PairingSecretKeyMaterial::LegacyResponder(_));
    let creator = super::advertised_capabilities(&response.communication_info);
    let result = if !stored_before_1_0 && creator.binds_pairing_ciphertexts() {
        response::process(&contact, response, pairing_secret, pairing.parameter_range)?
    } else {
        #[allow(deprecated)]
        let legacy =
            response::process_legacy(&contact, response, pairing_secret, pairing.parameter_range)?;
        legacy
    };

    let new_channel_id = result.channel_id;

    // Every pairing this device initiates left a `HelperChannel` placeholder
    // carrying the peer's role; see `persist_start_record`.
    let helper_placeholder = stores
        .channels
        .load(secret_id, ChannelQuery::Helper { channel_id })
        .await?
        .and_then(|r| r.as_helper().cloned())
        .ok_or(Error::Invariant(
            "no pairing record on pair response — start must be called first",
        ))?;
    let peer_kind = helper_placeholder.peer_role;
    let kind = peer_kind.counterparty();

    let status = completed_pairing_status(kind, Some(contact.contact_mode));

    // Same guard as `on_request`: fail a pairing this device cannot hold up
    // its side of. This leg injects no id, so only the error matters.
    let _ = super::require_replica_id_for_kind(kind, replica_id)?;
    let (peer_communication_info, peer_replica_id) =
        super::extract_communication_info(&response.communication_info, peer_kind)?;

    // The peer's advertisement arrives with this response, so its protocol
    // minimum and key rotation can only be judged here, in the order the
    // request leg judges them.
    let peer_capabilities = PeerCapabilities::from(&peer_communication_info);
    let refusal = super::capability_refusal(stores, local, peer_kind, &peer_capabilities).await?;
    if let Some(super::CapabilityRefusal { error, .. }) = refusal {
        abandon_pairing(stores, local, channel_id).await?;
        let closed = close_refused_pairing(
            stores,
            kind,
            new_channel_id,
            ChannelKey::new(0, result.shared_key),
            &helper_placeholder.transports,
            &error,
            trace_id,
        )
        .await;
        // The close is best effort: the refusal is what the application
        // needs, and the local side is already gone.
        if let Err(_close_error) = closed {
            #[cfg(feature = "logging")]
            tracing::warn!(error = %_close_error, "the refused pairing could not be closed");
        }
        return Err(error);
    }

    // The peer's entries are judged before anything of it is stored. A
    // refusal closes the pairing as a capability refusal does, so the peer
    // drops its side rather than waiting for its expiry sweep.
    let peer_communication_info = match local
        .judge_peer_info(
            channel_id,
            peer_kind,
            CommunicationInfoOrigin::PairResponse,
            peer_communication_info,
        )
        .await
    {
        Ok(info) => info,
        Err(error) => {
            abandon_pairing(stores, local, channel_id).await?;
            let closed = close_refused_pairing(
                stores,
                kind,
                new_channel_id,
                ChannelKey::new(0, result.shared_key),
                &helper_placeholder.transports,
                &error,
                trace_id,
            )
            .await;
            if let Err(_close_error) = closed {
                #[cfg(feature = "logging")]
                tracing::warn!(error = %_close_error, "the refused pairing could not be closed");
            }
            return Err(error);
        }
    };

    // The responder announced its id only now, so this is the first chance to
    // see a collision. Unlike the responder, the initiator has no way to tell
    // the peer — a `PairResponse` is the last leg of the handshake. It stops
    // hard and cleans up its own side; the peer is left holding a pairing
    // channel that its expiry sweep will collect.
    if let Some(peer_replica_id) = peer_replica_id
        && super::replica_id_is_taken(stores, local, peer_replica_id).await?
    {
        abandon_pairing(stores, local, channel_id).await?;
        return Err(Error::ReplicaIdConflict {
            replica_id: peer_replica_id,
        });
    }

    let peer_transport = helper_placeholder.transports.clone();
    let mut merged_info = helper_placeholder.communication_info.clone();
    for (k, v) in &peer_communication_info {
        merged_info.insert(k.clone(), v.clone());
    }

    persist_peer_record(
        stores,
        local,
        new_channel_id,
        peer_transport,
        merged_info,
        peer_kind,
        peer_replica_id,
        status,
    )
    .await?;

    stores
        .secrets
        .save(
            secret_id,
            new_channel_id,
            SecretValue::SharedKey(result.shared_key),
        )
        .await?;

    stores
        .channels
        .remove(secret_id, ChannelQuery::Helper { channel_id })
        .await?;
    stores
        .secrets
        .remove_pairing_material(secret_id, channel_id)
        .await?;

    #[cfg(feature = "logging")]
    tracing::info!(
        old_channel_id = channel_id.0,
        new_channel_id = new_channel_id.0,
        "pairing complete (initiator side); rotated to long-term channel_id"
    );

    Ok(pair_completion_events(
        new_channel_id,
        channel_id,
        kind,
        peer_communication_info,
        peer_replica_id,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn start<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    pairing: &PairingConfig<'_>,
    channel_id: ChannelId,
    contact: ContactMessage,
    peer_communication_info: HashMap<String, String>,
    endpoints: Transports,
    kind: SenderKind,
    replica_id_to_inject: Option<u64>,
    trace_id: u64,
) -> Result<u64> {
    super::reject_start_on_channel_in_use(stores, local, channel_id).await?;

    let comm_info = Some(super::build_communication_info(
        local.communication_info,
        replica_id_to_inject,
        local.advertisement(),
    ));
    let result = request::produce(
        kind,
        local.own_transports.to_vec(),
        &contact,
        comm_info,
        pairing.parameter_range.cloned(),
    )?;

    stores
        .secrets
        .save_many(
            local.secret_id,
            vec![
                (
                    channel_id,
                    SecretValue::PairingSecret(PairingKeyMaterial::from_secret(&result.secret_key)),
                ),
                (
                    channel_id,
                    SecretValue::PairingContact(result.initiator_contact_message),
                ),
            ],
        )
        .await?;

    super::persist_start_record(
        stores,
        local,
        channel_id,
        endpoints.clone(),
        peer_communication_info,
        kind,
    )
    .await?;

    #[cfg(feature = "logging")]
    tracing::info!("pairing request sent");

    let envelope = apply_trace_id(&result.envelope, trace_id)?;
    stores.transport.send(&endpoints, envelope).await?;

    Ok(channel_id.0)
}

/// Tell the responder of a pairing this device refused that the new channel
/// is closed.
///
/// Only an owner sends one: an ordinary unpair of the new channel. A helper
/// has no helper-initiated close in the protocol, and a replica's
/// responder holds the pairing `Pending`, where it ignores messages, so both
/// send nothing. The responder keeps its record until its own failure
/// handling or expiry.
async fn close_refused_pairing<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    own_kind: SenderKind,
    channel_id: ChannelId,
    key: ChannelKey,
    peer_transports: &[TransportProtocol],
    refusal: &Error,
    trace_id: u64,
) -> Result<()> {
    let memo = match refusal {
        Error::IncompatibleProtocolVersion { .. } => REFUSED_VERSION_MEMO,
        Error::CommunicationInfoRejected { reason, .. } => reason.as_str(),
        _ => REFUSED_ROTATION_MEMO,
    };
    if own_kind != SenderKind::Owner {
        return Ok(());
    }
    let unpair = produce_unpair_request(channel_id, memo, &key, &[], None, channel_id)?;
    let envelope = apply_trace_id(&unpair.envelope, trace_id)?;
    stores
        .transport
        .send(peer_transports, envelope)
        .await
        .map_err(Error::from)
}

/// Drop everything this pairing created, leaving no trace of a handshake that
/// cannot complete.
///
/// This device's own member row is removed **only when it is the sole member
/// row** — that means no group existed before this pairing, so the row was
/// created by it and points at a transient channel about to disappear.
/// Leaving it would strand a later publish on a dead channel with no key. A
/// device already in a group keeps its row: that is its identity there, and
/// this failed pairing has no claim on it.
pub(super) async fn abandon_pairing<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel_id: ChannelId,
) -> Result<()> {
    let secret_id = local.secret_id;
    // Unfiltered deliberately: the test below is "am I the group's only
    // member", which is a fact about the whole roster's size.
    let roster = stores
        .channels
        .replicas_matching(secret_id, ReplicaFilter::default())
        .await?;
    if let Some(own) = local.replica_id
        && roster.len() == 1
        && roster[0].replica_id == own
    {
        stores
            .channels
            .remove(
                secret_id,
                ChannelQuery::Replica {
                    channel_id: roster[0].channel_id,
                    replica_id: roster[0].replica_id,
                },
            )
            .await?;
    }

    let _ = stores
        .secrets
        .remove_pairing_material(secret_id, channel_id)
        .await;
    stores
        .channels
        .remove(secret_id, ChannelQuery::Helper { channel_id })
        .await?;
    Ok(())
}

/// Status a channel takes once the handshake completes: `Pending` when the
/// pair must still be confirmed out of band, `Paired` when it is usable
/// immediately.
///
/// Two cases await confirmation.
///
/// Replica pairings always do — two devices claiming the same user are
/// admitted to a group, and the fingerprint is what a human compares to
/// authorise that.
///
/// [`ContactMode::NoKeys`] pairings do as well, whatever the kind. That mode
/// carries neither key material nor a commitment, and its `PrePair` leg is
/// plaintext, so nothing binds the keys the scanner receives to the contact
/// that was delivered out of band — an observer can substitute its own and
/// both sides pair with it. The fingerprint is derived from the *established
/// shared key*, so a substitution yields two different fingerprints; it is
/// therefore the check that plays the role the binding hash plays for
/// [`ContactMode::HashedKeys`], and the channel must not carry secrets until
/// it passes.
///
/// [`ContactMode::InlineKeys`] and [`ContactMode::HashedKeys`] helper
/// pairings are `Paired` at once: the contact itself carries the keys, or a
/// commitment the scanner has already verified them against.
pub(super) fn completed_pairing_status(
    kind: SenderKind,
    contact_mode: Option<i32>,
) -> ChannelStatus {
    let awaits_confirmation = kind.is_replica() || contact_mode == Some(ContactMode::NoKeys as i32);
    if awaits_confirmation {
        ChannelStatus::Pending
    } else {
        ChannelStatus::Paired
    }
}

/// The own endpoints to hand a peer we have chosen to reach at `selected`.
///
/// Selection decides which of the peer's endpoints this side sends to; it says
/// nothing about which of this side's endpoints the peer can send back to.
/// Delivery is push-only in both directions, so an endpoints advertised over a
/// stores.transport the peer does not speak is undeliverable — the response simply
/// never arrives, with no error on either side.
///
/// `selected` was chosen because the peer serves that protocol, which makes it
/// the best available evidence of what the peer can also dial. Advertising the
/// own entry matching it keeps the return leg on the same stores.transport as the
/// outbound one. When this application serves no entry of that protocol the
/// primary endpoints stands, which is the behaviour of a single-stores.transport
/// deployment.
pub(super) fn pair_completion_events(
    channel_id: ChannelId,
    pairing_channel_id: ChannelId,
    kind: SenderKind,
    peer_communication_info: HashMap<String, String>,
    peer_replica_id: Option<u64>,
) -> Vec<DeRecEvent> {
    let mut events = vec![DeRecEvent::PairingCompleted {
        channel_id,
        pairing_channel_id,
        kind,
        peer_communication_info: strip_reserved(&peer_communication_info),
    }];
    if let Some(peer_replica_id) = peer_replica_id {
        events.push(DeRecEvent::ReplicaPaired {
            channel_id,
            peer_replica_id,
        });
    }
    events
}

/// Persist the peer's record for a completed handshake.
///
/// Helper pairings write a [`HelperChannel`](crate::protocol::types::HelperChannel) — that flow is unchanged. Replica
/// pairings write the peer's [`ReplicaMember`](crate::protocol::types::ReplicaMember), which requires its
/// `replica_id`; by this point the peer has announced it.
#[allow(clippy::too_many_arguments)]
pub(super) async fn persist_peer_record<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel_id: ChannelId,
    transports: Transports,
    communication_info: HashMap<String, String>,
    peer_kind: SenderKind,
    peer_replica_id: Option<u64>,
    status: ChannelStatus,
) -> Result<()> {
    use crate::protocol::types::{ChannelRecord, HelperChannel, ReplicaMember, ReplicaRole};
    let record = match ReplicaRole::from_sender_kind(peer_kind) {
        Some(role) => {
            let replica_id = peer_replica_id
                .ok_or(Error::Invariant(
                    "replica pairing completed without the peer's replica_id",
                ))
                .and_then(|id| Ok(ReplicaId::try_from(id)?))?;
            ChannelRecord::Replica(ReplicaMember {
                channel_id,
                replica_id,
                transports,
                communication_info: communication_info.clone(),
                role,
                status,
                created_at: now_secs(),
                handover_channel: None,
            })
        }
        None => ChannelRecord::Helper(HelperChannel {
            channel_id,
            transports,
            communication_info: communication_info.clone(),
            peer_role: peer_kind,
            status,
            created_at: now_secs(),
            weight: 1,
        }),
    };
    stores.channels.save(local.secret_id, record).await?;
    Ok(())
}
