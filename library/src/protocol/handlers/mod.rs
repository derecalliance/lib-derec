// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Inbound dispatch, and the per-flow handlers it routes to.
//!
//! Everything arriving at [`DeRecProtocol::process`](crate::protocol::DeRecProtocol::process)
//! lands here once the envelope is decrypted. [`handle`] does only what is
//! the same for every message — apply the transport policy to any endpoint
//! the peer supplied, gate the bodies that name exactly one permitted
//! sender role, then hand the body to the module that owns its flow, and
//! answer the peer if that module failed.
//!
//! **Everything flow-specific belongs to the flow.** A message type that
//! serves both the owner↔helper and the replica-group relationships is
//! decided inside its own handler, not here: that handler reads
//! [`MessageBodyExt::route`](crate::extensions::message_body::MessageBodyExt::route), loads the group
//! member if there is one, applies the role gate its route calls for, and
//! picks what to run. So a failure in store-share is answered in
//! `sharing.rs`, and one in recovery in `recovery.rs`, without going through
//! the dispatcher first.
//!
//! The replica reading of each flow lives in [`replicas`], one file per flow
//! under the same name, so a handler here is the owner↔helper half plus a
//! delegation. A flow with no owner↔helper counterpart lives there whole.
//!
//! Handlers are internal: applications drive flows through
//! [`DeRecFlow`](crate::protocol::DeRecFlow) and observe them through
//! [`DeRecEvent`].

pub(super) mod discovery;
pub(super) mod pairing;
pub(super) mod peer_version;
pub(super) mod recovery;
pub(super) mod replicas;
pub(super) mod restore;
pub(super) mod sharing;
pub(super) mod unpairing;
pub(super) mod update_channel_info;
pub(super) mod verification;

use super::{ChannelKey, DeRecEvent, IgnoreReason};
use crate::derec_message::decode_pairing_payload;
use crate::extensions::channel_store::ChannelStoreExt as _;
use crate::extensions::message_body::{MessageBodyExt as _, Route};
use crate::protocol::types::ChannelQuery;
use crate::protocol::{DeRecChannelStore as _, obligation};
use crate::protocol_version::{self, ProtocolVersion};
use crate::{
    Error, Result,
    protocol::{
        context::{Exchange, Local, PairingConfig},
        obligation::Obligation,
        stores::{StoreSet, Stores},
    },
    types::{ChannelId, ReplicaId},
};
use derec_cryptography::pairing::PairingSecretKeyMaterial;
use derec_primitives::utils::{verify_protocol_version, verify_timestamps};
use derec_proto::{DeRecMessage, MessageBody};

/// The memo a helper sends with `UNKNOWN_SHARE_VERSION` when it is asked to
/// serve or prove a share it does not hold.
const NO_SHARE_FOR_VERSION: &str = "no share stored for this secret and version";

/// The error a fan-out reports for a channel whose shared key or key ring
/// the secret store answered with a value of another kind: no message can be
/// encrypted to it.
const NO_USABLE_KEY: &str = "the secret store holds no usable key for this channel";

/// Route a decrypted channel message to the module that owns its flow.
///
/// Does only the part that is identical for every message: the
/// envelope-vs-inner timestamp binding (a mismatch is
/// [`IgnoreReason::TimestampMismatch`]),
/// the protocol version gate (see
/// [`protocol_version::accepts`]), the peer-supplied endpoint policy check, the role gate for bodies that name exactly one
/// permitted sender (see [`MessageBodyExt::expected_sender_role`](crate::extensions::message_body::MessageBodyExt::expected_sender_role)),
/// the member gate for bodies that name a group member (the member must be
/// recorded on the channel the message arrived on), the hand-off, and the
/// failure router. Which relationship a multi-valued body concerns, and what
/// to run for it, is the owning flow's decision.
///
/// `plaintext` is the message already decrypted under `key`, the key of the
/// epoch the envelope names, so the sender is authenticated. A body that
/// cannot be decoded, or that carries a pairing request the channel cannot
/// carry, is a request owed an answer: an `ErrorResponseMessage` with
/// `FORMAT_ERROR`, sent by the library or handed to the application as a
/// [`DeRecEvent::RequestFailed`] token. A received `ErrorResponseMessage` is
/// reported as [`DeRecEvent::ErrorResponseReceived`] once it passes the
/// timestamp binding, and is never answered.
///
/// A request body builds an [`Obligation`] here, after decryption, so every
/// response to it goes out once. A failure of an answerable request is
/// returned as [`DeRecEvent::RequestFailed`] inside `Ok`, answered by the
/// library or handed to the application as a token (see
/// [`settle`](crate::protocol::obligation::settle)). The gates run before
/// dispatch and their failures are collected rather than returned, so a
/// refusal reaches the router on the same footing as a failure from the flow
/// itself.
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(trace_id = message.trace_id, channel_id = channel_id.0))
)]
pub(super) async fn handle<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    message: &DeRecMessage,
    channel_id: ChannelId,
    plaintext: &[u8],
    key: &ChannelKey,
    auto_respond_on_failure: bool,
) -> Result<Vec<DeRecEvent>> {
    // The sender holds the channel key, so a body that does not decode is
    // still a request owed an answer, though no request type can be named.
    let (inner_message, payload_version) = match MessageBody::decode_versioned(plaintext) {
        Ok(decoded) => decoded,
        Err(error) => {
            let obligation =
                Obligation::undecodable(channel_id, key, message.trace_id, local.policy);
            return Ok(obligation::settle(
                stores,
                local,
                &obligation,
                auto_respond_on_failure,
                Err(Error::ProtobufDecode(error)),
            )
            .await);
        }
    };

    // The sender stamps the envelope and the inner message with one value.
    // A mismatch is dropped before any handler runs, so nothing is stored
    // and nothing, not even a failure response, is sent.
    if verify_timestamps(message.timestamp, inner_message.timestamp().copied()).is_err() {
        return Ok(vec![DeRecEvent::MessageIgnored {
            channel_id,
            reason: IgnoreReason::TimestampMismatch,
            trace_id: message.trace_id,
        }]);
    }

    // The same holds for the protocol version, copied into the payload.
    if verify_protocol_version(message, payload_version).is_err() {
        return Ok(vec![DeRecEvent::MessageIgnored {
            channel_id,
            reason: IgnoreReason::ProtocolVersionMismatch,
            trace_id: message.trace_id,
        }]);
    }

    let inbound_trace_id = message.trace_id;
    let obligation = Obligation::for_body(
        &inner_message,
        channel_id,
        key,
        inbound_trace_id,
        local.policy,
    );
    let exchange = &Exchange {
        channel_id,
        key,
        trace_id: inbound_trace_id,
        obligation: obligation.as_ref(),
    };

    // The gates below reject an authenticated message, so all are failures
    // a peer can be told about. They are collected rather than `?`-ed so the
    // router at the bottom answers them alongside dispatch failures.
    let mut refused: Option<Error> = None;

    // The version is checked first: a peer this device does not speak to has
    // nothing else worth checking.
    if !protocol_version::accepts(message.protocol_version_major) {
        refused = Some(Error::IncompatibleProtocolVersion {
            peer_major: message.protocol_version_major,
            peer_minor: message.protocol_version_minor,
        });
    }

    for endpoint in inner_message.peer_supplied_endpoints() {
        if refused.is_some() {
            break;
        }
        if let Err(e) = local.policy.check_peer(endpoint) {
            refused = Some(e.into());
            break;
        }
    }

    if refused.is_none()
        && let Some(expected) = inner_message.expected_sender_role()
        && let Err(e) = stores
            .channels
            .require_role(local.secret_id, &[channel_id], expected)
            .await
    {
        refused = Some(e);
    }

    // A body naming a group member is read as the replica relationship only
    // on that member's own channel, or on the channel it handed the group
    // over on. The `replica_id` is written by the sender, so on any other
    // channel it is a peer impersonating a member. The one exception is a
    // member this device admitted, still recorded on its pairing channel, now
    // speaking on the group channel under the group key: that proves it holds
    // the handover, so the admission completes. The mirror case, the member
    // that admitted this device reaching it on the group channel, releases
    // the handover channel.
    if refused.is_none()
        && let Route::Replica(author) = inner_message.route()
    {
        match stores
            .channels
            .load_replica_member(local.secret_id, channel_id, author)
            .await
        {
            Ok(member) => {
                if let Err(error) =
                    replicas::sharing::release_handover(stores, local, &member, channel_id).await
                {
                    refused = Some(error);
                }
            }
            Err(e) => {
                match replicas::sharing::complete_handover(stores, local, channel_id, author).await
                {
                    Ok(true) => {}
                    // An acknowledgement on the group channel from a device
                    // no longer in the group has nothing left to apply: a
                    // member removed here may still answer the copy it was
                    // sent before it leaves. A member this device still
                    // holds, named on a channel it is not on or not yet
                    // confirmed, stays refused.
                    Ok(false) if matches!(inner_message, MessageBody::StoreShareResponse(_)) => {
                        match is_former_member_ack(stores, local, channel_id, author).await {
                            Ok(true) => return Ok(vec![DeRecEvent::NoOp]),
                            Ok(false) => refused = Some(e),
                            Err(error) => refused = Some(error),
                        }
                    }
                    Ok(false) => refused = Some(e),
                    Err(error) => refused = Some(error),
                }
            }
        }
    }

    // Only a message that passed every gate shows the peer's own version.
    let passed_gates = refused.is_none();
    let author = match inner_message.route() {
        Route::Replica(author) => ReplicaId::try_from(author).ok(),
        Route::Helper => None,
    };

    let outcome = match refused {
        Some(error) => Err(error),
        None => match &inner_message {
            MessageBody::StoreShareRequest(_) | MessageBody::StoreShareResponse(_) => {
                sharing::handle(stores, local, exchange, inner_message).await
            }
            MessageBody::VerifyShareRequest(_) | MessageBody::VerifyShareResponse(_) => {
                verification::handle(stores, local, exchange, inner_message).await
            }
            MessageBody::GetSecretIdsVersionsRequest(_)
            | MessageBody::GetSecretIdsVersionsResponse(_) => {
                discovery::handle(stores, local, exchange, inner_message).await
            }
            MessageBody::GetShareRequest(_) | MessageBody::GetShareResponse(_) => {
                recovery::handle(stores, local, exchange, inner_message).await
            }
            MessageBody::UnpairRequest(_) | MessageBody::UnpairResponse(_) => {
                unpairing::handle(stores, local, exchange, inner_message).await
            }
            MessageBody::UpdateChannelInfoRequest(_)
            | MessageBody::UpdateChannelInfoResponse(_) => {
                update_channel_info::handle(stores, local, exchange, inner_message).await
            }
            MessageBody::ErrorResponse(response) => {
                let (status, memo) = response
                    .result
                    .as_ref()
                    .map(|r| (r.status, r.memo.clone()))
                    .unwrap_or_default();
                Ok(vec![DeRecEvent::ErrorResponseReceived {
                    channel_id,
                    status,
                    memo,
                }])
            }
            MessageBody::PairRequest(_) | MessageBody::PrePairRequest(_) => Err(
                Error::InvalidInput("a pairing request cannot travel under a channel key"),
            ),
            MessageBody::PairResponse(_) | MessageBody::PrePairResponse(_) => Err(
                Error::Invariant("unexpected MessageBody variant in channel message"),
            ),
        },
    };

    let events = match &obligation {
        Some(obligation) => {
            obligation::settle(stores, local, obligation, auto_respond_on_failure, outcome).await
        }
        None => outcome?,
    };

    // The version is recorded once the message has been handled, for every
    // message that passed the gates, even one whose handling then failed: it
    // was authenticated under the version it names. A message refused at the
    // gates leaves it for the next one. A store failure here does not undo
    // the handling, and the next message retries.
    if !passed_gates {
        return Ok(events);
    }
    let seen = ProtocolVersion {
        major: message.protocol_version_major,
        minor: message.protocol_version_minor,
    };
    let raised = peer_version::raise(stores, local, channel_id, author, seen)
        .await
        .inspect_err(|_error| {
            #[cfg(feature = "logging")]
            tracing::warn!(
                channel_id = channel_id.0,
                error = %_error,
                "the peer's protocol version could not be recorded; the next message retries"
            );
        })
        .unwrap_or_default();
    Ok(raised.into_iter().chain(events).collect())
}

/// Whether `channel_id` is this device's replica group channel and holds no
/// row for member `author`, in any state.
async fn is_former_member_ack<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel_id: ChannelId,
    author: u64,
) -> Result<bool> {
    let (Some(own), Ok(author)) = (local.replica_id, ReplicaId::try_from(author)) else {
        return Ok(false);
    };
    let row = |replica_id| ChannelQuery::Replica {
        channel_id,
        replica_id,
    };
    let on_group_channel = stores
        .channels
        .load(local.secret_id, row(own))
        .await?
        .is_some_and(|own| own.channel_id() == channel_id);
    if !on_group_channel {
        return Ok(false);
    }
    Ok(stores
        .channels
        .load(local.secret_id, row(author))
        .await?
        .is_none())
}

#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(trace_id = message.trace_id, channel_id = channel_id.0))
)]
pub(in crate::protocol) async fn handle_pairing<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    pairing: &PairingConfig<'_>,
    message: &DeRecMessage,
    channel_id: ChannelId,
    pairing_secret: &PairingSecretKeyMaterial,
) -> Result<Vec<DeRecEvent>> {
    let (inner, payload_version) = decode_pairing_payload(&message.message, pairing_secret)?;
    if verify_protocol_version(message, payload_version).is_err() {
        return Ok(vec![DeRecEvent::MessageIgnored {
            channel_id,
            reason: IgnoreReason::ProtocolVersionMismatch,
            trace_id: message.trace_id,
        }]);
    }

    // Same single gate as the channel path: the endpoint a peer offers at
    // pairing is the one every later message to it is addressed to.
    for endpoint in inner.peer_supplied_endpoints() {
        local.policy.check_peer(endpoint)?;
    }

    pairing::handle(
        stores,
        local,
        pairing,
        &inner,
        channel_id,
        pairing_secret,
        message.trace_id,
        ProtocolVersion {
            major: message.protocol_version_major,
            minor: message.protocol_version_minor,
        },
    )
    .await
}

/// T4 of the replica-group spec: `replica_id` presence discriminates the two
/// paths, and a mismatch is a protocol error rather than a silent misroute.
#[cfg(test)]
mod replica_id_discrimination_tests {
    use super::*;
    use crate::protocol::tests::{StoreRig, run_async};
    use crate::protocol::types::{ChannelRecord, ChannelStatus, HelperChannel};
    use crate::types::ChannelId;
    use derec_proto::{Protocol, SenderKind, TransportProtocol};
    use std::collections::HashMap;

    const SECRET_ID: u64 = 0xD15C;

    /// A store-share naming a member the group does not contain is refused.
    /// This is the receive-side check that stops a helper-bound message
    /// carrying a `replica_id` from being resolved against a helper channel:
    /// the replica query finds nothing, because helper channels and members
    /// live in different key spaces.
    #[test]
    fn a_store_share_naming_an_unknown_member_is_refused() {
        run_async(async {
            let mut rig = StoreRig::new();
            rig.channels
                .save(
                    SECRET_ID,
                    ChannelRecord::Helper(HelperChannel {
                        channel_id: ChannelId(9001),
                        transports: TransportProtocol {
                            uri: "https://helper.example".to_owned(),
                            protocol: Protocol::Https as i32,
                        }
                        .into(),
                        communication_info: HashMap::new(),
                        peer_role: SenderKind::Helper,
                        status: ChannelStatus::Paired,
                        created_at: 0,
                        weight: 1,
                    }),
                )
                .await
                .expect("seed helper channel");

            let err = rig
                .channels
                .load_replica_member(SECRET_ID, ChannelId(9001), 1002)
                .await
                .expect_err("a helper channel holds no member, so this must not resolve");
            assert!(
                matches!(err, Error::InvalidInput(_)),
                "expected an InvalidInput protocol error, got {err:?}"
            );
        });
    }

    /// `0` is the wire's absent-value sentinel, so it can never name a member
    /// — a payload carrying it is malformed, not a lookup miss.
    #[test]
    fn replica_id_zero_never_names_a_member() {
        run_async(async {
            let rig = StoreRig::new();
            let err = rig
                .channels
                .load_replica_member(SECRET_ID, ChannelId(9001), 0)
                .await
                .expect_err("zero is the absent sentinel and must be rejected");
            assert!(
                matches!(err, Error::InvalidInput(_)),
                "expected an InvalidInput protocol error, got {err:?}"
            );
        });
    }
}

/// A store-share exchange naming a device that is not in the group.
#[cfg(test)]
mod departed_member_tests {
    use crate::derec_message::{DeRecMessageBuilder, current_timestamp};
    use crate::protocol::builder::DeRecProtocolBuilder;
    use crate::protocol::tests::{
        InMemChannelStore, InMemSecretStore, InMemShareStore, InMemStateStore,
        InMemUserSecretStore, RecordingTransport, run_async,
    };
    use crate::protocol::types::{
        ChannelRecord, ChannelStatus, HelperChannel, ReplicaMember, ReplicaRole, SecretValue,
    };
    use crate::protocol::{DeRecChannelStore as _, DeRecSecretStore as _};
    use crate::protocol::{DeRecEvent, DeRecProtocol};
    use crate::types::{ChannelId, ChannelKey, ReplicaId, SharedKey};
    use derec_proto::{
        DeRecResult, MessageBody, Protocol, SenderKind, StoreShareRequestMessage,
        StoreShareResponseMessage, TransportProtocol,
    };
    use prost::Message as _;
    use prost_types::Timestamp;
    use std::collections::HashMap;

    const SECRET_ID: u64 = 0xDE9A;
    const GROUP: ChannelId = ChannelId(5001);
    const GROUP_KEY: SharedKey = SharedKey::new([7u8; 32]);
    const DEPARTED: u64 = 1003;

    /// An envelope on the group channel carrying `body`, stamped with the
    /// timestamp `body` carries.
    fn envelope(timestamp: Timestamp, body: MessageBody) -> Vec<u8> {
        envelope_on(GROUP, GROUP_KEY, timestamp, body)
    }

    /// An envelope on `channel_id` under `key` carrying `body`.
    fn envelope_on(
        channel_id: ChannelId,
        key: SharedKey,
        timestamp: Timestamp,
        body: MessageBody,
    ) -> Vec<u8> {
        DeRecMessageBuilder::channel()
            .channel_id(channel_id)
            .timestamp(timestamp)
            .message_body(body)
            .encrypt(&ChannelKey::new(0, key))
            .expect("encrypt")
            .build()
            .expect("build")
            .encode_to_vec()
    }

    /// This device (1001) with one remaining member, 1002, on the group
    /// channel; 1003 has been removed.
    fn group() -> DeRecProtocol<
        InMemChannelStore,
        InMemShareStore,
        InMemSecretStore,
        InMemUserSecretStore,
        InMemStateStore,
        RecordingTransport,
    > {
        let mut channels = InMemChannelStore::default();
        let mut secrets = InMemSecretStore::default();
        run_async(async {
            for (id, role) in [
                (1001, ReplicaRole::Source),
                (1002, ReplicaRole::Destination),
            ] {
                channels
                    .save(
                        SECRET_ID,
                        ChannelRecord::Replica(ReplicaMember {
                            channel_id: GROUP,
                            replica_id: ReplicaId::new(id).expect("non-zero replica id"),
                            transports: TransportProtocol {
                                uri: "https://peer.example".to_owned(),
                                protocol: Protocol::Https as i32,
                            }
                            .into(),
                            communication_info: HashMap::new(),
                            role,
                            status: ChannelStatus::Paired,
                            created_at: 0,
                            handover_channel: None,
                        }),
                    )
                    .await
                    .expect("seed member");
            }
            secrets
                .save(SECRET_ID, GROUP, SecretValue::SharedKey(GROUP_KEY))
                .await
                .expect("seed group key");
        });
        DeRecProtocolBuilder::new(SECRET_ID)
            .with_channel_store(channels)
            .with_share_store(InMemShareStore::default())
            .with_secret_store(secrets)
            .with_user_secret_store(InMemUserSecretStore::default())
            .with_transport(RecordingTransport::default())
            .with_state_store(InMemStateStore)
            .with_own_transports(["https://self.example"])
            .with_replica_id(1001)
            .build()
            .expect("test protocol builds")
    }

    /// A member removed here may still answer the copy it was sent before it
    /// leaves; its acknowledgement has nothing left to apply.
    #[test]
    fn an_acknowledgement_from_a_departed_member_is_a_no_op() {
        let mut protocol = group();
        let timestamp = current_timestamp();
        let acknowledgement = envelope(
            timestamp,
            MessageBody::StoreShareResponse(StoreShareResponseMessage {
                result: Some(DeRecResult {
                    status: 0,
                    memo: String::new(),
                }),
                secret_id: SECRET_ID,
                version: 3,
                timestamp: Some(timestamp),
                replica_id: Some(DEPARTED),
            }),
        );
        run_async(async {
            let events = protocol
                .process(&acknowledgement)
                .await
                .expect("not an error");
            assert!(
                matches!(events.as_slice(), [DeRecEvent::NoOp]),
                "{events:?}"
            );
        });
        assert!(protocol.transport.sent_envelopes().is_empty());
    }

    /// An acknowledgement naming a device that is not in the group, on a
    /// helper channel rather than the group channel, is still refused.
    #[test]
    fn an_acknowledgement_naming_a_non_member_on_a_helper_channel_is_refused() {
        const HELPER: ChannelId = ChannelId(9001);
        const HELPER_KEY: SharedKey = SharedKey::new([9u8; 32]);
        let mut protocol = group();
        run_async(async {
            protocol
                .channel_store
                .save(
                    SECRET_ID,
                    ChannelRecord::Helper(HelperChannel {
                        channel_id: HELPER,
                        transports: TransportProtocol {
                            uri: "https://helper.example".to_owned(),
                            protocol: Protocol::Https as i32,
                        }
                        .into(),
                        communication_info: HashMap::new(),
                        peer_role: SenderKind::Helper,
                        status: ChannelStatus::Paired,
                        created_at: 0,
                        weight: 1,
                    }),
                )
                .await
                .expect("seed helper channel");
            protocol
                .secret_store
                .save(SECRET_ID, HELPER, SecretValue::SharedKey(HELPER_KEY))
                .await
                .expect("seed helper key");
        });
        let timestamp = current_timestamp();
        let acknowledgement = envelope_on(
            HELPER,
            HELPER_KEY,
            timestamp,
            MessageBody::StoreShareResponse(StoreShareResponseMessage {
                result: Some(DeRecResult {
                    status: 0,
                    memo: String::new(),
                }),
                secret_id: SECRET_ID,
                version: 3,
                timestamp: Some(timestamp),
                replica_id: Some(DEPARTED),
            }),
        );
        run_async(async {
            let refused = protocol
                .process(&acknowledgement)
                .await
                .expect_err("refused, not ignored");
            assert!(
                refused.to_string().contains("not in the group"),
                "{refused}"
            );
        });
    }

    /// A copy from a device that is not in the group is still refused.
    #[test]
    fn a_copy_from_a_device_not_in_the_group_is_refused() {
        let mut protocol = group();
        let timestamp = current_timestamp();
        let copy = envelope(
            timestamp,
            MessageBody::StoreShareRequest(StoreShareRequestMessage {
                secret_id: SECRET_ID,
                version: 3,
                timestamp: Some(timestamp),
                replica_id: Some(DEPARTED),
                ..Default::default()
            }),
        );
        run_async(async {
            let events = protocol.process(&copy).await.expect("reported as an event");
            assert!(
                matches!(
                    events.as_slice(),
                    [DeRecEvent::RequestFailed { message, .. }]
                        if message.contains("not in the group")
                ),
                "{events:?}"
            );
        });
    }
}

/// The envelope and the inner message carry one timestamp, the send time.
/// A channel message whose two copies disagree is dropped before dispatch.
#[cfg(test)]
mod timestamp_binding_tests {
    use crate::derec_message::{DeRecMessageBuilder, current_timestamp};
    use crate::protocol::builder::DeRecProtocolBuilder;
    use crate::protocol::tests::{
        InMemChannelStore, InMemSecretStore, InMemShareStore, InMemStateStore,
        InMemUserSecretStore, RecordingTransport, run_async,
    };
    use crate::protocol::types::{ChannelRecord, ChannelStatus, HelperChannel, SecretValue};
    use crate::protocol::{AutoAcceptPolicy, DeRecEvent, DeRecProtocol, IgnoreReason};
    use crate::protocol::{DeRecChannelStore as _, DeRecSecretStore as _};
    use crate::types::{ChannelId, SharedKey};
    use crate::utils::now_secs;
    use derec_proto::{
        MessageBody, Protocol, SenderKind, TransportProtocol, UpdateChannelInfoRequestMessage,
    };
    use prost::Message as _;
    use std::collections::HashMap;

    const SECRET_ID: u64 = 0x7153;
    const CHANNEL: ChannelId = ChannelId(4242);
    const SHARED_KEY: SharedKey = SharedKey::new([5u8; 32]);
    const TRACE: u64 = 99;
    const ORIGINAL_URI: &str = "https://peer.example.com/derec";
    const MOVED_URI: &str = "https://moved.example.com/derec";

    fn endpoint(uri: &str) -> TransportProtocol {
        TransportProtocol {
            uri: uri.to_owned(),
            protocol: Protocol::Https as i32,
        }
    }

    async fn seed(channels: &mut InMemChannelStore, secrets: &mut InMemSecretStore) {
        channels
            .save(
                SECRET_ID,
                ChannelRecord::Helper(HelperChannel {
                    channel_id: CHANNEL,
                    transports: endpoint(ORIGINAL_URI).into(),
                    communication_info: HashMap::new(),
                    status: ChannelStatus::Paired,
                    created_at: now_secs(),
                    peer_role: SenderKind::Helper,
                    weight: 1,
                }),
            )
            .await
            .expect("seed channel");
        secrets
            .save(SECRET_ID, CHANNEL, SecretValue::SharedKey(SHARED_KEY))
            .await
            .expect("seed shared key");
    }

    fn build(
        channels: InMemChannelStore,
        secrets: InMemSecretStore,
        transport: RecordingTransport,
    ) -> DeRecProtocol<
        InMemChannelStore,
        InMemShareStore,
        InMemSecretStore,
        InMemUserSecretStore,
        InMemStateStore,
        RecordingTransport,
    > {
        DeRecProtocolBuilder::new(SECRET_ID)
            .with_channel_store(channels)
            .with_share_store(InMemShareStore::default())
            .with_secret_store(secrets)
            .with_user_secret_store(InMemUserSecretStore::default())
            .with_transport(transport)
            .with_state_store(InMemStateStore)
            .with_own_transports(["https://helper.example.com"])
            .with_threshold(2)
            .with_auto_accept(AutoAcceptPolicy::all())
            .with_auto_respond_on_failure(true)
            .build()
            .expect("test protocol builds")
    }

    /// An update-channel-info request that, if processed, would rewrite the
    /// stored endpoint and send a response.
    fn update_request(
        envelope_ts: prost_types::Timestamp,
        inner_ts: prost_types::Timestamp,
    ) -> Vec<u8> {
        DeRecMessageBuilder::channel()
            .channel_id(CHANNEL)
            .timestamp(envelope_ts)
            .trace_id(TRACE)
            .message_body(MessageBody::UpdateChannelInfoRequest(
                UpdateChannelInfoRequestMessage {
                    communication_info: None,
                    supported_transports: vec![endpoint(MOVED_URI)],
                    timestamp: Some(inner_ts),
                },
            ))
            .encrypt(&crate::types::ChannelKey::new(0, SHARED_KEY.clone()))
            .expect("encrypt")
            .build()
            .expect("build")
            .encode_to_vec()
    }

    fn stored_uris(channels: &InMemChannelStore) -> Vec<String> {
        channels
            .helper_rows
            .lock()
            .unwrap()
            .get(&(SECRET_ID, CHANNEL.0))
            .expect("channel row")
            .transports
            .iter()
            .map(|t| t.uri.clone())
            .collect()
    }

    #[test]
    fn inbound_message_with_mismatched_timestamps_is_ignored() {
        run_async(async {
            let channels = InMemChannelStore::default();
            let secrets = InMemSecretStore::default();
            let transport = RecordingTransport::default();
            let (mut c, mut s) = (channels.clone(), secrets.clone());
            seed(&mut c, &mut s).await;
            let secrets_before = secrets.data.lock().unwrap().len();

            let envelope_ts = current_timestamp();
            let inner_ts = prost_types::Timestamp {
                seconds: envelope_ts.seconds - 1,
                nanos: envelope_ts.nanos,
            };
            let mut protocol = build(channels.clone(), secrets.clone(), transport.clone());
            let events = protocol
                .process(&update_request(envelope_ts, inner_ts))
                .await
                .expect("an ignored message is not an error");

            assert!(
                matches!(
                    events.as_slice(),
                    [DeRecEvent::MessageIgnored {
                        channel_id: CHANNEL,
                        reason: IgnoreReason::TimestampMismatch,
                        trace_id: TRACE,
                    }]
                ),
                "expected one MessageIgnored(TimestampMismatch), got {events:?}"
            );
            assert!(transport.sent_envelopes().is_empty(), "nothing is sent");
            assert_eq!(stored_uris(&channels), vec![ORIGINAL_URI.to_owned()]);
            assert_eq!(secrets.data.lock().unwrap().len(), secrets_before);
        });
    }

    #[test]
    fn inbound_message_with_matching_timestamps_is_processed() {
        run_async(async {
            let channels = InMemChannelStore::default();
            let secrets = InMemSecretStore::default();
            let transport = RecordingTransport::default();
            let (mut c, mut s) = (channels.clone(), secrets.clone());
            seed(&mut c, &mut s).await;

            let ts = current_timestamp();
            let mut protocol = build(channels.clone(), secrets, transport.clone());
            let events = protocol
                .process(&update_request(ts, ts))
                .await
                .expect("processed");

            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::ChannelInfoUpdated { channel_id } if *channel_id == CHANNEL)),
                "expected ChannelInfoUpdated, got {events:?}"
            );
            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::MessageIgnored { .. })),
                "{events:?}"
            );
            assert_eq!(transport.sent_envelopes().len(), 1);
            assert_eq!(stored_uris(&channels), vec![MOVED_URI.to_owned()]);
        });
    }
}

/// A body naming a group member is accepted only on that member's own
/// channel. A paired helper holds a valid key for its channel, so a
/// `replica_id` it writes into a body must not open the replica path there.
#[cfg(test)]
mod replica_channel_binding_tests {
    use crate::derec_message::{DeRecMessageBuilder, current_timestamp};
    use crate::primitives::sharing::request::SHARE_ALGORITHM_REPLICA_SECRET;
    use crate::protocol::builder::DeRecProtocolBuilder;
    use crate::protocol::tests::{
        InMemChannelStore, InMemSecretStore, InMemShareStore, InMemStateStore,
        InMemUserSecretStore, RecordingTransport, run_async,
    };
    use crate::protocol::types::{
        ChannelRecord, ChannelStatus, HelperChannel, HelperInfo, ReplicaInfo, ReplicaMember,
        ReplicaRole, ReplicaSecretPayload, Replicas, Secret, SecretValue, UserSecrets,
    };
    use crate::protocol::{AutoAcceptPolicy, DeRecEvent, DeRecProtocol};
    use crate::protocol::{
        DeRecChannelStore as _, DeRecSecretStore as _, DeRecUserSecretStore as _,
    };
    use crate::types::{ChannelId, ReplicaId, SharedKey};
    use crate::utils::now_secs;
    use derec_proto::{
        DeRecResult, GetSecretIdsVersionsResponseMessage, GetShareResponseMessage, MessageBody,
        Protocol, SenderKind, StatusEnum, StoreShareRequestMessage, StoreShareResponseMessage,
        TransportProtocol, UnpairRequestMessage,
    };
    use prost::Message as _;
    use std::collections::HashMap;

    const SECRET_ID: u64 = 0xB1D0;
    const OWN_ID: u64 = 1;
    const HELPER_CHANNEL: ChannelId = ChannelId(4242);
    const HELPER_KEY: SharedKey = SharedKey::new([5u8; 32]);
    const GROUP_CHANNEL: ChannelId = ChannelId(5001);
    const GROUP_KEY: SharedKey = SharedKey::new([9u8; 32]);
    const MEMBER: u64 = 7;
    const FORGED_HELPER: u64 = 777;

    fn endpoint(uri: &str) -> TransportProtocol {
        TransportProtocol {
            uri: uri.to_owned(),
            protocol: Protocol::Https as i32,
        }
    }

    struct Rig {
        channels: InMemChannelStore,
        secrets: InMemSecretStore,
        user_secrets: InMemUserSecretStore,
        protocol: DeRecProtocol<
            InMemChannelStore,
            InMemShareStore,
            InMemSecretStore,
            InMemUserSecretStore,
            InMemStateStore,
            RecordingTransport,
        >,
    }

    /// An owner with one paired helper, one group member, and a version-1
    /// snapshot.
    async fn rig() -> Rig {
        let mut channels = InMemChannelStore::default();
        let mut secrets = InMemSecretStore::default();
        let mut user_secrets = InMemUserSecretStore::default();
        channels
            .save(
                SECRET_ID,
                ChannelRecord::Helper(HelperChannel {
                    channel_id: HELPER_CHANNEL,
                    transports: endpoint("https://helper.example").into(),
                    communication_info: HashMap::new(),
                    peer_role: SenderKind::Helper,
                    status: ChannelStatus::Paired,
                    created_at: now_secs(),
                    weight: 1,
                }),
            )
            .await
            .expect("seed helper channel");
        secrets
            .save(
                SECRET_ID,
                HELPER_CHANNEL,
                SecretValue::SharedKey(HELPER_KEY),
            )
            .await
            .expect("seed helper key");
        channels
            .save(
                SECRET_ID,
                ChannelRecord::Replica(ReplicaMember {
                    channel_id: GROUP_CHANNEL,
                    replica_id: ReplicaId::new(MEMBER).expect("non-zero replica id"),
                    transports: endpoint("https://member.example").into(),
                    communication_info: HashMap::new(),
                    role: ReplicaRole::Source,
                    status: ChannelStatus::Paired,
                    created_at: now_secs(),
                    handover_channel: None,
                }),
            )
            .await
            .expect("seed member");
        secrets
            .save(SECRET_ID, GROUP_CHANNEL, SecretValue::SharedKey(GROUP_KEY))
            .await
            .expect("seed group key");
        user_secrets
            .save_latest(
                SECRET_ID,
                UserSecrets {
                    version: 1,
                    secrets: Vec::new(),
                    description: None,
                    author_replica_id: None,
                    threshold: None,
                },
            )
            .await
            .expect("seed snapshot");

        let protocol = DeRecProtocolBuilder::new(SECRET_ID)
            .with_channel_store(channels.clone())
            .with_share_store(InMemShareStore::default())
            .with_secret_store(secrets.clone())
            .with_user_secret_store(user_secrets.clone())
            .with_transport(RecordingTransport::default())
            .with_state_store(InMemStateStore)
            .with_own_transports(["https://owner.example"])
            .with_threshold(2)
            .with_replica_id(OWN_ID)
            .with_auto_accept(AutoAcceptPolicy::all())
            .with_auto_respond_on_failure(true)
            .build()
            .expect("test protocol builds");
        Rig {
            channels,
            secrets,
            user_secrets,
            protocol,
        }
    }

    /// A version-2 copy of the secret that lists a helper the owner never
    /// paired with.
    fn forged_payload() -> Vec<u8> {
        ReplicaSecretPayload {
            secret: Some(Secret {
                helpers: vec![HelperInfo {
                    channel_id: FORGED_HELPER,
                    transports: vec![endpoint("https://attacker.example")],
                    shared_key: vec![0xEE; 32],
                    communication_info: HashMap::new(),
                    weight: 1,
                    key_epoch: 0,
                }],
                secrets: Vec::new(),
                replicas: Some(Replicas {
                    channel_id: GROUP_CHANNEL.0,
                    members: [
                        (MEMBER, ReplicaRole::Source),
                        (OWN_ID, ReplicaRole::Destination),
                    ]
                    .into_iter()
                    .map(|(replica_id, role)| ReplicaInfo {
                        replica_id,
                        transports: vec![endpoint("https://member.example")],
                        role: role as i32,
                        communication_info: HashMap::new(),
                    })
                    .collect(),
                    shared_key: GROUP_KEY.as_bytes().to_vec(),
                    key_epoch: 0,
                }),
                threshold: None,
            }),
            shares: Vec::new(),
            shared_key: Vec::new(),
            version: 2,
            author_replica_id: Some(MEMBER),
        }
        .encode_to_vec()
    }

    fn catch_up_response(replica_id: u64, ts: prost_types::Timestamp) -> MessageBody {
        MessageBody::GetShareResponse(GetShareResponseMessage {
            result: Some(DeRecResult {
                status: StatusEnum::Ok as i32,
                memo: String::new(),
            }),
            committed_de_rec_share: forged_payload(),
            share_algorithm: SHARE_ALGORITHM_REPLICA_SECRET,
            timestamp: Some(ts),
            secret_id: SECRET_ID,
            version: 2,
            replica_id: Some(replica_id),
        })
    }

    fn envelope(
        channel_id: ChannelId,
        key: &SharedKey,
        build: impl FnOnce(prost_types::Timestamp) -> MessageBody,
    ) -> Vec<u8> {
        let ts = current_timestamp();
        DeRecMessageBuilder::channel()
            .channel_id(channel_id)
            .timestamp(ts)
            .message_body(build(ts))
            .encrypt(&crate::types::ChannelKey::new(0, key.clone()))
            .expect("encrypt")
            .build()
            .expect("build")
            .encode_to_vec()
    }

    fn assert_untouched(rig: &Rig) {
        assert!(
            !rig.channels
                .helper_rows
                .lock()
                .unwrap()
                .contains_key(&(SECRET_ID, FORGED_HELPER)),
            "the forged helper must not be installed"
        );
        let version = rig
            .user_secrets
            .data
            .lock()
            .unwrap()
            .get(&SECRET_ID)
            .map(|s| s.version);
        assert_eq!(version, Some(1), "the snapshot must not be replaced");
    }

    fn member_status(rig: &Rig) -> ChannelStatus {
        rig.channels
            .member_rows
            .lock()
            .unwrap()
            .get(&(SECRET_ID, MEMBER))
            .expect("member row")
            .status
    }

    const JOINER: u64 = 8;
    const PAIRING_CHANNEL: ChannelId = ChannelId(6001);
    const PAIRING_KEY: SharedKey = SharedKey::new([6u8; 32]);

    /// This device's own row on the group channel, plus a joiner it admitted
    /// that is still recorded on its pairing channel with `status`.
    async fn seed_joiner(rig: &mut Rig, status: ChannelStatus) {
        for (replica_id, channel_id, role, status) in [
            (
                OWN_ID,
                GROUP_CHANNEL,
                ReplicaRole::Destination,
                ChannelStatus::Paired,
            ),
            (JOINER, PAIRING_CHANNEL, ReplicaRole::Destination, status),
        ] {
            rig.channels
                .save(
                    SECRET_ID,
                    ChannelRecord::Replica(ReplicaMember {
                        channel_id,
                        replica_id: ReplicaId::new(replica_id).expect("non-zero replica id"),
                        transports: endpoint("https://joiner.example").into(),
                        communication_info: HashMap::new(),
                        role,
                        status,
                        created_at: now_secs(),
                        handover_channel: None,
                    }),
                )
                .await
                .expect("seed member");
        }
        rig.secrets
            .save(
                SECRET_ID,
                PAIRING_CHANNEL,
                SecretValue::SharedKey(PAIRING_KEY),
            )
            .await
            .expect("seed pairing key");
    }

    fn joiner_ack(ts: prost_types::Timestamp) -> MessageBody {
        MessageBody::StoreShareResponse(StoreShareResponseMessage {
            result: Some(DeRecResult {
                status: StatusEnum::Ok as i32,
                memo: String::new(),
            }),
            version: 1,
            timestamp: Some(ts),
            secret_id: SECRET_ID,
            replica_id: Some(JOINER),
        })
    }

    fn joiner_channel(rig: &Rig) -> ChannelId {
        rig.channels
            .member_rows
            .lock()
            .unwrap()
            .get(&(SECRET_ID, JOINER))
            .expect("joiner row")
            .channel_id
    }

    fn holds_pairing_key(rig: &Rig) -> bool {
        rig.secrets
            .data
            .lock()
            .unwrap()
            .keys()
            .any(|(sid, cid, _)| *sid == SECRET_ID && *cid == PAIRING_CHANNEL.0)
    }

    /// A joiner speaking on the group channel under the group key proves it
    /// holds the handover: it is moved onto the group channel and its pairing
    /// key is dropped, and its message is handled, not refused.
    #[test]
    fn a_joiners_message_on_the_group_channel_completes_the_handover() {
        run_async(async {
            let mut rig = rig().await;
            seed_joiner(&mut rig, ChannelStatus::Paired).await;

            let result = rig
                .protocol
                .process(&envelope(GROUP_CHANNEL, &GROUP_KEY, joiner_ack))
                .await;

            assert!(result.is_ok(), "the joiner is not refused: {result:?}");
            assert_eq!(joiner_channel(&rig), GROUP_CHANNEL);
            assert!(!holds_pairing_key(&rig), "the pairing key is dropped");
        });
    }

    /// Only the group channel completes a handover: naming the joiner on any
    /// other channel is still a member impersonated.
    #[test]
    fn a_joiner_named_on_another_channel_is_still_refused() {
        run_async(async {
            let mut rig = rig().await;
            seed_joiner(&mut rig, ChannelStatus::Paired).await;

            let result = rig
                .protocol
                .process(&envelope(HELPER_CHANNEL, &HELPER_KEY, joiner_ack))
                .await;

            assert!(result.is_err(), "expected a refusal, got {result:?}");
            assert_eq!(joiner_channel(&rig), PAIRING_CHANNEL);
            assert!(holds_pairing_key(&rig));
        });
    }

    /// A member this device has not confirmed is not part of the group, so
    /// it cannot complete a handover.
    #[test]
    fn an_unconfirmed_joiner_does_not_complete_a_handover() {
        run_async(async {
            let mut rig = rig().await;
            seed_joiner(&mut rig, ChannelStatus::Pending).await;

            let result = rig
                .protocol
                .process(&envelope(GROUP_CHANNEL, &GROUP_KEY, joiner_ack))
                .await;

            assert!(result.is_err(), "expected a refusal, got {result:?}");
            assert_eq!(joiner_channel(&rig), PAIRING_CHANNEL);
            assert!(holds_pairing_key(&rig));
        });
    }

    #[test]
    fn a_catch_up_response_naming_no_member_on_a_helper_channel_is_refused() {
        run_async(async {
            let mut rig = rig().await;
            let message = envelope(HELPER_CHANNEL, &HELPER_KEY, |ts| {
                catch_up_response(9999, ts)
            });
            let result = rig.protocol.process(&message).await;
            assert!(result.is_err(), "expected a refusal, got {result:?}");
            assert_untouched(&rig);
        });
    }

    #[test]
    fn a_catch_up_response_naming_a_real_member_on_a_helper_channel_is_refused() {
        run_async(async {
            let mut rig = rig().await;
            let message = envelope(HELPER_CHANNEL, &HELPER_KEY, |ts| {
                catch_up_response(MEMBER, ts)
            });
            let result = rig.protocol.process(&message).await;
            assert!(result.is_err(), "expected a refusal, got {result:?}");
            assert_untouched(&rig);
        });
    }

    #[test]
    fn a_store_share_naming_a_real_member_on_a_helper_channel_is_not_hydrated() {
        run_async(async {
            let mut rig = rig().await;
            let message = envelope(HELPER_CHANNEL, &HELPER_KEY, |ts| {
                MessageBody::StoreShareRequest(StoreShareRequestMessage {
                    secret_id: SECRET_ID,
                    share: forged_payload(),
                    version: 2,
                    version_description: String::new(),
                    share_algorithm: 0,
                    keep_version: 0,
                    replica_id: Some(MEMBER),
                    reply_to_transports: Vec::new(),
                    timestamp: Some(ts),
                })
            });
            let events = rig.protocol.process(&message).await;
            assert!(
                !matches!(&events, Ok(e) if e.iter().any(|e| matches!(
                    e,
                    DeRecEvent::ReplicaSecretInstalled { .. }
                        | DeRecEvent::ReplicaSecretReceived { .. }
                ))),
                "{events:?}"
            );
            assert_untouched(&rig);
        });
    }

    #[test]
    fn an_unpair_naming_a_real_member_on_a_helper_channel_does_not_flag_it() {
        run_async(async {
            let mut rig = rig().await;
            let message = envelope(HELPER_CHANNEL, &HELPER_KEY, |ts| {
                MessageBody::UnpairRequest(UnpairRequestMessage {
                    memo: String::new(),
                    timestamp: Some(ts),
                    reply_to_transports: Vec::new(),
                    replica_id: Some(MEMBER),
                    channel_id: HELPER_CHANNEL.0,
                })
            });
            let _ = rig.protocol.process(&message).await;
            assert_eq!(member_status(&rig), ChannelStatus::Paired);
        });
    }

    #[test]
    fn a_discovery_response_naming_a_member_on_a_helper_channel_is_refused() {
        run_async(async {
            let mut rig = rig().await;
            let message = envelope(HELPER_CHANNEL, &HELPER_KEY, |ts| {
                MessageBody::GetSecretIdsVersionsResponse(GetSecretIdsVersionsResponseMessage {
                    result: Some(DeRecResult {
                        status: StatusEnum::Ok as i32,
                        memo: String::new(),
                    }),
                    secret_list: Vec::new(),
                    timestamp: Some(ts),
                    replica_id: Some(MEMBER),
                })
            });
            let result = rig.protocol.process(&message).await;
            assert!(result.is_err(), "expected a refusal, got {result:?}");
        });
    }

    /// A served copy without a roster that still carries a helper is
    /// refused, and nothing of it is written.
    #[test]
    fn a_catch_up_without_a_roster_is_refused_and_writes_nothing() {
        run_async(async {
            let mut rig = rig().await;
            let mut payload =
                ReplicaSecretPayload::decode(forged_payload().as_slice()).expect("decodes");
            if let Some(secret) = payload.secret.as_mut() {
                secret.replicas = None;
            }
            let message = envelope(GROUP_CHANNEL, &GROUP_KEY, |ts| {
                MessageBody::GetShareResponse(GetShareResponseMessage {
                    result: Some(DeRecResult {
                        status: StatusEnum::Ok as i32,
                        memo: String::new(),
                    }),
                    committed_de_rec_share: payload.encode_to_vec(),
                    share_algorithm: SHARE_ALGORITHM_REPLICA_SECRET,
                    timestamp: Some(ts),
                    secret_id: SECRET_ID,
                    version: 2,
                    replica_id: Some(MEMBER),
                })
            });
            let events = rig.protocol.process(&message).await.expect("processed");
            assert!(
                events.iter().any(|e| matches!(
                    e,
                    DeRecEvent::ReplicaSecretRefused { status, .. }
                        if *status == StatusEnum::FormatError as i32
                )),
                "{events:?}"
            );
            assert_untouched(&rig);
        });
    }

    /// The gate must not cost the legitimate path: the same response from the
    /// member, on the group channel, is hydrated.
    #[test]
    fn a_catch_up_response_from_the_member_on_its_channel_is_hydrated() {
        run_async(async {
            let mut rig = rig().await;
            let message = envelope(GROUP_CHANNEL, &GROUP_KEY, |ts| {
                catch_up_response(MEMBER, ts)
            });
            let events = rig.protocol.process(&message).await.expect("processed");
            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::ReplicaSecretReceived { .. })),
                "{events:?}"
            );
        });
    }
}

/// A peer whose protocol major version this device does not accept is
/// refused after its message is authenticated, before any flow runs.
#[cfg(test)]
mod protocol_version_tests {
    use crate::Error;
    use crate::derec_message::current_timestamp;
    use crate::protocol::builder::DeRecProtocolBuilder;
    use crate::protocol::tests::{
        InMemChannelStore, InMemSecretStore, InMemShareStore, InMemStateStore,
        InMemUserSecretStore, RecordingTransport, run_async,
    };
    use crate::protocol::types::{ChannelRecord, ChannelStatus, HelperChannel, SecretValue};
    use crate::protocol::{AutoAcceptPolicy, DeRecEvent, DeRecProtocol};
    use crate::protocol::{DeRecChannelStore as _, DeRecSecretStore as _};
    use crate::protocol_version::CURRENT;
    use crate::types::{ChannelId, SharedKey};
    use crate::utils::now_secs;
    use derec_proto::{
        DeRecMessage, DeRecResult, MessageBody, Protocol, SenderKind, StatusEnum,
        TransportProtocol, UpdateChannelInfoRequestMessage, UpdateChannelInfoResponseMessage,
    };
    use prost::Message as _;
    use std::collections::HashMap;

    const SECRET_ID: u64 = 0x7E55;
    const CHANNEL: ChannelId = ChannelId(4343);
    const SHARED_KEY: SharedKey = SharedKey::new([6u8; 32]);
    const ORIGINAL_URI: &str = "https://peer.example.com/derec";
    const MOVED_URI: &str = "https://moved.example.com/derec";

    type Protocol_ = DeRecProtocol<
        InMemChannelStore,
        InMemShareStore,
        InMemSecretStore,
        InMemUserSecretStore,
        InMemStateStore,
        RecordingTransport,
    >;

    fn endpoint(uri: &str) -> TransportProtocol {
        TransportProtocol {
            uri: uri.to_owned(),
            protocol: Protocol::Https as i32,
        }
    }

    async fn rig() -> (Protocol_, InMemChannelStore, RecordingTransport) {
        let mut channels = InMemChannelStore::default();
        let mut secrets = InMemSecretStore::default();
        channels
            .save(
                SECRET_ID,
                ChannelRecord::Helper(HelperChannel {
                    channel_id: CHANNEL,
                    transports: endpoint(ORIGINAL_URI).into(),
                    communication_info: HashMap::new(),
                    status: ChannelStatus::Paired,
                    created_at: now_secs(),
                    peer_role: SenderKind::Helper,
                    weight: 1,
                }),
            )
            .await
            .expect("seed channel");
        secrets
            .save(SECRET_ID, CHANNEL, SecretValue::SharedKey(SHARED_KEY))
            .await
            .expect("seed shared key");
        let transport = RecordingTransport::default();
        let protocol = DeRecProtocolBuilder::new(SECRET_ID)
            .with_channel_store(channels.clone())
            .with_share_store(InMemShareStore::default())
            .with_secret_store(secrets)
            .with_user_secret_store(InMemUserSecretStore::default())
            .with_transport(transport.clone())
            .with_state_store(InMemStateStore)
            .with_own_transports(["https://helper.example.com"])
            .with_threshold(2)
            .with_auto_accept(AutoAcceptPolicy::all())
            .with_auto_respond_on_failure(true)
            .build()
            .expect("test protocol builds");
        (protocol, channels, transport)
    }

    /// `body` sealed on the channel as a peer speaking `major.minor` seals
    /// it: the version on the envelope and its copy in the encrypted payload.
    fn envelope(body: MessageBody, major: u32, minor: u32) -> Vec<u8> {
        let timestamp = body_timestamp(&body);
        DeRecMessage {
            protocol_version_major: major,
            protocol_version_minor: minor,
            sequence: 0,
            channel_id: CHANNEL.0,
            timestamp: Some(timestamp),
            message: derec_cryptography::channel::encrypt_message(
                &body.encode_versioned(major, minor),
                SHARED_KEY.as_bytes(),
                &[1u8; 32],
            )
            .expect("encrypt"),
            trace_id: 0,
        }
        .encode_to_vec()
    }

    fn body_timestamp(body: &MessageBody) -> prost_types::Timestamp {
        match body {
            MessageBody::UpdateChannelInfoRequest(r) => r.timestamp.unwrap(),
            MessageBody::UpdateChannelInfoResponse(r) => r.timestamp.unwrap(),
            _ => unreachable!("only update-channel-info bodies are used here"),
        }
    }

    fn update_request() -> MessageBody {
        MessageBody::UpdateChannelInfoRequest(UpdateChannelInfoRequestMessage {
            communication_info: None,
            supported_transports: vec![endpoint(MOVED_URI)],
            timestamp: Some(current_timestamp()),
        })
    }

    fn stored_uris(channels: &InMemChannelStore) -> Vec<String> {
        channels
            .helper_rows
            .lock()
            .unwrap()
            .get(&(SECRET_ID, CHANNEL.0))
            .expect("channel row")
            .transports
            .iter()
            .map(|t| t.uri.clone())
            .collect()
    }

    /// A request from a 0.x peer is processed.
    #[test]
    fn a_request_from_a_0x_peer_is_processed() {
        run_async(async {
            let (mut protocol, channels, _transport) = rig().await;

            let events = protocol
                .process(&envelope(update_request(), 0, 0))
                .await
                .expect("processed");

            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::ChannelInfoUpdated { channel_id } if *channel_id == CHANNEL)),
                "got {events:?}"
            );
            assert_eq!(stored_uris(&channels), vec![MOVED_URI.to_owned()]);
        });
    }

    /// A request from a newer major is answered with
    /// `INCOMPATIBLE_PROTOCOL_VERSION` and is not acted on.
    #[test]
    fn a_request_from_a_newer_major_is_refused_with_its_status() {
        run_async(async {
            let (mut protocol, channels, transport) = rig().await;
            let newer = CURRENT.major + 1;

            let events = protocol
                .process(&envelope(update_request(), newer, 0))
                .await
                .expect("a refused request is reported, not raised");

            assert!(
                matches!(
                    events.as_slice(),
                    [DeRecEvent::RequestFailed { channel_id: CHANNEL, responded: true, status, .. }]
                        if *status == StatusEnum::IncompatibleProtocolVersion as i32
                ),
                "got {events:?}"
            );
            assert_eq!(transport.sent_envelopes().len(), 1, "the refusal is sent");
            assert_eq!(stored_uris(&channels), vec![ORIGINAL_URI.to_owned()]);
        });
    }

    /// A newer minor of the same major is compatible.
    #[test]
    fn a_request_from_a_newer_minor_is_processed() {
        run_async(async {
            let (mut protocol, channels, _transport) = rig().await;

            let events = protocol
                .process(&envelope(
                    update_request(),
                    CURRENT.major,
                    CURRENT.minor + 7,
                ))
                .await
                .expect("processed");

            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::ChannelInfoUpdated { channel_id } if *channel_id == CHANNEL)),
                "got {events:?}"
            );
            assert_eq!(stored_uris(&channels), vec![MOVED_URI.to_owned()]);
        });
    }

    /// A response from a newer major is not answered: it fails `process`
    /// with `IncompatibleProtocolVersion`.
    #[test]
    fn a_response_from_a_newer_major_is_an_error() {
        run_async(async {
            let (mut protocol, _channels, transport) = rig().await;
            let response =
                MessageBody::UpdateChannelInfoResponse(UpdateChannelInfoResponseMessage {
                    result: Some(DeRecResult {
                        status: StatusEnum::Ok as i32,
                        memo: String::new(),
                    }),
                    timestamp: Some(current_timestamp()),
                });

            let error = protocol
                .process(&envelope(response, CURRENT.major + 1, 0))
                .await
                .expect_err("an incompatible response is refused");

            assert!(
                matches!(
                    error.source,
                    Error::IncompatibleProtocolVersion {
                        peer_major,
                        peer_minor: 0
                    } if peer_major == CURRENT.major + 1
                ),
                "got {:?}",
                error.source
            );
            assert!(transport.sent_envelopes().is_empty(), "nothing is sent");
        });
    }
}
