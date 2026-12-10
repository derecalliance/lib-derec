// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use super::*;
use crate::derec_message::{DeRecMessageBuilder, current_timestamp};
use crate::protocol::builder::DeRecProtocolBuilder;
use crate::protocol::tests::{
    InMemChannelStore, InMemSecretStore, InMemShareStore, InMemStateStore, InMemUserSecretStore,
    LocalFixture, RecordingTransport, StoreRig, run_async,
};
use crate::protocol::types::{ChannelStatus, HelperChannel, ReplicaMember, ReplicaRole, Share};
use crate::protocol::{
    DeRecChannelStore, DeRecEvent, DeRecProtocol, DeRecSecretStore, DeRecShareStore, SecretValue,
};
use crate::protocol_version::{self, CURRENT};
use crate::types::{ChannelKey, SharedKey};
use derec_proto::{
    DeRecResult, ErrorResponseMessage, GetSecretIdsVersionsRequestMessage, MessageBody,
    PairResponseMessage, Protocol, SenderKind, StatusEnum, TransportProtocol,
    VerifyShareRequestMessage,
};
use prost::Message as _;
use prost_types::Timestamp;

const SECRET_ID: u64 = 0xB0B;
const CHANNEL: ChannelId = ChannelId(7);
const GROUP_CHANNEL: ChannelId = ChannelId(9001);

const fn version(major: u32, minor: u32) -> ProtocolVersion {
    ProtocolVersion { major, minor }
}

fn info(version: &str) -> HashMap<String, String> {
    HashMap::from([
        (DEREC_PROTOCOL_VERSION_KEY.to_owned(), version.to_owned()),
        ("name".to_owned(), "peer".to_owned()),
    ])
}

async fn seed_helper(
    channels: &mut InMemChannelStore,
    communication_info: HashMap<String, String>,
) {
    channels
        .save(
            SECRET_ID,
            ChannelRecord::Helper(HelperChannel {
                channel_id: CHANNEL,
                transports: endpoint().into(),
                communication_info,
                peer_role: SenderKind::Helper,
                status: ChannelStatus::Paired,
                created_at: 0,
                weight: 1,
            }),
        )
        .await
        .expect("seed helper");
}

async fn seed_member(channels: &mut InMemChannelStore, replica_id: u64, stored: &str) {
    channels
        .save(
            SECRET_ID,
            ChannelRecord::Replica(ReplicaMember {
                channel_id: GROUP_CHANNEL,
                replica_id: ReplicaId::new(replica_id).expect("non-zero replica id"),
                transports: endpoint().into(),
                communication_info: info(stored),
                role: ReplicaRole::Destination,
                status: ChannelStatus::Paired,
                created_at: 0,
                handover_channel: None,
            }),
        )
        .await
        .expect("seed member");
}

fn stored_helper_version(rig: &StoreRig) -> String {
    rig.channels.helper_rows.lock().unwrap()[&(SECRET_ID, CHANNEL.0)].communication_info
        [DEREC_PROTOCOL_VERSION_KEY]
        .clone()
}

fn stored_member_version(rig: &StoreRig, replica_id: u64) -> String {
    rig.channels.member_rows.lock().unwrap()[&(SECRET_ID, replica_id)].communication_info
        [DEREC_PROTOCOL_VERSION_KEY]
        .clone()
}

#[test]
fn a_higher_version_is_stored_and_reported() {
    run_async(async {
        let lf = LocalFixture::new(SECRET_ID);
        let mut rig = StoreRig::new();
        seed_helper(&mut rig.channels, info("0.1")).await;

        let event = raise(&mut rig.stores(), &lf.local(), CHANNEL, None, version(1, 0))
            .await
            .expect("raises");

        assert!(matches!(
            event,
            Some(DeRecEvent::PeerVersionChanged {
                channel_id: CHANNEL,
                replica_id: None,
                from,
                to,
            }) if from == version(0, 1) && to == version(1, 0)
        ));
        assert_eq!(stored_helper_version(&rig), "1.0");
        let helper = rig.channels.helper_rows.lock().unwrap()[&(SECRET_ID, CHANNEL.0)].clone();
        assert_eq!(helper.communication_info["name"], "peer");
    });
}

#[test]
fn a_record_stating_no_version_reads_as_zero() {
    run_async(async {
        let lf = LocalFixture::new(SECRET_ID);
        let mut rig = StoreRig::new();
        seed_helper(&mut rig.channels, HashMap::new()).await;

        let event = raise(&mut rig.stores(), &lf.local(), CHANNEL, None, version(1, 0))
            .await
            .expect("raises");

        assert!(matches!(
            event,
            Some(DeRecEvent::PeerVersionChanged { from, .. }) if from == protocol_version::ZERO
        ));
        assert_eq!(stored_helper_version(&rig), "1.0");
    });
}

#[test]
fn a_lower_version_never_lowers_the_stored_one() {
    run_async(async {
        let lf = LocalFixture::new(SECRET_ID);
        let mut rig = StoreRig::new();
        seed_helper(&mut rig.channels, info("1.0")).await;

        let event = raise(&mut rig.stores(), &lf.local(), CHANNEL, None, version(0, 1))
            .await
            .expect("raises");

        assert!(event.is_none());
        assert_eq!(stored_helper_version(&rig), "1.0");
    });
}

#[test]
fn an_equal_version_writes_nothing() {
    run_async(async {
        let lf = LocalFixture::new(SECRET_ID);
        let mut rig = StoreRig::new();
        seed_helper(&mut rig.channels, info("1.0")).await;
        let writes = *rig.channels.save_calls.lock().unwrap();

        let event = raise(&mut rig.stores(), &lf.local(), CHANNEL, None, version(1, 0))
            .await
            .expect("raises");

        assert!(event.is_none());
        assert_eq!(*rig.channels.save_calls.lock().unwrap(), writes);
    });
}

#[test]
fn a_group_message_raises_only_its_author() {
    run_async(async {
        let lf = LocalFixture::new(SECRET_ID);
        let mut rig = StoreRig::new();
        seed_member(&mut rig.channels, 1, "0.1").await;
        seed_member(&mut rig.channels, 2, "0.1").await;

        let event = raise(
            &mut rig.stores(),
            &lf.local(),
            GROUP_CHANNEL,
            Some(ReplicaId::new(2).expect("non-zero replica id")),
            version(1, 0),
        )
        .await
        .expect("raises");

        assert!(matches!(
            event,
            Some(DeRecEvent::PeerVersionChanged {
                channel_id: GROUP_CHANNEL,
                replica_id: Some(2),
                ..
            })
        ));
        assert_eq!(stored_member_version(&rig, 1), "0.1");
        assert_eq!(stored_member_version(&rig, 2), "1.0");
    });
}

#[test]
fn a_group_message_without_author_raises_nothing() {
    run_async(async {
        let lf = LocalFixture::new(SECRET_ID);
        let mut rig = StoreRig::new();
        seed_member(&mut rig.channels, 1, "0.1").await;

        let event = raise(
            &mut rig.stores(),
            &lf.local(),
            GROUP_CHANNEL,
            None,
            version(1, 0),
        )
        .await
        .expect("raises");

        assert!(event.is_none());
        assert_eq!(stored_member_version(&rig, 1), "0.1");
    });
}

#[test]
fn a_replacing_row_keeps_the_higher_version() {
    let kept = with_higher_version(info("0.1"), &info("1.0"));
    assert_eq!(kept[DEREC_PROTOCOL_VERSION_KEY], "1.0");
    assert_eq!(kept["name"], "peer");

    let raised = with_higher_version(info("1.0"), &info("0.1"));
    assert_eq!(raised[DEREC_PROTOCOL_VERSION_KEY], "1.0");

    let unversioned = with_higher_version(HashMap::new(), &info("1.0"));
    assert_eq!(unversioned[DEREC_PROTOCOL_VERSION_KEY], "1.0");
}

fn endpoint() -> TransportProtocol {
    TransportProtocol {
        uri: "https://peer.example".to_owned(),
        protocol: Protocol::Https as i32,
    }
}

const KEY: SharedKey = SharedKey::new([0x42; 32]);

type Device = DeRecProtocol<
    InMemChannelStore,
    InMemShareStore,
    InMemSecretStore,
    InMemUserSecretStore,
    InMemStateStore,
    RecordingTransport,
>;

/// A device whose stores hold `channels` and the key of each channel in
/// `keyed`.
async fn device(channels: &InMemChannelStore, keyed: &[ChannelId]) -> Device {
    let mut secrets = InMemSecretStore::default();
    for channel_id in keyed {
        secrets
            .save(SECRET_ID, *channel_id, SecretValue::SharedKey(KEY))
            .await
            .expect("seed key");
    }
    DeRecProtocolBuilder::new(SECRET_ID)
        .with_channel_store(channels.clone())
        .with_share_store(InMemShareStore::default())
        .with_secret_store(secrets)
        .with_user_secret_store(InMemUserSecretStore::default())
        .with_transport(RecordingTransport::default())
        .with_state_store(InMemStateStore)
        .with_own_transports(["https://self"])
        .with_replica_id(99)
        .build()
        .expect("test protocol builds")
}

fn envelope(channel_id: ChannelId, body: impl FnOnce(Timestamp) -> MessageBody) -> Vec<u8> {
    let timestamp = current_timestamp();
    DeRecMessageBuilder::channel()
        .channel_id(channel_id)
        .timestamp(timestamp)
        .message_body(body(timestamp))
        .encrypt(&ChannelKey::new(0, KEY))
        .expect("encrypt")
        .build()
        .expect("build")
        .encode_to_vec()
}

fn error_response(channel_id: ChannelId) -> Vec<u8> {
    envelope(channel_id, |timestamp| {
        MessageBody::ErrorResponse(ErrorResponseMessage {
            result: Some(DeRecResult {
                status: StatusEnum::Fail as i32,
                memo: String::new(),
            }),
            timestamp: Some(timestamp),
        })
    })
}

#[test]
fn the_event_comes_first_and_the_message_is_still_handled() {
    run_async(async {
        let mut rig = StoreRig::new();
        seed_helper(&mut rig.channels, info("0.1")).await;
        let channels = rig.channels.clone();
        let mut protocol = device(&channels, &[CHANNEL]).await;

        let events = protocol
            .process(&error_response(CHANNEL))
            .await
            .expect("processes");

        assert!(
            matches!(
                events.as_slice(),
                [
                    DeRecEvent::PeerVersionChanged { from, to, .. },
                    DeRecEvent::ErrorResponseReceived { .. },
                ] if *from == version(0, 1) && *to == CURRENT
            ),
            "{events:?}"
        );
        let helper = channels.helper_rows.lock().unwrap()[&(SECRET_ID, CHANNEL.0)].clone();
        assert_eq!(
            helper.communication_info[DEREC_PROTOCOL_VERSION_KEY],
            CURRENT.to_string()
        );
    });
}

#[test]
fn a_response_that_fails_process_raises_nothing() {
    run_async(async {
        let channels = InMemChannelStore::default();
        seed_helper(&mut channels.clone(), info("0.1")).await;
        let mut protocol = device(&channels, &[CHANNEL]).await;
        let unexpected = envelope(CHANNEL, |timestamp| {
            MessageBody::PairResponse(PairResponseMessage {
                timestamp: Some(timestamp),
                ..Default::default()
            })
        });

        let outcome = protocol.process(&unexpected).await;

        assert!(outcome.is_err(), "{outcome:?}");
        let helper = channels.helper_rows.lock().unwrap()[&(SECRET_ID, CHANNEL.0)].clone();
        assert_eq!(helper.communication_info[DEREC_PROTOCOL_VERSION_KEY], "0.1");
    });
}

/// A request that passed every gate and whose handling then failed, here on
/// a stored share that cannot be read, was still authenticated under the
/// version it names, so the version is raised.
#[test]
fn a_request_answered_as_request_failed_still_raises() {
    run_async(async {
        let channels = InMemChannelStore::default();
        let mut owner_info = info("0.1");
        owner_info.remove("name");
        channels
            .clone()
            .save(
                SECRET_ID,
                ChannelRecord::Helper(HelperChannel {
                    channel_id: CHANNEL,
                    transports: endpoint().into(),
                    communication_info: owner_info,
                    peer_role: SenderKind::Owner,
                    status: ChannelStatus::Paired,
                    created_at: 0,
                    weight: 1,
                }),
            )
            .await
            .expect("seed owner");
        let mut protocol = device(&channels, &[CHANNEL]).await;
        protocol.auto_accept.verify_share = true;
        protocol
            .share_store
            .save(
                SECRET_ID,
                CHANNEL,
                Share {
                    secret_id: SECRET_ID,
                    version: 42,
                    bytes: vec![0xFF; 4],
                    subshares: None,
                    threshold: None,
                },
            )
            .await
            .expect("seed an unreadable share");
        let unreadable_share = envelope(CHANNEL, |timestamp| {
            MessageBody::VerifyShareRequest(VerifyShareRequestMessage {
                secret_id: SECRET_ID,
                version: 42,
                nonce: 7,
                timestamp: Some(timestamp),
                ..Default::default()
            })
        });

        let events = protocol
            .process(&unreadable_share)
            .await
            .expect("the failure is reported as an event");

        assert!(
            matches!(
                events.as_slice(),
                [
                    DeRecEvent::PeerVersionChanged { from, to, .. },
                    DeRecEvent::AutoAccepted { .. },
                    DeRecEvent::RequestFailed { .. },
                ] if *from == version(0, 1) && *to == CURRENT
            ),
            "{events:?}"
        );
        let helper = channels.helper_rows.lock().unwrap()[&(SECRET_ID, CHANNEL.0)].clone();
        assert_eq!(
            helper.communication_info[DEREC_PROTOCOL_VERSION_KEY],
            CURRENT.to_string()
        );
    });
}

#[test]
fn a_version_that_cannot_be_saved_is_left_for_the_next_message() {
    run_async(async {
        let channels = InMemChannelStore::default();
        seed_helper(&mut channels.clone(), info("0.1")).await;
        let mut protocol = device(&channels, &[CHANNEL]).await;

        *channels.fail_save.lock().unwrap() = true;
        let events = protocol
            .process(&error_response(CHANNEL))
            .await
            .expect("the message is handled although its version is not saved");
        assert!(
            matches!(
                events.as_slice(),
                [DeRecEvent::ErrorResponseReceived { .. }]
            ),
            "{events:?}"
        );
        let helper = channels.helper_rows.lock().unwrap()[&(SECRET_ID, CHANNEL.0)].clone();
        assert_eq!(helper.communication_info[DEREC_PROTOCOL_VERSION_KEY], "0.1");

        *channels.fail_save.lock().unwrap() = false;
        let events = protocol
            .process(&error_response(CHANNEL))
            .await
            .expect("processes");
        assert!(
            matches!(
                events.as_slice(),
                [
                    DeRecEvent::PeerVersionChanged { from, to, .. },
                    DeRecEvent::ErrorResponseReceived { .. },
                ] if *from == version(0, 1) && *to == CURRENT
            ),
            "{events:?}"
        );
    });
}

#[test]
fn a_group_message_with_an_author_raises_only_that_member() {
    run_async(async {
        let channels = InMemChannelStore::default();
        seed_member(&mut channels.clone(), 1, "0.1").await;
        seed_member(&mut channels.clone(), 2, "0.1").await;
        let mut protocol = device(&channels, &[GROUP_CHANNEL]).await;
        let request = envelope(GROUP_CHANNEL, |timestamp| {
            MessageBody::GetSecretIdsVersionsRequest(GetSecretIdsVersionsRequestMessage {
                replica_id: Some(2),
                timestamp: Some(timestamp),
                ..Default::default()
            })
        });

        let events = protocol.process(&request).await.expect("processes");

        assert!(
            matches!(
                events.first(),
                Some(DeRecEvent::PeerVersionChanged {
                    channel_id: GROUP_CHANNEL,
                    replica_id: Some(2),
                    ..
                })
            ),
            "{events:?}"
        );
        let members = channels.member_rows.lock().unwrap();
        let stored = |id: u64| {
            members[&(SECRET_ID, id)].communication_info[DEREC_PROTOCOL_VERSION_KEY].clone()
        };
        assert_eq!(stored(1), "0.1");
        assert_eq!(stored(2), CURRENT.to_string());
    });
}

#[test]
fn a_vanished_record_raises_nothing() {
    run_async(async {
        let mut rig = StoreRig::new();
        seed_helper(&mut rig.channels, info("0.1")).await;
        rig.channels
            .remove(
                SECRET_ID,
                ChannelQuery::Helper {
                    channel_id: CHANNEL,
                },
            )
            .await
            .expect("removes");
        let lf = LocalFixture::new(SECRET_ID);

        let event = raise(&mut rig.stores(), &lf.local(), CHANNEL, None, CURRENT)
            .await
            .expect("a vanished record is not an error");

        assert!(event.is_none());
    });
}
