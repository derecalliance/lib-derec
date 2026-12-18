// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use super::*;
use crate::derec_message::current_timestamp;
use crate::protocol::PendingActionKind;
use crate::protocol::context::Exchange;
use crate::protocol::tests::{LocalFixture, StoreRig, run_async};
use crate::protocol::types::{ChannelQuery, ChannelRecord, ChannelStatus, HelperChannel};
use crate::protocol::utils::reserved_keys::{
    DEREC_DEPRECATED_BELOW_KEY, DEREC_KEY_ROTATION_KEY, DEREC_MIN_PROTOCOL_VERSION_KEY,
    DEREC_PROTOCOL_VERSION_KEY, DEREC_REPLICA_ID_KEY,
};
use crate::transport::TransportValidationError;
use crate::types::SharedKey;
use derec_proto::{Protocol, SenderKind, TransportProtocol};

/// A peer-supplied `UpdateChannelInfoRequest.supported_transports` entry
/// declaring `Protocol::Https` but carrying a URI with an
/// unsupported scheme is rejected by the handler before any
/// side-effecting action is surfaced — the gate runs after the
/// must-update-something invariant and before the `ActionRequired`
/// event. (`http://` is intentionally accepted as a dev-mode
/// affordance and is flagged via `tracing::warn!`; see
/// `crate::transport`.)
#[test]
fn on_request_rejects_scheme_mismatched_transport_protocol() {
    let channel_id = ChannelId(31);
    let shared_key = SharedKey::new([11u8; 32]);

    let malicious_transport = TransportProtocol {
        uri: "ws://attacker.example/inbox".to_owned(),
        protocol: Protocol::Https as i32,
    };

    let request = UpdateChannelInfoRequestMessage {
        supported_transports: vec![malicious_transport],
        communication_info: None,
        timestamp: Some(current_timestamp()),
    };

    run_async(async {
        let mut rig = StoreRig::new();
        let lf = LocalFixture::new(1);
        let result = on_request(
            &mut rig.stores(),
            &lf.local(),
            &Exchange {
                channel_id,
                key: &ChannelKey::new(0, (shared_key).clone()),
                trace_id: 0,
                obligation: None,
            },
            request,
        )
        .await;

        assert!(matches!(
            result,
            Err(Error::Transport(
                TransportValidationError::SchemeMismatch { .. }
            ))
        ));
    });
}

/// Which transports this device serves has no bearing on where a peer
/// may listen. A node serving only gRPC accepts a peer's move to HTTPS,
/// as pairing would record it, and replies on the new endpoint once the
/// application accepts.
#[test]
fn a_peer_may_move_to_a_transport_this_node_does_not_serve() {
    run_async(async {
        let channel_id = ChannelId(41);
        let shared_key = SharedKey::new([7u8; 32]);
        let lf = LocalFixture {
            own_transports: vec![TransportProtocol {
                uri: "grpcs://me.example.com:443".to_owned(),
                protocol: Protocol::Grpc as i32,
            }],
            ..LocalFixture::new(0x0C1)
        };
        let mut rig = StoreRig::new();
        rig.channels
            .save(
                lf.secret_id,
                ChannelRecord::Helper(HelperChannel {
                    channel_id,
                    transports: TransportProtocol {
                        uri: "grpcs://peer.example.com:443".to_owned(),
                        protocol: Protocol::Grpc as i32,
                    }
                    .into(),
                    communication_info: HashMap::new(),
                    peer_role: SenderKind::Owner,
                    status: ChannelStatus::Paired,
                    created_at: 0,
                    weight: 1,
                }),
            )
            .await
            .expect("seed channel");
        let moved_to = TransportProtocol {
            uri: "https://peer.example.com/derec".to_owned(),
            protocol: Protocol::Https as i32,
        };
        let request = UpdateChannelInfoRequestMessage {
            supported_transports: vec![moved_to.clone()],
            communication_info: None,
            timestamp: Some(current_timestamp()),
        };
        let exchange = Exchange {
            channel_id,
            key: &ChannelKey::new(0, (shared_key).clone()),
            trace_id: 0,
            obligation: None,
        };

        let events = handle(
            &mut rig.stores(),
            &lf.local(),
            &exchange,
            MessageBody::UpdateChannelInfoRequest(request.clone()),
        )
        .await
        .expect("handle");
        assert!(
            matches!(
                events.as_slice(),
                [DeRecEvent::ActionRequired { action, .. }]
                    if action.kind() == PendingActionKind::UpdateChannelInfo
            ),
            "the move must be surfaced for acceptance, not refused: {events:?}"
        );
        assert!(
            rig.transport.sent_envelopes().is_empty(),
            "no refusal is sent"
        );

        accept(&mut rig.stores(), &lf.local(), &exchange, &request)
            .await
            .expect("accept");
        let stored = rig
            .channels
            .load(lf.secret_id, ChannelQuery::Helper { channel_id })
            .await
            .expect("load")
            .and_then(|r| r.as_helper().cloned())
            .expect("channel present");
        assert_eq!(stored.transports, moved_to.clone().into());
        assert_eq!(rig.transport.sent_endpoint_sets(), vec![vec![moved_to]]);
    });
}

fn map(entries: &[(&str, &str)]) -> HashMap<String, String> {
    entries
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn stored_keys() -> HashMap<String, String> {
    map(&[
        ("name", "old"),
        (DEREC_MIN_PROTOCOL_VERSION_KEY, "0.0"),
        (DEREC_PROTOCOL_VERSION_KEY, "1.0"),
        (DEREC_DEPRECATED_BELOW_KEY, "0.0"),
        (DEREC_KEY_ROTATION_KEY, "enabled"),
    ])
}

#[test]
fn an_update_advertises_this_devices_keys() {
    let lf = LocalFixture::new(1);
    let local = lf.local();
    let sent = outgoing_info(
        &local,
        &map(&[
            ("name", "Alice"),
            (DEREC_PROTOCOL_VERSION_KEY, "9.9"),
            (DEREC_REPLICA_ID_KEY, "5"),
            ("derec.future", "z"),
        ]),
    )
    .to_map();

    let mut expected = HashMap::<String, String>::from(local.advertisement());
    expected.insert("name".to_owned(), "Alice".to_owned());
    assert_eq!(sent, expected);
}

#[test]
fn an_update_cannot_set_the_version_or_replica_id() {
    let received = received_info(
        &stored_keys(),
        &map(&[
            ("name", "new"),
            (DEREC_PROTOCOL_VERSION_KEY, "7.0"),
            (DEREC_REPLICA_ID_KEY, "5"),
            ("derec.future", "z"),
        ]),
    );

    assert_eq!(received[DEREC_PROTOCOL_VERSION_KEY], "1.0");
    assert!(!received.contains_key(DEREC_REPLICA_ID_KEY));
    assert!(!received.contains_key("derec.future"));
    assert_eq!(received["name"], "new");
}

#[test]
fn an_update_carries_the_peers_rotation_preference() {
    let received = received_info(
        &stored_keys(),
        &map(&[(DEREC_KEY_ROTATION_KEY, "disabled")]),
    );
    assert_eq!(received[DEREC_KEY_ROTATION_KEY], "disabled");
}

#[test]
fn an_update_carries_the_peers_minimum_and_deprecation_threshold() {
    let received = received_info(
        &stored_keys(),
        &map(&[
            (DEREC_MIN_PROTOCOL_VERSION_KEY, "1.0"),
            (DEREC_DEPRECATED_BELOW_KEY, "0.5"),
        ]),
    );
    assert_eq!(received[DEREC_MIN_PROTOCOL_VERSION_KEY], "1.0");
    assert_eq!(received[DEREC_DEPRECATED_BELOW_KEY], "0.5");
}

#[test]
fn an_update_keeps_stored_keys_it_does_not_name() {
    let received = received_info(&stored_keys(), &map(&[("name", "new")]));
    let mut expected = stored_keys();
    expected.insert("name".to_owned(), "new".to_owned());
    assert_eq!(received, expected);
}

#[test]
fn an_unreadable_key_in_an_update_keeps_the_stored_one() {
    let received = received_info(
        &stored_keys(),
        &map(&[
            (DEREC_KEY_ROTATION_KEY, "sometimes"),
            (DEREC_MIN_PROTOCOL_VERSION_KEY, "garbage"),
        ]),
    );
    assert_eq!(received[DEREC_KEY_ROTATION_KEY], "enabled");
    assert_eq!(received[DEREC_MIN_PROTOCOL_VERSION_KEY], "0.0");
}

#[test]
fn an_update_does_not_invent_keys_the_record_lacks() {
    let received = received_info(
        &map(&[("name", "old")]),
        &map(&[("name", "new"), (DEREC_KEY_ROTATION_KEY, "enabled")]),
    );
    assert_eq!(
        received,
        map(&[("name", "new"), (DEREC_KEY_ROTATION_KEY, "enabled")])
    );
}

/// Accepting an update applies the peer's free-form entries and readable
/// statements to the stored record and leaves its stored version alone.
#[test]
fn accepting_an_update_applies_it_to_the_stored_record() {
    run_async(async {
        let channel_id = ChannelId(51);
        let lf = LocalFixture::new(0x0C2);
        let mut rig = StoreRig::new();
        rig.channels
            .save(
                lf.secret_id,
                ChannelRecord::Helper(HelperChannel {
                    channel_id,
                    transports: TransportProtocol {
                        uri: "grpcs://peer.example.com:443".to_owned(),
                        protocol: Protocol::Grpc as i32,
                    }
                    .into(),
                    communication_info: stored_keys(),
                    peer_role: SenderKind::Owner,
                    status: ChannelStatus::Paired,
                    created_at: 0,
                    weight: 1,
                }),
            )
            .await
            .expect("seed channel");
        let request = UpdateChannelInfoRequestMessage {
            communication_info: Some(CommunicationInfo::from_map(&map(&[
                ("name", "new"),
                (DEREC_PROTOCOL_VERSION_KEY, "7.0"),
                (DEREC_KEY_ROTATION_KEY, "disabled"),
            ]))),
            supported_transports: Vec::new(),
            timestamp: Some(current_timestamp()),
        };
        let exchange = Exchange {
            channel_id,
            key: &ChannelKey::new(0, SharedKey::new([7u8; 32])),
            trace_id: 0,
            obligation: None,
        };

        accept(&mut rig.stores(), &lf.local(), &exchange, &request)
            .await
            .expect("accept");

        let stored = rig
            .channels
            .load(lf.secret_id, ChannelQuery::Helper { channel_id })
            .await
            .expect("load")
            .and_then(|r| r.as_helper().cloned())
            .expect("channel present");
        let mut expected = stored_keys();
        expected.insert("name".to_owned(), "new".to_owned());
        expected.insert(DEREC_KEY_ROTATION_KEY.to_owned(), "disabled".to_owned());
        assert_eq!(stored.communication_info, expected);
    });
}
