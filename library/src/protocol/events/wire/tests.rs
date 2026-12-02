use super::*;
use crate::extensions::communication_info::CommunicationInfoExt as _;

use crate::protocol::types::HelperInfo;
use crate::protocol::{ChannelKey, FailedRequest, ReplyTarget};
use crate::types::{ChannelId, SharedKey};

use derec_proto::StatusEnum;

fn action_required(action: PendingAction) -> serde_json::Value {
    let mapped = Event::from_event(DeRecEvent::ActionRequired {
        channel_id: ChannelId(7),
        action,
    })
    .expect("ActionRequired maps");
    serde_json::to_value(&mapped).expect("serializes")
}

/// A helper decides whether to store a share by its size: the event
/// carries it, and the request's trace id for logs.
#[test]
fn a_store_share_action_reports_its_size_and_trace_id() {
    let json = action_required(
        PendingAction::request(
            ChannelId(7),
            u64::MAX,
            ChannelRequest::StoreShare(derec_proto::StoreShareRequestMessage {
                share: vec![0xAB; 1234],
                version: 3,
                secret_id: 42,
                ..Default::default()
            }),
        )
        .sealed_with(&ChannelKey::new(0, SharedKey::new([0; 32]))),
    );
    assert_eq!(json["share_size"], 1234);
    assert_eq!(json["version"], 3);
    assert_eq!(json["share_secret_id"], "42");
    assert_eq!(json["trace_id"], u64::MAX.to_string());
}

#[test]
fn a_get_share_action_names_the_share_asked_for() {
    let json = action_required(
        PendingAction::request(
            ChannelId(7),
            9,
            ChannelRequest::GetShare(derec_proto::GetShareRequestMessage {
                secret_id: 42,
                version: 5,
                ..Default::default()
            }),
        )
        .sealed_with(&ChannelKey::new(0, SharedKey::new([0; 32]))),
    );
    assert_eq!(json["share_secret_id"], "42");
    assert_eq!(json["version"], 5);
    assert!(json.get("share_size").is_none());
}

/// Every roster entry names its weight, so an application passing the
/// recovered secret back to `restore` hands the weights back with it. A
/// protobuf-default `0` reads as `1`.
#[test]
fn a_recovered_helper_carries_its_weight() {
    let helper = |channel_id, weight| HelperInfo {
        channel_id,
        transports: Vec::new(),
        shared_key: vec![0; 32],
        communication_info: HashMap::new(),
        weight,
        key_epoch: 0,
    };
    let wire = SecretWire::from(Secret {
        helpers: vec![helper(1, 3), helper(2, 0)],
        secrets: Vec::new(),
        replicas: None,
        threshold: None,
    });
    let json = serde_json::to_value(&wire).expect("serializes");
    assert_eq!(json["helpers"][0]["weight"], 3);
    assert_eq!(json["helpers"][1]["weight"], 1);
}

/// `ShareVerified` carries the recorded subshare count, and omits it when
/// the owner's share predates the count.
#[test]
fn share_verified_carries_its_subshares() {
    let verified = |subshares| {
        serde_json::to_string(
            &Event::from_event(DeRecEvent::ShareVerified {
                channel_id: ChannelId(11),
                version: 2,
                subshares,
                threshold: None,
            })
            .expect("converts"),
        )
        .expect("serializes")
    };
    assert_eq!(
        verified(Some(3)),
        r#"{"type":"ShareVerified","channel_id":"11","version":2,"subshares":3}"#
    );
    assert_eq!(
        verified(None),
        r#"{"type":"ShareVerified","channel_id":"11","version":2}"#
    );
}

/// `ShareVerified` carries the threshold the version was split with, and
/// omits it when the owner's share predates it.
#[test]
fn share_verified_carries_its_threshold() {
    let verified = |threshold| {
        serde_json::to_string(
            &Event::from_event(DeRecEvent::ShareVerified {
                channel_id: ChannelId(11),
                version: 2,
                subshares: Some(1),
                threshold,
            })
            .expect("converts"),
        )
        .expect("serializes")
    };
    assert_eq!(
        verified(Some(3)),
        r#"{"type":"ShareVerified","channel_id":"11","version":2,"subshares":1,"threshold":3}"#
    );
    assert_eq!(
        verified(None),
        r#"{"type":"ShareVerified","channel_id":"11","version":2,"subshares":1}"#
    );
}

/// The recovered roster names its threshold, so passing it back to
/// `restore` restores the threshold too. It is omitted when the roster
/// records none.
#[test]
fn a_recovered_secret_carries_its_threshold() {
    let wire = |threshold| {
        serde_json::to_value(SecretWire::from(Secret {
            helpers: Vec::new(),
            secrets: Vec::new(),
            replicas: None,
            threshold,
        }))
        .expect("serializes")
    };
    assert_eq!(wire(Some(3))["threshold"], 3);
    assert!(wire(None).get("threshold").is_none());
}

#[test]
fn an_unpair_action_carries_the_peer_memo() {
    let json = action_required(
        PendingAction::request(
            ChannelId(7),
            9,
            ChannelRequest::Unpair(derec_proto::UnpairRequestMessage {
                memo: "moving devices".to_owned(),
                ..Default::default()
            }),
        )
        .sealed_with(&ChannelKey::new(0, SharedKey::new([0; 32]))),
    );
    assert_eq!(json["unpair_memo"], "moving devices");
}

/// The application sees where the peer is moving before it agrees: the
/// update re-routes all later traffic on the channel.
#[test]
fn an_update_channel_info_action_shows_what_would_change() {
    let json = action_required(
        PendingAction::request(
            ChannelId(7),
            9,
            ChannelRequest::UpdateChannelInfo(derec_proto::UpdateChannelInfoRequestMessage {
                communication_info: Some(derec_proto::CommunicationInfo::from_map(&HashMap::from(
                    [("name".to_owned(), "Alice".to_owned())],
                ))),
                supported_transports: vec![derec_proto::TransportProtocol {
                    uri: "grpcs://alice.example:443".to_owned(),
                    protocol: derec_proto::Protocol::Grpc as i32,
                }],
                ..Default::default()
            }),
        )
        .sealed_with(&ChannelKey::new(0, SharedKey::new([0; 32]))),
    );
    assert_eq!(json["updated_communication_info"]["name"], "Alice");
    assert_eq!(
        json["updated_transports"][0]["uri"],
        "grpcs://alice.example:443"
    );
    assert_eq!(json["updated_transports"][0]["protocol"], "grpc");

    // An update carrying only endpoints leaves the stored map alone, which
    // is distinct from clearing it.
    let json = action_required(
        PendingAction::request(
            ChannelId(7),
            9,
            ChannelRequest::UpdateChannelInfo(derec_proto::UpdateChannelInfoRequestMessage {
                supported_transports: vec![derec_proto::TransportProtocol {
                    uri: "https://alice.example".to_owned(),
                    protocol: derec_proto::Protocol::Https as i32,
                }],
                ..Default::default()
            }),
        )
        .sealed_with(&ChannelKey::new(0, SharedKey::new([0; 32]))),
    );
    assert!(json.get("updated_communication_info").is_none());
}

/// The application is shown only what the update can change in storage:
/// the peer's version, replica id and unreadable statements are not
/// stored, so they are not shown.
#[test]
fn an_update_channel_info_action_shows_only_what_would_be_stored() {
    let json = action_required(
        PendingAction::request(
            ChannelId(7),
            9,
            ChannelRequest::UpdateChannelInfo(derec_proto::UpdateChannelInfoRequestMessage {
                communication_info: Some(derec_proto::CommunicationInfo::from_map(&HashMap::from(
                    [
                        ("name".to_owned(), "Alice".to_owned()),
                        ("derec.key_rotation".to_owned(), "enabled".to_owned()),
                        ("derec.protocol_version".to_owned(), "1.0".to_owned()),
                        ("derec.replica_id".to_owned(), "5".to_owned()),
                        (
                            "derec.min_protocol_version".to_owned(),
                            "garbage".to_owned(),
                        ),
                    ],
                ))),
                ..Default::default()
            }),
        )
        .sealed_with(&ChannelKey::new(0, SharedKey::new([0; 32]))),
    );
    assert_eq!(
        json["updated_communication_info"],
        serde_json::json!({ "name": "Alice", "derec.key_rotation": "enabled" })
    );
}

/// Both the FFI and WASM bridges serialize through
/// [`Event::from_event`], so mapping a variant here is what makes it
/// visible to every SDK. An unmapped variant silently degrades to
/// `NoOp`, which is indistinguishable from "nothing happened".
#[test]
fn unpair_failed_maps_to_the_wire_instead_of_degrading_to_noop() {
    let mapped = Event::from_event(DeRecEvent::UnpairFailed {
        channel_id: ChannelId(99),
        error: "transport unreachable".to_owned(),
    })
    .expect("UnpairFailed must map");

    let json = serde_json::to_value(&mapped).expect("serializes");
    assert_eq!(json["type"], "UnpairFailed");
    assert_eq!(json["channel_id"], "99");
    assert_eq!(json["error"], "transport unreachable");
}

#[test]
fn share_verify_rejected_maps_status_and_memo() {
    let mapped = Event::from_event(DeRecEvent::ShareVerifyRejected {
        channel_id: ChannelId(u64::MAX),
        version: 3,
        status: StatusEnum::UnknownShareVersion as i32,
        memo: "no stored share".to_owned(),
    })
    .expect("ShareVerifyRejected must map");

    let json = serde_json::to_value(&mapped).expect("serializes");
    assert_eq!(json["type"], "ShareVerifyRejected");
    assert_eq!(json["channel_id"], u64::MAX.to_string());
    assert_eq!(json["version"], 3);
    assert_eq!(json["status"], StatusEnum::UnknownShareVersion as i32);
    assert_eq!(json["memo"], "no stored share");
}

#[test]
fn share_verify_invalid_maps_channel_and_version() {
    let mapped = Event::from_event(DeRecEvent::ShareVerifyInvalid {
        channel_id: ChannelId(u64::MAX),
        version: 3,
    })
    .expect("ShareVerifyInvalid must map");

    let json = serde_json::to_value(&mapped).expect("serializes");
    assert_eq!(json["type"], "ShareVerifyInvalid");
    assert_eq!(json["channel_id"], u64::MAX.to_string());
    assert_eq!(json["version"], 3);
}

#[test]
fn verify_shares_failed_maps_reason_and_error() {
    for (reason, label) in [
        (VerifyFailureReason::NoSharedKey, "NoSharedKey"),
        (VerifyFailureReason::NoProof, "NoProof"),
        (VerifyFailureReason::DispatchFailed, "DispatchFailed"),
    ] {
        let mapped = Event::from_event(DeRecEvent::VerifySharesFailed {
            channel_id: ChannelId(u64::MAX),
            version: 5,
            reason,
            error: "cause".to_owned(),
        })
        .expect("VerifySharesFailed must map");

        let json = serde_json::to_value(&mapped).expect("serializes");
        assert_eq!(json["type"], "VerifySharesFailed");
        assert_eq!(json["channel_id"], u64::MAX.to_string());
        assert_eq!(json["version"], 5);
        assert_eq!(json["reason"], label);
        assert_eq!(json["error"], "cause");
    }
}

#[test]
fn recover_secret_failed_maps_reason_and_error() {
    for (reason, label) in [
        (RecoverFailureReason::NoSharedKey, "NoSharedKey"),
        (RecoverFailureReason::DispatchFailed, "DispatchFailed"),
        (RecoverFailureReason::TimedOut, "TimedOut"),
    ] {
        let mapped = Event::from_event(DeRecEvent::RecoverSecretFailed {
            channel_id: ChannelId(u64::MAX),
            version: 5,
            reason,
            error: "cause".to_owned(),
        })
        .expect("RecoverSecretFailed must map");

        let json = serde_json::to_value(&mapped).expect("serializes");
        assert_eq!(json["type"], "RecoverSecretFailed");
        assert_eq!(json["reason"], label);
        assert_eq!(json["error"], "cause");
    }
}

#[test]
fn share_rejected_maps_reason_status_and_memo() {
    for (reason, label) in [
        (ShareRejectReason::Refused, "Refused"),
        (ShareRejectReason::TimedOut, "TimedOut"),
    ] {
        let mapped = Event::from_event(DeRecEvent::ShareRejected {
            channel_id: ChannelId(7),
            version: 5,
            reason,
            status: StatusEnum::Fail as i32,
            memo: "memo".to_owned(),
        })
        .expect("ShareRejected must map");

        let json = serde_json::to_value(&mapped).expect("serializes");
        assert_eq!(json["type"], "ShareRejected");
        assert_eq!(json["reason"], label);
        assert_eq!(json["status"], StatusEnum::Fail as i32);
        assert_eq!(json["memo"], "memo");
    }
}

#[test]
fn replica_sync_failed_maps_reason_and_error() {
    for (reason, label) in [
        (ReplicaSyncFailureReason::DispatchFailed, "DispatchFailed"),
        (ReplicaSyncFailureReason::TimedOut, "TimedOut"),
    ] {
        let mapped = Event::from_event(DeRecEvent::ReplicaSyncFailed {
            replica_id: 9,
            version: 5,
            reason,
            error: "cause".to_owned(),
        })
        .expect("ReplicaSyncFailed must map");

        let json = serde_json::to_value(&mapped).expect("serializes");
        assert_eq!(json["type"], "ReplicaSyncFailed");
        assert_eq!(json["reason"], label);
        assert_eq!(json["error"], "cause");
    }
}

#[test]
fn unpaired_maps_acknowledged() {
    for acknowledged in [true, false] {
        let mapped = Event::from_event(DeRecEvent::Unpaired {
            channel_id: ChannelId(7),
            acknowledged,
        })
        .expect("Unpaired must map");

        let json = serde_json::to_value(&mapped).expect("serializes");
        assert_eq!(json["type"], "Unpaired");
        assert_eq!(json["acknowledged"], acknowledged);
    }
}

#[test]
fn message_ignored_maps_stale_response() {
    let mapped = Event::from_event(DeRecEvent::MessageIgnored {
        channel_id: ChannelId(7),
        reason: IgnoreReason::StaleResponse,
        trace_id: 1,
    })
    .expect("MessageIgnored must map");

    let json = serde_json::to_value(&mapped).expect("serializes");
    assert_eq!(json["reason"], "StaleResponse");
}

#[test]
fn share_refused_maps_status_and_memo() {
    let mapped = Event::from_event(DeRecEvent::ShareRefused {
        channel_id: ChannelId(u64::MAX),
        version: 6,
        status: StatusEnum::VerificationFailed as i32,
        memo: "bad merkle path".to_owned(),
    })
    .expect("ShareRefused must map");

    let json = serde_json::to_value(&mapped).expect("serializes");
    assert_eq!(json["type"], "ShareRefused");
    assert_eq!(json["channel_id"], u64::MAX.to_string());
    assert_eq!(json["version"], 6);
    assert_eq!(json["status"], StatusEnum::VerificationFailed as i32);
    assert_eq!(json["memo"], "bad merkle path");
}

#[test]
fn replica_secret_refused_maps_status_and_memo() {
    let mapped = Event::from_event(DeRecEvent::ReplicaSecretRefused {
        channel_id: ChannelId(u64::MAX),
        from_replica_id: 7,
        secret_id: u64::MAX,
        version: 3,
        status: StatusEnum::VerificationFailed as i32,
        memo: "bad merkle path".to_owned(),
    })
    .expect("ReplicaSecretRefused must map");

    let json = serde_json::to_value(&mapped).expect("serializes");
    assert_eq!(json["type"], "ReplicaSecretRefused");
    assert_eq!(json["channel_id"], u64::MAX.to_string());
    assert_eq!(json["from_replica_id"], "7");
    assert_eq!(json["secret_id"], u64::MAX.to_string());
    assert_eq!(json["version"], 3);
    assert_eq!(json["status"], StatusEnum::VerificationFailed as i32);
    assert_eq!(json["memo"], "bad merkle path");
}

#[test]
fn recovery_share_refused_maps_status_and_memo() {
    let mapped = Event::from_event(DeRecEvent::RecoveryShareRefused {
        channel_id: ChannelId(u64::MAX),
        version: 4,
        status: StatusEnum::UnknownShareVersion as i32,
        memo: "no stored share".to_owned(),
    })
    .expect("RecoveryShareRefused must map");

    let json = serde_json::to_value(&mapped).expect("serializes");
    assert_eq!(json["type"], "RecoveryShareRefused");
    assert_eq!(json["channel_id"], u64::MAX.to_string());
    assert_eq!(json["version"], 4);
    assert_eq!(json["status"], StatusEnum::UnknownShareVersion as i32);
    assert_eq!(json["memo"], "no stored share");
}

#[test]
fn recovery_share_corrupted_maps_channel_version_and_reason() {
    for (reason, label) in [
        (CorruptionReason::Malformed, "Malformed"),
        (CorruptionReason::InvalidProof, "InvalidProof"),
        (CorruptionReason::Forged, "Forged"),
    ] {
        let mapped = Event::from_event(DeRecEvent::RecoveryShareCorrupted {
            channel_id: ChannelId(u64::MAX),
            version: 4,
            reason,
        })
        .expect("RecoveryShareCorrupted must map");

        let json = serde_json::to_value(&mapped).expect("serializes");
        assert_eq!(json["type"], "RecoveryShareCorrupted");
        assert_eq!(json["channel_id"], u64::MAX.to_string());
        assert_eq!(json["version"], 4);
        assert_eq!(json["reason"], label);
    }
}

#[test]
fn message_ignored_maps_with_channel_reason_and_trace() {
    let mapped = Event::from_event(DeRecEvent::MessageIgnored {
        channel_id: ChannelId(u64::MAX),
        reason: IgnoreReason::PendingVerification,
        trace_id: 42,
    })
    .expect("MessageIgnored must map");

    let json = serde_json::to_value(&mapped).expect("serializes");
    assert_eq!(json["type"], "MessageIgnored");
    assert_eq!(json["channel_id"], u64::MAX.to_string());
    assert_eq!(json["reason"], "PendingVerification");
    assert_eq!(json["trace_id"], "42");
}

/// A helper carries no `replica_id` — the key is absent, as
/// `fetched_from` is, so the FFI JSON and the WASM object agree; a group
/// member is named by it, on the group's channel.
#[test]
fn peer_not_restored_maps_helper_and_member_entries() {
    let helper = serde_json::to_value(
        Event::from_event(DeRecEvent::PeerNotRestored {
            channel_id: ChannelId(u64::MAX),
            replica_id: None,
            reason: NotRestoredReason::NoTransports,
        })
        .expect("PeerNotRestored must map"),
    )
    .expect("serializes");
    assert_eq!(helper["type"], "PeerNotRestored");
    assert_eq!(helper["channel_id"], u64::MAX.to_string());
    assert!(!helper.as_object().unwrap().contains_key("replica_id"));
    assert_eq!(helper["reason"], "NoTransports");

    let member = serde_json::to_value(
        Event::from_event(DeRecEvent::PeerNotRestored {
            channel_id: ChannelId(21),
            replica_id: Some(u64::MAX),
            reason: NotRestoredReason::ReplicaGroupDropped,
        })
        .expect("PeerNotRestored must map"),
    )
    .expect("serializes");
    assert_eq!(member["channel_id"], "21");
    assert_eq!(member["replica_id"], u64::MAX.to_string());
    assert_eq!(member["reason"], "ReplicaGroupDropped");
}

/// An unanswered failure carries the token the application passes to
/// `reject`, as the same opaque bytes `ActionRequired` uses, and the
/// status that would have been sent.
#[test]
fn request_failed_carries_its_token_when_unanswered() {
    let action = PendingAction::failure(
        ChannelId(u64::MAX),
        9,
        ReplyTarget {
            channel_id: ChannelId(u64::MAX),
            endpoints: Vec::new(),
        },
        FailedRequest::Undecodable,
    )
    .sealed_with(&ChannelKey::new(0, SharedKey::new([0; 32])));
    let expected_bytes = pending_action_wire::serialize(action.clone()).expect("serializes");
    let mapped = Event::from_event(DeRecEvent::RequestFailed {
        channel_id: ChannelId(u64::MAX),
        action_kind: PendingActionKind::StoreShare,
        responded: false,
        status: StatusEnum::Fail as i32,
        memo: "request could not be processed".to_owned(),
        error_code: "store".to_owned(),
        message: "backend unavailable".to_owned(),
        action: Some(action),
    })
    .expect("RequestFailed must map");

    let json = serde_json::to_value(&mapped).expect("serializes");
    assert_eq!(json["type"], "RequestFailed");
    assert_eq!(json["channel_id"], u64::MAX.to_string());
    assert_eq!(json["action_kind"], "StoreShare");
    assert_eq!(json["responded"], false);
    assert_eq!(json["status"], StatusEnum::Fail as i32);
    assert_eq!(json["memo"], "request could not be processed");
    assert_eq!(json["error_code"], "store");
    assert_eq!(json["message"], "backend unavailable");
    assert_eq!(json["action"], serde_json::json!(expected_bytes));
}

/// An answered failure has nothing left to resolve: no token. The status
/// it was answered with is always present.
#[test]
fn request_failed_omits_the_token_and_keeps_the_status_when_answered() {
    let mapped = Event::from_event(DeRecEvent::RequestFailed {
        channel_id: ChannelId(4),
        action_kind: PendingActionKind::Failed,
        responded: true,
        status: StatusEnum::FormatError as i32,
        memo: "message body could not be decoded".to_owned(),
        error_code: "internal".to_owned(),
        message: "cause".to_owned(),
        action: None,
    })
    .expect("RequestFailed must map");

    let json = serde_json::to_value(&mapped).expect("serializes");
    assert_eq!(json["action_kind"], "Failed");
    assert_eq!(json["responded"], true);
    let object = json.as_object().expect("object");
    assert!(!object.contains_key("action"));
    assert_eq!(json["status"], StatusEnum::FormatError as i32);
    assert_eq!(json["memo"], "message body could not be decoded");
}

#[test]
fn error_response_received_maps_status_and_memo() {
    let mapped = Event::from_event(DeRecEvent::ErrorResponseReceived {
        channel_id: ChannelId(u64::MAX),
        status: StatusEnum::FormatError as i32,
        memo: "message body could not be decoded".to_owned(),
    })
    .expect("ErrorResponseReceived must map");

    let json = serde_json::to_value(&mapped).expect("serializes");
    assert_eq!(json["type"], "ErrorResponseReceived");
    assert_eq!(json["channel_id"], u64::MAX.to_string());
    assert_eq!(json["status"], StatusEnum::FormatError as i32);
    assert_eq!(json["memo"], "message body could not be decoded");
}

#[test]
fn pairing_refused_maps_status_memo_and_error() {
    let mapped = Event::from_event(DeRecEvent::PairingRefused {
        channel_id: ChannelId(u64::MAX),
        status: StatusEnum::ReplicaIdConflict as i32,
        memo: "replica id in use".to_owned(),
        error_code: "replica_id_conflict".to_owned(),
        message: "replica id 7 is already in use by another member of the group".to_owned(),
    })
    .expect("PairingRefused must map");

    let json = serde_json::to_value(&mapped).expect("serializes");
    assert_eq!(json["type"], "PairingRefused");
    assert_eq!(json["channel_id"], u64::MAX.to_string());
    assert_eq!(json["status"], StatusEnum::ReplicaIdConflict as i32);
    assert_eq!(json["memo"], "replica id in use");
    assert_eq!(json["error_code"], "replica_id_conflict");
    assert_eq!(
        json["message"],
        "replica id 7 is already in use by another member of the group"
    );
}

#[cfg(feature = "ffi")]
mod golden {
    //! Holds `library/tests/fixtures/events_golden.json` to the wire shape.
    //!
    //! The fixture carries one sample of every [`Event`] variant with every
    //! optional field present and every value distinct from its type's default,
    //! so an SDK that drops a field, defaults one, or reads it under the wrong
    //! name cannot reproduce the sample. Each SDK decodes the fixture into its
    //! own event types and checks it got every field back.
    //!
    //! [`variant_name`] matches exhaustively, so a new variant fails to compile
    //! here until it has a sample. The samples are then held to the event list in
    //! `enums.json`, which the enum fixture keeps complete against `DeRecEvent`.
    //!
    //! When the wire shape changes on purpose, regenerate with
    //! `DEREC_BLESS_FIXTURES=1 cargo test -p derec-library --features ffi --lib events::wire::tests::golden`
    //! and update every SDK that the change breaks.

    use std::collections::HashMap;
    use std::env;
    use std::fs;

    use crate::protocol::events::wire::{
        DiscoveredSecret, DiscoveredVersion, Endpoint, Event, Helper, RecoveryCandidateWire,
        RecoveryHelperWire, Replica, ReplicasWire, SecretWire, Share, UserSecret,
    };

    const FIXTURE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/events_golden.json"
    );

    fn variant_name(event: &Event) -> &'static str {
        match event {
            Event::PairingCompleted { .. } => "PairingCompleted",
            Event::ReplicaPaired { .. } => "ReplicaPaired",
            Event::ReplicaSecretReceived { .. } => "ReplicaSecretReceived",
            Event::ReplicaSecretInstalled { .. } => "ReplicaSecretInstalled",
            Event::ReplicaVersionConflict { .. } => "ReplicaVersionConflict",
            Event::ReplicaSecretRefused { .. } => "ReplicaSecretRefused",
            Event::ReplicaSecretAcked { .. } => "ReplicaSecretAcked",
            Event::ReplicaSyncRejected { .. } => "ReplicaSyncRejected",
            Event::ReplicaSyncFailed { .. } => "ReplicaSyncFailed",
            Event::ReplicaRemoved { .. } => "ReplicaRemoved",
            Event::ReplicaSourceChanged { .. } => "ReplicaSourceChanged",
            Event::SelfRemovedFromGroup { .. } => "SelfRemovedFromGroup",
            Event::ReplicaDiscoveryComplete { .. } => "ReplicaDiscoveryComplete",
            Event::ReplicaSyncComplete { .. } => "ReplicaSyncComplete",
            Event::ShareStored { .. } => "ShareStored",
            Event::ShareRefused { .. } => "ShareRefused",
            Event::ShareConfirmed { .. } => "ShareConfirmed",
            Event::ShareRejected { .. } => "ShareRejected",
            Event::SharingComplete { .. } => "SharingComplete",
            Event::ShareVerified { .. } => "ShareVerified",
            Event::ShareVerifyInvalid { .. } => "ShareVerifyInvalid",
            Event::ShareVerifyRejected { .. } => "ShareVerifyRejected",
            Event::SecretsDiscovered { .. } => "SecretsDiscovered",
            Event::RecoveryShareReceived { .. } => "RecoveryShareReceived",
            Event::RecoveryShareRefused { .. } => "RecoveryShareRefused",
            Event::RecoveryShareCorrupted { .. } => "RecoveryShareCorrupted",
            Event::SecretRecovered { .. } => "SecretRecovered",
            Event::RecoveryConflict { .. } => "RecoveryConflict",
            Event::RecoveryDisputed { .. } => "RecoveryDisputed",
            Event::RecoveryIncomplete { .. } => "RecoveryIncomplete",
            Event::Unpaired { .. } => "Unpaired",
            Event::UnpairRejected { .. } => "UnpairRejected",
            Event::PrePairRejected { .. } => "PrePairRejected",
            Event::ChannelInfoUpdated { .. } => "ChannelInfoUpdated",
            Event::ChannelInfoUpdateRejected { .. } => "ChannelInfoUpdateRejected",
            Event::ActionRequired { .. } => "ActionRequired",
            Event::AutoAccepted { .. } => "AutoAccepted",
            Event::RequestFailed { .. } => "RequestFailed",
            Event::ErrorResponseReceived { .. } => "ErrorResponseReceived",
            Event::PairingRefused { .. } => "PairingRefused",
            Event::NoOp => "NoOp",
            Event::MessageIgnored { .. } => "MessageIgnored",
            Event::PeerNotRestored { .. } => "PeerNotRestored",
            Event::PeerVersionChanged { .. } => "PeerVersionChanged",
            Event::PairingStarted { .. } => "PairingStarted",
            Event::DiscoveryStarted { .. } => "DiscoveryStarted",
            Event::DiscoveryFailed { .. } => "DiscoveryFailed",
            Event::ProtectSecretStarted { .. } => "ProtectSecretStarted",
            Event::ProtectSecretFailed { .. } => "ProtectSecretFailed",
            Event::VerifySharesStarted { .. } => "VerifySharesStarted",
            Event::VerifySharesFailed { .. } => "VerifySharesFailed",
            Event::RecoverSecretStarted { .. } => "RecoverSecretStarted",
            Event::RecoverSecretFailed { .. } => "RecoverSecretFailed",
            Event::UnpairFailed { .. } => "UnpairFailed",
            Event::UnpairStarted { .. } => "UnpairStarted",
            Event::UpdateChannelInfoStarted { .. } => "UpdateChannelInfoStarted",
            Event::UpdateChannelInfoFailed { .. } => "UpdateChannelInfoFailed",
        }
    }

    fn info(key: &str, value: &str) -> HashMap<String, String> {
        HashMap::from([(key.to_owned(), value.to_owned())])
    }

    fn recovery_helper(channel_id: &str, name: &str) -> RecoveryHelperWire {
        RecoveryHelperWire {
            channel_id: channel_id.into(),
            communication_info: info("name", name),
        }
    }

    fn endpoint(uri: &str, protocol: &'static str) -> Endpoint {
        Endpoint {
            uri: uri.to_owned(),
            protocol,
        }
    }

    fn secret() -> SecretWire {
        SecretWire {
            helpers: vec![Helper {
                channel_id: "7001".into(),
                transports: vec![endpoint("https://helper.example/derec", "https")],
                shared_key: vec![0x11, 0x12, 0x13],
                communication_info: info("name", "Helper"),
                weight: 2,
                key_epoch: 16,
            }],
            secrets: vec![UserSecret {
                id: vec![0x21, 0x22],
                name: "wallet".into(),
                data: vec![0x31, 0x32, 0x33],
            }],
            replicas: Some(ReplicasWire {
                channel_id: "7002".into(),
                members: vec![Replica {
                    replica_id: "7003".into(),
                    transports: vec![endpoint("grpc://replica.example:443", "grpc")],
                    role: "Source".into(),
                    communication_info: info("device", "Laptop"),
                }],
                shared_key: vec![0x41, 0x42],
                key_epoch: 3,
            }),
            threshold: Some(3),
        }
    }

    fn shares() -> Vec<Share> {
        vec![Share {
            channel_id: "7004".into(),
            committed_share: vec![0x51, 0x52],
        }]
    }

    fn samples() -> Vec<Event> {
        vec![
            Event::PairingCompleted {
                channel_id: "1001".into(),
                pairing_channel_id: "1002".into(),
                kind: 2,
                peer_communication_info: info("name", "Peer"),
            },
            Event::ReplicaPaired {
                channel_id: "1003".into(),
                peer_replica_id: "1004".into(),
            },
            Event::ReplicaSecretReceived {
                channel_id: "1005".into(),
                from_replica_id: "1006".into(),
                author_replica_id: Some("1007".into()),
                secret_id: "1008".into(),
                version: 4,
                secret: secret(),
                shares: shares(),
            },
            Event::ReplicaSecretInstalled {
                channel_id: "1009".into(),
                from_replica_id: "1010".into(),
                author_replica_id: None,
                secret_id: "1011".into(),
                version: 5,
                secret: secret(),
                shares: shares(),
            },
            Event::ReplicaVersionConflict {
                channel_id: "1012".into(),
                from_replica_id: "1013".into(),
                secret_id: "1014".into(),
                version: 6,
                held_author_replica_id: Some("1015".into()),
                incoming_author_replica_id: None,
                secret: secret(),
            },
            Event::ReplicaSecretRefused {
                channel_id: "1016".into(),
                from_replica_id: "1017".into(),
                secret_id: "1018".into(),
                version: 7,
                status: 3,
                memo: "replica refused".into(),
            },
            Event::ReplicaSecretAcked {
                channel_id: "1019".into(),
                from_replica_id: "1020".into(),
                secret_id: "1021".into(),
                version: 8,
                status: 1,
                memo: "replica acked".into(),
            },
            Event::ReplicaSyncRejected {
                replica_id: "1022".into(),
                secret_id: "1023".into(),
                version: 9,
                status: 4,
                memo: "sync rejected".into(),
            },
            Event::ReplicaSyncFailed {
                replica_id: "1024".into(),
                version: 10,
                reason: "TimedOut".into(),
                error: "sync failed".into(),
            },
            Event::ReplicaRemoved {
                replica_id: "1025".into(),
            },
            Event::ReplicaSourceChanged {
                replica_id: "1026".into(),
            },
            Event::SelfRemovedFromGroup { version: 11 },
            Event::ReplicaDiscoveryComplete {
                local_version: 12,
                group_version: 13,
                fetched_from: Some("1027".into()),
            },
            Event::ReplicaSyncComplete {
                version: 14,
                synced: vec!["1028".into()],
                behind: vec!["1029".into()],
            },
            Event::ShareStored {
                channel_id: "1030".into(),
                version: 15,
            },
            Event::ShareRefused {
                channel_id: "1031".into(),
                version: 16,
                status: 5,
                memo: "share refused".into(),
            },
            Event::ShareConfirmed {
                channel_id: "1032".into(),
                version: 17,
            },
            Event::ShareRejected {
                channel_id: "1033".into(),
                version: 18,
                reason: "Refused".into(),
                status: 6,
                memo: "share rejected".into(),
            },
            Event::SharingComplete {
                version: 19,
                confirmed_count: 3,
                failed_count: 1,
                threshold_met: true,
            },
            Event::ShareVerified {
                channel_id: "1034".into(),
                version: 20,
                subshares: Some(2),
                threshold: Some(3),
            },
            Event::ShareVerifyInvalid {
                channel_id: "1035".into(),
                version: 21,
            },
            Event::ShareVerifyRejected {
                channel_id: "1036".into(),
                version: 22,
                status: 7,
                memo: "verify rejected".into(),
            },
            Event::SecretsDiscovered {
                channel_id: "1037".into(),
                secrets: vec![DiscoveredSecret {
                    secret_id: "1038".into(),
                    versions: vec![DiscoveredVersion {
                        version: 23,
                        description: "first".into(),
                        channel_id: "1036".into(),
                    }],
                }],
            },
            Event::RecoveryShareReceived {
                channel_id: "1039".into(),
                shares_received: 2,
            },
            Event::RecoveryShareRefused {
                channel_id: "1041".into(),
                version: 24,
                status: 8,
                memo: "recovery refused".into(),
            },
            Event::RecoveryShareCorrupted {
                channel_id: "1042".into(),
                version: 25,
                reason: "InvalidProof".into(),
            },
            Event::SecretRecovered { secret: secret() },
            Event::RecoveryConflict {
                version: 26,
                candidates: vec![
                    RecoveryCandidateWire {
                        secret: secret(),
                        supported_by: vec![
                            recovery_helper("1040", "alice"),
                            recovery_helper("1046", "bob"),
                        ],
                    },
                    RecoveryCandidateWire {
                        secret: secret(),
                        supported_by: vec![
                            recovery_helper("1047", "carol"),
                            recovery_helper("1048", "dave"),
                        ],
                    },
                ],
                disputed_by: vec![recovery_helper("1049", "erin")],
            },
            Event::RecoveryDisputed {
                version: 28,
                secret: secret(),
                supported_by: vec![
                    recovery_helper("1050", "frank"),
                    recovery_helper("1051", "grace"),
                ],
                disputed_by: vec![recovery_helper("1052", "heidi")],
            },
            Event::RecoveryIncomplete {
                secret_id: "1079".into(),
                version: 27,
                shares_received: 3,
            },
            Event::Unpaired {
                channel_id: "1043".into(),
                acknowledged: true,
            },
            Event::UnpairRejected {
                channel_id: "1044".into(),
                status: 9,
                memo: "unpair rejected".into(),
            },
            Event::PrePairRejected {
                channel_id: "1045".into(),
                status: 10,
                memo: "prepair rejected".into(),
            },
            Event::ChannelInfoUpdated {
                channel_id: "1046".into(),
            },
            Event::ChannelInfoUpdateRejected {
                channel_id: "1047".into(),
                status: 11,
                memo: "update rejected".into(),
            },
            Event::ActionRequired {
                channel_id: "1048".into(),
                action: vec![0x61, 0x62, 0x63],
                action_kind: "StoreShare".into(),
                peer_communication_info: info("name", "Owner"),
                sender_kind: Some(1),
                version: Some(26),
                share_description: Some("backup".into()),
                share_secret_id: Some("1049".into()),
                trace_id: "1050".into(),
                share_size: Some(4096),
                unpair_memo: Some("goodbye".into()),
                updated_communication_info: Some(info("name", "Renamed")),
                updated_transports: vec![endpoint("https://moved.example/derec", "https")],
            },
            Event::AutoAccepted {
                channel_id: "1051".into(),
                action_kind: "Pairing".into(),
            },
            Event::RequestFailed {
                channel_id: "1052".into(),
                action_kind: "VerifyShare".into(),
                responded: true,
                status: 12,
                memo: "request could not be processed".into(),
                error_code: "store_error".into(),
                message: "share store unavailable".into(),
                action: Some(vec![0x71, 0x72]),
            },
            Event::ErrorResponseReceived {
                channel_id: "1053".into(),
                status: 13,
                memo: "peer error".into(),
            },
            Event::PairingRefused {
                channel_id: "1054".into(),
                status: 14,
                memo: "pairing refused".into(),
                error_code: "incompatible_parameter_range".into(),
                message: "ranges do not overlap".into(),
            },
            Event::NoOp,
            Event::MessageIgnored {
                channel_id: "1055".into(),
                reason: "StaleResponse".into(),
                trace_id: "1056".into(),
            },
            Event::PeerNotRestored {
                channel_id: "1057".into(),
                replica_id: Some("1058".into()),
                reason: "NoTransports".into(),
            },
            Event::PeerVersionChanged {
                channel_id: "1057".into(),
                replica_id: Some("1058".into()),
                from: "0.1".into(),
                to: "1.0".into(),
            },
            Event::PairingStarted {
                channel_id: "1059".into(),
                kind: 1,
                trace_id: "1060".into(),
            },
            Event::DiscoveryStarted {
                channel_id: "1061".into(),
                trace_id: "1062".into(),
            },
            Event::DiscoveryFailed {
                channel_id: "1063".into(),
                error: "discovery failed".into(),
            },
            Event::ProtectSecretStarted {
                channel_id: "1064".into(),
                version: 27,
                trace_id: "1065".into(),
                weight: 2,
            },
            Event::ProtectSecretFailed {
                channel_id: "1066".into(),
                version: 28,
                error: "protect failed".into(),
                weight: 3,
            },
            Event::VerifySharesStarted {
                channel_id: "1067".into(),
                version: 29,
                trace_id: "1068".into(),
            },
            Event::VerifySharesFailed {
                channel_id: "1069".into(),
                version: 30,
                reason: "NoProof".into(),
                error: "no proof".into(),
            },
            Event::RecoverSecretStarted {
                channel_id: "1070".into(),
                version: 31,
                trace_id: "1071".into(),
            },
            Event::RecoverSecretFailed {
                channel_id: "1072".into(),
                version: 32,
                reason: "DispatchFailed".into(),
                error: "recover failed".into(),
            },
            Event::UnpairFailed {
                channel_id: "1073".into(),
                error: "unpair failed".into(),
            },
            Event::UnpairStarted {
                channel_id: "1074".into(),
                trace_id: "1075".into(),
            },
            Event::UpdateChannelInfoStarted {
                channel_id: "1076".into(),
                trace_id: "1077".into(),
            },
            Event::UpdateChannelInfoFailed {
                channel_id: "1078".into(),
                error: "update failed".into(),
            },
        ]
    }

    fn generated() -> serde_json::Value {
        let events: Vec<serde_json::Value> = samples()
            .iter()
            .map(|e| serde_json::to_value(e).expect("an event serializes"))
            .collect();
        serde_json::json!({
            "$schema_note": "One sample of every event the core emits, as the FFI delivers it (JSON) and the WASM bridge mirrors it (byte fields become Uint8Array, a null id stays null). Every optional field is present and every value differs from its type's default, except where a sample shows the null form of an optional id. Rust generates this file (library/src/protocol/events/wire/tests.rs); every SDK decodes each entry into its own event type and checks every field survives. Do not edit by hand.",
            "events": events,
        })
    }

    #[test]
    fn the_events_golden_fixture_matches_the_wire_shape() {
        let generated = generated();
        if env::var_os("DEREC_BLESS_FIXTURES").is_some() {
            let text = serde_json::to_string_pretty(&generated).expect("fixture serializes") + "\n";
            fs::write(FIXTURE, text).expect("fixture is writable");
            return;
        }
        let checked_in: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(FIXTURE)
                .expect("events_golden.json exists; regenerate with DEREC_BLESS_FIXTURES=1"),
        )
        .expect("events_golden.json is valid JSON");
        assert_eq!(
            checked_in, generated,
            "events_golden.json is out of step with the wire shape; regenerate with \
         DEREC_BLESS_FIXTURES=1 and update the SDKs the change breaks"
        );
    }

    #[test]
    fn the_samples_cover_every_event_once() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../../../../tests/fixtures/enums.json"))
                .expect("enums.json parses");
        let mut expected: Vec<String> = fixture["enums"]["DeRecEvent"]["variants"]
            .as_array()
            .expect("DeRecEvent variants")
            .iter()
            .map(|v| v["wire"].as_str().expect("wire name").to_owned())
            .collect();
        expected.sort();

        let samples = samples();
        let mut covered: Vec<String> = samples.iter().map(|e| variant_name(e).to_owned()).collect();
        covered.sort();
        assert_eq!(covered, expected, "every event has exactly one sample");

        for event in &samples {
            let json = serde_json::to_value(event).expect("an event serializes");
            assert_eq!(
                json["type"],
                variant_name(event),
                "the tag is the variant name"
            );
        }
    }
}
