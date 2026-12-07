// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use super::*;
use derec_library::interop_support::{
    pending_action_failure, pending_action_pre_pair, pending_action_request,
    pending_action_seal_verifies,
};
use derec_library::protocol::{FailedRequest, ReplyTarget};
use derec_library::types::ChannelKey;
use derec_proto::{Protocol, StoreShareRequestMessage, TransportProtocol};

fn reply() -> ReplyTarget {
    ReplyTarget {
        channel_id: ChannelId(u64::MAX - 1),
        endpoints: vec![
            TransportProtocol {
                uri: "https://owner.example/derec".to_owned(),
                protocol: Protocol::Https as i32,
            },
            TransportProtocol {
                uri: "grpcs://owner.example:443".to_owned(),
                protocol: Protocol::Grpc as i32,
            },
        ],
    }
}

fn every_failed_request() -> Vec<FailedRequest> {
    vec![
        FailedRequest::StoreShare(StoreShareRequestMessage {
            share: vec![0xAB; 64],
            secret_id: 42,
            version: 3,
            replica_id: Some(7),
            ..Default::default()
        }),
        FailedRequest::VerifyShare(VerifyShareRequestMessage {
            secret_id: 42,
            version: 3,
            nonce: 0xABCD,
            ..Default::default()
        }),
        FailedRequest::GetSecretIdsVersions(GetSecretIdsVersionsRequestMessage {
            replica_id: Some(7),
            ..Default::default()
        }),
        FailedRequest::GetShare(GetShareRequestMessage {
            secret_id: 42,
            version: 5,
            ..Default::default()
        }),
        FailedRequest::Unpair(UnpairRequestMessage {
            memo: "moving devices".to_owned(),
            ..Default::default()
        }),
        FailedRequest::UpdateChannelInfo(UpdateChannelInfoRequestMessage {
            supported_transports: vec![TransportProtocol {
                uri: "https://new.example".to_owned(),
                protocol: Protocol::Https as i32,
            }],
            ..Default::default()
        }),
        FailedRequest::Undecodable,
    ]
}

/// A token handed to an SDK comes back as the same token, whatever request
/// it answers, so `reject` builds the response for the right request type
/// and sends it to the right place.
#[test]
fn respond_to_failure_round_trips_every_failed_request() {
    for request in every_failed_request() {
        let bytes = serialize(pending_action_failure(
            ChannelId(u64::MAX),
            0xDEAD_BEEF,
            reply(),
            request.clone(),
            &derec_library::types::ChannelKey::new(
                0,
                derec_library::types::SharedKey::new([0; 32]),
            ),
        ))
        .unwrap_or_else(|e| panic!("{request:?} serializes: {e}"));

        let decoded = deserialize(&bytes).unwrap_or_else(|e| panic!("{request:?} decodes: {e}"));
        assert_eq!(decoded.channel_id(), ChannelId(u64::MAX));
        assert_eq!(decoded.trace_id(), 0xDEAD_BEEF);
        match decoded.action() {
            Action::RespondToFailure {
                reply: decoded_reply,
                request: decoded_request,
            } => {
                assert_eq!(*decoded_reply, reply());
                assert_eq!(*decoded_request, request, "{request:?}");
            }
            _ => panic!("{request:?} decoded as {decoded:?}"),
        }
    }
}

/// A target with no endpoints is a valid target: the response then goes
/// to the channel's recorded endpoints.
#[test]
fn respond_to_failure_round_trips_an_empty_endpoint_list() {
    let target = ReplyTarget {
        channel_id: ChannelId(3),
        endpoints: Vec::new(),
    };
    let bytes = serialize(pending_action_failure(
        ChannelId(3),
        1,
        target.clone(),
        FailedRequest::Undecodable,
        &derec_library::types::ChannelKey::new(0, derec_library::types::SharedKey::new([0; 32])),
    ))
    .expect("serializes");
    let decoded = deserialize(&bytes).expect("decodes");
    let Action::RespondToFailure { reply, .. } = decoded.action() else {
        panic!("wrong variant");
    };
    assert_eq!(*reply, target);
}

/// A token issued by v0.0.10, which carried the channel key, is refused
/// whatever request it holds.
#[test]
fn a_v0_0_10_token_is_refused() {
    let request = StoreShareRequestMessage {
        share: vec![0xCD; 8],
        version: 2,
        ..Default::default()
    };
    for tag in 1..=V0_0_10_LAST_CHANNEL_TAG {
        let mut bytes = vec![tag];
        bytes.extend_from_slice(&9u64.to_be_bytes());
        bytes.extend_from_slice(&11u64.to_be_bytes());
        bytes.extend_from_slice(&[0x5A; 32]);
        bytes.extend_from_slice(&request.encode_to_vec());

        assert!(deserialize(&bytes).is_err(), "tag {tag}");
    }
}

/// A channel message's token is its tag, ids, seal and request: the key
/// it is sealed under is not in it.
#[test]
fn a_channel_message_token_carries_no_key() {
    let key = ChannelKey::new(3, derec_library::types::SharedKey::new([0x5A; 32]));
    let request = UnpairRequestMessage {
        memo: "moving devices".to_owned(),
        ..Default::default()
    };
    let bytes = serialize(pending_action_request(
        ChannelId(9),
        11,
        ChannelRequest::Unpair(request.clone()),
        &key,
    ))
    .expect("serializes");

    assert_eq!(
        bytes.len(),
        1 + 8 + 8 + EPOCH_LEN + SEAL_LEN + request.encode_to_vec().len()
    );
    assert!(
        !bytes
            .windows(32)
            .any(|window| window == key.key().as_bytes()),
        "the token holds no copy of the key"
    );
    let decoded = deserialize(&bytes).expect("decodes");
    assert_eq!(decoded.channel_id(), ChannelId(9));
    assert_eq!(decoded.trace_id(), 11);
    assert!(matches!(
        decoded.action(),
        Action::Request(ChannelRequest::Unpair(decoded)) if *decoded == request
    ));
}

/// A sealed token carries the epoch of the key its request arrived under,
/// as 4 bytes after the trace id, and comes back with it: the action is
/// answered, and its seal checked, under that epoch's key.
#[test]
fn sealed_tokens_round_trip_the_epoch() {
    let key = ChannelKey::new(
        0x0102_0304,
        derec_library::types::SharedKey::new([0x5A; 32]),
    );
    let request = ChannelRequest::Unpair(UnpairRequestMessage::default());
    for action in [
        pending_action_request(ChannelId(9), 11, request.clone(), &key),
        pending_action_failure(ChannelId(9), 11, reply(), FailedRequest::Undecodable, &key),
    ] {
        let bytes = serialize(action).expect("serializes");
        assert_eq!(&bytes[17..21], &[0x01, 0x02, 0x03, 0x04]);
        for len in 17..17 + EPOCH_LEN + SEAL_LEN {
            assert!(deserialize(&bytes[..len]).is_err(), "cut at {len}");
        }
        let decoded = deserialize(&bytes).expect("decodes");
        assert_eq!(pending_action_epoch(&decoded), 0x0102_0304);
        assert!(pending_action_seal_verifies(&decoded, &key));
    }
}

/// A pairing token carries no epoch: it is answered under no channel key.
#[test]
fn a_pairing_token_is_at_epoch_zero() {
    let bytes = serialize(pending_action_pre_pair(
        ChannelId(9),
        11,
        PrePairRequestMessage::default(),
    ))
    .expect("serializes");
    assert_eq!(bytes.len(), 1 + 8 + 8);
    assert_eq!(
        pending_action_epoch(&deserialize(&bytes).expect("decodes")),
        0
    );
}

/// Truncated or corrupted token bytes are refused with an error, never a
/// panic.
#[test]
fn truncated_respond_to_failure_bytes_are_refused() {
    let bytes = serialize(pending_action_failure(
        ChannelId(1),
        2,
        reply(),
        FailedRequest::Unpair(UnpairRequestMessage::default()),
        &derec_library::types::ChannelKey::new(0, derec_library::types::SharedKey::new([0; 32])),
    ))
    .expect("serializes");
    for len in 1..bytes.len() - 1 {
        let _ = deserialize(&bytes[..len]);
    }
    let mut bad_request_tag = bytes.clone();
    let tag_at = bytes.len() - 1 - UnpairRequestMessage::default().encode_to_vec().len();
    bad_request_tag[tag_at] = 0xFF;
    assert!(deserialize(&bad_request_tag).is_err());
}

/// A token a party could hand back in place of the one it was given: each
/// edit either fails to decode or decodes to an action whose seal no longer
/// verifies under the channel's key, which the protocol refuses.
mod tampered_tokens {
    use super::*;

    const CHANNEL: ChannelId = ChannelId(61);

    fn key() -> ChannelKey {
        ChannelKey::new(0, derec_library::types::SharedKey::new([7; 32]))
    }

    /// The token the protocol would issue for a share on `CHANNEL`.
    fn issued() -> Vec<u8> {
        let request = ChannelRequest::StoreShare(StoreShareRequestMessage {
            share: vec![0xAB; 64],
            version: 3,
            ..Default::default()
        });
        serialize(pending_action_request(CHANNEL, 11, request, &key())).expect("serializes")
    }

    /// Where a channel request's body starts: tag, channel id, trace id,
    /// epoch, seal.
    const BODY_AT: usize = 1 + 8 + 8 + EPOCH_LEN + SEAL_LEN;

    fn refused(token: &[u8]) -> bool {
        match deserialize(token) {
            Err(_) => true,
            Ok(action) => !pending_action_seal_verifies(&action, &key()),
        }
    }

    #[test]
    fn an_issued_token_decodes_to_an_action_whose_seal_verifies() {
        assert!(!refused(&issued()));
    }

    #[test]
    fn a_flipped_body_byte_is_refused() {
        let mut token = issued();
        token[BODY_AT + 2] ^= 0x01;
        assert!(refused(&token));
    }

    #[test]
    fn a_flipped_seal_byte_is_refused() {
        let mut token = issued();
        token[BODY_AT - 1] ^= 0x01;
        assert!(refused(&token));
    }

    #[test]
    fn a_truncated_token_is_refused() {
        let token = issued();
        for len in 0..token.len() {
            assert!(refused(&token[..len]), "truncated to {len} bytes");
        }
    }

    /// Protobuf bytes appended to the request, which a decoder would read as
    /// an overriding `keepVersion`.
    #[test]
    fn an_extended_token_is_refused() {
        let mut token = issued();
        token.extend_from_slice(
            &StoreShareRequestMessage {
                keep_version: 1,
                ..Default::default()
            }
            .encode_to_vec(),
        );
        assert!(refused(&token));
    }

    #[test]
    fn a_token_moved_to_another_channel_is_refused() {
        let mut token = issued();
        token[1..9].copy_from_slice(&62u64.to_be_bytes());
        assert!(refused(&token));
    }

    #[test]
    fn a_token_moved_to_another_epoch_is_refused() {
        let mut token = issued();
        token[17..17 + EPOCH_LEN].copy_from_slice(&1u32.to_be_bytes());
        match deserialize(&token) {
            Err(_) => {}
            Ok(action) => {
                let next = ChannelKey::new(1, derec_library::types::SharedKey::new([7; 32]));
                assert!(!pending_action_seal_verifies(&action, &key()));
                assert!(!pending_action_seal_verifies(&action, &next));
            }
        }
    }
}
