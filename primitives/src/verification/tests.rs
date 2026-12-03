// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use crate::keychain::ChannelKeyDerive;
use crate::{
    derec_message::{DeRecMessageBuilder, extract_inner_message},
    error::Error,
    transport::TransportValidationError,
    verification::{
        VerificationError,
        request::{
            ExtractResult, extract as extract_verify_share_request,
            produce as produce_verify_share_request_message,
        },
        response::{
            extract as extract_verify_share_response,
            process as process_verify_share_response_message,
            produce as produce_verify_share_response_message,
        },
    },
};
use derec_proto::{
    DeRecMessage, MessageBody, Protocol, StatusEnum, TransportProtocol, VerifyShareRequestMessage,
};
use derec_types::models::ChannelId;
use derec_types::models::SharedKey;
use prost::Message;
use sha2::{Digest, Sha384};
use std::slice;

fn parse_request(envelope_bytes: &[u8], shared_key: &SharedKey) -> ExtractResult {
    extract_verify_share_request(envelope_bytes, shared_key)
        .expect("extract_verify_share_request failed")
}

#[test]
fn test_produce_verify_share_request_message_produces_non_empty_envelope() {
    let channel_id = ChannelId(7);
    let shared_key = SharedKey::new([23u8; 32]);

    let result = produce_verify_share_request_message(
        channel_id,
        1,
        5,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
    )
    .expect("failed to produce verification request");

    assert!(!result.envelope.is_empty());
    let decoded = DeRecMessage::decode(result.envelope.as_slice()).unwrap();
    assert_eq!(decoded.channel_id, u64::from(channel_id));
}

#[test]
fn test_extract_verify_share_request_extracts_all_fields() {
    let channel_id = ChannelId(5);
    let shared_key = SharedKey::new([29u8; 32]);
    let secret_id = 1;
    let version = 9;

    let produced = produce_verify_share_request_message(
        channel_id,
        secret_id,
        version,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
    )
    .expect("failed to produce verification request");

    let result = extract_verify_share_request(&produced.envelope, &shared_key)
        .expect("failed to extract verification request");

    assert_eq!(result.request.secret_id, secret_id);
    assert_eq!(result.request.version, version);
    assert_ne!(
        result.request.nonce, 0,
        "nonce must be a non-zero random value"
    );
}

#[test]
fn test_extract_verify_share_request_nonce_matches_inner_message() {
    let channel_id = ChannelId(2);
    let shared_key = SharedKey::new([31u8; 32]);

    let produced = produce_verify_share_request_message(
        channel_id,
        2,
        3,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
    )
    .expect("failed to produce verification request");

    let result = extract_verify_share_request(&produced.envelope, &shared_key)
        .expect("failed to extract verification request");

    // Cross-check by independently decoding the inner message.
    let outer = DeRecMessage::decode(produced.envelope.as_slice()).unwrap();
    let raw_request = match extract_inner_message(&outer.message, &shared_key)
        .expect("failed to decode inner request")
    {
        MessageBody::VerifyShareRequest(m) => m,
        _ => panic!("unexpected message body"),
    };

    assert_eq!(result.request.nonce, raw_request.nonce);
    assert_eq!(result.request.secret_id, raw_request.secret_id);
    assert_eq!(result.request.version, raw_request.version);
}

#[test]
fn test_extract_verify_share_request_rejects_tampered_timestamp() {
    let channel_id = ChannelId(4);
    let shared_key = SharedKey::new([37u8; 32]);

    let produced = produce_verify_share_request_message(
        channel_id,
        4,
        1,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
    )
    .expect("failed to produce verification request");

    let outer = DeRecMessage::decode(produced.envelope.as_slice()).unwrap();
    let message = match extract_inner_message(&outer.message, &shared_key)
        .expect("failed to decode request")
    {
        MessageBody::VerifyShareRequest(m) => m,
        _ => panic!("unexpected message body"),
    };

    let original_timestamp = outer.timestamp.expect("timestamp must be present");
    let mut tampered_timestamp = original_timestamp;
    tampered_timestamp.seconds += 1;

    // Build a tampered envelope with a mismatched outer timestamp.
    let tampered_envelope = DeRecMessageBuilder::channel()
        .channel_id(channel_id)
        .timestamp(tampered_timestamp)
        .message_body(MessageBody::VerifyShareRequest(message))
        .encrypt(&derec_types::models::ChannelKey::new(0, shared_key.clone()))
        .expect("failed to encrypt tampered request")
        .build()
        .expect("failed to build tampered envelope")
        .encode_to_vec();

    let result = extract_verify_share_request(&tampered_envelope, &shared_key);

    assert!(matches!(
        result,
        Err(Error::Invariant(
            "Envelope timestamp does not match request/response timestamp"
        ))
    ));
}

#[test]
fn test_produce_verify_share_response_message_produces_non_empty_envelope() {
    let channel_id = ChannelId(1);
    let shared_key = SharedKey::new([7u8; 32]);

    let produced = produce_verify_share_request_message(
        channel_id,
        10,
        4,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
    )
    .expect("failed to produce verification request");

    let req = parse_request(&produced.envelope, &shared_key);

    let response = produce_verify_share_response_message(
        channel_id,
        &req.request,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        b"share_content",
    )
    .expect("failed to produce verification response");

    assert!(!response.envelope.is_empty());
}

#[test]
fn test_produce_verify_share_response_message_echo_fields() {
    let channel_id = ChannelId(2);
    let shared_key = SharedKey::new([9u8; 32]);
    let secret_id = 123;
    let version = 4;

    let produced = produce_verify_share_request_message(
        channel_id,
        secret_id,
        version,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
    )
    .expect("failed to produce verification request");

    let req = parse_request(&produced.envelope, &shared_key);

    let response = produce_verify_share_response_message(
        channel_id,
        &req.request,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        b"share_content",
    )
    .expect("failed to produce verification response");

    let response_outer = DeRecMessage::decode(response.envelope.as_slice()).unwrap();
    let response_message = match extract_inner_message(&response_outer.message, &shared_key)
        .expect("failed to decrypt verification response")
    {
        MessageBody::VerifyShareResponse(m) => m,
        _ => panic!("unexpected message body"),
    };

    assert_eq!(response_message.secret_id, secret_id);
    assert_eq!(response_message.version, version);
    assert_eq!(response_message.nonce, req.request.nonce);
    assert_eq!(
        response_message
            .result
            .as_ref()
            .expect("response result must be present")
            .status,
        StatusEnum::Ok as i32
    );
    assert!(response_outer.timestamp.is_some());
    assert_eq!(response_outer.timestamp, response_message.timestamp);
}

#[test]
fn test_full_verification_flow_success() {
    let channel_id = ChannelId(2);
    let shared_key = SharedKey::new([7u8; 32]);
    let secret_id = 987;
    let version = 4;
    let share_content = b"test_share_content";

    let produced = produce_verify_share_request_message(
        channel_id,
        secret_id,
        version,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
    )
    .expect("failed to produce verification request");

    // Helper side.
    let req = parse_request(&produced.envelope, &shared_key);

    assert_eq!(req.request.secret_id, secret_id);
    assert_eq!(req.request.version, version);

    let response = produce_verify_share_response_message(
        channel_id,
        &req.request,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        share_content,
    )
    .expect("failed to produce verification response");

    // Owner side.
    let resp_result = extract_verify_share_response(&response.envelope, &shared_key)
        .expect("failed to extract verification response");

    assert!(matches!(
        process_verify_share_response_message(&req.request, &resp_result.response, share_content),
        Ok(valid) if valid
    ));
}

#[test]
fn test_full_verification_flow_wrong_share_returns_false() {
    let channel_id = ChannelId(2);
    let shared_key = SharedKey::new([9u8; 32]);
    let secret_id = 987654;
    let version = 4;
    let share_content = b"test_share_content";
    let wrong_share_content = b"wrong_content";

    let produced = produce_verify_share_request_message(
        channel_id,
        secret_id,
        version,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
    )
    .expect("failed to produce verification request");

    let req = parse_request(&produced.envelope, &shared_key);

    let response = produce_verify_share_response_message(
        channel_id,
        &req.request,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        share_content,
    )
    .expect("failed to produce verification response");

    let resp_result = extract_verify_share_response(&response.envelope, &shared_key)
        .expect("failed to extract verification response");

    assert!(matches!(
        process_verify_share_response_message(
            &req.request,
            &resp_result.response,
            wrong_share_content
        ),
        Ok(valid) if !valid
    ));
}

#[test]
fn test_verification_hash_is_correct_sha384() {
    let channel_id = ChannelId(1);
    let shared_key = SharedKey::new([3u8; 32]);
    let share_content = b"abc123";

    let produced = produce_verify_share_request_message(
        channel_id,
        654321,
        4,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
    )
    .expect("failed to produce verification request");

    let req = parse_request(&produced.envelope, &shared_key);

    let response = produce_verify_share_response_message(
        channel_id,
        &req.request,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        share_content,
    )
    .expect("failed to produce verification response");

    let response_outer = DeRecMessage::decode(response.envelope.as_slice()).unwrap();
    let response_message = match extract_inner_message(&response_outer.message, &shared_key)
        .expect("failed to decrypt verification response")
    {
        MessageBody::VerifyShareResponse(m) => m,
        _ => panic!("unexpected message body"),
    };

    let mut hasher = Sha384::new();
    hasher.update(share_content);
    hasher.update(req.request.nonce.to_be_bytes());
    let expected_hash = hasher.finalize().to_vec();

    assert_eq!(response_message.hash, expected_hash);
}

#[test]
fn test_verification_fails_with_modified_response_nonce() {
    let channel_id = ChannelId(1);
    let shared_key = SharedKey::new([5u8; 32]);
    let share_content = b"nonce_test_content";

    let produced = produce_verify_share_request_message(
        channel_id,
        654321,
        4,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
    )
    .expect("failed to produce verification request");

    let req = parse_request(&produced.envelope, &shared_key);

    let response = produce_verify_share_response_message(
        channel_id,
        &req.request,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        share_content,
    )
    .expect("failed to produce verification response");

    let response_outer = DeRecMessage::decode(response.envelope.as_slice()).unwrap();
    let mut response_message = match extract_inner_message(&response_outer.message, &shared_key)
        .expect("failed to decrypt verification response")
    {
        MessageBody::VerifyShareResponse(m) => m,
        _ => panic!("unexpected message body"),
    };

    response_message.nonce = 123;

    let tampered_envelope = DeRecMessageBuilder::channel()
        .channel_id(channel_id)
        .timestamp(
            response_outer
                .timestamp
                .expect("response envelope timestamp must be present"),
        )
        .message_body(MessageBody::VerifyShareResponse(response_message))
        .encrypt(&derec_types::models::ChannelKey::new(0, shared_key.clone()))
        .expect("failed to encrypt tampered response")
        .build()
        .expect("failed to build tampered response envelope")
        .encode_to_vec();

    let resp_result = extract_verify_share_response(&tampered_envelope, &shared_key)
        .expect("failed to extract tampered response");

    // Tampered response nonce no longer matches the originating request — the
    // binding gate rejects this before the SHA-384 check.
    assert!(matches!(
        process_verify_share_response_message(&req.request, &resp_result.response, share_content),
        Err(Error::Verification(
            VerificationError::ResponseBindingMismatch { field: "nonce", .. }
        ))
    ));
}

#[test]
fn test_process_verify_share_response_message_rejects_tampered_envelope_timestamp() {
    let channel_id = ChannelId(1);
    let shared_key = SharedKey::new([13u8; 32]);
    let share_content = b"response_timestamp_test_content";

    let produced = produce_verify_share_request_message(
        channel_id,
        9873241,
        4,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
    )
    .expect("failed to produce verification request");

    let req = parse_request(&produced.envelope, &shared_key);

    let response = produce_verify_share_response_message(
        channel_id,
        &req.request,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        share_content,
    )
    .expect("failed to produce verification response");

    let response_outer = DeRecMessage::decode(response.envelope.as_slice()).unwrap();
    let response_message = match extract_inner_message(&response_outer.message, &shared_key)
        .expect("failed to decrypt verification response")
    {
        MessageBody::VerifyShareResponse(m) => m,
        _ => panic!("unexpected message body"),
    };

    let original_timestamp = response_outer
        .timestamp
        .expect("response envelope timestamp must be present");

    let mut tampered_timestamp = original_timestamp;
    tampered_timestamp.seconds += 1;

    let tampered_envelope = DeRecMessageBuilder::channel()
        .channel_id(channel_id)
        .timestamp(tampered_timestamp)
        .message_body(MessageBody::VerifyShareResponse(response_message))
        .encrypt(&derec_types::models::ChannelKey::new(0, shared_key.clone()))
        .expect("failed to encrypt tampered response")
        .build()
        .expect("failed to build tampered response")
        .encode_to_vec();

    assert!(matches!(
        extract_verify_share_response(&tampered_envelope, &shared_key),
        Err(Error::Invariant(
            "Envelope timestamp does not match request/response timestamp"
        ))
    ));
}

#[test]
fn test_extract_verify_share_response_returns_correct_channel_id() {
    let channel_id = ChannelId(7);
    let shared_key = SharedKey::new([23u8; 32]);

    let produced = produce_verify_share_request_message(
        channel_id,
        987654,
        1,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
    )
    .expect("failed to produce verification request");
    let req = parse_request(&produced.envelope, &shared_key);
    let response = produce_verify_share_response_message(
        channel_id,
        &req.request,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        b"share",
    )
    .expect("failed to produce verification response");

    // The outer envelope channel_id must match the original.
    let decoded = DeRecMessage::decode(response.envelope.as_slice()).unwrap();
    assert_eq!(decoded.channel_id, u64::from(channel_id));
}

#[test]
fn test_extract_verify_share_response_returns_encrypted_bytes() {
    let channel_id = ChannelId(3);
    let shared_key = SharedKey::new([11u8; 32]);

    let produced = produce_verify_share_request_message(
        channel_id,
        987654,
        2,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
    )
    .expect("failed to produce verification request");
    let req = parse_request(&produced.envelope, &shared_key);
    let response = produce_verify_share_response_message(
        channel_id,
        &req.request,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        b"share_bytes",
    )
    .expect("failed to produce verification response");

    // Encrypted payload in the envelope must be non-empty.
    assert!(!response.envelope.is_empty());
}

#[test]
fn test_extract_verify_share_response_timestamp_matches_inner() {
    let channel_id = ChannelId(2);
    let shared_key = SharedKey::new([31u8; 32]);

    let produced = produce_verify_share_request_message(
        channel_id,
        951984,
        4,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
    )
    .expect("failed to produce verification request");
    let req = parse_request(&produced.envelope, &shared_key);
    let response = produce_verify_share_response_message(
        channel_id,
        &req.request,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        b"some_share",
    )
    .expect("failed to produce verification response");

    let resp_result = extract_verify_share_response(&response.envelope, &shared_key)
        .expect("failed to extract verification response");

    // Cross-check: the inner response timestamp must match the envelope timestamp.
    let response_outer = DeRecMessage::decode(response.envelope.as_slice()).unwrap();
    let inner = match extract_inner_message(&response_outer.message, &shared_key)
        .expect("failed to decrypt response")
    {
        MessageBody::VerifyShareResponse(m) => m,
        _ => panic!("unexpected message body"),
    };

    assert_eq!(resp_result.response.timestamp, inner.timestamp);
}

/// A response whose nonce differs from the originating request must be
/// rejected by the binding gate — even if the SHA-384 over (share || nonce)
/// happens to verify against the response's own nonce. This is the anti-replay
/// guarantee that lets the owner pin a captured response to one challenge.
#[test]
fn test_process_rejects_response_with_mismatched_request_nonce() {
    let channel_id = ChannelId(1);
    let shared_key = SharedKey::new([41u8; 32]);
    let share_content = b"binding_test_share";

    let req_a = parse_request(
        &produce_verify_share_request_message(
            channel_id,
            1234,
            1,
            &derec_types::models::ChannelKey::new(0, shared_key.clone()),
            &[],
        )
        .expect("produce A")
        .envelope,
        &shared_key,
    );
    let req_b = parse_request(
        &produce_verify_share_request_message(
            channel_id,
            1234,
            1,
            &derec_types::models::ChannelKey::new(0, shared_key.clone()),
            &[],
        )
        .expect("produce B")
        .envelope,
        &shared_key,
    );

    let resp_envelope = produce_verify_share_response_message(
        channel_id,
        &req_b.request,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        share_content,
    )
    .expect("produce response for B")
    .envelope;
    let resp =
        extract_verify_share_response(&resp_envelope, &shared_key).expect("extract response for B");

    // Helper computed hash binding to req_b's nonce, but we hand the owner
    // req_a as the originating request — the binding gate must reject.
    let result =
        process_verify_share_response_message(&req_a.request, &resp.response, share_content);
    assert!(matches!(
        result,
        Err(Error::Verification(
            VerificationError::ResponseBindingMismatch { field: "nonce", .. }
        ))
    ));
}

#[test]
fn test_process_rejects_response_with_mismatched_secret_id() {
    let channel_id = ChannelId(2);
    let shared_key = SharedKey::new([43u8; 32]);
    let share_content = b"binding_test_share_2";

    let req = parse_request(
        &produce_verify_share_request_message(
            channel_id,
            100,
            1,
            &derec_types::models::ChannelKey::new(0, shared_key.clone()),
            &[],
        )
        .expect("produce")
        .envelope,
        &shared_key,
    );

    let resp = extract_verify_share_response(
        &produce_verify_share_response_message(
            channel_id,
            &req.request,
            &derec_types::models::ChannelKey::new(0, shared_key.clone()),
            share_content,
        )
        .expect("produce response")
        .envelope,
        &shared_key,
    )
    .expect("extract response");

    // Pretend the owner is checking against a different originating request
    // that carried a different secret_id.
    let mismatched_request = VerifyShareRequestMessage {
        secret_id: 999,
        version: req.request.version,
        nonce: req.request.nonce,
        timestamp: req.request.timestamp,
        reply_to_transports: req.request.reply_to_transports.clone(),
    };
    let result =
        process_verify_share_response_message(&mismatched_request, &resp.response, share_content);
    assert!(matches!(
        result,
        Err(Error::Verification(
            VerificationError::ResponseBindingMismatch {
                field: "secret_id",
                ..
            }
        ))
    ));
}

#[test]
fn test_process_rejects_response_with_mismatched_version() {
    let channel_id = ChannelId(3);
    let shared_key = SharedKey::new([47u8; 32]);
    let share_content = b"binding_test_share_3";

    let req = parse_request(
        &produce_verify_share_request_message(
            channel_id,
            100,
            1,
            &derec_types::models::ChannelKey::new(0, shared_key.clone()),
            &[],
        )
        .expect("produce")
        .envelope,
        &shared_key,
    );

    let resp = extract_verify_share_response(
        &produce_verify_share_response_message(
            channel_id,
            &req.request,
            &derec_types::models::ChannelKey::new(0, shared_key.clone()),
            share_content,
        )
        .expect("produce response")
        .envelope,
        &shared_key,
    )
    .expect("extract response");

    let mismatched_request = VerifyShareRequestMessage {
        secret_id: req.request.secret_id,
        version: req.request.version + 1,
        nonce: req.request.nonce,
        timestamp: req.request.timestamp,
        reply_to_transports: req.request.reply_to_transports.clone(),
    };
    let result =
        process_verify_share_response_message(&mismatched_request, &resp.response, share_content);
    assert!(matches!(
        result,
        Err(Error::Verification(
            VerificationError::ResponseBindingMismatch {
                field: "version",
                ..
            }
        ))
    ));
}

/// A peer-supplied `reply_to` that declares `Protocol::Https` but ships
/// a URI with an unsupported scheme is rejected at extract — the
/// scheme-vs-protocol gate is what stops a malicious request sender
/// from redirecting our response onto an arbitrary non-HTTP(S) channel.
/// (`http://` is intentionally accepted as a dev-mode affordance and
/// is flagged via `tracing::warn!`; see `crate::transport`.)
#[test]
fn test_extract_verify_share_request_rejects_scheme_mismatched_reply_to() {
    let channel_id = ChannelId(11);
    let shared_key = SharedKey::new([42u8; 32]);

    let malicious_reply_to = TransportProtocol {
        uri: "ws://attacker.example/inbox".to_owned(),
        protocol: Protocol::Https as i32,
    };

    let produced = produce_verify_share_request_message(
        channel_id,
        1,
        1,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        slice::from_ref(&malicious_reply_to),
    )
    .expect("failed to produce verification request");

    let result = extract_verify_share_request(&produced.envelope, &shared_key);

    assert!(matches!(
        result,
        Err(Error::Transport(
            TransportValidationError::SchemeMismatch { .. }
        ))
    ));
}

/// On a rotated channel the receiver reads the envelope's epoch, derives the
/// key at that epoch from the one it holds, and opens the message with it.
#[test]
fn a_request_produced_at_a_later_epoch_opens_under_the_key_derived_for_it() {
    let channel_id = ChannelId(11);
    let k0 = derec_types::models::ChannelKey::new(0, SharedKey::new([31u8; 32]));
    let k3 = k0.derive(3).expect("forward");

    let produced = produce_verify_share_request_message(channel_id, 1, 2, &k3, &[])
        .expect("failed to produce verification request");

    let epoch = crate::derec_message::read_sequence(&produced.envelope).expect("an envelope");
    assert_eq!(epoch, 3);
    let opening = k0.derive(epoch).expect("forward");
    assert_eq!(opening, k3);
    assert!(extract_verify_share_request(&produced.envelope, opening.key()).is_ok());
    assert!(extract_verify_share_request(&produced.envelope, k0.key()).is_err());
}
