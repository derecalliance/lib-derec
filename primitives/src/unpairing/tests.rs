// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use crate::{
    derec_message::extract_inner_message,
    error::Error,
    transport::TransportValidationError,
    unpairing::{
        request::{extract as extract_unpair_request, produce as produce_unpair_request_message},
        response::{
            extract as extract_unpair_response, process as process_unpair_response_message,
            produce as produce_unpair_response_message,
        },
    },
    utils::make_shared_key,
};
use derec_proto::{
    DeRecMessage, DeRecResult, MessageBody, Protocol, StatusEnum, TransportProtocol,
    UnpairResponseMessage,
};
use derec_types::models::ChannelId;
use prost::Message;
use std::slice;

#[test]
fn test_produce_unpair_request_produces_non_empty_envelope() {
    let channel_id = ChannelId(7);
    let shared_key = make_shared_key(11);

    let result = produce_unpair_request_message(
        channel_id,
        "no longer needed",
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
        None,
        channel_id,
    )
    .expect("failed to produce unpair request");

    assert!(!result.envelope.is_empty());
    let decoded = DeRecMessage::decode(result.envelope.as_slice()).unwrap();
    assert_eq!(decoded.channel_id, u64::from(channel_id));
}

#[test]
fn test_produce_unpair_request_accepts_empty_memo() {
    let channel_id = ChannelId(7);
    let shared_key = make_shared_key(11);

    let result = produce_unpair_request_message(
        channel_id,
        "",
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
        None,
        channel_id,
    )
    .expect("failed to produce unpair request with empty memo");

    let extracted = extract_unpair_request(&result.envelope, &shared_key)
        .expect("failed to extract unpair request");
    assert_eq!(extracted.request.memo, "");
}

#[test]
fn test_extract_unpair_request_returns_original_memo() {
    let channel_id = ChannelId(5);
    let shared_key = make_shared_key(29);
    let memo = "explicit user choice";

    let produced = produce_unpair_request_message(
        channel_id,
        memo,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
        None,
        channel_id,
    )
    .expect("failed to produce unpair request");

    let result = extract_unpair_request(&produced.envelope, &shared_key)
        .expect("failed to extract unpair request");

    assert_eq!(result.request.memo, memo);
    assert!(result.request.timestamp.is_some());
}

#[test]
fn test_extract_unpair_request_rejects_wrong_make_shared_key() {
    let channel_id = ChannelId(5);
    let producing_key = make_shared_key(1);
    let other_key = make_shared_key(2);

    let produced = produce_unpair_request_message(
        channel_id,
        "x",
        &derec_types::models::ChannelKey::new(0, producing_key.clone()),
        &[],
        None,
        channel_id,
    )
    .expect("failed to produce unpair request");

    let result = extract_unpair_request(&produced.envelope, &other_key);
    assert!(result.is_err());
}

#[test]
fn test_extract_unpair_request_rejects_tampered_timestamp() {
    let channel_id = ChannelId(5);
    let shared_key = make_shared_key(7);

    let produced = produce_unpair_request_message(
        channel_id,
        "m",
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
        None,
        channel_id,
    )
    .expect("failed to produce unpair request");

    // Mutate the outer envelope timestamp so the invariant
    // `envelope.timestamp == request.timestamp` is broken.
    let mut envelope = DeRecMessage::decode(produced.envelope.as_slice()).unwrap();
    let mut ts = envelope.timestamp.unwrap();
    ts.seconds += 1;
    envelope.timestamp = Some(ts);
    let tampered = envelope.encode_to_vec();

    let result = extract_unpair_request(&tampered, &shared_key);
    assert!(matches!(result, Err(Error::Invariant(_))));
}

#[test]
fn test_produce_unpair_response_carries_ok_status() {
    let channel_id = ChannelId(9);
    let shared_key = make_shared_key(31);

    let response = produce_unpair_response_message(
        channel_id,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        channel_id,
    )
    .expect("failed to produce unpair response");

    let extracted = extract_unpair_response(&response.envelope, &shared_key)
        .expect("failed to extract unpair response");

    let result = extracted.response.result.expect("missing result");
    assert_eq!(result.status, StatusEnum::Ok as i32);
    assert!(result.memo.is_empty());
}

#[test]
fn test_process_unpair_response_accepts_ok() {
    let channel_id = ChannelId(11);
    let shared_key = make_shared_key(7);

    let response = produce_unpair_response_message(
        channel_id,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        channel_id,
    )
    .expect("failed to produce unpair response");
    let extracted = extract_unpair_response(&response.envelope, &shared_key)
        .expect("failed to extract unpair response");

    let outcome = process_unpair_response_message(&extracted.response)
        .expect("processing Ok response should succeed");
    assert!(outcome.acknowledged);
}

/// A peer before 1.0 has no channel field, so `0` means the channel the
/// response arrived on and the response is accepted.
#[test]
fn a_response_naming_no_channel_is_accepted() {
    let response = UnpairResponseMessage {
        result: Some(DeRecResult {
            status: StatusEnum::Ok as i32,
            memo: String::new(),
        }),
        timestamp: None,
        channel_id: 0,
    };

    let outcome = process_unpair_response_message(&response).expect("process failed");
    assert!(outcome.acknowledged);
}

/// The response echoes the channel the request named, which for a linked
/// unpair is not the channel it travels on.
#[test]
fn test_unpair_response_echoes_the_named_channel() {
    let shared_key = make_shared_key(31);
    let response = produce_unpair_response_message(
        ChannelId(20),
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        ChannelId(10),
    )
    .expect("failed to produce unpair response");

    let extracted = extract_unpair_response(&response.envelope, &shared_key)
        .expect("failed to extract unpair response");
    assert_eq!(extracted.response.channel_id, 10);
}

#[test]
fn test_process_unpair_response_surfaces_missing_result() {
    let response = UnpairResponseMessage {
        result: None,
        timestamp: None,
        channel_id: 9,
    };

    let result = process_unpair_response_message(&response);
    assert!(matches!(result, Err(Error::Invariant(_))));
}

#[test]
fn test_full_unpair_round_trip_ok() {
    // Initiator → request envelope.
    let channel_id = ChannelId(42);
    let shared_key = make_shared_key(99);
    let memo = "device decommissioned";

    let request = produce_unpair_request_message(
        channel_id,
        memo,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
        None,
        channel_id,
    )
    .expect("failed to produce unpair request");

    // Responder extracts the request, validates memo round-trip, sends Ok.
    let extracted_req = extract_unpair_request(&request.envelope, &shared_key)
        .expect("failed to extract unpair request");
    assert_eq!(extracted_req.request.memo, memo);

    let response = produce_unpair_response_message(
        channel_id,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        channel_id,
    )
    .expect("failed to produce unpair response");

    // Initiator extracts response and processes outcome.
    let extracted_resp = extract_unpair_response(&response.envelope, &shared_key)
        .expect("failed to extract unpair response");
    let outcome = process_unpair_response_message(&extracted_resp.response)
        .expect("processing Ok response should succeed");
    assert!(outcome.acknowledged);
}

#[test]
fn test_inner_request_decodable_via_extract_inner_message() {
    let channel_id = ChannelId(8);
    let shared_key = make_shared_key(5);

    let produced = produce_unpair_request_message(
        channel_id,
        "x",
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
        None,
        channel_id,
    )
    .unwrap();
    let envelope = DeRecMessage::decode(produced.envelope.as_slice()).unwrap();
    let inner = extract_inner_message(&envelope.message, &shared_key).unwrap();
    assert!(matches!(inner, MessageBody::UnpairRequest(_)));
}

/// A peer-supplied `reply_to` that declares `Protocol::Https` but ships
/// a URI with an unsupported scheme is rejected at extract — the
/// scheme-vs-protocol gate is what stops a malicious request sender
/// from redirecting our response onto an arbitrary non-HTTP(S) channel.
/// (`http://` is intentionally accepted as a dev-mode affordance and
/// is flagged via `tracing::warn!`; see `crate::transport`.)
#[test]
fn test_extract_unpair_request_rejects_scheme_mismatched_reply_to() {
    let channel_id = ChannelId(9);
    let shared_key = make_shared_key(17);

    let malicious_reply_to = TransportProtocol {
        uri: "ws://attacker.example/inbox".to_owned(),
        protocol: Protocol::Https as i32,
    };

    let produced = produce_unpair_request_message(
        channel_id,
        "bye",
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        slice::from_ref(&malicious_reply_to),
        None,
        channel_id,
    )
    .expect("failed to produce unpair request");

    let result = extract_unpair_request(&produced.envelope, &shared_key);

    assert!(matches!(
        result,
        Err(Error::Transport(
            TransportValidationError::SchemeMismatch { .. }
        ))
    ));
}
