// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use crate::extensions::derec_result::DeRecResultExt as _;
use crate::{
    derec_message::{DeRecMessageBuilder, current_timestamp},
    error::Error,
    transport::TransportValidationError,
    utils::make_shared_key,
    {
        recovery::{
            RecoveryError,
            request::{
                ExtractResult as ExtractGetShareRequestResult,
                ProduceResult as ProduceGetShareRequestMessageResult,
                extract as extract_get_share_request, produce as produce_get_share_request_message,
            },
            response::{
                ExtractResult as ExtractGetShareResponseResult,
                ProduceResult as ProduceGetShareResponseMessageResult,
                RecoverResult as RecoverFromResponsesResult, extract as extract_get_share_response,
                produce as produce_get_share_response_message,
                recover as recover_from_share_responses,
            },
        },
        sharing::request::{
            ExtractResult as ExtractStoreShareRequestResult, SplitResult,
            extract as extract_store_share_request, split as sharing_split,
        },
    },
};
use derec_proto::{
    CommittedDeRecShare, DeRecResult, DeRecShare, GetShareRequestMessage, GetShareResponseMessage,
    MessageBody, Protocol, StatusEnum, StoreShareRequestMessage, TransportProtocol,
    de_rec_share::Subshare,
};
use derec_types::models::ChannelId;
use derec_types::models::SharedKey;
use prost::Message;
use std::slice;

fn make_channel_ids(ids: &[u64]) -> Vec<ChannelId> {
    ids.iter().copied().map(ChannelId).collect()
}

fn create_committed_share_bytes(secret_id: u64, version: u32) -> Vec<u8> {
    let derec_share = DeRecShare {
        secret_id,
        version,
        subshares: vec![Subshare {
            x: vec![1, 2, 3],
            y: vec![4, 5, 6],
        }],
        encrypted_secret: vec![7, 8, 9],
    };

    let committed = CommittedDeRecShare {
        de_rec_share: derec_share.encode_to_vec(),
        commitment: vec![10, 11, 12],
        merkle_path: vec![],
    };

    committed.encode_to_vec()
}

fn create_response_envelope(
    channel_id: ChannelId,
    shared_key: &SharedKey,
    status: Option<i32>,
    committed_bytes: Vec<u8>,
) -> Vec<u8> {
    let timestamp = current_timestamp();

    let message = GetShareResponseMessage {
        share_algorithm: 0,
        committed_de_rec_share: committed_bytes,
        result: status.map(|status| DeRecResult {
            status,
            memo: String::new(),
        }),
        timestamp: Some(timestamp),
        secret_id: 0,
        version: 0,
        replica_id: None,
    };

    DeRecMessageBuilder::channel()
        .channel_id(channel_id)
        .timestamp(timestamp)
        .message_body(MessageBody::GetShareResponse(message))
        .encrypt(&derec_types::models::ChannelKey::new(0, shared_key.clone()))
        .expect("failed to encrypt response")
        .build()
        .expect("failed to build response envelope")
        .encode_to_vec()
}

fn create_response_envelope_with_mismatched_timestamp(
    channel_id: ChannelId,
    shared_key: &SharedKey,
    committed_bytes: Vec<u8>,
) -> Vec<u8> {
    let message_timestamp = current_timestamp();
    let mut envelope_timestamp = message_timestamp;
    envelope_timestamp.seconds += 1;

    let message = GetShareResponseMessage {
        share_algorithm: 0,
        committed_de_rec_share: committed_bytes,
        result: Some(DeRecResult::ok()),
        timestamp: Some(message_timestamp),
        secret_id: 0,
        version: 0,
        replica_id: None,
    };

    DeRecMessageBuilder::channel()
        .channel_id(channel_id)
        .timestamp(envelope_timestamp)
        .message_body(MessageBody::GetShareResponse(message))
        .encrypt(&derec_types::models::ChannelKey::new(0, shared_key.clone()))
        .expect("failed to encrypt response")
        .build()
        .expect("failed to build response envelope")
        .encode_to_vec()
}

fn create_store_share_request_envelope(
    channel_id: ChannelId,
    shared_key: &SharedKey,
    share_bytes: Vec<u8>,
) -> Vec<u8> {
    let timestamp = current_timestamp();

    let message = StoreShareRequestMessage {
        share: share_bytes,
        share_algorithm: 0,
        version: 0,
        keep_version: 0,
        version_description: String::new(),
        timestamp: Some(timestamp),
        secret_id: 1,
        reply_to_transports: Vec::new(),
        replica_id: None,
    };

    DeRecMessageBuilder::channel()
        .channel_id(channel_id)
        .timestamp(timestamp)
        .message_body(MessageBody::StoreShareRequest(message))
        .encrypt(&derec_types::models::ChannelKey::new(0, shared_key.clone()))
        .expect("failed to encrypt stored share")
        .build()
        .expect("failed to build stored share envelope")
        .encode_to_vec()
}

#[test]
fn test_produce_get_share_response_message_empty_committed_share() {
    let channel_id = ChannelId(1);
    let shared_key = make_shared_key(1);
    let secret_id = 123;
    let version = 1;

    let ProduceGetShareRequestMessageResult {
        envelope: request_envelope,
    } = produce_get_share_request_message(
        channel_id,
        secret_id,
        version,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
    )
    .expect("request generation should succeed");

    let ExtractGetShareRequestResult { request } =
        extract_get_share_request(&request_envelope, &shared_key)
            .expect("extract_get_share_request should succeed");

    let stored_share_envelope =
        create_store_share_request_envelope(channel_id, &shared_key, vec![]);
    let ExtractStoreShareRequestResult {
        request: stored_share_request,
    } = extract_store_share_request(&stored_share_envelope, &shared_key)
        .expect("extract_store_share_request should succeed");

    let result = produce_get_share_response_message(
        channel_id,
        &request,
        &stored_share_request,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
    );

    assert!(matches!(
        result,
        Err(Error::Recovery(RecoveryError::EmptyCommittedDeRecShare))
    ));
}

#[test]
fn test_recover_from_share_responses_empty_responses() {
    let secret_id = 1;
    let version = 0;

    let empty: Vec<&GetShareResponseMessage> = vec![];
    let result = recover_from_share_responses(secret_id, version, &empty);

    assert!(matches!(
        result,
        Err(Error::Recovery(RecoveryError::EmptyResponses))
    ));
}

#[test]
fn test_recover_from_share_responses_missing_result() {
    let secret_id = 123;
    let version = 0;
    let shared_key = make_shared_key(1);

    let response_envelope = create_response_envelope(
        ChannelId(1),
        &shared_key,
        None,
        create_committed_share_bytes(secret_id, version),
    );
    let ExtractGetShareResponseResult { response } =
        extract_get_share_response(&response_envelope, &shared_key)
            .expect("extract should succeed");
    let responses = vec![&response];

    let result = recover_from_share_responses(secret_id, version, &responses);

    assert!(matches!(result, Err(Error::Invariant(_))));
}

#[test]
fn test_recover_from_share_responses_non_ok_status() {
    let secret_id = 123;
    let version = 0;
    let shared_key = make_shared_key(1);

    let response_envelope = create_response_envelope(
        ChannelId(1),
        &shared_key,
        Some(StatusEnum::Fail as i32),
        create_committed_share_bytes(secret_id, version),
    );
    let ExtractGetShareResponseResult { response } =
        extract_get_share_response(&response_envelope, &shared_key)
            .expect("extract should succeed");
    let responses = vec![&response];

    let result = recover_from_share_responses(secret_id, version, &responses);

    assert!(matches!(
        result,
        Err(Error::Recovery(RecoveryError::NonOkStatus { status, .. }))
            if status == StatusEnum::Fail as i32
    ));
}

#[test]
fn test_recover_from_share_responses_empty_committed_de_rec_share() {
    let secret_id = 123;
    let version = 0;
    let shared_key = make_shared_key(1);

    let response_envelope = create_response_envelope(
        ChannelId(1),
        &shared_key,
        Some(StatusEnum::Ok as i32),
        vec![],
    );
    let ExtractGetShareResponseResult { response } =
        extract_get_share_response(&response_envelope, &shared_key)
            .expect("extract should succeed");
    let responses = vec![&response];

    let result = recover_from_share_responses(secret_id, version, &responses);

    assert!(matches!(
        result,
        Err(Error::Recovery(RecoveryError::EmptyCommittedDeRecShare))
    ));
}

#[test]
fn test_recover_from_share_responses_decode_committed_derec_share_error() {
    let secret_id = 123;
    let version = 0;
    let shared_key = make_shared_key(1);
    let invalid_bytes = vec![0xFF, 0xFF, 0xFF];

    let response_envelope = create_response_envelope(
        ChannelId(1),
        &shared_key,
        Some(StatusEnum::Ok as i32),
        invalid_bytes,
    );
    let ExtractGetShareResponseResult { response } =
        extract_get_share_response(&response_envelope, &shared_key)
            .expect("extract should succeed");
    let responses = vec![&response];

    let result = recover_from_share_responses(secret_id, version, &responses);

    assert!(matches!(
        result,
        Err(Error::Recovery(
            RecoveryError::DecodeCommittedDeRecShare { .. }
        ))
    ));
}

#[test]
fn test_recover_from_share_responses_decode_derec_share_error() {
    let secret_id = 123;
    let version = 0;
    let shared_key = make_shared_key(1);
    let invalid_bytes = vec![0xFF, 0xFF, 0xFF];

    let committed = CommittedDeRecShare {
        de_rec_share: invalid_bytes,
        commitment: vec![1, 2, 3],
        merkle_path: vec![],
    }
    .encode_to_vec();

    let response_envelope = create_response_envelope(
        ChannelId(1),
        &shared_key,
        Some(StatusEnum::Ok as i32),
        committed,
    );
    let ExtractGetShareResponseResult { response } =
        extract_get_share_response(&response_envelope, &shared_key)
            .expect("extract should succeed");
    let responses = vec![&response];

    let result = recover_from_share_responses(secret_id, version, &responses);

    assert!(matches!(
        result,
        Err(Error::Recovery(RecoveryError::DecodeDeRecShare { .. }))
    ));
}

fn committed_pre_0_0_9_share(secret_id: u64, version: u32) -> Vec<u8> {
    CommittedDeRecShare {
        de_rec_share: pre_0_0_9_derec_share(secret_id, version),
        commitment: vec![0xCD; 32],
        merkle_path: vec![],
    }
    .encode_to_vec()
}

#[test]
fn test_pre_0_0_9_layout_fails_only_at_the_old_y_field() {
    assert!(
        DeRecShare::decode(pre_0_0_9_fields_before_y().as_slice()).is_ok(),
        "the old x field must not be what fails"
    );
    assert!(DeRecShare::decode(pre_0_0_9_derec_share(1, 0).as_slice()).is_err());
}

#[test]
fn test_recover_from_share_responses_rejects_the_pre_0_0_9_layout() {
    let secret_id = 123;
    let version = 0;
    let shared_key = make_shared_key(1);

    let response_envelope = create_response_envelope(
        ChannelId(1),
        &shared_key,
        Some(StatusEnum::Ok as i32),
        committed_pre_0_0_9_share(secret_id, version),
    );
    let ExtractGetShareResponseResult { response } =
        extract_get_share_response(&response_envelope, &shared_key)
            .expect("extract should succeed");

    let result = recover_from_share_responses(secret_id, version, &[&response]);

    assert!(matches!(
        result,
        Err(Error::Recovery(RecoveryError::DecodeDeRecShare { .. }))
    ));
}

#[test]
fn test_produce_rejects_a_stored_share_in_the_pre_0_0_9_layout() {
    let channel_id = ChannelId(1);
    let secret_id = 123;
    let version = 0;
    let shared_key = make_shared_key(1);

    let ProduceGetShareRequestMessageResult {
        envelope: request_envelope,
    } = produce_get_share_request_message(
        channel_id,
        secret_id,
        version,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
    )
    .expect("request generation should succeed");
    let ExtractGetShareRequestResult { request } =
        extract_get_share_request(&request_envelope, &shared_key)
            .expect("extract_get_share_request should succeed");
    let stored = StoreShareRequestMessage {
        share: committed_pre_0_0_9_share(secret_id, version),
        secret_id,
        version,
        ..Default::default()
    };

    let result = produce_get_share_response_message(
        channel_id,
        &request,
        &stored,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
    );

    assert!(matches!(
        result,
        Err(Error::Recovery(RecoveryError::DecodeDeRecShare { .. }))
    ));
}

#[test]
fn test_recover_from_share_responses_secret_id_mismatch() {
    let requested_secret_id = 123;
    let wrong_secret_id = 456;
    let version = 0;
    let shared_key = make_shared_key(1);

    let response_envelope = create_response_envelope(
        ChannelId(1),
        &shared_key,
        Some(StatusEnum::Ok as i32),
        create_committed_share_bytes(wrong_secret_id, version),
    );
    let ExtractGetShareResponseResult { response } =
        extract_get_share_response(&response_envelope, &shared_key)
            .expect("extract should succeed");
    let responses = vec![&response];

    let result = recover_from_share_responses(requested_secret_id, version, &responses);

    assert!(matches!(
        result,
        Err(Error::Recovery(RecoveryError::SecretIdMismatch))
    ));
}

#[test]
fn test_recover_from_share_responses_version_mismatch() {
    let secret_id = 123;
    let requested_version = 7;
    let wrong_version = 8;
    let shared_key = make_shared_key(1);

    let response_envelope = create_response_envelope(
        ChannelId(1),
        &shared_key,
        Some(StatusEnum::Ok as i32),
        create_committed_share_bytes(secret_id, wrong_version),
    );
    let ExtractGetShareResponseResult { response } =
        extract_get_share_response(&response_envelope, &shared_key)
            .expect("extract should succeed");
    let responses = vec![&response];

    let result = recover_from_share_responses(secret_id, requested_version, &responses);

    assert!(matches!(
        result,
        Err(Error::Recovery(RecoveryError::VersionMismatch { expected, got }))
            if expected == requested_version && got == wrong_version
    ));
}

#[test]
fn test_recover_from_share_responses_reconstruction_failed() {
    let secret_id = 123;
    let version = 0;
    let shared_key = make_shared_key(1);

    let response_envelope = create_response_envelope(
        ChannelId(1),
        &shared_key,
        Some(StatusEnum::Ok as i32),
        create_committed_share_bytes(secret_id, version),
    );
    let ExtractGetShareResponseResult { response } =
        extract_get_share_response(&response_envelope, &shared_key)
            .expect("extract should succeed");
    let responses = vec![&response];

    let result = recover_from_share_responses(secret_id, version, &responses);

    assert!(matches!(
        result,
        Err(Error::Recovery(RecoveryError::ReconstructionFailed { .. }))
    ));
}

#[test]
fn test_extract_get_share_response_timestamp_mismatch() {
    let secret_id = 123;
    let version = 0;
    let shared_key = make_shared_key(1);

    let response_envelope = create_response_envelope_with_mismatched_timestamp(
        ChannelId(1),
        &shared_key,
        create_committed_share_bytes(secret_id, version),
    );

    let result = extract_get_share_response(&response_envelope, &shared_key);

    assert!(matches!(
        result,
        Err(Error::Invariant(
            "Envelope timestamp does not match request/response timestamp"
        ))
    ));
}

#[test]
fn test_produce_get_share_response_message_request_timestamp_mismatch() {
    let channel_id = ChannelId(1);
    let shared_key = make_shared_key(1);
    let secret_id = 123;
    let version = 0;

    let message_timestamp = current_timestamp();
    let mut envelope_timestamp = message_timestamp;
    envelope_timestamp.seconds += 1;

    let tampered_request_message = GetShareRequestMessage {
        secret_id,
        version,
        timestamp: Some(message_timestamp),
        reply_to_transports: Vec::new(),
        replica_id: None,
    };

    let tampered_request_envelope = DeRecMessageBuilder::channel()
        .channel_id(channel_id)
        .timestamp(envelope_timestamp)
        .message_body(MessageBody::GetShareRequest(tampered_request_message))
        .encrypt(&derec_types::models::ChannelKey::new(0, shared_key.clone()))
        .expect("failed to encrypt tampered request")
        .build()
        .expect("failed to build tampered request")
        .encode_to_vec();

    let result = extract_get_share_request(&tampered_request_envelope, &shared_key);

    assert!(matches!(
        result,
        Err(Error::Invariant(
            "Envelope timestamp does not match request/response timestamp"
        ))
    ));
}

#[test]
fn test_produce_get_share_response_message_stored_share_timestamp_mismatch() {
    let channel_id = ChannelId(1);
    let shared_key = make_shared_key(1);
    let secret_id = 123;
    let version = 0;

    let ProduceGetShareRequestMessageResult {
        envelope: request_envelope,
    } = produce_get_share_request_message(
        channel_id,
        secret_id,
        version,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
    )
    .expect("request generation should succeed");

    let ExtractGetShareRequestResult { request } =
        extract_get_share_request(&request_envelope, &shared_key)
            .expect("extract_get_share_request should succeed");

    let message_timestamp = current_timestamp();
    let mut envelope_timestamp = message_timestamp;
    envelope_timestamp.seconds += 1;

    let stored_share_message = StoreShareRequestMessage {
        share: create_committed_share_bytes(secret_id, version),
        share_algorithm: 0,
        version,
        keep_version: 0,
        version_description: String::new(),
        timestamp: Some(message_timestamp),
        secret_id,
        reply_to_transports: Vec::new(),
        replica_id: None,
    };

    let tampered_stored_share_envelope = DeRecMessageBuilder::channel()
        .channel_id(channel_id)
        .timestamp(envelope_timestamp)
        .message_body(MessageBody::StoreShareRequest(stored_share_message))
        .encrypt(&derec_types::models::ChannelKey::new(0, shared_key.clone()))
        .expect("failed to encrypt tampered stored share")
        .build()
        .expect("failed to build tampered stored share")
        .encode_to_vec();

    let result = extract_store_share_request(&tampered_stored_share_envelope, &shared_key);

    assert!(matches!(
        result,
        Err(Error::Invariant(
            "Envelope timestamp does not match request/response timestamp"
        ))
    ));

    let stored_share_envelope = create_store_share_request_envelope(
        channel_id,
        &shared_key,
        create_committed_share_bytes(secret_id, version),
    );
    let ExtractStoreShareRequestResult {
        request: stored_share_request,
    } = extract_store_share_request(&stored_share_envelope, &shared_key)
        .expect("extract should succeed");

    let _ = produce_get_share_response_message(
        channel_id,
        &request,
        &stored_share_request,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
    )
    .expect("produce_get_share_response_message should succeed with correct data");
}

#[test]
fn test_produce_get_share_response_message_secret_id_mismatch() {
    let channel_id = ChannelId(1);
    let shared_key = make_shared_key(1);
    let requested_secret_id = 123;
    let stored_secret_id = 567;
    let version = 0;

    let ProduceGetShareRequestMessageResult {
        envelope: request_envelope,
    } = produce_get_share_request_message(
        channel_id,
        requested_secret_id,
        version,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
    )
    .expect("request generation should succeed");

    let ExtractGetShareRequestResult { request } =
        extract_get_share_request(&request_envelope, &shared_key)
            .expect("extract_get_share_request should succeed");

    let stored_share_envelope = create_store_share_request_envelope(
        channel_id,
        &shared_key,
        create_committed_share_bytes(stored_secret_id, version),
    );
    let ExtractStoreShareRequestResult {
        request: stored_share_request,
    } = extract_store_share_request(&stored_share_envelope, &shared_key)
        .expect("extract_store_share_request should succeed");

    let result = produce_get_share_response_message(
        channel_id,
        &request,
        &stored_share_request,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
    );

    assert!(matches!(
        result,
        Err(Error::Recovery(RecoveryError::SecretIdMismatch))
    ));
}

#[test]
fn test_produce_get_share_response_message_version_mismatch() {
    let channel_id = ChannelId(1);
    let shared_key = make_shared_key(1);
    let secret_id = 123;
    let requested_version = 7;
    let stored_version = 8;

    let ProduceGetShareRequestMessageResult {
        envelope: request_envelope,
    } = produce_get_share_request_message(
        channel_id,
        secret_id,
        requested_version,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        &[],
    )
    .expect("request generation should succeed");

    let ExtractGetShareRequestResult { request } =
        extract_get_share_request(&request_envelope, &shared_key)
            .expect("extract_get_share_request should succeed");

    let stored_share_envelope = create_store_share_request_envelope(
        channel_id,
        &shared_key,
        create_committed_share_bytes(secret_id, stored_version),
    );
    let ExtractStoreShareRequestResult {
        request: stored_share_request,
    } = extract_store_share_request(&stored_share_envelope, &shared_key)
        .expect("extract_store_share_request should succeed");

    let result = produce_get_share_response_message(
        channel_id,
        &request,
        &stored_share_request,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
    );

    assert!(matches!(
        result,
        Err(Error::Recovery(RecoveryError::VersionMismatch { expected, got }))
            if expected == requested_version && got == stored_version
    ));
}

#[test]
fn test_recovery_end_to_end() {
    let secret_id = 123;
    let secret = b"real_secret_value";
    let shared_key = make_shared_key(42);
    let channel_ids = make_channel_ids(&[21, 22, 23]);
    let threshold = 2;
    let version = 2;

    let weighted: Vec<_> = channel_ids.iter().map(|&c| (c, 1)).collect();
    let SplitResult { shares } = sharing_split(&weighted, secret_id, version, secret, threshold)
        .expect("split should succeed");

    let mut response_messages: Vec<GetShareResponseMessage> = Vec::new();

    for channel_id in &channel_ids {
        let ProduceGetShareRequestMessageResult {
            envelope: request_envelope,
        } = produce_get_share_request_message(
            *channel_id,
            secret_id,
            version,
            &derec_types::models::ChannelKey::new(0, shared_key.clone()),
            &[],
        )
        .expect("produce_get_share_request_message should succeed");

        let ExtractGetShareRequestResult { request } =
            extract_get_share_request(&request_envelope, &shared_key)
                .expect("extract_get_share_request should succeed");

        let committed_share = shares
            .get(channel_id)
            .expect("missing committed share for channel");

        let timestamp = current_timestamp();
        let store_msg = StoreShareRequestMessage {
            share: committed_share.encode_to_vec(),
            share_algorithm: 0,
            version,
            keep_version: 0,
            version_description: String::new(),
            timestamp: Some(timestamp),
            secret_id,
            reply_to_transports: Vec::new(),
            replica_id: None,
        };
        let stored_share_envelope = DeRecMessageBuilder::channel()
            .channel_id(*channel_id)
            .timestamp(timestamp)
            .message_body(MessageBody::StoreShareRequest(store_msg))
            .encrypt(&derec_types::models::ChannelKey::new(0, shared_key.clone()))
            .expect("encryption should succeed")
            .build()
            .expect("build should succeed")
            .encode_to_vec();

        let ExtractStoreShareRequestResult {
            request: stored_share_request,
        } = extract_store_share_request(&stored_share_envelope, &shared_key)
            .expect("extract_store_share_request should succeed");

        let ProduceGetShareResponseMessageResult {
            envelope: response_envelope,
        } = produce_get_share_response_message(
            *channel_id,
            &request,
            &stored_share_request,
            &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        )
        .expect("produce_get_share_response_message should succeed");

        let ExtractGetShareResponseResult { response } =
            extract_get_share_response(&response_envelope, &shared_key)
                .expect("extract_get_share_response should succeed");

        response_messages.push(response);
    }

    let responses: Vec<&_> = response_messages.iter().collect();

    let RecoverFromResponsesResult { secret_data } =
        recover_from_share_responses(secret_id, version, &responses)
            .expect("recovery should succeed");

    assert_eq!(secret_data, secret);
}

/// A peer-supplied `reply_to` that declares `Protocol::Https` but ships
/// a URI with an unsupported scheme is rejected at extract — the
/// scheme-vs-protocol gate is what stops a malicious request sender
/// from redirecting our response onto an arbitrary non-HTTP(S) channel.
/// (`http://` is intentionally accepted as a dev-mode affordance and
/// is flagged via `tracing::warn!`; see `crate::transport`.)
#[test]
fn test_extract_get_share_request_rejects_scheme_mismatched_reply_to() {
    let channel_id = ChannelId(13);
    let shared_key = SharedKey::new([97u8; 32]);

    let malicious_reply_to = TransportProtocol {
        uri: "ws://attacker.example/inbox".to_owned(),
        protocol: Protocol::Https as i32,
    };

    let ProduceGetShareRequestMessageResult { envelope } = produce_get_share_request_message(
        channel_id,
        1,
        1,
        &derec_types::models::ChannelKey::new(0, shared_key.clone()),
        slice::from_ref(&malicious_reply_to),
    )
    .expect("failed to produce get share request");

    let result = extract_get_share_request(&envelope, &shared_key);

    assert!(matches!(
        result,
        Err(Error::Transport(
            TransportValidationError::SchemeMismatch { .. }
        ))
    ));
}

/// A `DeRecShare` in the layout used before 0.0.9: `encryptedSecret = 1`,
/// `x = 2`, `y = 3`, `secretId = 4`, `version = 5`. The current schema reads
/// field 3 as `secretId`, a varint, so these bytes no longer decode.
fn pre_0_0_9_derec_share(secret_id: u64, version: u32) -> Vec<u8> {
    use prost::encoding::{bytes, uint32, uint64};
    let mut buf = pre_0_0_9_fields_before_y();
    bytes::encode(3, &vec![0x02_u8; 48], &mut buf);
    uint64::encode(4, &secret_id, &mut buf);
    uint32::encode(5, &version, &mut buf);
    buf
}

/// Fields 1 and 2 of [`pre_0_0_9_derec_share`]. The old `x` (field 2) holds
/// bytes that also parse as a current `Subshare`, so the only field that
/// can fail to decode is the old `y` (field 3).
fn pre_0_0_9_fields_before_y() -> Vec<u8> {
    use derec_proto::de_rec_share::Subshare;
    use prost::Message as _;
    use prost::encoding::bytes;
    let mut buf = Vec::new();
    bytes::encode(1, &vec![0xAB_u8; 4], &mut buf);
    let x = Subshare {
        x: vec![0x01; 48],
        y: vec![0x03; 48],
    };
    bytes::encode(2, &x.encode_to_vec(), &mut buf);
    buf
}
