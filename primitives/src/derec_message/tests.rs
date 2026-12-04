// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use super::*;
use crate::protocol_version;
use crate::{derec_message::DeRecMessageBuilder, error::Error, utils::os_rng};
use derec_cryptography::pairing::ecies;
use derec_proto::{DeRecMessage, MessageBody, PairRequestMessage};
use derec_types::models::ChannelId;
use prost::Message;

const CHANNEL_ID: ChannelId = ChannelId(42);
const SEQUENCE: u32 = 7;
const SHARED_KEY: derec_types::models::SharedKey = derec_types::models::SharedKey::new([0xAB; 32]);
const CHANNEL_KEY: derec_types::models::ChannelKey =
    derec_types::models::ChannelKey::new(SEQUENCE, SHARED_KEY);

fn pairing_keypair() -> (Vec<u8>, Vec<u8>) {
    ecies::generate_key(&mut os_rng()).unwrap()
}

fn sample_message() -> PairRequestMessage {
    PairRequestMessage::default()
}

#[test]
fn test_pairing_builder_new_sets_defaults() {
    let builder = DeRecMessageBuilder::pairing();

    assert_eq!(builder.sequence, 0);
    assert!(builder.channel_id.is_none());
    assert!(builder.timestamp.is_none());
    assert!(builder.message.is_none());
    assert!(builder.trace_id.is_none());
}

#[test]
fn test_channel_builder_new_sets_defaults() {
    let builder = DeRecMessageBuilder::channel();

    assert_eq!(builder.sequence, 0);
    assert!(builder.channel_id.is_none());
    assert!(builder.timestamp.is_none());
    assert!(builder.message.is_none());
    assert!(builder.trace_id.is_none());
}

#[test]
fn test_channel_id_timestamp_and_message_set_fields() {
    let inner = sample_message();
    let timestamp = current_timestamp();

    let builder = DeRecMessageBuilder::pairing()
        .channel_id(CHANNEL_ID)
        .timestamp(timestamp)
        .message_body(MessageBody::PairRequest(inner.clone()));

    assert_eq!(builder.channel_id, Some(CHANNEL_ID));
    assert_eq!(builder.timestamp, Some(timestamp));
    assert!(
        matches!(builder.message, Some(MessageBody::PairRequest(inner_message)) if inner_message == inner),
    );
}

#[test]
fn test_pairing_encrypt_rejects_missing_message() {
    let (_sk, pk) = pairing_keypair();

    let err = DeRecMessageBuilder::pairing()
        .channel_id(CHANNEL_ID)
        .timestamp(current_timestamp())
        .encrypt_pairing(&pk)
        .unwrap_err();

    assert!(matches!(err, DeRecMessageBuilderError::MissingMessage));
}

#[test]
fn test_channel_encrypt_rejects_missing_message() {
    let err = DeRecMessageBuilder::channel()
        .channel_id(CHANNEL_ID)
        .timestamp(current_timestamp())
        .encrypt(&CHANNEL_KEY)
        .unwrap_err();

    assert!(matches!(err, DeRecMessageBuilderError::MissingMessage));
}

#[test]
fn test_channel_encrypt_rejects_missing_channel_id() {
    let err = DeRecMessageBuilder::channel()
        .timestamp(current_timestamp())
        .message_body(MessageBody::PairRequest(sample_message()))
        .encrypt(&CHANNEL_KEY)
        .unwrap_err();

    assert!(matches!(err, DeRecMessageBuilderError::MissingChannelId));
}

#[test]
fn test_pairing_build_rejects_missing_timestamp() {
    let (_sk, pk) = pairing_keypair();

    let err = DeRecMessageBuilder::pairing()
        .channel_id(CHANNEL_ID)
        .message_body(MessageBody::PairRequest(sample_message()))
        .encrypt_pairing(&pk)
        .unwrap()
        .build()
        .unwrap_err();

    assert!(matches!(err, DeRecMessageBuilderError::MissingTimestamp));
}

#[test]
fn test_pairing_build_rejects_missing_channel_id() {
    let (_sk, pk) = pairing_keypair();

    let err = DeRecMessageBuilder::pairing()
        .timestamp(current_timestamp())
        .message_body(MessageBody::PairRequest(sample_message()))
        .encrypt_pairing(&pk)
        .unwrap()
        .build()
        .unwrap_err();

    assert!(matches!(err, DeRecMessageBuilderError::MissingChannelId));
}

#[test]
fn test_channel_build_rejects_missing_timestamp() {
    let err = DeRecMessageBuilder::channel()
        .channel_id(CHANNEL_ID)
        .message_body(MessageBody::PairRequest(sample_message()))
        .encrypt(&CHANNEL_KEY)
        .unwrap()
        .build()
        .unwrap_err();

    assert!(matches!(err, DeRecMessageBuilderError::MissingTimestamp));
}

#[test]
fn test_channel_build_rejects_missing_channel_id_after_encrypt_is_impossible_but_checked_before() {
    let err = DeRecMessageBuilder::channel()
        .timestamp(current_timestamp())
        .message_body(MessageBody::PairRequest(sample_message()))
        .encrypt(&CHANNEL_KEY)
        .unwrap_err();

    assert!(matches!(err, DeRecMessageBuilderError::MissingChannelId));
}

#[test]
fn test_pairing_encrypt_and_build_succeeds() {
    let (_sk, pk) = pairing_keypair();
    let inner = sample_message();
    let plaintext = inner.encode_to_vec();
    let timestamp = current_timestamp();

    let envelope = DeRecMessageBuilder::pairing()
        .channel_id(CHANNEL_ID)
        .timestamp(timestamp)
        .message_body(MessageBody::PairRequest(inner))
        .encrypt_pairing(&pk)
        .unwrap()
        .build()
        .unwrap();

    let version = protocol_version::current();

    assert_eq!(envelope.protocol_version_major, version.major);
    assert_eq!(envelope.protocol_version_minor, version.minor);
    assert_eq!(envelope.sequence, 0);
    assert_eq!(envelope.channel_id, u64::from(CHANNEL_ID));
    assert_eq!(envelope.timestamp, Some(timestamp));
    assert!(!envelope.message.is_empty());
    assert_ne!(envelope.message, plaintext);
}

#[test]
fn test_channel_encrypt_and_build_succeeds() {
    let inner = sample_message();
    let plaintext = inner.encode_to_vec();
    let timestamp = current_timestamp();

    let envelope = DeRecMessageBuilder::channel()
        .channel_id(CHANNEL_ID)
        .timestamp(timestamp)
        .message_body(MessageBody::PairRequest(inner))
        .encrypt(&CHANNEL_KEY)
        .unwrap()
        .build()
        .unwrap();

    let version = protocol_version::current();

    assert_eq!(envelope.protocol_version_major, version.major);
    assert_eq!(envelope.protocol_version_minor, version.minor);
    assert_eq!(envelope.sequence, SEQUENCE);
    assert_eq!(envelope.channel_id, u64::from(CHANNEL_ID));
    assert_eq!(envelope.timestamp, Some(timestamp));
    assert!(!envelope.message.is_empty());
    assert_ne!(envelope.message, plaintext);
}

#[test]
fn test_pairing_envelope_sequence_is_zero() {
    let (_sk, pk) = pairing_keypair();

    let envelope = DeRecMessageBuilder::pairing()
        .channel_id(CHANNEL_ID)
        .timestamp(current_timestamp())
        .message_body(MessageBody::PairRequest(sample_message()))
        .encrypt_pairing(&pk)
        .unwrap()
        .build()
        .unwrap();

    assert_eq!(envelope.sequence, 0);
}

#[test]
fn test_current_timestamp_returns_valid_range() {
    let ts = current_timestamp();

    assert!(ts.seconds >= 0);
    assert!((0..1_000_000_000).contains(&ts.nanos));
}

#[test]
fn test_message_overwrites_previous_payload() {
    let first = PairRequestMessage {
        nonce: 1,
        ..Default::default()
    };
    let second = PairRequestMessage {
        nonce: 2,
        ..Default::default()
    };

    let builder = DeRecMessageBuilder::pairing()
        .message_body(MessageBody::PairRequest(first))
        .message_body(MessageBody::PairRequest(second.clone()));

    assert!(
        matches!(builder.message, Some(MessageBody::PairRequest(inner_message)) if inner_message == second),
    );
}

#[test]
fn test_trace_id_is_propagated_through_pairing_build() {
    let (_sk, pk) = pairing_keypair();
    let timestamp = current_timestamp();

    let envelope = DeRecMessageBuilder::pairing()
        .channel_id(CHANNEL_ID)
        .timestamp(timestamp)
        .message_body(MessageBody::PairRequest(sample_message()))
        .trace_id(0xCAFEBABE_DEADBEEF)
        .encrypt_pairing(&pk)
        .expect("encrypt should succeed")
        .build()
        .expect("build should succeed");

    assert_eq!(envelope.trace_id, 0xCAFEBABE_DEADBEEF);
}

#[test]
fn test_trace_id_is_propagated_through_channel_build() {
    let timestamp = current_timestamp();

    let envelope = DeRecMessageBuilder::channel()
        .channel_id(CHANNEL_ID)
        .timestamp(timestamp)
        .message_body(MessageBody::PairRequest(sample_message()))
        .trace_id(0x0102_0304_0506_0708)
        .encrypt(&CHANNEL_KEY)
        .expect("encrypt should succeed")
        .build()
        .expect("build should succeed");

    assert_eq!(envelope.trace_id, 0x0102_0304_0506_0708);
}

#[test]
fn test_auto_trace_id_produces_non_zero_value() {
    let timestamp = current_timestamp();
    let (_sk, pk) = pairing_keypair();

    let envelope = DeRecMessageBuilder::pairing()
        .channel_id(CHANNEL_ID)
        .timestamp(timestamp)
        .message_body(MessageBody::PairRequest(sample_message()))
        .auto_trace_id()
        .encrypt_pairing(&pk)
        .expect("encrypt should succeed")
        .build()
        .expect("build should succeed");

    assert_ne!(envelope.trace_id, 0);
}

#[test]
fn test_trace_id_defaults_to_zero_when_unset() {
    let (_sk, pk) = pairing_keypair();
    let timestamp = current_timestamp();

    let envelope = DeRecMessageBuilder::pairing()
        .channel_id(CHANNEL_ID)
        .timestamp(timestamp)
        .message_body(MessageBody::PairRequest(sample_message()))
        .encrypt_pairing(&pk)
        .expect("encrypt should succeed")
        .build()
        .expect("build should succeed");

    assert_eq!(envelope.trace_id, 0);
}

#[test]
fn test_trace_id_round_trips_through_proto_encoding() {
    let (_sk, pk) = pairing_keypair();
    let timestamp = current_timestamp();

    let original = DeRecMessageBuilder::pairing()
        .channel_id(CHANNEL_ID)
        .timestamp(timestamp)
        .message_body(MessageBody::PairRequest(sample_message()))
        .trace_id(0xFEED_FACE_BAAD_F00D)
        .encrypt_pairing(&pk)
        .expect("encrypt should succeed")
        .build()
        .expect("build should succeed");

    let wire_bytes = original.encode_to_vec();
    let decoded = DeRecMessage::decode(wire_bytes.as_slice()).expect("envelope should decode");

    assert_eq!(decoded.trace_id, 0xFEED_FACE_BAAD_F00D);
}

#[test]
fn test_extract_inner_plaintext_message_round_trips() {
    let inner = sample_message();
    let encoded = MessageBody::PairRequest(inner.clone()).encode_to_vec();

    let decoded = extract_inner_plaintext_message(&encoded)
        .expect("extract_inner_plaintext_message should succeed");

    assert!(
        matches!(decoded, MessageBody::PairRequest(m) if m == inner),
        "plaintext extract must round-trip the inner MessageBody"
    );
}

#[test]
fn test_extract_inner_plaintext_message_rejects_garbage() {
    let err = extract_inner_plaintext_message(b"not a valid protobuf")
        .expect_err("garbage bytes must not decode as a MessageBody");

    assert!(matches!(err, Error::ProtobufDecode(_)));
}

#[test]
fn test_channel_encrypt_never_reuses_a_nonce_under_one_key() {
    let seal = || {
        let bytes = DeRecMessageBuilder::channel()
            .channel_id(CHANNEL_ID)
            .timestamp(current_timestamp())
            .message_body(MessageBody::PairRequest(sample_message()))
            .encrypt(&CHANNEL_KEY)
            .unwrap()
            .build()
            .unwrap()
            .encode_to_vec();
        DeRecMessage::decode(bytes.as_slice()).unwrap().message
    };

    let first = seal();
    let second = seal();

    assert_ne!(
        first[..12],
        second[..12],
        "two messages on one channel key must not share an AES-GCM nonce"
    );
    for ciphertext in [&first, &second] {
        assert!(matches!(
            extract_inner_message(ciphertext, &SHARED_KEY),
            Ok(MessageBody::PairRequest(_))
        ));
    }
}

#[test]
fn read_sequence_reads_the_channel_key_epoch() {
    let envelope = DeRecMessageBuilder::channel()
        .channel_id(CHANNEL_ID)
        .timestamp(current_timestamp())
        .message_body(MessageBody::PairRequest(sample_message()))
        .encrypt(&CHANNEL_KEY)
        .unwrap()
        .build()
        .unwrap();

    assert_eq!(read_sequence(&envelope.encode_to_vec()).unwrap(), SEQUENCE);
}

#[test]
fn read_sequence_refuses_bytes_that_are_not_an_envelope() {
    assert!(read_sequence(&[0xFF; 4]).is_err());
}

mod payload_version {
    use super::*;
    use crate::derec_message::{open_channel_message, open_plaintext_message};
    use derec_proto::{PrePairRequestMessage, UnpairRequestMessage};
    use derec_types::models::{ChannelId, ChannelKey, SharedKey};

    const KEY: SharedKey = SharedKey::new([4; 32]);
    const CHANNEL_KEY: ChannelKey = ChannelKey::new(0, KEY);

    fn sealed() -> DeRecMessage {
        DeRecMessageBuilder::channel()
            .channel_id(ChannelId(5))
            .timestamp(current_timestamp())
            .message_body(MessageBody::UnpairRequest(UnpairRequestMessage::default()))
            .encrypt(&CHANNEL_KEY)
            .unwrap()
            .build()
            .unwrap()
    }

    /// The payload carries the envelope's version, and opens.
    #[test]
    fn a_sealed_message_opens_with_its_version() {
        let envelope = sealed();
        let decrypted = decrypt_inner_message(&envelope.message, &KEY).unwrap();
        let (_, version) = MessageBody::decode_versioned(&decrypted).unwrap();
        assert_eq!(
            version,
            (
                envelope.protocol_version_major,
                envelope.protocol_version_minor
            )
        );
        assert!(open_channel_message(&envelope, &KEY).is_ok());
    }

    /// An envelope whose version was changed no longer matches the copy in
    /// its payload.
    #[test]
    fn a_relabelled_channel_message_does_not_open() {
        let mut envelope = sealed();
        envelope.protocol_version_minor += 1;
        assert!(matches!(
            open_channel_message(&envelope, &KEY),
            Err(Error::Invariant(_))
        ));
    }

    /// The same holds for the unencrypted `PrePair` leg.
    #[test]
    fn a_relabelled_plaintext_message_does_not_open() {
        let mut envelope = DeRecMessageBuilder::plaintext()
            .channel_id(ChannelId(6))
            .timestamp(current_timestamp())
            .message_body(MessageBody::PrePairRequest(PrePairRequestMessage::default()))
            .build()
            .unwrap();
        assert!(open_plaintext_message(&envelope).is_ok());
        envelope.protocol_version_minor += 1;
        assert!(matches!(
            open_plaintext_message(&envelope),
            Err(Error::Invariant(_))
        ));
    }
}

mod encrypted_payload {
    use super::*;
    use crate::derec_message::{apply_trace_id, encrypted_payload};
    use derec_proto::UnpairRequestMessage;
    use derec_types::models::{ChannelId, ChannelKey, SharedKey};

    const KEY: ChannelKey = ChannelKey::new(0, SharedKey::new([7; 32]));

    fn sealed() -> DeRecMessage {
        DeRecMessageBuilder::channel()
            .channel_id(ChannelId(9))
            .timestamp(current_timestamp())
            .message_body(MessageBody::UnpairRequest(UnpairRequestMessage::default()))
            .encrypt(&KEY)
            .unwrap()
            .build()
            .unwrap()
    }

    #[test]
    fn it_is_the_envelopes_encrypted_message_field() {
        let envelope = sealed();
        assert_eq!(
            encrypted_payload(&envelope.encode_to_vec()).unwrap(),
            envelope.message
        );
    }

    /// The unauthenticated cleartext fields do not change it.
    #[test]
    fn a_restamped_copy_has_the_same_encrypted_payload() {
        let envelope = sealed();
        let bytes = envelope.encode_to_vec();
        let mut copy =
            DeRecMessage::decode(apply_trace_id(&bytes, 42).unwrap().as_slice()).unwrap();
        copy.sequence += 1;
        let copy = copy.encode_to_vec();
        assert_ne!(copy, bytes);
        assert_eq!(
            encrypted_payload(&copy).unwrap(),
            encrypted_payload(&bytes).unwrap()
        );
    }

    /// Every message is sealed under a fresh nonce, so two messages with the
    /// same body differ.
    #[test]
    fn two_messages_with_the_same_body_differ() {
        assert_ne!(
            encrypted_payload(&sealed().encode_to_vec()).unwrap(),
            encrypted_payload(&sealed().encode_to_vec()).unwrap()
        );
    }

    #[test]
    fn bytes_that_are_not_an_envelope_are_refused() {
        assert!(matches!(
            encrypted_payload(&[0xff, 0xff, 0xff]),
            Err(Error::ProtobufDecode(_))
        ));
    }
}
