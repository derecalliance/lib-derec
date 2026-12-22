// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use derec_cryptography::pairing::PairingSecretKeyMaterial;
use derec_library::derec_message::{apply_trace_id, encrypted_payload, read_trace_id};
use derec_library::primitives::Error;
use derec_library::primitives::discovery::{
    request as disc_request,
    response::{self as disc_response, SecretVersionEntry, VersionEntry},
};
use derec_library::primitives::pairing::{
    PairingError, fingerprint, request as pair_request, response as pair_response,
};
use derec_library::primitives::recovery::{request as rec_request, response as rec_response};
use derec_library::primitives::sharing::{request as share_request, response as share_response};
use derec_library::primitives::unpairing::{
    request as unpair_request, response as unpair_response,
};
use derec_library::primitives::verification::{
    request as verif_request, response as verif_response,
};
use derec_library::protocol::ChannelKeyDerive;
use derec_library::protocol_version;
use derec_library::transport::TransportPolicy;
use derec_library::types::{ChannelId, ChannelKey, SharedKey};
use derec_proto::{
    CommunicationInfo, ContactMessage, ContactMode, DeRecMessage, PairRequestMessage,
    PairResponseMessage, ParameterRange, PrePairRequestMessage, PrePairResponseMessage, Protocol,
    SenderKind, TransportProtocol,
};
use prost::Message;
use std::collections::HashMap;
use std::slice;

pub fn run_all() {
    run_protocol_version_test();
    run_pairing_flow_test();
    run_pairing_flow_hashed_keys_test();
    run_fingerprint_nonce_opens_the_commitment_test();
    run_tampered_fingerprint_nonce_test();
    run_legacy_pairing_test();
    run_altered_pairing_envelope_test();
    run_pre_pair_response_without_commitment_test();
    run_relay_reusing_creator_commitment_test();
    run_sharing_flow_test();
    run_verification_flow_test();
    run_recovery_flow_test();
    run_discovery_flow_test();
    run_envelope_trace_id_test();
    run_rotated_channel_primitives_test();
    run_unpairing_flow_test();
    run_request_reply_to_test();
}

fn run_protocol_version_test() {
    println!("=== Protocol version test ===");

    let version = protocol_version::current();

    println!("protocol version = {version}");
    println!("major = {}", version.major);
    println!("minor = {}", version.minor);

    println!("Protocol version test passed.");
}

fn run_pairing_flow_test() {
    println!("=== Pairing flow test ===");

    let channel_id = ChannelId(1);

    let contact_result = pair_request::create_contact(
        channel_id,
        ContactMode::InlineKeys,
        vec![TransportProtocol {
            uri: "https://example.com/alice".to_owned(),
            protocol: Protocol::Https.into(),
        }],
        None,
    )
    .expect("pair_request::create_contact failed");

    let contact_wire_bytes = contact_result.contact_message.encode_to_vec();
    assert!(
        !contact_wire_bytes.is_empty(),
        "contact wire bytes must not be empty"
    );

    let decoded_contact = contact_result.contact_message.clone();
    let transport = decoded_contact
        .supported_transports
        .first()
        .expect("contact missing supported_transports");
    assert_eq!(transport.uri, "https://example.com/alice");
    assert_eq!(transport.protocol(), Protocol::Https);

    let pair_req = pair_request::produce(
        SenderKind::Helper,
        vec![TransportProtocol {
            uri: "https://example.com/helper".to_owned(),
            protocol: Protocol::Https.into(),
        }],
        &decoded_contact,
        None,
        None,
    )
    .expect("pair_request::produce failed");

    assert!(
        !pair_req.envelope.is_empty(),
        "pair request envelope must not be empty"
    );

    let initiator_tp = pair_req
        .initiator_contact_message
        .supported_transports
        .first()
        .expect("initiator_contact_message should have supported_transports");
    assert_eq!(initiator_tp.uri, "https://example.com/alice");
    assert_eq!(initiator_tp.protocol(), Protocol::Https);

    let extracted_request = pair_request::extract(
        &pair_req.envelope,
        contact_result
            .secret_key
            .as_ref()
            .unwrap()
            .ecies_secret_key(),
        None,
    )
    .expect("pair_request::extract failed");

    let pair_resp = pair_response::produce(
        channel_id,
        &extracted_request.request,
        contact_result.secret_key.as_ref().unwrap(),
        None,
        None,
        TransportPolicy::new(false),
    )
    .expect("pair_response::produce failed");

    assert!(
        !pair_resp.envelope.is_empty(),
        "pair response envelope must not be empty"
    );
    assert!(
        pair_resp.shared_key.as_bytes().iter().any(|&b| b != 0),
        "initiator shared key must not be all zeros"
    );

    let extracted_response =
        pair_response::extract(&pair_resp.envelope, pair_req.secret_key.ecies_secret_key())
            .expect("pair_response::extract failed");

    let processed = pair_response::process(
        &pair_req.initiator_contact_message,
        &extracted_response.response,
        &pair_req.secret_key,
        None,
    )
    .expect("pair_response::process failed");

    assert!(
        processed.shared_key.as_bytes().iter().any(|&b| b != 0),
        "responder shared key must not be all zeros"
    );
    assert_eq!(
        pair_resp.shared_key, processed.shared_key,
        "shared keys derived by both sides must match"
    );
    assert_eq!(
        pair_resp.channel_id, processed.channel_id,
        "both sides must derive the same rekeyed channel id"
    );
    assert_ne!(
        pair_resp.channel_id, channel_id,
        "rekeyed channel id must differ from the pre-rekey id"
    );

    println!("Pairing flow test passed.");
}

fn run_pairing_flow_hashed_keys_test() {
    println!("=== Pairing flow test (HASHED_KEYS + PrePair) ===");

    let channel_id = ChannelId(2);

    let alice_contact_result = pair_request::create_contact(
        channel_id,
        ContactMode::HashedKeys,
        vec![TransportProtocol {
            uri: "https://example.com/alice/ephemeral".to_owned(),
            protocol: Protocol::Https.into(),
        }],
        None,
    )
    .expect("pair_request::create_contact (HASHED_KEYS) failed");

    let alice_contact = alice_contact_result.contact_message.clone();
    let alice_secret = alice_contact_result.secret_key;

    assert_eq!(
        alice_contact.contact_mode,
        ContactMode::HashedKeys as i32,
        "contact must advertise HASHED_KEYS mode"
    );
    assert!(
        alice_contact.mlkem_encapsulation_key.is_none(),
        "HASHED_KEYS contact must NOT carry the ML-KEM key inline"
    );
    assert!(
        alice_contact.ecies_public_key.is_none(),
        "HASHED_KEYS contact must NOT carry the ECIES key inline"
    );
    let binding_hash = alice_contact
        .contact_binding_hash
        .clone()
        .expect("HASHED_KEYS contact must carry contact_binding_hash");
    assert_eq!(
        binding_hash.len(),
        48,
        "contact_binding_hash must be a SHA-384 digest (48 bytes)"
    );

    let bob_prepair_req = pair_request::produce_pre_pair_request(
        vec![TransportProtocol {
            uri: "https://example.com/helper/ephemeral".to_owned(),
            protocol: Protocol::Https.into(),
        }],
        &alice_contact,
    )
    .expect("pair_request::produce_pre_pair_request failed");

    let extracted_prepair_req = pair_request::extract_pre_pair(&bob_prepair_req.envelope)
        .expect("pair_request::extract_pre_pair failed");
    assert_eq!(
        extracted_prepair_req.request.nonce, alice_contact.nonce,
        "PrePair request must echo the contact's nonce"
    );

    let alice_prepair_resp = pair_response::produce_pre_pair(
        channel_id,
        &extracted_prepair_req.request,
        alice_secret.as_ref().unwrap(),
    )
    .expect("pair_response::produce_pre_pair failed");

    let extracted_prepair_resp = pair_response::extract_pre_pair(&alice_prepair_resp.envelope)
        .expect("pair_response::extract_pre_pair failed");

    let processed_prepair =
        pair_response::process_pre_pair(&alice_contact, &extracted_prepair_resp.response)
            .expect("pair_response::process_pre_pair failed");

    assert!(
        !processed_prepair.mlkem_encapsulation_key.is_empty(),
        "PrePair must return Alice's ML-KEM encapsulation key"
    );
    assert!(
        !processed_prepair.ecies_public_key.is_empty(),
        "PrePair must return Alice's ECIES public key"
    );
    assert_eq!(processed_prepair.nonce, alice_contact.nonce);

    // Moving the last byte of the ML-KEM key to the front of the ECIES key
    // leaves the concatenated keys, and so the binding hash input, unchanged;
    // the scanner refuses the split anyway.
    let mut split = extracted_prepair_resp.response.clone();
    let mut mlkem = split.mlkem_encapsulation_key.take().unwrap();
    let mut ecies = vec![mlkem.pop().unwrap()];
    ecies.extend(split.ecies_public_key.take().unwrap());
    split.mlkem_encapsulation_key = Some(mlkem);
    split.ecies_public_key = Some(ecies);
    assert!(
        matches!(
            pair_response::process_pre_pair(&alice_contact, &split),
            Err(Error::Pairing(PairingError::PrePairHashMismatch))
        ),
        "keys split at another point must be refused"
    );
    println!("  keys split at another point refused (PrePairHashMismatch)  ✓");

    // The binding hash covers the keys but not the commitment; the contact
    // carries the creator's, so an answer with another one is refused.
    assert_eq!(
        alice_contact.pre_pair_fingerprint_commitment.as_ref(),
        extracted_prepair_resp
            .response
            .fingerprint_commitment
            .as_ref(),
        "the contact carries the commitment its creator answers with"
    );
    let mut recommitted = extracted_prepair_resp.response.clone();
    let mut commitment = recommitted.fingerprint_commitment.take().unwrap();
    commitment[0] ^= 0xff;
    recommitted.fingerprint_commitment = Some(commitment);
    assert!(
        matches!(
            pair_response::process_pre_pair(&alice_contact, &recommitted),
            Err(Error::Pairing(PairingError::PrePairHashMismatch))
        ),
        "a response with another commitment must be refused"
    );
    println!("  response with another commitment refused (PrePairHashMismatch)  ✓");

    let mut filled_in_contact = alice_contact.clone();
    filled_in_contact.mlkem_encapsulation_key =
        Some(processed_prepair.mlkem_encapsulation_key.clone());
    filled_in_contact.ecies_public_key = Some(processed_prepair.ecies_public_key.clone());
    filled_in_contact.contact_mode = ContactMode::InlineKeys as i32;
    filled_in_contact.contact_binding_hash = None;
    filled_in_contact.fingerprint_commitment =
        Some(processed_prepair.fingerprint_commitment.clone());

    let pair_req = pair_request::produce(
        SenderKind::Helper,
        vec![TransportProtocol {
            uri: "https://example.com/helper".to_owned(),
            protocol: Protocol::Https.into(),
        }],
        &filled_in_contact,
        None,
        None,
    )
    .expect("pair_request::produce failed");

    let extracted_request = pair_request::extract(
        &pair_req.envelope,
        alice_secret.as_ref().unwrap().ecies_secret_key(),
        None,
    )
    .expect("pair_request::extract failed");

    let pair_resp = pair_response::produce(
        channel_id,
        &extracted_request.request,
        alice_secret.as_ref().unwrap(),
        None,
        None,
        TransportPolicy::new(false),
    )
    .expect("pair_response::produce failed");

    let extracted_response =
        pair_response::extract(&pair_resp.envelope, pair_req.secret_key.ecies_secret_key())
            .expect("pair_response::extract failed");

    let processed = pair_response::process(
        &pair_req.initiator_contact_message,
        &extracted_response.response,
        &pair_req.secret_key,
        None,
    )
    .expect("pair_response::process failed");

    assert_eq!(
        pair_resp.shared_key, processed.shared_key,
        "shared keys derived by both sides must match (HASHED_KEYS path)"
    );
    assert_eq!(
        pair_resp.channel_id, processed.channel_id,
        "both sides must derive the same rekeyed channel id (HASHED_KEYS path)"
    );
    assert_ne!(
        pair_resp.channel_id, channel_id,
        "rekeyed channel id must differ from the pre-rekey id (HASHED_KEYS path)"
    );

    println!("Pairing flow test (HASHED_KEYS + PrePair) passed.");
}

fn endpoint(uri: &str) -> Vec<TransportProtocol> {
    vec![TransportProtocol {
        uri: uri.to_owned(),
        protocol: Protocol::Https.into(),
    }]
}

/// An InlineKeys handshake up to the scanner holding the decrypted pair
/// response: `(contact, response, scanner secret, creator's channel key)`.
fn inline_keys_handshake() -> (
    ContactMessage,
    PairResponseMessage,
    pair_request::ProduceResult,
    SharedKey,
) {
    inline_keys_handshake_with(pair_response::produce)
}

/// The creator's side of a pairing: `pair_response::produce` or its legacy
/// twin.
type ProducePairResponse = fn(
    ChannelId,
    &PairRequestMessage,
    &PairingSecretKeyMaterial,
    Option<CommunicationInfo>,
    Option<ParameterRange>,
    TransportPolicy,
) -> Result<pair_response::ProduceResult, Error>;

/// [`inline_keys_handshake`] with the creator answering through `produce`.
fn inline_keys_handshake_with(
    produce: ProducePairResponse,
) -> (
    ContactMessage,
    PairResponseMessage,
    pair_request::ProduceResult,
    SharedKey,
) {
    let channel_id = ChannelId(31);
    let contact = pair_request::create_contact(
        channel_id,
        ContactMode::InlineKeys,
        endpoint("https://example.com/alice"),
        None,
    )
    .expect("pair_request::create_contact failed");
    let creator_secret = contact
        .secret_key
        .expect("InlineKeys contact has key material");

    let pair_req = pair_request::produce(
        SenderKind::Helper,
        endpoint("https://example.com/helper"),
        &contact.contact_message,
        None,
        None,
    )
    .expect("pair_request::produce failed");
    let request =
        pair_request::extract(&pair_req.envelope, creator_secret.ecies_secret_key(), None)
            .expect("pair_request::extract failed")
            .request;
    let pair_resp = produce(
        channel_id,
        &request,
        &creator_secret,
        None,
        None,
        TransportPolicy::new(false),
    )
    .expect("pair_response::produce failed");
    let response =
        pair_response::extract(&pair_resp.envelope, pair_req.secret_key.ecies_secret_key())
            .expect("pair_response::extract failed")
            .response;

    (
        contact.contact_message,
        response,
        pair_req,
        pair_resp.shared_key,
    )
}

fn run_fingerprint_nonce_opens_the_commitment_test() {
    println!("=== Fingerprint nonce opens the creator's commitment ===");

    let (contact, response, pair_req, creator_key) = inline_keys_handshake();
    assert_eq!(
        contact.fingerprint_commitment.as_ref().map(Vec::len),
        Some(32),
        "an InlineKeys contact carries a 32-byte fingerprint commitment"
    );
    assert_eq!(
        response.fingerprint_nonce.as_ref().map(Vec::len),
        Some(32),
        "an accepted pair response reveals a 32-byte fingerprint nonce"
    );

    let processed = pair_response::process(&contact, &response, &pair_req.secret_key, None)
        .expect("the honest response completes pairing");
    assert_eq!(processed.shared_key, creator_key);
    assert_eq!(
        fingerprint(&processed.shared_key),
        fingerprint(&creator_key),
        "both sides display the same fingerprint"
    );

    println!("Fingerprint nonce opens the creator's commitment passed.");
}

/// A peer before protocol 1.0 combines the pairing secrets by XOR only: both
/// sides of a pairing with it use the legacy functions, and a pairing that
/// mixes the two combiners is refused.
#[allow(deprecated)]
fn run_legacy_pairing_test() {
    println!("=== Legacy pairing test ===");

    let (contact, response, pair_req, creator_key) =
        inline_keys_handshake_with(pair_response::produce_legacy);
    let processed = pair_response::process_legacy(&contact, &response, &pair_req.secret_key, None)
        .expect("a legacy pairing completes between legacy sides");
    assert_eq!(processed.shared_key, creator_key);
    assert_eq!(processed.channel_id, ChannelId::from(response.channel_id));

    let mixed = pair_response::process(&contact, &response, &pair_req.secret_key, None);
    assert!(
        matches!(
            mixed,
            Err(Error::Pairing(PairingError::ProtocolViolation(_)))
        ),
        "a legacy response finished with the ciphertext-binding combiner is refused: {:?}",
        mixed.err()
    );

    println!("Legacy pairing test passed.");
}

/// `envelope` with its `message` field (number 6) replaced by `message`: a
/// field repeated later in the bytes overrides the earlier one.
fn with_message(envelope: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = envelope.to_vec();
    out.push(6 << 3 | 2);
    let mut len = message.len();
    while len >= 0x80 {
        out.push((len as u8 & 0x7F) | 0x80);
        len >>= 7;
    }
    out.push(len as u8);
    out.extend_from_slice(message);
    out
}

fn run_altered_pairing_envelope_test() {
    println!("=== Altered pairing envelope is refused ===");

    let contact = pair_request::create_contact(
        ChannelId(33),
        ContactMode::InlineKeys,
        endpoint("https://example.com/alice"),
        None,
    )
    .expect("pair_request::create_contact failed");
    let creator_secret = contact
        .secret_key
        .expect("InlineKeys contact has key material");
    let pair_req = pair_request::produce(
        SenderKind::Helper,
        endpoint("https://example.com/helper"),
        &contact.contact_message,
        None,
        None,
    )
    .expect("pair_request::produce failed");
    let key = creator_secret.ecies_secret_key();

    let rebuilt = with_message(
        &pair_req.envelope,
        &encrypted_payload(&pair_req.envelope).expect("encrypted_payload failed"),
    );
    pair_request::extract(&rebuilt, key, None).expect("an unaltered copy still decrypts");

    // A length prefix of u32::MAX alone: on a 32-bit build the offset once wrapped.
    let bare_prefix = with_message(&pair_req.envelope, &[0xFF; 4]);
    assert!(
        matches!(
            pair_request::extract(&bare_prefix, key, None),
            Err(Error::Pairing(PairingError::PairingEncryption(_)))
        ),
        "a bare length prefix must be refused"
    );

    // One unused flag bit of the ephemeral key flipped: the same point,
    // another encoding.
    let mut payload = encrypted_payload(&pair_req.envelope).expect("encrypted_payload failed");
    payload[4 + 64] ^= 0x02;
    assert!(
        matches!(
            pair_request::extract(&with_message(&pair_req.envelope, &payload), key, None),
            Err(Error::Pairing(PairingError::PairingEncryption(_)))
        ),
        "an ephemeral key in another encoding must be refused"
    );

    println!("Altered pairing envelope is refused passed.");
}

fn run_tampered_fingerprint_nonce_test() {
    println!("=== Tampered fingerprint nonce is refused ===");

    let (contact, mut response, pair_req, _) = inline_keys_handshake();
    response.fingerprint_nonce.as_mut().unwrap()[0] ^= 1;

    let result = pair_response::process(&contact, &response, &pair_req.secret_key, None);
    assert!(
        matches!(
            result,
            Err(Error::Pairing(PairingError::FingerprintCommitmentMismatch))
        ),
        "a nonce that does not open the commitment must be refused"
    );

    println!("Tampered fingerprint nonce is refused passed.");
}

fn no_keys_pre_pair_answer() -> (
    ContactMessage,
    PrePairRequestMessage,
    PrePairResponseMessage,
) {
    let contact = pair_request::create_contact(
        ChannelId(32),
        ContactMode::NoKeys,
        endpoint("https://example.com/alice"),
        Some(4321),
    )
    .expect("pair_request::create_contact (NoKeys) failed")
    .contact_message;
    let pre_pair = pair_request::produce_pre_pair_request(
        endpoint("https://example.com/helper/ephemeral"),
        &contact,
    )
    .expect("pair_request::produce_pre_pair_request failed");
    let request = pair_request::extract_pre_pair(&pre_pair.envelope)
        .expect("pair_request::extract_pre_pair failed")
        .request;
    let answer = pair_response::produce_pre_pair_no_keys(ChannelId(32), &request)
        .expect("pair_response::produce_pre_pair_no_keys failed");
    let response = pair_response::extract_pre_pair(&answer.envelope)
        .expect("pair_response::extract_pre_pair failed")
        .response;
    (contact, request, response)
}

fn run_pre_pair_response_without_commitment_test() {
    println!("=== PrePair response without a fingerprint commitment is refused ===");

    let (contact, _, mut response) = no_keys_pre_pair_answer();
    response.fingerprint_commitment = None;

    let result = pair_response::process_pre_pair_no_keys(&contact, &response);
    assert!(
        matches!(
            result,
            Err(Error::Pairing(PairingError::InvalidPairResponseMessage(_)))
        ),
        "a PrePair response without a commitment must be refused"
    );

    println!("PrePair response without a fingerprint commitment is refused passed.");
}

fn run_relay_reusing_creator_commitment_test() {
    println!("=== Relay reusing the creator's commitment is refused ===");

    let (contact, request, creator_answer) = no_keys_pre_pair_answer();

    // A relay answers the same PrePair request with its own keys and copies
    // the creator's commitment, the only one it has seen.
    let relay = pair_response::produce_pre_pair_no_keys(ChannelId(32), &request)
        .expect("relay keygen failed");
    let mut relayed = pair_response::extract_pre_pair(&relay.envelope)
        .expect("pair_response::extract_pre_pair failed")
        .response;
    relayed.fingerprint_commitment = creator_answer.fingerprint_commitment;

    let validated = pair_response::process_pre_pair_no_keys(&contact, &relayed)
        .expect("nothing binds NoKeys keys to the contact, so the scanner accepts them");
    let mut filled_in = contact.clone();
    filled_in.mlkem_encapsulation_key = Some(validated.mlkem_encapsulation_key);
    filled_in.ecies_public_key = Some(validated.ecies_public_key);
    filled_in.fingerprint_commitment = Some(validated.fingerprint_commitment);
    filled_in.contact_mode = ContactMode::InlineKeys as i32;

    let pair_req = pair_request::produce(
        SenderKind::Helper,
        endpoint("https://example.com/helper"),
        &filled_in,
        None,
        None,
    )
    .expect("pair_request::produce failed");
    let relay_secret = &relay.pairing_secret_key_material;
    let request = pair_request::extract(&pair_req.envelope, relay_secret.ecies_secret_key(), None)
        .expect("the relay reads a request encrypted to its keys")
        .request;
    let pair_resp = pair_response::produce(
        ChannelId(32),
        &request,
        relay_secret,
        None,
        None,
        TransportPolicy::new(false),
    )
    .expect("relay pair_response::produce failed");
    let response =
        pair_response::extract(&pair_resp.envelope, pair_req.secret_key.ecies_secret_key())
            .expect("pair_response::extract failed")
            .response;

    let result = pair_response::process(&filled_in, &response, &pair_req.secret_key, None);
    assert!(
        matches!(
            result,
            Err(Error::Pairing(PairingError::FingerprintCommitmentMismatch))
        ),
        "the relay's nonce cannot open the creator's commitment"
    );

    println!("Relay reusing the creator's commitment is refused passed.");
}

fn run_sharing_flow_test() {
    println!("=== Sharing flow test ===");

    let secret_id: u64 = 0x0102_0304_05ff;
    let secret_data = [5_u8, 6, 7, 8, 255];
    let channels = vec![ChannelId(1), ChannelId(2), ChannelId(3)];
    let threshold = 2_usize;
    let version: u32 = 1;

    let weighted: Vec<_> = channels.iter().map(|&c| (c, 1)).collect();
    let split_result = share_request::split(&weighted, secret_id, version, secret_data, threshold)
        .expect("share_request::split failed");

    assert_eq!(
        split_result.shares.len(),
        channels.len(),
        "expected one share per channel"
    );
    for channel in &channels {
        assert!(
            split_result.shares.contains_key(channel),
            "missing share for channel {channel:?}"
        );
    }

    let shared_key = derec_library::types::SharedKey::new([42u8; 32]);

    for (channel, share) in &split_result.shares {
        assert!(
            !share.commitment.is_empty(),
            "empty commitment for channel {channel:?}"
        );

        let store_result = share_request::produce(
            *channel,
            version,
            secret_id,
            share,
            0,
            "",
            &ChannelKey::new(0, shared_key.clone()),
            &[],
        )
        .unwrap_or_else(|e| panic!("share_request::produce failed for {channel:?}: {e}"));

        assert!(
            !store_result.envelope.is_empty(),
            "empty store share request envelope for {channel:?}"
        );

        let extracted_req = share_request::extract(&store_result.envelope, &shared_key)
            .unwrap_or_else(|e| panic!("share_request::extract failed for {channel:?}: {e}"));

        let processed = share_response::produce(
            *channel,
            &extracted_req.request,
            &ChannelKey::new(0, shared_key.clone()),
        )
        .unwrap_or_else(|e| panic!("share_response::produce failed for {channel:?}: {e}"));

        assert!(
            !processed.envelope.is_empty(),
            "empty store share response envelope for {channel:?}"
        );
        assert!(
            !processed.committed_share.commitment.is_empty(),
            "empty committed_share commitment for {channel:?}"
        );
        assert_eq!(
            processed.secret_id, secret_id,
            "secret_id mismatch for {channel:?}"
        );
        assert_eq!(
            processed.version, version,
            "version mismatch for {channel:?}"
        );

        let extracted_resp = share_response::extract(&processed.envelope, &shared_key)
            .unwrap_or_else(|e| panic!("share_response::extract failed for {channel:?}: {e}"));

        share_response::process(version, &extracted_resp.response)
            .unwrap_or_else(|e| panic!("share_response::process failed for {channel:?}: {e}"));
    }

    println!("Sharing flow test passed.");
}

fn run_verification_flow_test() {
    println!("=== Verification flow test ===");

    let secret_id: u64 = 0x0102_0304_05ff;
    let secret_data = [5_u8, 6, 7, 8, 255];
    let channels = vec![ChannelId(1), ChannelId(2), ChannelId(3)];
    let threshold = 2_usize;
    let version: u32 = 1;

    let shared_keys = make_shared_keys(&channels);

    let weighted: Vec<_> = channels.iter().map(|&c| (c, 1)).collect();
    let sharing = share_request::split(&weighted, secret_id, version, secret_data, threshold)
        .expect("share_request::split failed");

    let channel_1 = ChannelId(1);
    let channel_2 = ChannelId(2);

    let shared_key_1 = shared_keys
        .get(&channel_1)
        .expect("missing shared key for channel 1");

    let stored_wire_1 = share_request::produce(
        channel_1,
        version,
        secret_id,
        &sharing.shares[&channel_1],
        0,
        "",
        &ChannelKey::new(0, shared_key_1.clone()),
        &[],
    )
    .expect("share_request::produce failed for channel 1")
    .envelope;

    let stored_wire_2 = share_request::produce(
        channel_2,
        version,
        secret_id,
        &sharing.shares[&channel_2],
        0,
        "",
        &ChannelKey::new(0, shared_key_1.clone()),
        &[],
    )
    .expect("share_request::produce failed for channel 2")
    .envelope;

    let share_bytes_1 = share_request::extract(&stored_wire_1, shared_key_1)
        .expect("failed to extract stored share 1")
        .request
        .share;

    let share_bytes_2 = share_request::extract(&stored_wire_2, shared_key_1)
        .expect("failed to extract stored share 2")
        .request
        .share;

    let produced = verif_request::produce(
        channel_1,
        secret_id,
        version,
        &ChannelKey::new(0, shared_key_1.clone()),
        &[],
    )
    .expect("verif_request::produce failed");

    let request_envelope = DeRecMessage::decode(produced.envelope.as_slice())
        .expect("failed to decode request envelope");
    assert_eq!(
        request_envelope.channel_id,
        u64::from(channel_1),
        "unexpected channel_id in verification request envelope"
    );

    let req_result = verif_request::extract(&produced.envelope, shared_key_1)
        .expect("verif_request::extract failed");
    assert_eq!(
        req_result.request.secret_id, secret_id,
        "secret_id mismatch in verification request"
    );
    assert_eq!(
        req_result.request.version, version,
        "version mismatch in verification request"
    );
    assert_ne!(req_result.request.nonce, 0, "nonce must not be zero");

    let resp_produced = verif_response::produce(
        channel_1,
        &req_result.request,
        &ChannelKey::new(0, shared_key_1.clone()),
        &share_bytes_1,
    )
    .expect("verif_response::produce failed");

    let resp_result = verif_response::extract(&resp_produced.envelope, shared_key_1)
        .expect("verif_response::extract failed");

    let valid = verif_response::process(&req_result.request, &resp_result.response, &share_bytes_1)
        .expect("verif_response::process failed (valid case)");
    assert!(valid, "expected a valid verification response");

    let resp_produced_2 = verif_response::produce(
        channel_1,
        &req_result.request,
        &ChannelKey::new(0, shared_key_1.clone()),
        &share_bytes_1,
    )
    .expect("second verif_response::produce failed");
    let resp_result_2 = verif_response::extract(&resp_produced_2.envelope, shared_key_1)
        .expect("second verif_response::extract failed");
    let valid_2 =
        verif_response::process(&req_result.request, &resp_result_2.response, &share_bytes_2)
            .expect("verif_response::process failed (invalid case)");
    assert!(
        !valid_2,
        "expected an invalid verification response for the wrong share"
    );

    println!("Verification flow test passed.");
}

fn run_recovery_flow_test() {
    println!("=== Recovery flow test ===");

    let secret_id: u64 = 0x0102_0304_05ff;
    let secret_data = [5_u8, 6, 7, 8, 255];
    let channels = vec![ChannelId(1), ChannelId(2), ChannelId(3)];
    let threshold = 2_usize;
    let version: u32 = 1;

    let shared_keys = make_shared_keys(&channels);

    let weighted: Vec<_> = channels.iter().map(|&c| (c, 1)).collect();
    let sharing = share_request::split(&weighted, secret_id, version, secret_data, threshold)
        .expect("share_request::split failed");

    let channel_1 = ChannelId(1);
    let channel_2 = ChannelId(2);

    let shared_key_1 = shared_keys
        .get(&channel_1)
        .expect("missing shared key for channel 1");
    let shared_key_2 = shared_keys
        .get(&channel_2)
        .expect("missing shared key for channel 2");

    let stored_request_1 = share_request::extract(
        &share_request::produce(
            channel_1,
            version,
            secret_id,
            &sharing.shares[&channel_1],
            0,
            "",
            &ChannelKey::new(0, shared_key_1.clone()),
            &[],
        )
        .expect("share_request::produce failed for channel 1")
        .envelope,
        shared_key_1,
    )
    .expect("share_request::extract failed for channel 1")
    .request;

    let stored_request_2 = share_request::extract(
        &share_request::produce(
            channel_2,
            version,
            secret_id,
            &sharing.shares[&channel_2],
            0,
            "",
            &ChannelKey::new(0, shared_key_2.clone()),
            &[],
        )
        .expect("share_request::produce failed for channel 2")
        .envelope,
        shared_key_2,
    )
    .expect("share_request::extract failed for channel 2")
    .request;

    let share_req_1 = rec_request::produce(
        channel_1,
        secret_id,
        version,
        &ChannelKey::new(0, shared_key_1.clone()),
        &[],
    )
    .expect("rec_request::produce failed for channel 1");
    let get_request_1 = rec_request::extract(&share_req_1.envelope, shared_key_1)
        .expect("rec_request::extract failed for channel 1")
        .request;
    let share_resp_1 = rec_response::produce(
        channel_1,
        &get_request_1,
        &stored_request_1,
        &ChannelKey::new(0, shared_key_1.clone()),
    )
    .expect("rec_response::produce failed for channel 1");
    let get_response_1 = rec_response::extract(&share_resp_1.envelope, shared_key_1)
        .expect("rec_response::extract failed for channel 1")
        .response;

    let share_req_2 = rec_request::produce(
        channel_2,
        secret_id,
        version,
        &ChannelKey::new(0, shared_key_2.clone()),
        &[],
    )
    .expect("rec_request::produce failed for channel 2");
    let get_request_2 = rec_request::extract(&share_req_2.envelope, shared_key_2)
        .expect("rec_request::extract failed for channel 2")
        .request;
    let share_resp_2 = rec_response::produce(
        channel_2,
        &get_request_2,
        &stored_request_2,
        &ChannelKey::new(0, shared_key_2.clone()),
    )
    .expect("rec_response::produce failed for channel 2");
    let get_response_2 = rec_response::extract(&share_resp_2.envelope, shared_key_2)
        .expect("rec_response::extract failed for channel 2")
        .response;

    let inputs = vec![&get_response_1, &get_response_2];

    let recovered =
        rec_response::recover(secret_id, version, &inputs).expect("rec_response::recover failed");

    assert_eq!(
        recovered.secret_data.as_slice(),
        secret_data,
        "recovered secret does not match the original"
    );

    println!("Recovery flow test passed.");
}

fn run_discovery_flow_test() {
    println!("=== Discovery flow test ===");

    let channel_id = ChannelId(7);
    let shared_key = derec_library::types::SharedKey::new([11u8; 32]);

    let request = disc_request::produce(channel_id, &ChannelKey::new(0, shared_key.clone()), &[])
        .expect("disc_request::produce failed");
    assert!(
        !request.envelope.is_empty(),
        "discovery request envelope must not be empty"
    );

    let extracted_req = disc_request::extract(&request.envelope, &shared_key)
        .expect("disc_request::extract failed");
    let _ = extracted_req.request;

    let secret_list = vec![SecretVersionEntry {
        secret_id: 0xABCD,
        versions: vec![
            VersionEntry {
                version: 1,
                description: "wallet seed".to_owned(),
                channel_id,
            },
            VersionEntry {
                version: 2,
                description: "wallet seed v2".to_owned(),
                channel_id,
            },
        ],
    }];

    let response = disc_response::produce(
        channel_id,
        &secret_list,
        &ChannelKey::new(0, shared_key.clone()),
    )
    .expect("disc_response::produce failed");

    let extracted_resp = disc_response::extract(&response.envelope, &shared_key)
        .expect("disc_response::extract failed");

    let processed =
        disc_response::process(&extracted_resp.response).expect("disc_response::process failed");

    assert_eq!(
        processed.secret_list, secret_list,
        "discovery secret list must round-trip unchanged"
    );

    println!("Discovery flow test passed.");
}

fn run_envelope_trace_id_test() {
    println!("=== Envelope trace_id helpers test ===");

    let channel_id = ChannelId(42);
    let shared_key = derec_library::types::SharedKey::new([9u8; 32]);

    let result = disc_request::produce(channel_id, &ChannelKey::new(0, shared_key.clone()), &[])
        .expect("disc_request::produce failed");

    let trace_before = read_trace_id(&result.envelope).expect("read failed");
    assert_eq!(trace_before, 0, "primitive default trace_id must be 0");

    let stamped = apply_trace_id(&result.envelope, 0xDEAD_BEEF_F00D_CAFE).expect("apply failed");
    let trace_after = read_trace_id(&stamped).expect("read failed");
    assert_eq!(
        trace_after, 0xDEAD_BEEF_F00D_CAFE,
        "trace_id must round-trip through apply + read"
    );

    let extracted = disc_request::extract(&stamped, &shared_key)
        .expect("extract on re-stamped envelope failed");
    assert!(extracted.request.timestamp.is_some());

    let payload = encrypted_payload(&result.envelope).expect("encrypted_payload failed");
    assert!(
        !payload.is_empty(),
        "a sealed envelope carries an encrypted payload"
    );
    assert_eq!(
        encrypted_payload(&stamped).expect("encrypted_payload failed"),
        payload,
        "a re-stamped copy has the same encrypted payload"
    );
    let another = disc_request::produce(channel_id, &ChannelKey::new(0, shared_key.clone()), &[])
        .expect("disc_request::produce failed");
    assert_ne!(
        encrypted_payload(&another.envelope).expect("encrypted_payload failed"),
        payload,
        "two messages with the same body differ"
    );
    assert!(
        encrypted_payload(&[0xff, 0xff, 0xff]).is_err(),
        "bytes that are not an envelope are refused"
    );
    println!("  encrypted_payload: same across a re-stamped copy, differs between messages  ✓");

    println!("Envelope trace_id helpers test passed.");
}

/// On a rotated channel a primitives caller reads the envelope's epoch,
/// derives the key at that epoch from the one it holds, and extracts with it.
fn run_rotated_channel_primitives_test() {
    println!("=== Primitives on a rotated channel test ===");

    let channel_id = ChannelId(43);
    let k0 = ChannelKey::new(0, derec_library::types::SharedKey::new([12u8; 32]));

    let k3 = k0.derive(3).expect("derive forward failed");
    assert_ne!(
        k3.key(),
        k0.key(),
        "a later epoch must have a different key"
    );

    let produced =
        verif_request::produce(channel_id, 1, 1, &k3, &[]).expect("verif_request::produce failed");
    let epoch = derec_library::derec_message::read_sequence(&produced.envelope)
        .expect("read_sequence failed");
    assert_eq!(epoch, 3, "the envelope must carry the key's epoch");

    let opening = k0
        .derive(epoch)
        .expect("derive to the envelope epoch failed");
    assert_eq!(opening, k3);
    verif_request::extract(&produced.envelope, opening.key())
        .expect("extract under the derived key failed");
    assert!(
        verif_request::extract(&produced.envelope, k0.key()).is_err(),
        "the epoch-0 key must not open an epoch-3 envelope"
    );

    assert!(
        matches!(k3.derive(2), Err(Error::InvalidInput(_))),
        "a key must not derive backward"
    );
    assert!(
        matches!(k0.derive(513), Err(Error::InvalidInput(_))),
        "a derivation past 512 epochs must be refused"
    );
    k0.derive(512).expect("a 512-epoch derivation must succeed");

    println!("Primitives on a rotated channel test passed.");
}

/// `unpair_channel_id` names the channel to unpair: the channel the request
/// travels on for an ordinary unpair, or a channel linked to it for a linked
/// unpair, which the helper's answer names back.
fn run_unpairing_flow_test() {
    println!("=== Primitives unpairing flow test ===");

    let travel = ChannelId(2);
    let key = ChannelKey::new(0, SharedKey::new([21u8; 32]));
    for (label, named) in [("ordinary", travel), ("linked", ChannelId(3))] {
        let produced = unpair_request::produce(travel, "bye", &key, &[], None, named)
            .expect("unpair_request::produce failed");
        let request = unpair_request::extract(&produced.envelope, key.key())
            .expect("unpair_request::extract failed")
            .request;
        assert_eq!(request.memo, "bye", "{label}: memo");
        assert_eq!(
            request.channel_id, named.0,
            "{label}: the request names the channel"
        );

        let answered = unpair_response::produce(travel, &key, ChannelId(request.channel_id))
            .expect("unpair_response::produce failed");
        let response = unpair_response::extract(&answered.envelope, key.key())
            .expect("unpair_response::extract failed")
            .response;
        assert_eq!(
            response.channel_id, named.0,
            "{label}: the response echoes it"
        );
        unpair_response::process(&response).expect("unpair_response::process failed");
        println!(
            "  [{label}] request on {} names {}, response echoes it  ✓",
            travel.0, named.0
        );
    }

    println!("Primitives unpairing flow test passed.");
}

fn run_request_reply_to_test() {
    println!("=== Request reply_to round-trip test ===");

    let channel_id = ChannelId(7);
    let shared_key = derec_library::types::SharedKey::new([11u8; 32]);

    let reply_to = TransportProtocol {
        uri: "https://replica-a.example.com/derec".to_owned(),
        protocol: Protocol::Https as i32,
    };

    let result = disc_request::produce(
        channel_id,
        &ChannelKey::new(0, shared_key.clone()),
        slice::from_ref(&reply_to.clone()),
    )
    .expect("disc_request::produce failed");

    let extracted =
        disc_request::extract(&result.envelope, &shared_key).expect("disc_request::extract failed");
    assert_eq!(
        extracted.request.reply_to_transports,
        vec![reply_to.clone()],
        "replyToTransports must round-trip on the inner request"
    );

    let plain = disc_request::produce(channel_id, &ChannelKey::new(0, shared_key.clone()), &[])
        .expect("disc_request::produce (no reply_to) failed");
    let plain_extracted =
        disc_request::extract(&plain.envelope, &shared_key).expect("disc_request::extract failed");
    assert!(
        plain_extracted.request.reply_to_transports.is_empty(),
        "an unset reply_to must decode as an empty list"
    );

    println!("Request reply_to round-trip test passed.");
}

fn make_shared_keys(channels: &[ChannelId]) -> HashMap<ChannelId, derec_library::types::SharedKey> {
    let mut out = HashMap::with_capacity(channels.len());
    for (i, channel) in channels.iter().enumerate() {
        out.insert(
            *channel,
            derec_library::types::SharedKey::new([(i + 1) as u8; 32]),
        );
    }
    out
}
