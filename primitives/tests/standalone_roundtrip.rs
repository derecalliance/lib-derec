// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! A secret's whole lifecycle driven by the primitives alone, with no
//! `derec-library`: what a consumer depending on this crate directly does.

use derec_primitives::pairing::{request as pair_request, response as pair_response};
use derec_primitives::recovery::{request as rec_request, response as rec_response};
use derec_primitives::sharing::{request as share_request, response as share_response};
use derec_primitives::transport::TransportPolicy;
use derec_primitives::verification::{request as verif_request, response as verif_response};
use derec_proto::{
    CommittedDeRecShare, ContactMode, Protocol, SenderKind, StoreShareRequestMessage,
    TransportProtocol,
};
use derec_types::models::{ChannelId, ChannelKey};

fn endpoint(uri: &str) -> Vec<TransportProtocol> {
    vec![TransportProtocol {
        uri: uri.to_owned(),
        protocol: Protocol::Https.into(),
    }]
}

/// Pairs the owner with one helper and returns the channel both sides agree
/// on, with its key at epoch 0.
fn pair(contact_channel: ChannelId) -> (ChannelId, ChannelKey) {
    let contact = pair_request::create_contact(
        contact_channel,
        ContactMode::InlineKeys,
        endpoint("https://example.com/owner"),
        None,
    )
    .expect("create_contact");
    let request = pair_request::produce(
        SenderKind::Helper,
        endpoint("https://example.com/helper"),
        &contact.contact_message,
        None,
        None,
    )
    .expect("pair_request::produce");
    let owner_secret = contact.secret_key.as_ref().expect("inline keys");
    let extracted = pair_request::extract(&request.envelope, owner_secret.ecies_secret_key(), None)
        .expect("pair_request::extract");
    let response = pair_response::produce(
        contact_channel,
        &extracted.request,
        owner_secret,
        None,
        None,
        TransportPolicy::new(false),
    )
    .expect("pair_response::produce");
    let opened = pair_response::extract(&response.envelope, request.secret_key.ecies_secret_key())
        .expect("pair_response::extract");
    let processed = pair_response::process(
        &request.initiator_contact_message,
        &opened.response,
        &request.secret_key,
        None,
    )
    .expect("pair_response::process");

    assert_eq!(response.shared_key, processed.shared_key);
    assert_eq!(response.channel_id, processed.channel_id);
    (response.channel_id, ChannelKey::new(0, response.shared_key))
}

/// The helper's side of storing a share: what it keeps.
fn store(
    channel: ChannelId,
    key: &ChannelKey,
    secret_id: u64,
    version: u32,
    share: &CommittedDeRecShare,
) -> StoreShareRequestMessage {
    let produced = share_request::produce(channel, version, secret_id, share, 0, "", key, &[])
        .expect("share_request::produce");
    let stored = share_request::extract(&produced.envelope, key.key())
        .expect("share_request::extract")
        .request;
    let answer = share_response::produce(channel, &stored, key).expect("share_response::produce");
    let confirmed = share_response::extract(&answer.envelope, key.key())
        .expect("share_response::extract")
        .response;
    share_response::process(version, &confirmed).expect("share_response::process");
    stored
}

#[test]
fn pairing_sharing_verification_recovery_without_the_library() {
    let secret_id: u64 = 7;
    let version: u32 = 1;
    let secret = b"a secret only two helpers together can rebuild";

    let (channel_a, key_a) = pair(ChannelId(1));
    let (channel_b, key_b) = pair(ChannelId(2));

    let split = share_request::split(
        &[(channel_a, 1), (channel_b, 1)],
        secret_id,
        version,
        secret,
        2,
    )
    .expect("split");
    let stored_a = store(
        channel_a,
        &key_a,
        secret_id,
        version,
        &split.shares[&channel_a],
    );
    let stored_b = store(
        channel_b,
        &key_b,
        secret_id,
        version,
        &split.shares[&channel_b],
    );

    let challenge = verif_request::produce(channel_a, secret_id, version, &key_a, &[])
        .expect("verif_request::produce");
    let challenge = verif_request::extract(&challenge.envelope, key_a.key())
        .expect("verif_request::extract")
        .request;
    let proof = verif_response::produce(channel_a, &challenge, &key_a, &stored_a.share)
        .expect("verif_response::produce");
    let proof = verif_response::extract(&proof.envelope, key_a.key())
        .expect("verif_response::extract")
        .response;
    assert!(
        verif_response::process(&challenge, &proof, &stored_a.share).expect("process"),
        "the helper holds the share it was sent"
    );

    let fetch = |channel: ChannelId, key: &ChannelKey, stored: &StoreShareRequestMessage| {
        let ask = rec_request::produce(channel, secret_id, version, key, &[])
            .expect("rec_request::produce");
        let ask = rec_request::extract(&ask.envelope, key.key())
            .expect("rec_request::extract")
            .request;
        let answer =
            rec_response::produce(channel, &ask, stored, key).expect("rec_response::produce");
        rec_response::extract(&answer.envelope, key.key())
            .expect("rec_response::extract")
            .response
    };
    let from_a = fetch(channel_a, &key_a, &stored_a);
    let from_b = fetch(channel_b, &key_b, &stored_b);

    let recovered =
        rec_response::recover(secret_id, version, &[&from_a, &from_b]).expect("recover");
    assert_eq!(recovered.secret_data.as_slice(), secret.as_slice());
}
