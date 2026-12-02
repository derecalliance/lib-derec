// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The seal that binds a [`PendingAction`](super::PendingAction) to the
//! channel it answers on.
//!
//! An action leaves the library between `process` and `accept`/`reject`, and
//! whatever comes back is acted on. The seal is an HMAC-SHA256 over what the
//! action says — its kind, channel, trace id and request — under a key
//! derived from the shared key of the channel that answers it. Only a holder
//! of that key can produce it, so an action that was altered, built by hand,
//! or moved to another channel does not verify. Nothing is stored: the key is
//! the one the secret store already holds.
//!
//! HMAC, not a bare hash: a hash has no secret and is recomputed by whoever
//! edits the action, and SHA-256 over `key || bytes` lets bytes be appended
//! under a valid tag, which a protobuf request would decode as overriding
//! fields.

use super::{ChannelRequest, FailedRequest, ReplyTarget};
use crate::protocol::ChannelKey;
use crate::types::{ChannelId, SharedKey};
use hmac::{Hmac, KeyInit, Mac};
use prost::Message;
use sha2::Sha256;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Derives the seal key from a channel's shared key, so the channel key is
/// never used directly by a second algorithm.
const SEAL_KEY_LABEL: &[u8] = b"derec pending action seal v1";

/// The length of a seal, in bytes.
pub(crate) const SEAL_LEN: usize = 32;

/// What a seal covers beyond the channel, trace id and epoch: the request a
/// channel answers, or the failed request a reply channel answers.
pub(crate) enum Sealed<'a> {
    Request(&'a ChannelRequest),
    Failure {
        reply: &'a ReplyTarget,
        request: &'a FailedRequest,
    },
}

/// An HMAC-SHA256 tag over a [`PendingAction`](super::PendingAction).
#[derive(Clone)]
pub(crate) struct Seal([u8; SEAL_LEN]);

impl Seal {
    /// Seal `sealed`, raised on `channel_id` with `trace_id`, under `key`.
    /// The seal covers `key.epoch`, the epoch the action is answered under.
    pub(crate) fn new(
        key: &ChannelKey,
        channel_id: ChannelId,
        trace_id: u64,
        sealed: Sealed<'_>,
    ) -> Self {
        let tag = mac(key, channel_id, trace_id, sealed)
            .finalize()
            .into_bytes();
        Self(tag.into())
    }

    /// Whether this seal is the one `key` gives `sealed` at `key.epoch`.
    /// Compared in constant time.
    pub(crate) fn verifies(
        &self,
        key: &ChannelKey,
        channel_id: ChannelId,
        trace_id: u64,
        sealed: Sealed<'_>,
    ) -> bool {
        mac(key, channel_id, trace_id, sealed)
            .verify_slice(&self.0)
            .is_ok()
    }

    /// The tag's bytes, as a token carries them.
    #[cfg_attr(not(any(feature = "ffi", target_arch = "wasm32")), allow(dead_code))]
    pub(crate) fn as_bytes(&self) -> &[u8; SEAL_LEN] {
        &self.0
    }

    /// A tag read back from a token.
    #[cfg_attr(not(any(feature = "ffi", target_arch = "wasm32")), allow(dead_code))]
    pub(crate) fn from_bytes(bytes: [u8; SEAL_LEN]) -> Self {
        Self(bytes)
    }
}

/// The MAC over `sealed`, fed with an encoding in which every field but the
/// last has a fixed length or a length prefix, so two different actions
/// never encode alike.
fn mac(key: &ChannelKey, channel_id: ChannelId, trace_id: u64, sealed: Sealed<'_>) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(&seal_key(key.key())[..])
        .expect("HMAC accepts a key of any length");
    mac.update(&channel_id.0.to_be_bytes());
    mac.update(&trace_id.to_be_bytes());
    mac.update(&key.epoch().to_be_bytes());
    match sealed {
        Sealed::Request(request) => {
            mac.update(&[request_tag(request)]);
            mac.update(&request_bytes(request));
        }
        Sealed::Failure { reply, request } => {
            mac.update(&[FAILURE_TAG]);
            mac.update(&reply.channel_id.0.to_be_bytes());
            mac.update(&(reply.endpoints.len() as u64).to_be_bytes());
            for endpoint in &reply.endpoints {
                let bytes = endpoint.encode_to_vec();
                mac.update(&(bytes.len() as u64).to_be_bytes());
                mac.update(&bytes);
            }
            let (tag, bytes) = failed_request(request);
            mac.update(&[tag]);
            mac.update(&bytes);
        }
    }
    mac
}

fn seal_key(key: &SharedKey) -> Zeroizing<[u8; 32]> {
    let mut mac =
        HmacSha256::new_from_slice(key.as_bytes()).expect("HMAC accepts a key of any length");
    mac.update(SEAL_KEY_LABEL);
    Zeroizing::new(mac.finalize().into_bytes().into())
}

const FAILURE_TAG: u8 = 0xFF;

fn request_tag(request: &ChannelRequest) -> u8 {
    match request {
        ChannelRequest::StoreShare(_) => 1,
        ChannelRequest::VerifyShare(_) => 2,
        ChannelRequest::Discovery(_) => 3,
        ChannelRequest::GetShare(_) => 4,
        ChannelRequest::Unpair(_) => 5,
        ChannelRequest::UpdateChannelInfo(_) => 6,
    }
}

fn request_bytes(request: &ChannelRequest) -> Vec<u8> {
    match request {
        ChannelRequest::StoreShare(r) => r.encode_to_vec(),
        ChannelRequest::VerifyShare(r) => r.encode_to_vec(),
        ChannelRequest::Discovery(r) => r.encode_to_vec(),
        ChannelRequest::GetShare(r) => r.encode_to_vec(),
        ChannelRequest::Unpair(r) => r.encode_to_vec(),
        ChannelRequest::UpdateChannelInfo(r) => r.encode_to_vec(),
    }
}

fn failed_request(request: &FailedRequest) -> (u8, Vec<u8>) {
    match request {
        FailedRequest::StoreShare(r) => (1, r.encode_to_vec()),
        FailedRequest::VerifyShare(r) => (2, r.encode_to_vec()),
        FailedRequest::GetSecretIdsVersions(r) => (3, r.encode_to_vec()),
        FailedRequest::GetShare(r) => (4, r.encode_to_vec()),
        FailedRequest::Unpair(r) => (5, r.encode_to_vec()),
        FailedRequest::UpdateChannelInfo(r) => (6, r.encode_to_vec()),
        FailedRequest::Undecodable => (7, Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    // SPDX-License-Identifier: Apache-2.0
    // Copyright (c) 2026 DeRec Alliance. All rights reserved.

    use super::{Seal, Sealed};
    use crate::protocol::{ChannelKey, ChannelRequest, FailedRequest, ReplyTarget};
    use crate::types::{ChannelId, SharedKey};
    use derec_proto::{Protocol, StoreShareRequestMessage, TransportProtocol};

    const KEY: ChannelKey = ChannelKey::new(0, SharedKey::new([0x11; 32]));
    const CHANNEL: ChannelId = ChannelId(7);
    const TRACE: u64 = 42;

    fn share(keep_version: u32) -> ChannelRequest {
        ChannelRequest::StoreShare(StoreShareRequestMessage {
            share: vec![0xAB; 16],
            version: 3,
            keep_version,
            ..Default::default()
        })
    }

    fn reply(uri: &str) -> ReplyTarget {
        ReplyTarget {
            channel_id: ChannelId(8),
            endpoints: vec![TransportProtocol {
                uri: uri.to_owned(),
                protocol: Protocol::Https as i32,
            }],
        }
    }

    /// A seal verifies under the key and for the action it was made for.
    #[test]
    fn a_seal_verifies_what_it_sealed() {
        let request = share(2);
        let seal = Seal::new(&KEY, CHANNEL, TRACE, Sealed::Request(&request));
        assert!(seal.verifies(&KEY, CHANNEL, TRACE, Sealed::Request(&request)));
    }

    /// Another key, channel or trace id does not verify: an action cannot be
    /// moved to another channel or exchange.
    #[test]
    fn a_seal_is_bound_to_its_key_channel_and_trace_id() {
        let request = share(2);
        let seal = Seal::new(&KEY, CHANNEL, TRACE, Sealed::Request(&request));
        let other_key = ChannelKey::new(0, SharedKey::new([0x22; 32]));
        assert!(!seal.verifies(&other_key, CHANNEL, TRACE, Sealed::Request(&request)));
        assert!(!seal.verifies(&KEY, ChannelId(8), TRACE, Sealed::Request(&request)));
        assert!(!seal.verifies(&KEY, CHANNEL, TRACE + 1, Sealed::Request(&request)));
    }

    /// Any change to the request — here only its `keepVersion`, which decides
    /// which held versions a helper removes — does not verify.
    #[test]
    fn an_edited_request_does_not_verify() {
        let seal = Seal::new(&KEY, CHANNEL, TRACE, Sealed::Request(&share(2)));
        assert!(!seal.verifies(&KEY, CHANNEL, TRACE, Sealed::Request(&share(1))));
    }

    /// The same request bytes under another request type do not verify.
    #[test]
    fn a_request_cannot_change_type() {
        let unpair = ChannelRequest::Unpair(derec_proto::UnpairRequestMessage::default());
        let discovery =
            ChannelRequest::Discovery(derec_proto::GetSecretIdsVersionsRequestMessage::default());
        let seal = Seal::new(&KEY, CHANNEL, TRACE, Sealed::Request(&unpair));
        assert!(!seal.verifies(&KEY, CHANNEL, TRACE, Sealed::Request(&discovery)));
    }

    /// A failed request's seal covers where it is answered: another reply
    /// endpoint does not verify.
    #[test]
    fn a_failure_seal_covers_its_reply_target() {
        let request = FailedRequest::Undecodable;
        let honest = reply("https://owner.example");
        let seal = Seal::new(
            &KEY,
            CHANNEL,
            TRACE,
            Sealed::Failure {
                reply: &honest,
                request: &request,
            },
        );
        assert!(seal.verifies(
            &KEY,
            CHANNEL,
            TRACE,
            Sealed::Failure {
                reply: &honest,
                request: &request,
            }
        ));
        assert!(!seal.verifies(
            &KEY,
            CHANNEL,
            TRACE,
            Sealed::Failure {
                reply: &reply("https://elsewhere.example"),
                request: &request,
            }
        ));
    }

    /// The same action sealed at another epoch does not verify, even under the
    /// same key bytes: the epoch an action answers under cannot be changed.
    #[test]
    fn a_seal_covers_the_epoch() {
        let request = share(2);
        let at = |epoch| ChannelKey::new(epoch, KEY.key().clone());
        let seal = Seal::new(&at(1), CHANNEL, TRACE, Sealed::Request(&request));
        assert!(seal.verifies(&at(1), CHANNEL, TRACE, Sealed::Request(&request)));
        assert!(!seal.verifies(&at(2), CHANNEL, TRACE, Sealed::Request(&request)));
        assert!(!seal.verifies(&at(0), CHANNEL, TRACE, Sealed::Request(&request)));
    }
}
