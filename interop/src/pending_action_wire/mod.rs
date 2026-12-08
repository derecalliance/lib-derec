// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Serialization of [`PendingAction`] to/from opaque bytes for the WASM boundary.
//!
//! The JS side treats the bytes as an opaque `Uint8Array` — it passes them
//! back to `accept()` or `reject()` without inspecting them.
//!
//! Wire format:
//! - 1 byte: discriminant (0, 7..14)
//! - 8 bytes: channel_id (big-endian u64)
//! - 8 bytes: trace_id (u64 BE) — echoed verbatim on the response
//! - For channel message types and RespondToFailure:
//!   - 4 bytes: epoch (u32 BE), the epoch of the channel key the action is
//!     answered under: the key its request arrived under
//!   - 32 bytes: the action's seal (an HMAC-SHA256 under a key derived from
//!     the answering channel's key at that epoch; see `events::seal`)
//!
//!   Pairing and PrePair carry neither: they are answered under no channel
//!   key.
//! - For Pairing:
//!   - 4 bytes: my_kind (i32 BE)
//!   - 4 bytes: request_len (u32 BE)
//!   - N bytes: protobuf-encoded PairRequestMessage
//! - For channel message types (StoreShare, VerifyShare, Discovery,
//!   GetShare, Unpair, UpdateChannelInfo):
//!   - remaining: protobuf-encoded request message
//! - For PrePair (initiator side, before any key material exists):
//!   - remaining: protobuf-encoded PrePairRequestMessage
//! - For RespondToFailure:
//!   - 8 bytes: reply channel_id (u64 BE)
//!   - 4 bytes: endpoint count (u32 BE), then for each endpoint:
//!     - 4 bytes: endpoint_len (u32 BE)
//!     - N bytes: protobuf-encoded TransportProtocol
//!   - 1 byte: failed-request discriminant (0..6)
//!   - remaining: protobuf-encoded request message, empty for `Undecodable`
//!
//! No token carries key material, and none can be altered undetected: the
//! seal covers the channel_id, trace_id, epoch and everything after it, so
//! `accept` and `reject` refuse a token that was edited, built by hand, or
//! moved to another channel or epoch. A channel message is answered under
//! the channel's key at the token's epoch, and RespondToFailure under the
//! reply channel's, each taken from the channel's key ring in the secret
//! store when the response is sent. A token whose epoch's key the ring can no
//! longer give is refused as too late. Pairing and PrePair load
//! `PairingSecret` from the secret store at accept time. The secret store is
//! the single source of truth for every key.
//!
//! Tokens issued by v0.0.10, whose channel messages used discriminants 1..6
//! and carried the shared key, are refused.

use derec_library::interop_support::{
    SEAL_LEN, Seal, pending_action_epoch, pending_action_from_parts, pending_action_into_parts,
    pending_action_seal,
};
use derec_library::protocol::{Action, ChannelRequest, FailedRequest, PendingAction, ReplyTarget};
use derec_library::types::ChannelId;
use derec_proto::{
    GetSecretIdsVersionsRequestMessage, GetShareRequestMessage, PairRequestMessage,
    PrePairRequestMessage, SenderKind, StoreShareRequestMessage, TransportProtocol,
    UnpairRequestMessage, UpdateChannelInfoRequestMessage, VerifyShareRequestMessage,
};
use prost::Message;
use std::collections::HashMap;

const TAG_PAIRING: u8 = 0;
const TAG_PRE_PAIR: u8 = 7;
const TAG_RESPOND_TO_FAILURE: u8 = 8;
const TAG_STORE_SHARE: u8 = 9;
const TAG_VERIFY_SHARE: u8 = 10;
const TAG_DISCOVERY: u8 = 11;
const TAG_GET_SHARE: u8 = 12;
const TAG_UNPAIR: u8 = 13;
const TAG_UPDATE_CHANNEL_INFO: u8 = 14;

/// The highest channel-message discriminant of a v0.0.10 token, which carried
/// the shared key; discriminants 1 up to it are refused.
const V0_0_10_LAST_CHANNEL_TAG: u8 = 6;

const FAILED_STORE_SHARE: u8 = 0;
const FAILED_VERIFY_SHARE: u8 = 1;
const FAILED_GET_SECRET_IDS_VERSIONS: u8 = 2;
const FAILED_GET_SHARE: u8 = 3;
const FAILED_UNPAIR: u8 = 4;
const FAILED_UPDATE_CHANNEL_INFO: u8 = 5;
const FAILED_UNDECODABLE: u8 = 6;

/// The length of the epoch a sealed token carries.
const EPOCH_LEN: usize = 4;

pub fn serialize(action: PendingAction) -> Result<Vec<u8>, String> {
    let seal = pending_action_seal(&action).map(|seal| *seal.as_bytes());
    let epoch = pending_action_epoch(&action);
    let (channel_id, trace_id, action) = pending_action_into_parts(action);
    let (tag, body) = match action {
        Action::Pairing { request, kind, .. } => {
            let mut body = (kind as i32).to_be_bytes().to_vec();
            let request_bytes = request.encode_to_vec();
            body.extend_from_slice(&(request_bytes.len() as u32).to_be_bytes());
            body.extend_from_slice(&request_bytes);
            (TAG_PAIRING, body)
        }
        Action::PrePair(request) => (TAG_PRE_PAIR, request.encode_to_vec()),
        Action::Request(request) => match request {
            ChannelRequest::StoreShare(r) => (TAG_STORE_SHARE, r.encode_to_vec()),
            ChannelRequest::VerifyShare(r) => (TAG_VERIFY_SHARE, r.encode_to_vec()),
            ChannelRequest::Discovery(r) => (TAG_DISCOVERY, r.encode_to_vec()),
            ChannelRequest::GetShare(r) => (TAG_GET_SHARE, r.encode_to_vec()),
            ChannelRequest::Unpair(r) => (TAG_UNPAIR, r.encode_to_vec()),
            ChannelRequest::UpdateChannelInfo(r) => (TAG_UPDATE_CHANNEL_INFO, r.encode_to_vec()),
        },
        Action::RespondToFailure { reply, request } => {
            let mut body = reply.channel_id.0.to_be_bytes().to_vec();
            let count = u32::try_from(reply.endpoints.len())
                .map_err(|_| "too many reply endpoints".to_owned())?;
            body.extend_from_slice(&count.to_be_bytes());
            for endpoint in &reply.endpoints {
                let endpoint_bytes = endpoint.encode_to_vec();
                let len = u32::try_from(endpoint_bytes.len())
                    .map_err(|_| "reply endpoint too large".to_owned())?;
                body.extend_from_slice(&len.to_be_bytes());
                body.extend_from_slice(&endpoint_bytes);
            }
            let (request_tag, request_bytes) = match request {
                FailedRequest::StoreShare(r) => (FAILED_STORE_SHARE, r.encode_to_vec()),
                FailedRequest::VerifyShare(r) => (FAILED_VERIFY_SHARE, r.encode_to_vec()),
                FailedRequest::GetSecretIdsVersions(r) => {
                    (FAILED_GET_SECRET_IDS_VERSIONS, r.encode_to_vec())
                }
                FailedRequest::GetShare(r) => (FAILED_GET_SHARE, r.encode_to_vec()),
                FailedRequest::Unpair(r) => (FAILED_UNPAIR, r.encode_to_vec()),
                FailedRequest::UpdateChannelInfo(r) => {
                    (FAILED_UPDATE_CHANNEL_INFO, r.encode_to_vec())
                }
                FailedRequest::Undecodable => (FAILED_UNDECODABLE, Vec::new()),
            };
            body.push(request_tag);
            body.extend_from_slice(&request_bytes);
            (TAG_RESPOND_TO_FAILURE, body)
        }
    };

    match (is_sealed(tag), seal) {
        (true, None) => return Err("a sealed action carries no seal".to_owned()),
        (false, Some(_)) => return Err("a pairing action carries a seal".to_owned()),
        _ => {}
    }

    let mut buf = Vec::with_capacity(1 + 8 + 8 + EPOCH_LEN + SEAL_LEN + body.len());
    buf.push(tag);
    buf.extend_from_slice(&channel_id.0.to_be_bytes());
    buf.extend_from_slice(&trace_id.to_be_bytes());
    if let Some(seal) = seal {
        buf.extend_from_slice(&epoch.to_be_bytes());
        buf.extend_from_slice(&seal);
    }
    buf.extend_from_slice(&body);
    Ok(buf)
}

pub fn deserialize(bytes: &[u8]) -> Result<PendingAction, String> {
    let Some((&tag, rest)) = bytes.split_first() else {
        return Err("empty action bytes".to_owned());
    };
    if (1..=V0_0_10_LAST_CHANNEL_TAG).contains(&tag) {
        return Err(
            "action issued by v0.0.10, which carried the shared key, is not accepted".to_owned(),
        );
    }
    if rest.len() < 16 {
        return Err("action bytes too short for channel_id and trace_id".to_owned());
    }
    let channel_id = ChannelId(u64::from_be_bytes(rest[..8].try_into().unwrap()));
    let trace_id = u64::from_be_bytes(rest[8..16].try_into().unwrap());
    let (epoch, seal, body) = if is_sealed(tag) {
        let Some(epoch) = rest.get(16..16 + EPOCH_LEN) else {
            return Err("action bytes too short for the epoch".to_owned());
        };
        let Some(seal) = rest.get(16 + EPOCH_LEN..16 + EPOCH_LEN + SEAL_LEN) else {
            return Err("action bytes too short for the seal".to_owned());
        };
        (
            u32::from_be_bytes(epoch.try_into().unwrap()),
            Some(Seal::from_bytes(seal.try_into().unwrap())),
            &rest[16 + EPOCH_LEN + SEAL_LEN..],
        )
    } else {
        (0, None, &rest[16..])
    };

    let action = match tag {
        TAG_PAIRING => {
            if body.len() < 8 {
                return Err("pairing action bytes too short".to_owned());
            }
            let kind_i32 = i32::from_be_bytes(body[..4].try_into().unwrap());
            let request_len = u32::from_be_bytes(body[4..8].try_into().unwrap()) as usize;
            let body = &body[8..];
            if body.len() < request_len {
                return Err("pairing action bytes truncated (request)".to_owned());
            }
            let request = PairRequestMessage::decode(&body[..request_len])
                .map_err(|e| format!("failed to decode PairRequestMessage: {e}"))?;
            Action::Pairing {
                request,
                kind: i32_to_sender_kind(kind_i32)?,
                peer_communication_info: HashMap::new(),
            }
        }
        TAG_PRE_PAIR => Action::PrePair(
            PrePairRequestMessage::decode(body)
                .map_err(|e| format!("failed to decode PrePairRequestMessage: {e}"))?,
        ),
        TAG_STORE_SHARE => Action::Request(ChannelRequest::StoreShare(
            StoreShareRequestMessage::decode(body)
                .map_err(|e| format!("failed to decode StoreShareRequestMessage: {e}"))?,
        )),
        TAG_VERIFY_SHARE => Action::Request(ChannelRequest::VerifyShare(
            VerifyShareRequestMessage::decode(body)
                .map_err(|e| format!("failed to decode VerifyShareRequestMessage: {e}"))?,
        )),
        TAG_DISCOVERY => Action::Request(ChannelRequest::Discovery(
            GetSecretIdsVersionsRequestMessage::decode(body)
                .map_err(|e| format!("failed to decode GetSecretIdsVersionsRequestMessage: {e}"))?,
        )),
        TAG_GET_SHARE => Action::Request(ChannelRequest::GetShare(
            GetShareRequestMessage::decode(body)
                .map_err(|e| format!("failed to decode GetShareRequestMessage: {e}"))?,
        )),
        TAG_UNPAIR => Action::Request(ChannelRequest::Unpair(
            UnpairRequestMessage::decode(body)
                .map_err(|e| format!("failed to decode UnpairRequestMessage: {e}"))?,
        )),
        TAG_UPDATE_CHANNEL_INFO => Action::Request(ChannelRequest::UpdateChannelInfo(
            UpdateChannelInfoRequestMessage::decode(body)
                .map_err(|e| format!("failed to decode UpdateChannelInfoRequestMessage: {e}"))?,
        )),
        TAG_RESPOND_TO_FAILURE => {
            let (reply, body) = split_reply_target(body)?;
            Action::RespondToFailure {
                reply,
                request: decode_failed_request(body)?,
            }
        }
        _ => return Err(format!("unknown action tag: {tag}")),
    };
    Ok(pending_action_from_parts(
        channel_id, trace_id, epoch, seal, action,
    ))
}

/// Whether a token with `tag` carries a seal: every action answered under a
/// channel key does.
fn is_sealed(tag: u8) -> bool {
    !matches!(tag, TAG_PAIRING | TAG_PRE_PAIR)
}

fn split_reply_target(bytes: &[u8]) -> Result<(ReplyTarget, &[u8]), String> {
    if bytes.len() < 12 {
        return Err("RespondToFailure action bytes too short for reply target".to_owned());
    }
    let channel_id = ChannelId(u64::from_be_bytes(bytes[..8].try_into().unwrap()));
    let count = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
    let mut rest = &bytes[12..];
    let mut endpoints = Vec::new();
    for _ in 0..count {
        if rest.len() < 4 {
            return Err("RespondToFailure action bytes truncated (endpoint length)".to_owned());
        }
        let len = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        rest = &rest[4..];
        if rest.len() < len {
            return Err("RespondToFailure action bytes truncated (endpoint)".to_owned());
        }
        let endpoint = TransportProtocol::decode(&rest[..len])
            .map_err(|e| format!("failed to decode TransportProtocol: {e}"))?;
        endpoints.push(endpoint);
        rest = &rest[len..];
    }
    Ok((
        ReplyTarget {
            channel_id,
            endpoints,
        },
        rest,
    ))
}

fn decode_failed_request(bytes: &[u8]) -> Result<FailedRequest, String> {
    let Some((&tag, body)) = bytes.split_first() else {
        return Err("RespondToFailure action bytes too short for request".to_owned());
    };
    Ok(match tag {
        FAILED_STORE_SHARE => FailedRequest::StoreShare(
            StoreShareRequestMessage::decode(body)
                .map_err(|e| format!("failed to decode StoreShareRequestMessage: {e}"))?,
        ),
        FAILED_VERIFY_SHARE => FailedRequest::VerifyShare(
            VerifyShareRequestMessage::decode(body)
                .map_err(|e| format!("failed to decode VerifyShareRequestMessage: {e}"))?,
        ),
        FAILED_GET_SECRET_IDS_VERSIONS => FailedRequest::GetSecretIdsVersions(
            GetSecretIdsVersionsRequestMessage::decode(body)
                .map_err(|e| format!("failed to decode GetSecretIdsVersionsRequestMessage: {e}"))?,
        ),
        FAILED_GET_SHARE => FailedRequest::GetShare(
            GetShareRequestMessage::decode(body)
                .map_err(|e| format!("failed to decode GetShareRequestMessage: {e}"))?,
        ),
        FAILED_UNPAIR => FailedRequest::Unpair(
            UnpairRequestMessage::decode(body)
                .map_err(|e| format!("failed to decode UnpairRequestMessage: {e}"))?,
        ),
        FAILED_UPDATE_CHANNEL_INFO => FailedRequest::UpdateChannelInfo(
            UpdateChannelInfoRequestMessage::decode(body)
                .map_err(|e| format!("failed to decode UpdateChannelInfoRequestMessage: {e}"))?,
        ),
        FAILED_UNDECODABLE if body.is_empty() => FailedRequest::Undecodable,
        FAILED_UNDECODABLE => {
            return Err("Undecodable failed request carries unexpected bytes".to_owned());
        }
        _ => return Err(format!("unknown failed-request tag: {tag}")),
    })
}

fn i32_to_sender_kind(val: i32) -> Result<SenderKind, String> {
    match val {
        0 => Ok(SenderKind::Owner),
        1 => Ok(SenderKind::Helper),
        3 => Ok(SenderKind::ReplicaSource),
        4 => Ok(SenderKind::ReplicaDestination),
        _ => Err(format!("invalid SenderKind: {val}")),
    }
}

#[cfg(test)]
mod tests;
