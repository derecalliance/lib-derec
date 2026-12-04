// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use crate::extensions::derec_result::DeRecResultExt as _;
use crate::{
    derec_message::{DeRecMessageBuilder, current_timestamp, open_channel_message},
    error::Error,
    unpairing::UnpairingError,
    utils::verify_timestamps,
};
use derec_proto::{DeRecMessage, DeRecResult, MessageBody, StatusEnum, UnpairResponseMessage};
use derec_types::models::{ChannelId, ChannelKey, SharedKey};
use prost::Message;

/// What [`produce`] returns.
pub struct ProduceResult {
    /// Serialized outer [`derec_proto::DeRecMessage`] envelope carrying an
    /// encrypted inner [`derec_proto::UnpairResponseMessage`].
    pub envelope: Vec<u8>,
}

/// What [`extract`] returns.
pub struct ExtractResult {
    /// The decrypted unpair response.
    pub response: UnpairResponseMessage,
}

/// What [`process`] returns.
pub struct ProcessResult {
    /// `true` when the peer accepted the unpair; a refusal is an error
    /// instead.
    pub acknowledged: bool,
}

/// Produces a **successful** unpair acknowledgement envelope on the responder side.
///
/// Called by the party that **received** an [`derec_proto::UnpairRequestMessage`]
/// after it has dropped (or is about to drop) its local state for the
/// channel. The envelope carries `result.status == StatusEnum::Ok` with an
/// empty `memo`.
///
/// Deletion of local state is **not** performed by this primitive — it lives
/// at the `derec-library` orchestrator layer.
///
/// # Arguments
///
/// * `channel_id` - Channel identifier for the requesting peer.
/// * `unpair_channel_id` - The channel the request named, echoed so the
///   requester can match this response to its request. It differs from
///   `channel_id` for a linked unpair.
/// * `channel_key` - The channel key and its epoch. The payload is encrypted
///   under the key and the envelope's `sequence` carries the epoch, so the
///   receiver can pick the key that opens it; see [`derec_types::models::ChannelKey`].
///
/// # Errors
///
/// Returns [`crate::error::Error`] if outer envelope construction or encryption fails.
///
/// # Example
///
/// ```
/// use derec_primitives::unpairing::response;
/// use derec_types::models::ChannelId;
///
/// let channel_id = ChannelId(42);
/// let shared_key = derec_types::models::SharedKey::new([7u8; 32]);
/// let channel_key = derec_types::models::ChannelKey::new(0, shared_key.clone());
///
/// let response::ProduceResult { envelope } = response::produce(channel_id, &channel_key, channel_id)
///     .expect("failed to build unpair response");
///
/// assert!(!envelope.is_empty());
/// ```
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(channel_id = channel_id.0))
)]
pub fn produce(
    channel_id: ChannelId,
    channel_key: &ChannelKey,
    unpair_channel_id: ChannelId,
) -> Result<ProduceResult, Error> {
    let envelope = build_response(
        channel_id,
        StatusEnum::Ok,
        "",
        channel_key,
        unpair_channel_id,
    )?;

    #[cfg(feature = "logging")]
    tracing::info!("unpair response (ok) envelope produced");

    Ok(ProduceResult { envelope })
}

/// Decrypts and decodes an [`derec_proto::UnpairResponseMessage`] from an
/// outer [`derec_proto::DeRecMessage`] envelope.
///
/// This function:
///
/// 1. Decodes the outer [`derec_proto::DeRecMessage`] envelope from
///    `envelope_bytes`.
/// 2. Decrypts and decodes the inner [`derec_proto::UnpairResponseMessage`]
///    using `shared_key`.
/// 3. Validates the invariant `envelope.timestamp == response.timestamp`.
///
/// # Errors
///
/// Returns [`crate::error::Error`] if:
///
/// - `envelope_bytes` cannot be decoded as a valid [`derec_proto::DeRecMessage`]
/// - decryption or inner-message decoding fails
/// - `envelope.timestamp != response.timestamp`
/// - the inner message is not a [`derec_proto::UnpairResponseMessage`]
///
/// # Security: no freshness or replay protection
///
/// The timestamp check enforced here only binds the envelope to the
/// inner body (`envelope.timestamp == body.timestamp`). It does NOT
/// enforce a freshness window against the receiver's clock and does
/// NOT detect replays of a previously-captured ciphertext. Because
/// the channel key is long-lived, a recorded envelope stays
/// decryptable indefinitely. Callers MUST add a freshness window
/// and per-channel anti-replay (monotonic counter or nonce log) on
/// top before driving any side-effecting state off the parsed body.
///
/// # Example
///
/// ```
/// use derec_primitives::unpairing::{request, response};
/// use derec_types::models::ChannelId;
///
/// let channel_id = ChannelId(42);
/// let shared_key = derec_types::models::SharedKey::new([7u8; 32]);
/// let channel_key = derec_types::models::ChannelKey::new(0, shared_key.clone());
///
/// // Initiator: send an unpair request.
/// let request::ProduceResult { envelope: req_envelope } =
///     request::produce(channel_id, "no longer needed", &channel_key, &[], None, channel_id)
///         .expect("produce request failed");
///
/// // Responder: extract and ack with a successful response.
/// let _ = request::extract(&req_envelope, &shared_key).expect("extract request failed");
/// let response::ProduceResult { envelope: resp_envelope } =
///     response::produce(channel_id, &channel_key, channel_id).expect("produce response failed");
///
/// // Initiator: extract the response.
/// let response::ExtractResult { response: ack } =
///     response::extract(&resp_envelope, &shared_key).expect("extract response failed");
///
/// assert!(ack.result.is_some());
/// ```
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(envelope_len = envelope_bytes.len()))
)]
pub fn extract(envelope_bytes: &[u8], shared_key: &SharedKey) -> Result<ExtractResult, Error> {
    let envelope = DeRecMessage::decode(envelope_bytes).map_err(Error::ProtobufDecode)?;

    let response = match open_channel_message(&envelope, shared_key)? {
        MessageBody::UnpairResponse(message) => message,
        _ => {
            #[cfg(feature = "logging")]
            tracing::warn!("unexpected message type; expected UnpairResponseMessage");
            return Err(Error::Invariant(
                "Invalid message. Expected: UnpairResponseMessage",
            ));
        }
    };

    verify_timestamps(envelope.timestamp, response.timestamp)?;

    #[cfg(feature = "logging")]
    tracing::info!("unpair response extracted and validated");

    Ok(ExtractResult { response })
}

/// Verifies the result field of a decoded [`derec_proto::UnpairResponseMessage`]
/// and reports whether the responder acknowledged the unpair.
///
/// - `Ok(ProcessResult { acknowledged: true })` — the responder reports
///   success (`result.status == StatusEnum::Ok`).
/// - `Err(UnpairingError::NonOkStatus { … })` — the responder rejected the
///   unpair; carries the peer's status code and memo.
/// - `Err(crate::error::Error::Invariant(_))` — the response carried no result.
///
/// The initiator's `derec-library` orchestrator uses the outcome to
/// decide whether to delete its own local state (success) or surface a
/// rejection event to the application.
///
/// # Example
///
/// ```
/// use derec_primitives::unpairing::{request, response};
/// use derec_types::models::ChannelId;
///
/// let channel_id = ChannelId(42);
/// let shared_key = derec_types::models::SharedKey::new([7u8; 32]);
/// let channel_key = derec_types::models::ChannelKey::new(0, shared_key.clone());
///
/// // Initiator → Responder → Initiator roundtrip.
/// let request::ProduceResult { envelope: req_envelope } =
///     request::produce(channel_id, "no longer needed", &channel_key, &[], None, channel_id)
///         .expect("produce request failed");
/// let _ = request::extract(&req_envelope, &shared_key).expect("extract request failed");
/// let response::ProduceResult { envelope: resp_envelope } =
///     response::produce(channel_id, &channel_key, channel_id).expect("produce response failed");
/// let response::ExtractResult { response: ack } =
///     response::extract(&resp_envelope, &shared_key).expect("extract response failed");
///
/// let response::ProcessResult { acknowledged } =
///     response::process(&ack).expect("process failed");
///
/// assert!(acknowledged);
/// ```
#[cfg_attr(feature = "logging", tracing::instrument(skip_all))]
pub fn process(response: &UnpairResponseMessage) -> Result<ProcessResult, Error> {
    let result = response.result.as_ref().ok_or(Error::Invariant(
        "UnpairResponseMessage is missing result field",
    ))?;

    result.validate(|status, memo| UnpairingError::NonOkStatus { status, memo })?;

    #[cfg(feature = "logging")]
    tracing::info!("unpair response acknowledged");

    Ok(ProcessResult { acknowledged: true })
}

fn build_response(
    channel_id: ChannelId,
    status: StatusEnum,
    memo: &str,
    channel_key: &ChannelKey,
    unpair_channel_id: ChannelId,
) -> Result<Vec<u8>, Error> {
    let timestamp = current_timestamp();

    let response = UnpairResponseMessage {
        result: Some(DeRecResult {
            status: status as i32,
            memo: memo.to_owned(),
        }),
        timestamp: Some(timestamp),
        channel_id: unpair_channel_id.0,
    };

    let envelope = DeRecMessageBuilder::channel()
        .channel_id(channel_id)
        .timestamp(timestamp)
        .message_body(MessageBody::UnpairResponse(response))
        .encrypt(channel_key)?
        .build()?
        .encode_to_vec();

    Ok(envelope)
}
