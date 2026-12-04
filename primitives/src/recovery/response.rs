// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! `GetShareResponse` — the Helper's side of recovery, and the
//! reconstruction that consumes it.
//!
//! Three steps, in the order a recovery runs them:
//!
//! - [`produce`] — Helper side. Wraps a stored share in a response envelope.
//! - [`extract`] — Owner side. Decrypts and validates one response.
//! - [`recover`] — Owner side. Combines a quorum of extracted shares back into
//!   the secret.
//!
//! [`recover`] is where the threshold is enforced, and it verifies before it
//! reconstructs: every share must carry the same Merkle root and the same
//! ciphertext, and each must prove membership under that root. A set that
//! disagrees is rejected rather than combined, so a single corrupted or
//! malicious share cannot steer the result.

use crate::extensions::derec_result::DeRecResultExt as _;
use crate::extensions::derec_share::{DeRecShareExt as _, into_vss_subshares};
use crate::recovery::RecoveryError;
use crate::utils::verify_timestamps;
use crate::{
    derec_message::{DeRecMessageBuilder, current_timestamp, open_channel_message},
    error::Error,
};
use derec_cryptography::vss;
use derec_proto::{
    CommittedDeRecShare, DeRecMessage, DeRecResult, DeRecShare, GetShareRequestMessage,
    GetShareResponseMessage, MessageBody, StoreShareRequestMessage,
};
use derec_types::models::{ChannelId, ChannelKey, SharedKey};
use prost::Message;

const SHARE_ALGORITHM_VSS: i32 = 0;

/// What [`produce`] returns.
pub struct ProduceResult {
    /// Serialized outer [`derec_proto::DeRecMessage`] envelope with the encrypted response payload.
    pub envelope: Vec<u8>,
}

/// What [`extract`] returns.
pub struct ExtractResult {
    /// The decrypted share response, not yet checked; [`recover`] checks it.
    pub response: GetShareResponseMessage,
}

/// What [`recover`] returns.
pub struct RecoverResult {
    /// The rebuilt secret, exactly the bytes [`split`](crate::sharing::request::split)
    /// was given.
    pub secret_data: Vec<u8>,
}

/// Produces a recovery response envelope containing the requested committed share.
///
/// This function is typically executed by a Helper after receiving a recovery request and
/// locating the corresponding stored share from the earlier sharing flow.
///
/// The Helper:
///
/// 1. Validates that `stored_request` contains non-empty committed share bytes
/// 2. Decodes the embedded [`derec_proto::CommittedDeRecShare`] and inner [`derec_proto::DeRecShare`]
/// 3. Validates that the stored share matches the requested `secret_id` and `version`
/// 4. Builds and encrypts a [`derec_proto::GetShareResponseMessage`] carrying the committed share
///
/// # Arguments
///
/// * `channel_id` - Identifier of the previously paired Helper channel.
/// * `request` - The decoded [`derec_proto::GetShareRequestMessage`] previously extracted
///   from the recovery request envelope.
/// * `stored_request` - The decoded [`derec_proto::StoreShareRequestMessage`] previously
///   stored by this Helper during the sharing flow.
/// * `channel_key` - The channel key and its epoch. The payload is encrypted
///   under the key and the envelope's `sequence` carries the epoch, so the
///   receiver can pick the key that opens it; see [`derec_types::models::ChannelKey`].
///
/// # Returns
///
/// On success returns [`ProduceResult`] containing:
///
/// - `envelope`: serialized outer [`derec_proto::DeRecMessage`] bytes carrying an encrypted
///   inner [`derec_proto::GetShareResponseMessage`]
///
/// # Errors
///
/// Returns [`crate::error::Error`] (specifically `Error::Recovery(...)`) in the following cases:
///
/// - [`RecoveryError::EmptyCommittedDeRecShare`] if the stored share has no committed share bytes
/// - [`RecoveryError::DecodeCommittedDeRecShare`] if the committed share cannot be decoded
/// - [`RecoveryError::DecodeDeRecShare`] if the inner [`derec_proto::DeRecShare`] cannot be decoded
/// - [`RecoveryError::SecretIdMismatch`] if the stored share does not match the requested `secret_id`
/// - [`RecoveryError::VersionMismatch`] if the stored share does not match the requested `version`
/// - outer response envelope construction or encryption fails
///
/// # Security Notes
///
/// - The response contains share material and must be treated as sensitive.
///
/// # Example
///
/// ```
/// use derec_primitives::{recovery, sharing};
/// use derec_types::models::ChannelId;
///
/// let channels = [(ChannelId(1), 1), (ChannelId(2), 1), (ChannelId(3), 1)];
/// let shared_key = derec_types::models::SharedKey::new([42u8; 32]);
/// let channel_key = derec_types::models::ChannelKey::new(0, shared_key.clone());
/// let channel_id = ChannelId(1);
///
/// // Sharing flow: produce a stored share that the Helper retains for recovery.
/// let sharing::request::SplitResult { shares } =
///     sharing::request::split(&channels, 1, 1, b"super_secret_value", 2)
///         .expect("split failed");
/// let committed_share = shares.get(&channel_id).expect("missing share");
/// let sharing::request::ProduceResult { envelope: share_envelope } =
///     sharing::request::produce(channel_id, 1, 1, committed_share, 0, "", &channel_key, &[])
///         .expect("share produce failed");
/// let sharing::request::ExtractResult { request: stored_share_request } =
///     sharing::request::extract(&share_envelope, &shared_key).expect("share extract failed");
///
/// // Recovery flow: Owner asks for the share back, Helper answers.
/// let recovery::request::ProduceResult { envelope: req_envelope } =
///     recovery::request::produce(channel_id, 1, 1, &channel_key, &[]).expect("recovery request failed");
/// let recovery::request::ExtractResult { request: get_share_request } =
///     recovery::request::extract(&req_envelope, &shared_key)
///         .expect("recovery request extract failed");
///
/// let recovery::response::ProduceResult { envelope } =
///     recovery::response::produce(channel_id, &get_share_request, &stored_share_request, &channel_key)
///         .expect("recovery response failed");
///
/// assert!(!envelope.is_empty());
/// ```
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(channel_id = channel_id.0, version = request.version))
)]
pub fn produce(
    channel_id: ChannelId,
    request: &GetShareRequestMessage,
    stored_request: &StoreShareRequestMessage,
    channel_key: &ChannelKey,
) -> Result<ProduceResult, Error> {
    let (_, derec_share) = read_committed_share(&stored_request.share)?;
    derec_share.validate(request.secret_id, request.version)?;

    let timestamp = current_timestamp();

    let message = GetShareResponseMessage {
        share_algorithm: SHARE_ALGORITHM_VSS,
        committed_de_rec_share: stored_request.share.clone(),
        result: Some(DeRecResult::ok()),
        timestamp: Some(timestamp),
        secret_id: request.secret_id,
        version: request.version,
        replica_id: None,
    };

    let envelope = DeRecMessageBuilder::channel()
        .channel_id(channel_id)
        .timestamp(timestamp)
        .message_body(MessageBody::GetShareResponse(message))
        .encrypt(channel_key)?
        .build()?
        .encode_to_vec();

    #[cfg(feature = "logging")]
    tracing::info!("recovery response envelope produced");

    Ok(ProduceResult { envelope })
}

/// Decrypts and decodes an incoming [`derec_proto::GetShareResponseMessage`] from an outer
/// [`derec_proto::DeRecMessage`] envelope.
///
/// This function:
///
/// 1. Decodes the outer [`derec_proto::DeRecMessage`] envelope from `envelope_bytes`
/// 2. Decrypts and decodes the inner [`derec_proto::GetShareResponseMessage`] using `shared_key`
/// 3. Validates the invariant `envelope.timestamp == response.timestamp`
///
/// Call this on the **Owner** side after receiving a recovery response from a Helper.
/// The decrypted response can then be passed to [`recover`] as part of the `responses` slice.
///
/// # Arguments
///
/// * `envelope_bytes` - Serialized outer [`derec_proto::DeRecMessage`] bytes carrying an
///   encrypted inner [`derec_proto::GetShareResponseMessage`], as produced by [`produce`].
/// * `shared_key` - Previously established 32-byte symmetric channel key used to decrypt
///   the inner message.
///
/// # Returns
///
/// On success returns [`ExtractResult`] containing:
///
/// - `response`: the decrypted inner [`derec_proto::GetShareResponseMessage`]
///
/// # Errors
///
/// Returns [`crate::error::Error`] if:
///
/// - `envelope_bytes` cannot be decoded as a valid [`derec_proto::DeRecMessage`]
/// - decryption or inner-message decoding fails
/// - `envelope.timestamp != response.timestamp`
/// - the inner message is not a [`derec_proto::GetShareResponseMessage`]
///
/// # Security Notes
///
/// - The decrypted response carries the Helper's committed share material and must be
///   treated as sensitive.
/// - **No freshness or replay protection.** The timestamp check
///   enforced here only binds the envelope to the inner body
///   (`envelope.timestamp == body.timestamp`). It does NOT enforce
///   a freshness window against the receiver's clock and does NOT
///   detect replays of a previously-captured ciphertext. Because
///   the channel key is long-lived, a recorded envelope stays
///   decryptable indefinitely. Callers MUST add a freshness window
///   and per-channel anti-replay (monotonic counter or nonce log)
///   on top before driving any side-effecting state off the parsed
///   body.
///
/// # Example
///
/// ```
/// use derec_primitives::{recovery, sharing};
/// use derec_types::models::ChannelId;
///
/// let channels = [(ChannelId(1), 1), (ChannelId(2), 1), (ChannelId(3), 1)];
/// let shared_key = derec_types::models::SharedKey::new([42u8; 32]);
/// let channel_key = derec_types::models::ChannelKey::new(0, shared_key.clone());
/// let channel_id = ChannelId(1);
///
/// // Sharing flow: produce a stored share that the Helper retains for recovery.
/// let sharing::request::SplitResult { shares } =
///     sharing::request::split(&channels, 1, 1, b"super_secret_value", 2)
///         .expect("split failed");
/// let committed_share = shares.get(&channel_id).expect("missing share");
/// let sharing::request::ProduceResult { envelope: share_envelope } =
///     sharing::request::produce(channel_id, 1, 1, committed_share, 0, "", &channel_key, &[])
///         .expect("share produce failed");
/// let sharing::request::ExtractResult { request: stored_share_request } =
///     sharing::request::extract(&share_envelope, &shared_key).expect("share extract failed");
///
/// // Recovery flow: Owner asks for the share back, Helper answers, Owner extracts.
/// let recovery::request::ProduceResult { envelope: req_envelope } =
///     recovery::request::produce(channel_id, 1, 1, &channel_key, &[]).expect("recovery request failed");
/// let recovery::request::ExtractResult { request: get_share_request } =
///     recovery::request::extract(&req_envelope, &shared_key)
///         .expect("recovery request extract failed");
/// let recovery::response::ProduceResult { envelope: resp_envelope } =
///     recovery::response::produce(channel_id, &get_share_request, &stored_share_request, &channel_key)
///         .expect("recovery response failed");
///
/// let recovery::response::ExtractResult { response } =
///     recovery::response::extract(&resp_envelope, &shared_key)
///         .expect("recovery response extract failed");
///
/// assert!(response.result.is_some());
/// ```
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(envelope_len = envelope_bytes.len()))
)]
pub fn extract(envelope_bytes: &[u8], shared_key: &SharedKey) -> Result<ExtractResult, Error> {
    let envelope = DeRecMessage::decode(envelope_bytes).map_err(Error::ProtobufDecode)?;

    let response = match open_channel_message(&envelope, shared_key)? {
        MessageBody::GetShareResponse(message) => message,
        _ => {
            #[cfg(feature = "logging")]
            tracing::warn!("unexpected message type; expected GetShareResponseMessage");
            return Err(Error::Invariant(
                "Invalid message. Expected: GetShareResponseMessage",
            ));
        }
    };

    verify_timestamps(envelope.timestamp, response.timestamp)?;

    #[cfg(feature = "logging")]
    tracing::info!("recovery response extracted and validated");

    Ok(ExtractResult { response })
}

/// Reconstructs the original secret from Helper recovery responses.
///
/// This function performs the recovery pipeline:
///
/// 1. Validates inputs (`responses`, `secret_id`, `version`)
/// 2. Validates that each response reports `result.status == Ok`
/// 3. Decodes each embedded [`derec_proto::CommittedDeRecShare`]
/// 4. Decodes each embedded [`derec_proto::DeRecShare`]
/// 5. Validates that each share matches the requested `secret_id` and `version`
/// 6. Maps validated shares into [`derec_cryptography::vss::VSSShare`] values
/// 7. Reconstructs the original secret using the VSS recovery algorithm
///
/// # Arguments
///
/// * `secret_id` - The secret identifier being recovered.
/// * `version` - The version of the secret being recovered.
/// * `responses` - Collection of Helper responses. Each entry must contain:
///   - `share_response`: decrypted [`derec_proto::GetShareResponseMessage`] previously
///     returned by [`extract`]
///
/// # Returns
///
/// On success returns [`RecoverResult`] containing:
///
/// - `secret_data`: the reconstructed secret bytes
///
/// # Errors
///
/// Returns [`crate::error::Error`] (specifically `Error::Recovery(...)`) in the following cases:
///
/// - [`RecoveryError::EmptyResponses`] if `responses` is empty
/// - any response is missing the `result` field (returned as `crate::error::Error::Invariant`)
/// - [`RecoveryError::NonOkStatus`] if any response indicates a non-OK status, carrying the
///   Helper's status code and memo string
/// - [`RecoveryError::EmptyCommittedDeRecShare`] if any response contains empty committed share bytes
/// - [`RecoveryError::DecodeCommittedDeRecShare`] if committed share decoding fails
/// - [`RecoveryError::DecodeDeRecShare`] if inner share decoding fails
/// - [`RecoveryError::SecretIdMismatch`] if any decoded share does not match `secret_id`
/// - [`RecoveryError::VersionMismatch`] if any decoded share does not match `version`
/// - [`RecoveryError::ReconstructionFailed`] if VSS reconstruction fails
///
/// # Security Notes
///
/// - The reconstructed secret is highly sensitive. Callers should minimize exposure in memory,
///   avoid logging, and store it securely if persistence is required.
/// - Responses are treated as untrusted input; this function validates protocol status,
///   secret identity, and version binding before attempting reconstruction.
///
/// # Example
///
/// ```
/// use derec_primitives::{recovery, sharing};
/// use derec_primitives::recovery::response::RecoverResult;
/// use derec_types::models::ChannelId;
///
/// let channels = [(ChannelId(1), 1), (ChannelId(2), 1), (ChannelId(3), 1)];
/// let shared_key = derec_types::models::SharedKey::new([42u8; 32]);
/// let channel_key = derec_types::models::ChannelKey::new(0, shared_key.clone());
/// let secret_data = b"super_secret_value";
///
/// // Sharing flow: store one share per Helper for later recovery.
/// let sharing::request::SplitResult { shares } =
///     sharing::request::split(&channels, 1, 1, secret_data, 2)
///         .expect("split failed");
///
/// let mut stored_shares = Vec::new();
/// for &(channel_id, _) in &channels[..2] {
///     let committed_share = shares.get(&channel_id).expect("missing share");
///     let sharing::request::ProduceResult { envelope } =
///         sharing::request::produce(channel_id, 1, 1, committed_share, 0, "", &channel_key, &[])
///             .expect("share produce failed");
///     let sharing::request::ExtractResult { request } =
///         sharing::request::extract(&envelope, &shared_key).expect("share extract failed");
///     stored_shares.push((channel_id, request));
/// }
///
/// // Recovery flow: collect threshold-many recovered shares.
/// let mut responses = Vec::new();
/// for (channel_id, stored_share_request) in &stored_shares {
///     let recovery::request::ProduceResult { envelope: req_env } =
///         recovery::request::produce(*channel_id, 1, 1, &channel_key, &[])
///             .expect("recovery request failed");
///     let recovery::request::ExtractResult { request: get_share_req } =
///         recovery::request::extract(&req_env, &shared_key)
///             .expect("recovery request extract failed");
///     let recovery::response::ProduceResult { envelope: resp_env } =
///         recovery::response::produce(*channel_id, &get_share_req, stored_share_request, &channel_key)
///             .expect("recovery response failed");
///     let recovery::response::ExtractResult { response } =
///         recovery::response::extract(&resp_env, &shared_key)
///             .expect("recovery response extract failed");
///     responses.push(response);
/// }
///
/// let inputs: Vec<&_> = responses.iter().collect();
///
/// let RecoverResult { secret_data: recovered } =
///     recovery::response::recover(1, 1, &inputs).expect("recover failed");
///
/// assert_eq!(recovered, secret_data);
/// ```
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(version = version, responses_count = responses.len()))
)]
pub fn recover(
    secret_id: u64,
    version: u32,
    responses: &[&GetShareResponseMessage],
) -> Result<RecoverResult, Error> {
    if responses.is_empty() {
        #[cfg(feature = "logging")]
        tracing::warn!("responses list is empty");
        return Err(RecoveryError::EmptyResponses.into());
    }

    let mut shares = Vec::with_capacity(responses.len());

    for response in responses {
        shares.push(extract_share_from_response(response, secret_id, version)?);
    }

    let secret_data =
        vss::recover(&shares).map_err(|source| RecoveryError::ReconstructionFailed { source })?;

    #[cfg(feature = "logging")]
    tracing::info!("secret reconstructed from shares");

    Ok(RecoverResult { secret_data })
}

/// Decode a stored `CommittedDeRecShare` and the `DeRecShare` it wraps.
///
/// Both sides of recovery read a share the same way — the helper answering
/// a request and the owner consuming the answer — so the empty-check and the
/// two decodes live here rather than once per side. Says nothing about
/// *which* share this is; that is [`DeRecShareExt::validate`](crate::extensions::derec_share::DeRecShareExt::validate).
fn read_committed_share(bytes: &[u8]) -> Result<(CommittedDeRecShare, DeRecShare), Error> {
    if bytes.is_empty() {
        #[cfg(feature = "logging")]
        tracing::warn!("stored share is empty");
        return Err(RecoveryError::EmptyCommittedDeRecShare.into());
    }
    let committed = CommittedDeRecShare::decode(bytes)
        .map_err(|source| RecoveryError::DecodeCommittedDeRecShare { source })?;
    let share = DeRecShare::decode(committed.de_rec_share.as_slice())
        .map_err(|source| RecoveryError::DecodeDeRecShare { source })?;
    Ok((committed, share))
}

/// The share a [`GetShareResponseMessage`] carries, checked and converted to
/// the form [`derec_cryptography::vss::recover`] takes.
///
/// The response must report success and carry a committed share for
/// `secret_id` at `version`. [`recover`] runs this for every response; a
/// caller collecting responses itself runs it to refuse a bad one before it
/// reaches reconstruction.
///
/// # Errors
///
/// - [`Error::Invariant`] when the response has no `result`.
/// - [`Error::Recovery`] ([`RecoveryError::NonOkStatus`]) when the Helper
///   refused, carrying its status and memo.
/// - [`Error::Recovery`] when the committed share is empty or does not
///   decode ([`RecoveryError::EmptyCommittedDeRecShare`],
///   [`RecoveryError::DecodeCommittedDeRecShare`],
///   [`RecoveryError::DecodeDeRecShare`]), or names another secret or
///   version ([`RecoveryError::SecretIdMismatch`],
///   [`RecoveryError::VersionMismatch`]).
pub fn extract_share_from_response(
    response: &GetShareResponseMessage,
    secret_id: u64,
    version: u32,
) -> Result<vss::VSSShare, Error> {
    let result = response.result.as_ref().ok_or(Error::Invariant(
        "GetShareResponseMessage is missing result field",
    ))?;

    result.validate(|status, memo| RecoveryError::NonOkStatus { status, memo })?;

    let (committed_derec_share, derec_share) =
        read_committed_share(&response.committed_de_rec_share)?;
    derec_share.validate(secret_id, version)?;

    Ok(vss::VSSShare {
        subshares: into_vss_subshares(derec_share.subshares),
        encrypted_secret: derec_share.encrypted_secret,
        commitment: committed_derec_share.commitment,
        merkle_path: committed_derec_share
            .merkle_path
            .into_iter()
            .map(|h| (h.is_left, h.hash))
            .collect(),
    })
}
