// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use super::parameter_range::check_compatibility;
use super::request::check_parameter_range;
use crate::derec_message::{DeRecMessageBuilder, current_timestamp, open_plaintext_message};
use crate::error::Error;
use crate::extensions::advertised_endpoints::AdvertisedEndpoints as _;
use crate::extensions::contact_message::ContactMessageExt as _;
use crate::extensions::derec_result::DeRecResultExt as _;
use crate::extensions::pair_request::PairRequestMessageExt as _;
use crate::pairing::PairingError;
use crate::transport::TransportPolicy;
use crate::utils::verify_protocol_version;
use crate::utils::{generate_seed, verify_timestamps};
use derec_cryptography::pairing::{
    self as cryptography_pairing, DerecPairingError, FingerprintCommitment, FingerprintNonce,
    PairingSecretKeyMaterial, envelope as pairing_envelope,
};
use derec_proto::{
    CommunicationInfo, ContactMessage, ContactMode, DeRecMessage, DeRecResult, MessageBody,
    PairRequestMessage, PairResponseMessage, ParameterRange, PrePairRequestMessage,
    PrePairResponseMessage, StatusEnum, TransportProtocol,
};
use derec_types::models::{ChannelId, SharedKey};
use prost::Message;
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;

/// What [`produce`] returns: the pair response to send, and the channel the
/// contact creator now holds.
pub struct ProduceResult {
    /// Serialized outer [`derec_proto::DeRecMessage`] wire bytes carrying an encrypted inner
    /// [`derec_proto::PairResponseMessage`]. Ready to send over transport.
    pub envelope: Vec<u8>,
    /// Every endpoint the requester advertised that survived transport
    /// policy, in the order it offered them. Record all of them: which to
    /// dial, and whether to fall back, is the application's choice.
    pub peer_transports: Vec<TransportProtocol>,
    /// The channel's shared key, at epoch 0.
    pub shared_key: SharedKey,
    /// Channel identifier the responder is committing to for all future
    /// traffic on this channel — derived from the pre-rekey id and the
    /// freshly negotiated `shared_key` via a deterministic hash. Callers
    /// MUST rename their local channel record from the old id to this
    /// value once they finish handling this response.
    pub channel_id: ChannelId,
}

/// What [`extract`] returns.
pub struct ExtractResult {
    /// The decrypted pair response, not yet checked against the pairing
    /// session; [`process`] does that.
    pub response: PairResponseMessage,
}

/// What [`process`] returns: the channel the requester now holds.
pub struct ProcessResult {
    /// The channel's shared key, at epoch 0; equal to the one the contact
    /// creator derived.
    pub shared_key: SharedKey,
    /// Channel identifier both peers MUST switch to for all future traffic
    /// on this channel. Already validated against the local derivation; the
    /// caller's only remaining job is to atomically rename its channel
    /// record from the old id to this value.
    pub channel_id: ChannelId,
}

/// What [`produce_pre_pair`] returns.
pub struct ProducePrePairResult {
    /// Serialized outer [`derec_proto::DeRecMessage`] wire bytes carrying a **plaintext**
    /// inner [`derec_proto::PrePairResponseMessage`]. Ready to send over transport.
    pub envelope: Vec<u8>,
}

/// What [`produce_pre_pair_no_keys`] returns.
pub struct ProducePrePairNoKeysResult {
    /// Serialized outer [`derec_proto::DeRecMessage`] wire bytes carrying a
    /// **plaintext** inner [`derec_proto::PrePairResponseMessage`] whose
    /// key fields are populated with freshly-generated material. Ready to
    /// send over transport.
    pub envelope: Vec<u8>,
    /// Initiator-side [`PairingSecretKeyMaterial`] generated on the fly
    /// for this response. The caller MUST persist this — the incoming
    /// [`derec_proto::PairRequestMessage`] will be encrypted to the
    /// embedded ECIES public key, and finalization needs the matching
    /// secret key material.
    pub pairing_secret_key_material: PairingSecretKeyMaterial,
}

/// What [`extract_pre_pair`] returns.
pub struct PrePairExtractResult {
    /// The `PrePair` response, read from the plaintext envelope.
    pub response: PrePairResponseMessage,
}

/// What [`process_pre_pair`] and [`process_pre_pair_no_keys`] return: the
/// contact creator's keys, to build the pair request with.
pub struct ProcessPrePairResult {
    /// The creator's ML-KEM encapsulation key.
    pub mlkem_encapsulation_key: Vec<u8>,
    /// The creator's ECIES public key.
    pub ecies_public_key: Vec<u8>,
    /// The contact's nonce, echoed by the response.
    pub nonce: u64,
    /// The creator's 32-byte commitment to the fingerprint nonce it reveals
    /// in the pairing response. Carry it into the contact the pairing
    /// request is built from, in `fingerprint_commitment`, alongside the
    /// two keys: [`process`] refuses a response whose nonce does not open it.
    pub fingerprint_commitment: Vec<u8>,
}

/// Produces a pairing response envelope and derives the final pairing shared key on the
/// **Initiator** side (the party that originally created the contact message).
///
/// After receiving the responder's pairing request, the initiator:
///
/// 1. Validates the provided [`derec_proto::PairRequestMessage`] contents
/// 2. Finalizes the initiator-side pairing computation using its previously stored
///    [`derec_cryptography::pairing::PairingSecretKeyMaterial`], combining the ML-KEM and
///    ECDH shared secrets by a hash that binds the request and its own keys.
///    A requester that speaks a protocol version before 1.0 combines them by XOR; answer it
///    with [`produce_legacy`] instead.
/// 3. Derives the 256-bit channel key ([`derec_cryptography::pairing::PairingSharedKey`])
///    from the handshake key and its own fingerprint nonce
/// 4. Constructs a [`derec_proto::PairResponseMessage`] with an `Ok` status, revealing
///    that fingerprint nonce
/// 5. Encrypts the serialized inner response message to the responder's ECIES public key
/// 6. Wraps the encrypted inner bytes into a plain [`derec_proto::DeRecMessage`] envelope
///
/// Because the pairing flow does not yet rely on the final shared symmetric key for
/// transport, this function uses the pairing-specific **asymmetric** encryption mechanism
/// for the inner response message.
///
/// To signal rejection instead of acceptance, callers build the
/// [`derec_proto::PairResponseMessage`] themselves (with a non-`Ok`
/// [`derec_proto::StatusEnum`]) and encrypt it with [`crate::derec_message::DeRecMessageBuilder::pairing`].
///
/// # Arguments
///
/// * `request` - The decoded [`derec_proto::PairRequestMessage`] previously returned by
///   [`super::request::extract`].
/// * `pairing_secret_key_material` - Initiator-side pairing secret state previously returned
///   by [`super::request::create_contact`]. Must be the
///   [`derec_cryptography::pairing::PairingSecretKeyMaterial::Initiator`] variant; passing the
///   `Responder` variant will return [`PairingError::Invariant`].
/// * `communication_info` - Optional application-level identity metadata to advertise to the
///   peer (free-form key/value pairs). Pass `None` to send no metadata; the protocol treats
///   this as opaque.
/// * `parameter_range` - The [`derec_proto::ParameterRange`] this side accepts. It is
///   advertised in the response and checked against the range the requester advertised;
///   `None` declares no constraints.
///
/// # Returns
///
/// On success returns [`ProduceResult`] containing:
///
/// - `envelope`: serialized outer [`derec_proto::DeRecMessage`] envelope bytes carrying
///   the encrypted inner [`derec_proto::PairResponseMessage`]
/// - `shared_key`: the initiator-side derived pairing shared key
/// - `peer_transports`: peer transport information extracted from the
///   validated [`derec_proto::PairRequestMessage`]
///
/// # Errors
///
/// Returns [`crate::error::Error`] (specifically `Error::Pairing(...)`) in the following cases:
///
/// - [`PairingError::InvalidPairRequestMessage`] if the request is malformed or missing fields
/// - [`PairingError::IncompatibleParameterRange`] if the requester's advertised range is
///   malformed or does not overlap `parameter_range` on some field (a `max` of `0` means
///   no upper bound); no shared key is derived
/// - [`PairingError::EmptyTransportUri`] if the request transport information is missing or empty
/// - [`PairingError::Invariant`] if `pairing_secret_key_material` is not the `Initiator` variant
/// - [`PairingError::FinishPairingInitiator`] if pairing finalization fails
/// - [`PairingError::PairingEncryption`] if inner-message encryption fails
///
/// # Security Notes
///
/// - The derived shared key should be treated as sensitive material.
/// - The returned `peer_transports` is peer-provided data; apply any
///   caller-side validation required by the selected transport layer before using it.
///
/// # Channel id rekey
///
/// After the handshake completes both sides switch from the pre-rekey
/// `channel_id` (the contact-time value) to a post-handshake id derived
/// deterministically from the pre-rekey id and the freshly-negotiated
/// `shared_key` via a SHA-384 hash. This response is the
/// **only** place the new id crosses the wire, and it travels inside the
/// encrypted inner message; a passive observer who saw only pre-rekey
/// traffic cannot link the long-running channel back to its pairing-time
/// id without the shared key.
///
/// The outer envelope still routes on the pre-rekey id — the requester has
/// no way to know the new id until it has decrypted the inner message and
/// derived its own copy of the shared key.
///
/// # Example
///
/// ```
/// use derec_primitives::pairing::{request, response};
/// use derec_types::models::ChannelId;
/// use derec_proto::{ContactMode, Protocol, SenderKind, TransportProtocol};
///
/// // Initiator side: create the out-of-band contact message.
/// let request::CreateContactResult {
///     contact_message,
///     secret_key: initiator_key,
/// } = request::create_contact(
///     ChannelId(42),
///     ContactMode::InlineKeys,
///     vec![TransportProtocol {
///         uri: "https://relay.example/initiator".to_owned(),
///         protocol: Protocol::Https.into(),
///     }],
///     None,
/// ).expect("create_contact failed");
///
/// // Responder side: build and send the pairing request envelope.
/// let request::ProduceResult { envelope: request_envelope, .. } = request::produce(
///     SenderKind::Helper,
///     vec![TransportProtocol {
///         uri: "https://relay.example/responder".to_owned(),
///         protocol: Protocol::Https.into(),
///     }],
///     &contact_message,
///     None,
///     None,
/// ).expect("produce failed");
///
/// // Initiator side: extract the pairing request, then produce the response.
/// let request::ExtractResult { request: pair_request } = request::extract(
///     &request_envelope,
///     initiator_key.as_ref().unwrap().ecies_secret_key(),
///     None,
/// ).expect("extract failed");
///
/// let response::ProduceResult { envelope, shared_key, .. } = response::produce(
///     ChannelId(42),
///     &pair_request,
///     initiator_key.as_ref().unwrap(),
///     None,
///     None,
///     derec_primitives::transport::TransportPolicy::new(false),
/// ).expect("produce failed");
///
/// assert!(!envelope.is_empty());
/// let _ = shared_key;
/// ```
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(channel_id = channel_id.0))
)]
/// # Selecting the reply endpoint
///
/// Every endpoint the requester advertised — read via
/// [`AdvertisedEndpoints`](crate::extensions::advertised_endpoints::AdvertisedEndpoints) —
/// is recorded in the order it offered them, filtered by `policy` via
/// [`TransportPolicy::admit_peer_endpoints`](crate::transport::TransportPolicy::admit_peer_endpoints).
///
/// This does not choose between the survivors. Which endpoint to dial, and
/// whether to fall back when one is unreachable, belongs to the
/// application's `DeRecTransport`.
pub fn produce(
    channel_id: ChannelId,
    request: &PairRequestMessage,
    pairing_secret_key_material: &PairingSecretKeyMaterial,
    communication_info: Option<CommunicationInfo>,
    parameter_range: Option<ParameterRange>,
    policy: TransportPolicy,
) -> Result<ProduceResult, Error> {
    produce_with(
        channel_id,
        request,
        pairing_secret_key_material,
        communication_info,
        parameter_range,
        policy,
        Handshake::Current,
    )
}

/// [`produce`] for a requester that speaks a protocol version before 1.0.
///
/// Identical to [`produce`] except that the handshake key is the ML-KEM
/// shared secret XOR the ECDH shared secret, the only combiner those
/// versions know. Both sides of a pairing must use the same combiner, so a pairing
/// between a requester that called [`process_legacy`] and a creator that
/// called [`produce`], or the reverse, fails
/// [`PairingError::ProtocolViolation`] on the requester's channel id check.
///
/// # Errors
///
/// As [`produce`].
#[deprecated(
    since = "1.0.0-alpha.6",
    note = "pairs with peers before protocol version 1.0 through the XOR combiner, which does \
            not bind the ciphertexts; removed once those versions are no longer supported; \
            use `produce`"
)]
pub fn produce_legacy(
    channel_id: ChannelId,
    request: &PairRequestMessage,
    pairing_secret_key_material: &PairingSecretKeyMaterial,
    communication_info: Option<CommunicationInfo>,
    parameter_range: Option<ParameterRange>,
    policy: TransportPolicy,
) -> Result<ProduceResult, Error> {
    produce_with(
        channel_id,
        request,
        pairing_secret_key_material,
        communication_info,
        parameter_range,
        policy,
        Handshake::Legacy,
    )
}

/// Which handshake key a pairing derives.
#[derive(Clone, Copy)]
enum Handshake {
    /// Binds the ciphertexts, as every device at protocol 1.0 or later does.
    Current,
    /// The ML-KEM shared secret XOR the ECDH shared secret, the only
    /// combiner of peers before protocol 1.0.
    Legacy,
}

/// [`produce`] and [`produce_legacy`], with the handshake key that tells
/// them apart.
fn produce_with(
    channel_id: ChannelId,
    request: &PairRequestMessage,
    pairing_secret_key_material: &PairingSecretKeyMaterial,
    communication_info: Option<CommunicationInfo>,
    parameter_range: Option<ParameterRange>,
    policy: TransportPolicy,
    handshake: Handshake,
) -> Result<ProduceResult, Error> {
    request.validate()?;

    check_parameter_range(request, parameter_range.as_ref())?;

    let peer_transports = policy.admit_peer_endpoints(request.advertised_endpoints())?;

    let pairing_request = cryptography_pairing::PairingRequestMessageMaterial {
        mlkem_ciphertext: request.mlkem_ciphertext.clone(),
        ecies_public_key: request.ecies_public_key.clone(),
    };

    let initiator_material = match pairing_secret_key_material {
        PairingSecretKeyMaterial::Initiator(m) => m,
        _ => {
            return Err(PairingError::Invariant(
                "expected Initiator key material for pairing response",
            )
            .into());
        }
    };

    let derived = match handshake {
        Handshake::Current => {
            cryptography_pairing::finish_pairing_initiator(initiator_material, &pairing_request)
        }
        #[allow(deprecated)]
        Handshake::Legacy => cryptography_pairing::finish_pairing_initiator_legacy(
            initiator_material,
            &pairing_request,
        ),
    };
    let shared_key =
        SharedKey::from(derived.map_err(|e| PairingError::FinishPairingInitiator { source: e })?);

    let rekeyed_channel_id = derive_rekeyed_channel_id(channel_id, &shared_key);

    let timestamp = current_timestamp();
    let response = PairResponseMessage {
        result: Some(DeRecResult::ok()),
        nonce: request.nonce,
        communication_info,
        parameter_range,
        timestamp: Some(timestamp),
        channel_id: rekeyed_channel_id.into(),
        fingerprint_nonce: Some(initiator_material.fingerprint_nonce.to_vec()),
    };

    let envelope = DeRecMessageBuilder::pairing()
        .channel_id(channel_id)
        .timestamp(timestamp)
        .message_body(MessageBody::PairResponse(response))
        .encrypt_pairing(&request.ecies_public_key)?
        .build()?
        .encode_to_vec();

    #[cfg(feature = "logging")]
    tracing::info!("pairing response envelope produced; initiator shared key derived");

    Ok(ProduceResult {
        envelope,
        shared_key,
        peer_transports: peer_transports.into_vec(),
        channel_id: rekeyed_channel_id,
    })
}

/// Produces a `PrePairResponseMessage` envelope on the **contact creator** side,
/// the second leg of the [`derec_proto::ContactMode::HashedKeys`] pairing flow.
///
/// In `HASHED_KEYS` mode the contact carries only a SHA-384 commitment to the
/// initiator's public keys (not the keys themselves), so before the scanner can
/// build a [`PairRequestMessage`] it must ask the contact creator for the actual
/// keys. This function builds the reply.
///
/// The inner [`PrePairResponseMessage`] is **plaintext** — no shared key exists yet
/// — so the outer [`DeRecMessage`] envelope is constructed directly rather than
/// through the encryption-enforcing [`DeRecMessageBuilder`]. The envelope's
/// `channelId` is the local pairing channel (the same one the request arrived on),
/// and the response echoes the request's `nonce` so the scanner can correlate it
/// with the original contact and reject stale or spoofed replies.
///
/// # Arguments
///
/// * `channel_id` - Identifier of the local pairing channel this response belongs
///   to. Echoed on the outer envelope so the peer can route the reply.
/// * `request` - The decoded [`PrePairRequestMessage`] previously returned by
///   [`super::request::extract_pre_pair`]. Only its `nonce` is consumed.
/// * `pairing_secret_key_material` - Initiator-side pairing secret state previously
///   returned by [`super::request::create_contact`]. Must be the
///   [`PairingSecretKeyMaterial::Initiator`] variant; the responder variant cannot
///   serve a `PrePairResponse` because it doesn't own the keys.
///
/// # Returns
///
/// On success returns [`ProducePrePairResult`] containing the serialized outer
/// [`DeRecMessage`] envelope bytes.
///
/// # Errors
///
/// Returns [`crate::error::Error`] (specifically `Error::Pairing(...)`) in the following cases:
///
/// - [`PairingError::Invariant`] if `pairing_secret_key_material` is not the
///   `Initiator` variant
///
/// # Security Notes
///
/// - The envelope is plaintext; any passive observer can read the public keys
///   advertised here. The keys are public material, but the transport endpoint
///   used for this exchange MUST be ephemeral (see the security note on
///   `PrePairRequestMessage`) so the keys cannot be linked to a long-term
///   identity by a passive observer.
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(channel_id = channel_id.0))
)]
pub fn produce_pre_pair(
    channel_id: ChannelId,
    request: &PrePairRequestMessage,
    pairing_secret_key_material: &PairingSecretKeyMaterial,
) -> Result<ProducePrePairResult, Error> {
    let initiator_material = match pairing_secret_key_material {
        PairingSecretKeyMaterial::Initiator(m) => m,
        _ => {
            #[cfg(feature = "logging")]
            tracing::warn!("expected Initiator key material for PrePair response");

            return Err(PairingError::Invariant(
                "expected Initiator key material for PrePair response",
            )
            .into());
        }
    };

    let commitment = initiator_material
        .fingerprint_commitment()
        .map_err(|source| PairingError::ContactMessageKeygen { source })?;
    let timestamp = current_timestamp();
    let response = PrePairResponseMessage {
        result: Some(DeRecResult::ok()),
        mlkem_encapsulation_key: Some(initiator_material.mlkem_encapsulation_key.clone()),
        ecies_public_key: Some(initiator_material.ecies_public_key.clone()),
        nonce: request.nonce,
        timestamp: Some(timestamp),
        fingerprint_commitment: Some(commitment.to_vec()),
    };

    let envelope = DeRecMessageBuilder::plaintext()
        .channel_id(channel_id)
        .timestamp(timestamp)
        .message_body(MessageBody::PrePairResponse(response))
        .build()?
        .encode_to_vec();

    #[cfg(feature = "logging")]
    tracing::info!("PrePair response envelope produced");

    Ok(ProducePrePairResult { envelope })
}

/// Produces a [`derec_proto::PrePairResponseMessage`] envelope on the
/// **contact creator** side, for the [`ContactMode::NoKeys`] flow.
///
/// Unlike [`produce_pre_pair`], no pre-existing
/// [`PairingSecretKeyMaterial`] is required — this function **generates
/// fresh ML-KEM and ECIES key material on the fly** and returns both the
/// on-the-wire envelope and the new [`PairingSecretKeyMaterial`] so the
/// caller can persist it. The subsequent
/// [`derec_proto::PairRequestMessage`] the scanner sends will be encrypted
/// to the embedded ECIES public key; finalization needs the matching
/// secret key material returned here.
///
/// The inner [`PrePairResponseMessage`] is plaintext (same as the
/// HashedKeys leg) — no shared key exists yet — and the `nonce` from the
/// request is echoed for session correlation on the scanner side.
///
/// # Security
///
/// This response carries no cryptographic binding to any prior contact
/// (no hash to verify against). Its safety derives entirely from the
/// out-of-band delivery having established that the incoming
/// `PrePairRequest` came from the intended, already-trusted recipient of
/// the corresponding `ContactMessage`. The handler MUST authenticate the
/// incoming request by matching `request.nonce` against the stored
/// contact's `nonce` before calling this function.
///
/// # Arguments
///
/// * `channel_id` — Local pairing channel identifier this response
///   belongs to. Echoed on the outer envelope so the scanner can route
///   the reply.
/// * `request` — The decoded [`PrePairRequestMessage`] previously
///   returned by [`super::request::extract_pre_pair`]. Only its `nonce`
///   is consumed here (echoed into the response); nonce verification is
///   the caller's responsibility.
///
/// # Returns
///
/// On success returns [`ProducePrePairNoKeysResult`] containing the
/// serialized envelope AND the freshly-generated
/// [`PairingSecretKeyMaterial`]. The caller MUST persist the secret
/// material — it's the only place ML-KEM decapsulation / ECIES decrypt
/// keys exist for this channel.
///
/// # Errors
///
/// Returns [`crate::error::Error::Pairing`] wrapping
/// [`PairingError::ContactMessageKeygen`] if key generation fails.
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(channel_id = channel_id.0))
)]
pub fn produce_pre_pair_no_keys(
    channel_id: ChannelId,
    request: &PrePairRequestMessage,
) -> Result<ProducePrePairNoKeysResult, Error> {
    let seed = generate_seed::<32>();
    let (pk, secret_key) = cryptography_pairing::contact_message(*seed)
        .map_err(|e| PairingError::ContactMessageKeygen { source: e })?;

    let commitment = secret_key
        .fingerprint_commitment()
        .map_err(|source| PairingError::ContactMessageKeygen { source })?;
    let timestamp = current_timestamp();
    let response = PrePairResponseMessage {
        result: Some(DeRecResult::ok()),
        mlkem_encapsulation_key: Some(pk.mlkem_encapsulation_key.clone()),
        ecies_public_key: Some(pk.ecies_public_key.clone()),
        nonce: request.nonce,
        timestamp: Some(timestamp),
        fingerprint_commitment: Some(commitment.to_vec()),
    };

    let envelope = DeRecMessageBuilder::plaintext()
        .channel_id(channel_id)
        .timestamp(timestamp)
        .message_body(MessageBody::PrePairResponse(response))
        .build()?
        .encode_to_vec();

    #[cfg(feature = "logging")]
    tracing::info!("NoKeys PrePair response envelope produced with fresh key material");

    Ok(ProducePrePairNoKeysResult {
        envelope,
        pairing_secret_key_material: PairingSecretKeyMaterial::Initiator(secret_key),
    })
}

/// Decrypts and decodes an incoming [`derec_proto::PairResponseMessage`] from an outer
/// [`derec_proto::DeRecMessage`] envelope.
///
/// Because pairing happens *before* a shared symmetric key exists, the inner message is
/// decrypted using the pairing-specific **asymmetric** ECIES decryption mechanism.
///
/// This function:
///
/// 1. Decodes the outer [`derec_proto::DeRecMessage`] envelope from `envelope_bytes`
/// 2. Decrypts the inner message bytes using `ecies_secret_key`
/// 3. Decodes the decrypted bytes as a [`derec_proto::PairResponseMessage`]
/// 4. Validates the invariant `envelope.timestamp == response.timestamp`
///
/// # Arguments
///
/// * `envelope_bytes` - Serialized outer [`derec_proto::DeRecMessage`] bytes carrying an
///   asymmetrically-encrypted inner [`derec_proto::PairResponseMessage`], as produced by
///   [`produce`].
/// * `ecies_secret_key` - The responder's ECIES secret key. Must correspond to the
///   `ecies_public_key` the responder embedded in their [`derec_proto::PairRequestMessage`],
///   which is the key used by [`produce`] to encrypt the inner response.
///
/// # Returns
///
/// On success returns [`ExtractResult`] containing:
///
/// - `response`: the decrypted inner [`derec_proto::PairResponseMessage`]
///
/// # Errors
///
/// Returns [`crate::error::Error`] if:
///
/// - `envelope_bytes` cannot be decoded as a valid [`derec_proto::DeRecMessage`]
/// - ECIES decryption fails
/// - the decrypted bytes cannot be decoded as a [`derec_proto::PairResponseMessage`]
/// - `envelope.timestamp != response.timestamp`
/// - the inner message is not a [`derec_proto::PairResponseMessage`]
///
/// # Security: no freshness or replay protection
///
/// The timestamp check enforced here only binds the envelope to the
/// inner body (`envelope.timestamp == body.timestamp`). It does NOT
/// enforce a freshness window against the receiver's clock and does
/// NOT detect replays of a previously-captured ciphertext. Pairing
/// has a small extra mitigation (the per-channel `ContactMessage`
/// nonce is one-shot, so a replayed PairResponse cannot complete a
/// fresh pairing once the original session is over), but a recorded
/// envelope can still be re-decoded and inspected later. Callers
/// MUST add a freshness window and per-channel anti-replay
/// (monotonic counter or nonce log) on top before driving any
/// side-effecting state off the parsed body.
///
/// # Example
///
/// ```
/// use derec_primitives::pairing::{request, response};
/// use derec_types::models::ChannelId;
/// use derec_proto::{ContactMode, Protocol, SenderKind, TransportProtocol};
///
/// // Initiator: create the out-of-band contact message.
/// let request::CreateContactResult {
///     contact_message,
///     secret_key: initiator_key,
/// } = request::create_contact(
///     ChannelId(42),
///     ContactMode::InlineKeys,
///     vec![TransportProtocol {
///         uri: "https://relay.example/initiator".to_owned(),
///         protocol: Protocol::Https.into(),
///     }],
///     None,
/// ).expect("create_contact failed");
///
/// // Responder: build the pairing request envelope.
/// let request::ProduceResult {
///     envelope: request_envelope,
///     secret_key: responder_key,
///     ..
/// } = request::produce(
///     SenderKind::Helper,
///     vec![TransportProtocol {
///         uri: "https://relay.example/responder".to_owned(),
///         protocol: Protocol::Https.into(),
///     }],
///     &contact_message,
///     None,
///     None,
/// ).expect("produce failed");
///
/// // Initiator: extract the pairing request, then produce the response.
/// let request::ExtractResult { request: pair_request } = request::extract(
///     &request_envelope,
///     initiator_key.as_ref().unwrap().ecies_secret_key(),
///     None,
/// ).expect("extract request failed");
/// let response::ProduceResult { envelope: response_envelope, .. } =
///     response::produce(
///         ChannelId(42),
///         &pair_request,
///         initiator_key.as_ref().unwrap(),
///         None,
///         None,
///         derec_primitives::transport::TransportPolicy::new(false),
///     )
///     .expect("produce failed");
///
/// // Responder: decrypt the pairing response.
/// let response::ExtractResult { response } =
///     response::extract(&response_envelope, responder_key.ecies_secret_key())
///         .expect("extract response failed");
///
/// assert_eq!(response.nonce, pair_request.nonce);
/// ```
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(envelope_len = envelope_bytes.len()))
)]
pub fn extract(envelope_bytes: &[u8], ecies_secret_key: &[u8]) -> Result<ExtractResult, Error> {
    let envelope = DeRecMessage::decode(envelope_bytes).map_err(Error::ProtobufDecode)?;

    let plaintext = pairing_envelope::decrypt(&envelope.message, ecies_secret_key)
        .map_err(PairingError::PairingEncryption)?;

    let (body, version) =
        MessageBody::decode_versioned(plaintext.as_slice()).map_err(Error::ProtobufDecode)?;
    verify_protocol_version(&envelope, version)?;
    let response = match body {
        MessageBody::PairResponse(r) => r,
        _ => {
            #[cfg(feature = "logging")]
            tracing::warn!("unexpected message type; expected PairResponseMessage");

            return Err(Error::Invariant(
                "Invalid message. Expected: PairResponseMessage",
            ));
        }
    };

    verify_timestamps(envelope.timestamp, response.timestamp)?;

    #[cfg(feature = "logging")]
    tracing::info!("pairing response extracted and validated");

    Ok(ExtractResult { response })
}

/// Decodes a plaintext [`PrePairResponseMessage`] from an outer
/// [`DeRecMessage`] envelope produced by [`produce_pre_pair`].
///
/// Like its request-side counterpart [`super::request::extract_pre_pair`],
/// the `PrePair` flow carries its inner message **in plaintext** inside the
/// envelope (no shared key exists yet, and the keys the response is delivering
/// cannot themselves be used for encryption). This function performs no
/// decryption — it decodes the envelope, decodes the inner [`MessageBody`],
/// and validates the envelope-vs-body timestamp invariant.
///
/// Status and content validation (confirming `result.status == OK` and
/// recomputing the SHA-384 binding hash against
/// [`derec_proto::ContactMessage::contact_binding_hash`]) is the caller's
/// responsibility — see the receiver checklist on
/// [`derec_proto::PrePairResponseMessage`].
///
/// # Arguments
///
/// * `envelope_bytes` - Serialized outer [`DeRecMessage`] wire bytes, as
///   produced by [`produce_pre_pair`].
///
/// # Returns
///
/// On success returns [`PrePairExtractResult`] containing the decoded inner
/// [`PrePairResponseMessage`]. The caller can recover the routing
/// `channel_id` by decoding the envelope separately if it is not already
/// known from context.
///
/// # Errors
///
/// Returns [`crate::error::Error`] if:
///
/// - `envelope_bytes` cannot be decoded as a valid [`DeRecMessage`]
/// - the inner [`MessageBody`] cannot be decoded
/// - the inner [`MessageBody`] is not a [`PrePairResponseMessage`]
/// - `envelope.timestamp != response.timestamp`
///
/// # Security: no freshness or replay protection
///
/// The timestamp check enforced here only binds the envelope to the
/// inner body (`envelope.timestamp == body.timestamp`). It does NOT
/// enforce a freshness window against the receiver's clock and does
/// NOT detect replays of a previously-captured envelope. PrePair
/// envelopes are plaintext (no shared key yet), so a recorded
/// envelope can be replayed verbatim by anyone on path. Callers
/// MUST add a freshness window and per-channel anti-replay
/// (monotonic counter or nonce log) on top before driving any
/// side-effecting state off the parsed body.
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(envelope_len = envelope_bytes.len()))
)]
pub fn extract_pre_pair(envelope_bytes: &[u8]) -> Result<PrePairExtractResult, Error> {
    let envelope = DeRecMessage::decode(envelope_bytes).map_err(Error::ProtobufDecode)?;

    let response = match open_plaintext_message(&envelope)? {
        MessageBody::PrePairResponse(r) => r,
        _ => {
            #[cfg(feature = "logging")]
            tracing::warn!("unexpected message type; expected PrePairResponseMessage");

            return Err(Error::Invariant(
                "Invalid message. Expected: PrePairResponseMessage",
            ));
        }
    };

    verify_timestamps(envelope.timestamp, response.timestamp)?;

    #[cfg(feature = "logging")]
    tracing::info!("PrePair response envelope decoded and validated");

    Ok(PrePairExtractResult { response })
}

/// Processes a decrypted pairing response and derives the final pairing shared key on the
/// **Responder** side.
///
/// This function is executed by the party that:
///
/// 1. Received the initiator's contact out-of-band
/// 2. Produced and sent a pairing request using [`super::request::produce`]
///
/// After receiving the initiator's decrypted pairing response, the responder:
///
/// 1. Validates the response status and binds it to the same pairing session using the nonce
/// 2. Uses the responder's previously stored [`derec_cryptography::pairing::PairingSecretKeyMaterial`]
///    together with the initiator's original public pairing material from the contact message
///    to finalize the responder side
/// 3. Derives the final 256-bit [`derec_cryptography::pairing::PairingSharedKey`]
///
/// Both parties should derive the same shared key if the pairing flow completed successfully.
///
/// # Arguments
///
/// * `contact_message` - Decoded [`derec_proto::ContactMessage`] previously returned as
///   `initiator_contact_message` by [`super::request::produce`].
/// * `response` - The decrypted [`derec_proto::PairResponseMessage`] previously returned
///   by [`extract`].
/// * `pairing_secret_key_material` - Responder-side secret state previously returned by
///   [`super::request::produce`]. Must be the
///   [`derec_cryptography::pairing::PairingSecretKeyMaterial::Responder`] variant; passing the
///   `Initiator` variant will return [`PairingError::Invariant`].
/// * `parameter_range` - The [`derec_proto::ParameterRange`] this side accepts, the same
///   value it passed to [`super::request::produce`]. `None` declares no constraints.
///
/// # Returns
///
/// On success returns [`ProcessResult`] containing:
///
/// - `shared_key`: the responder-side derived pairing shared key
///
/// # Handshake key
///
/// The ML-KEM and ECDH shared secrets are combined by a hash that binds the pairing request
/// this side sent and the contact creator's keys; see
/// [`finish_pairing_responder`](derec_cryptography::pairing::finish_pairing_responder).
/// A contact creator that speaks a protocol version before 1.0 combines them by XOR; finish
/// a pairing with it with [`process_legacy`] instead. So must responder material stored by a
/// release before 1.0, which reads as the deprecated `LegacyResponder` variant: `process`
/// refuses it with [`PairingError::Invariant`].
///
/// # Parameter-range compatibility
///
/// The range the contact creator advertised is checked against `parameter_range` before
/// anything else, so no shared key is derived for a pairing the two sides could never
/// agree on. A `PairResponse` is the last leg of the handshake: there is nothing to send
/// back, and the caller discards its pairing state.
///
/// # Errors
///
/// Returns [`crate::error::Error`] (specifically `Error::Pairing(...)`) in the following cases:
///
/// - [`PairingError::IncompatibleParameterRange`] if the advertised range is malformed or
///   does not overlap `parameter_range` on some field (a `max` of `0` means no upper bound)
/// - [`PairingError::NonOkStatus`] if `result.status != Ok`, carrying the peer's status code
///   and memo string
/// - [`PairingError::InvalidPairResponseMessage`] if the response is malformed (e.g. missing result)
/// - [`PairingError::InvalidContactMessage`] if the contact message is missing required fields
/// - [`PairingError::ProtocolViolation`] if the response does not match the pairing session
///   (for example, nonce mismatch)
/// - [`PairingError::Invariant`] if `pairing_secret_key_material` is not the `Responder` variant
/// - [`PairingError::Invariant`] if `pairing_secret_key_material` is the `LegacyResponder`
///   variant; finish that pairing with [`process_legacy`]
/// - [`PairingError::FinishPairingResponder`] if final pairing derivation fails
///
/// # Security Notes
///
/// - The nonce check is a critical session-binding validation.
/// - The derived shared key should be treated as sensitive material and stored securely.
///
/// # Example
///
/// ```
/// use derec_primitives::pairing::{request, response};
/// use derec_types::models::ChannelId;
/// use derec_proto::{ContactMode, Protocol, SenderKind, TransportProtocol};
///
/// // Initiator side: create the out-of-band contact message.
/// let request::CreateContactResult {
///     contact_message,
///     secret_key: initiator_key,
/// } = request::create_contact(
///     ChannelId(42),
///     ContactMode::InlineKeys,
///     vec![TransportProtocol {
///         uri: "https://relay.example/initiator".to_owned(),
///         protocol: Protocol::Https.into(),
///     }],
///     None,
/// ).expect("create_contact failed");
///
/// // Responder side: build and send the pairing request envelope.
/// let request::ProduceResult {
///     envelope: request_envelope,
///     initiator_contact_message,
///     secret_key: responder_key,
/// } = request::produce(
///     SenderKind::Helper,
///     vec![TransportProtocol {
///         uri: "https://relay.example/responder".to_owned(),
///         protocol: Protocol::Https.into(),
///     }],
///     &contact_message,
///     None,
///     None,
/// ).expect("produce failed");
///
/// // Initiator side: extract the pairing request and produce the response.
/// let request::ExtractResult { request: pair_request } = request::extract(
///     &request_envelope,
///     initiator_key.as_ref().unwrap().ecies_secret_key(),
///     None,
/// ).expect("extract request failed");
///
/// let response::ProduceResult { envelope: response_envelope, shared_key: initiator_shared_key, .. } =
///     response::produce(
///         ChannelId(42),
///         &pair_request,
///         initiator_key.as_ref().unwrap(),
///         None,
///         None,
///         derec_primitives::transport::TransportPolicy::new(false),
///     )
///     .expect("produce failed");
///
/// // Responder side: extract the pairing response and derive the shared key.
/// let response::ExtractResult { response: pair_response } = response::extract(
///     &response_envelope,
///     responder_key.ecies_secret_key(),
/// ).expect("extract response failed");
///
/// let response::ProcessResult { shared_key: responder_shared_key, .. } =
///     response::process(&initiator_contact_message, &pair_response, &responder_key, None)
///         .expect("process failed");
///
/// assert_eq!(initiator_shared_key, responder_shared_key);
/// ```
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(channel_id = contact_message.channel_id))
)]
pub fn process(
    contact_message: &ContactMessage,
    response: &PairResponseMessage,
    pairing_secret_key_material: &PairingSecretKeyMaterial,
    parameter_range: Option<&ParameterRange>,
) -> Result<ProcessResult, Error> {
    process_with(
        contact_message,
        response,
        pairing_secret_key_material,
        parameter_range,
        Handshake::Current,
    )
}

/// [`process`] for a contact creator that speaks a protocol version before
/// 1.0.
///
/// Identical to [`process`] except that the handshake key is the ML-KEM
/// shared secret XOR the ECDH shared secret, the only combiner those
/// versions know. Both sides of a pairing must use the same combiner; see
/// [`produce_legacy`]. It accepts responder material of either form,
/// including the `LegacyResponder` material a release before 1.0 stored.
///
/// # Errors
///
/// As [`process`].
#[deprecated(
    since = "1.0.0-alpha.6",
    note = "pairs with peers before protocol version 1.0 through the XOR combiner, which does \
            not bind the ciphertexts; removed once those versions are no longer supported; \
            use `process`"
)]
pub fn process_legacy(
    contact_message: &ContactMessage,
    response: &PairResponseMessage,
    pairing_secret_key_material: &PairingSecretKeyMaterial,
    parameter_range: Option<&ParameterRange>,
) -> Result<ProcessResult, Error> {
    process_with(
        contact_message,
        response,
        pairing_secret_key_material,
        parameter_range,
        Handshake::Legacy,
    )
}

/// [`process`] and [`process_legacy`], with the handshake key that tells
/// them apart.
fn process_with(
    contact_message: &ContactMessage,
    response: &PairResponseMessage,
    pairing_secret_key_material: &PairingSecretKeyMaterial,
    parameter_range: Option<&ParameterRange>,
    handshake: Handshake,
) -> Result<ProcessResult, Error> {
    check_compatibility(parameter_range, response.parameter_range.as_ref())?;

    validate_process_inputs(contact_message, response)?;

    let pairing_contact_key_material = build_pairing_contact_material(contact_message);
    let (fingerprint_commitment, fingerprint_nonce) =
        fingerprint_opening(contact_message, response)?;

    #[allow(deprecated)]
    let derived = match (handshake, pairing_secret_key_material) {
        (Handshake::Current, PairingSecretKeyMaterial::Responder(material)) => {
            cryptography_pairing::finish_pairing_responder(
                material,
                &pairing_contact_key_material,
                &fingerprint_commitment,
                &fingerprint_nonce,
            )
        }
        (Handshake::Legacy, PairingSecretKeyMaterial::Responder(material)) => {
            cryptography_pairing::finish_pairing_responder_legacy(
                &cryptography_pairing::LegacyResponderSecretKeyMaterial::from(material),
                &pairing_contact_key_material,
                &fingerprint_commitment,
                &fingerprint_nonce,
            )
        }
        (Handshake::Legacy, PairingSecretKeyMaterial::LegacyResponder(material)) => {
            cryptography_pairing::finish_pairing_responder_legacy(
                material,
                &pairing_contact_key_material,
                &fingerprint_commitment,
                &fingerprint_nonce,
            )
        }
        (Handshake::Current, PairingSecretKeyMaterial::LegacyResponder(_)) => {
            return Err(PairingError::Invariant(
                "responder material stored before 1.0 finishes only a legacy pairing",
            )
            .into());
        }
        _ => {
            return Err(PairingError::Invariant(
                "expected Responder key material for pairing process",
            )
            .into());
        }
    };
    let shared_key = SharedKey::from(derived.map_err(|e| match e {
        DerecPairingError::FingerprintCommitmentMismatch => {
            PairingError::FingerprintCommitmentMismatch
        }
        source => PairingError::FinishPairingResponder { source },
    })?);

    let expected_channel_id =
        validate_rekeyed_channel_id(response, ChannelId(contact_message.channel_id), &shared_key)?;

    #[cfg(feature = "logging")]
    tracing::info!("pairing complete; responder shared key derived");

    Ok(ProcessResult {
        shared_key,
        channel_id: expected_channel_id,
    })
}

/// Validates an incoming [`PrePairResponseMessage`] against the original
/// [`ContactMessage`] and, on success, hands back the initiator's public
/// keys ready to be used to construct a normal [`PairRequestMessage`].
///
/// This is the **scanner**-side check that closes the
/// [`derec_proto::ContactMode::HashedKeys`] pre-pair leg. Per the receiver
/// checklist on [`derec_proto::PrePairResponseMessage`], a conforming
/// implementation MUST:
///
/// 1. confirm `result.status == OK`;
/// 2. recompute `SHA-384(mlkemEncapsulationKey || eciesPublicKey
///    || u64_be(nonce) || u64_be(channelId))` and verify it matches the
///    original [`ContactMessage::contact_binding_hash`], counting keys of
///    any size but the protocol's as a mismatch;
/// 3. when the contact carries `pre_pair_fingerprint_commitment`, confirm
///    the response's `fingerprint_commitment` equals it;
/// 4. only on match, proceed to construct a normal [`PairRequestMessage`].
///
/// This function performs all four checks. The third refuses a response
/// that returns the creator's keys with a commitment of someone else's:
/// the binding hash does not cover the commitment, so without it the
/// scanner would only find out once the creator's `PairResponseMessage`
/// failed to open the commitment, after the creator had already paired. A
/// contact without the field, created before it was defined, skips the
/// third check. The recomputation uses the
/// `nonce` and `channelId` from the **contact** — the trusted out-of-band
/// values — so a tampered response that swapped them cannot mask a hash
/// mismatch by tampering them in parallel.
///
/// # Arguments
///
/// * `contact_message` - The decoded [`ContactMessage`] received out-of-band.
///   Its [`ContactMode`] must be [`ContactMode::HashedKeys`] and it must
///   carry a non-empty `contact_binding_hash`.
/// * `response` - The decoded [`PrePairResponseMessage`] previously returned
///   by [`extract_pre_pair`].
///
/// # Returns
///
/// On success returns [`ProcessPrePairResult`] containing the validated
/// `mlkem_encapsulation_key`, `ecies_public_key`, and the echoed `nonce`.
///
/// # Errors
///
/// Returns [`crate::error::Error`] (specifically `Error::Pairing(...)`) in the following cases:
///
/// - [`PairingError::InvalidPairResponseMessage`] if the response is malformed
///   (missing result, missing/empty keys)
/// - [`PairingError::NonOkStatus`] if `result.status != Ok`, carrying the
///   peer's status code and memo string
/// - [`PairingError::InvalidContactMessage`] if the contact is not in
///   [`ContactMode::HashedKeys`] or lacks a `contact_binding_hash`
/// - [`PairingError::ProtocolViolation`] if `response.nonce` does not match
///   `contact_message.nonce` (session correlation failure) or if the
///   recomputed binding hash does not match `contact_binding_hash`
///   (potential MITM on the plaintext pre-pair leg)
/// - [`PairingError::PrePairHashMismatch`] if the binding hash does not
///   match, or the response's fingerprint commitment is not the one the
///   contact carries
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(channel_id = contact_message.channel_id))
)]
pub fn process_pre_pair(
    contact_message: &ContactMessage,
    response: &PrePairResponseMessage,
) -> Result<ProcessPrePairResult, Error> {
    validate_process_pre_pair_inputs(contact_message, response, ContactMode::HashedKeys)?;

    let (mlkem_encapsulation_key, ecies_public_key) =
        validate_contact_binding_hash(contact_message, response)?;
    validate_pre_pair_fingerprint_commitment(contact_message, response)?;

    #[cfg(feature = "logging")]
    tracing::info!("PrePair response validated against contact binding hash");

    Ok(ProcessPrePairResult {
        mlkem_encapsulation_key,
        ecies_public_key,
        nonce: response.nonce,
        fingerprint_commitment: response
            .fingerprint_commitment
            .clone()
            .expect("validate_process_pre_pair_inputs guarantees fingerprint_commitment is Some"),
    })
}

/// Processes an incoming [`derec_proto::PrePairResponseMessage`] on the
/// **scanner** side, for the [`ContactMode::NoKeys`] flow.
///
/// Unlike [`process_pre_pair`], this variant performs **no cryptographic
/// verification** of the published keys against the original contact —
/// there is no binding hash to compare, by design. The scanner accepts
/// the ML-KEM and ECIES public keys returned by the contact creator at
/// face value; the trust anchor is the out-of-band delivery channel,
/// not the wire.
///
/// The shared invariants are still enforced: the response status must be
/// `Ok`, the two key fields must be non-empty, the echoed `nonce` must
/// match the contact's, and the contact itself must be structurally
/// consistent with [`ContactMode::NoKeys`] (no inline keys, no binding
/// hash).
///
/// # Arguments
///
/// * `contact_message` — The original [`ContactMode::NoKeys`] contact
///   the scanner is pairing against. Used for the `contact_mode`
///   invariant check and the `nonce` correlation.
/// * `response` — Decoded [`PrePairResponseMessage`] as returned by
///   [`extract_pre_pair`].
///
/// # Errors
///
/// - [`PairingError::NonOkStatus`] on a non-`Ok` status (surface as
///   `PrePairRejected` on the caller side).
/// - [`PairingError::InvalidPairResponseMessage`] if either published
///   key field is empty.
/// - [`PairingError::InvalidContactMessage`] if the contact's declared
///   mode is not [`ContactMode::NoKeys`] or the shape is invalid.
/// - [`PairingError::ProtocolViolation`] on a `nonce` mismatch.
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(channel_id = contact_message.channel_id))
)]
pub fn process_pre_pair_no_keys(
    contact_message: &ContactMessage,
    response: &PrePairResponseMessage,
) -> Result<ProcessPrePairResult, Error> {
    validate_process_pre_pair_inputs(contact_message, response, ContactMode::NoKeys)?;

    let mlkem_encapsulation_key = response
        .mlkem_encapsulation_key
        .clone()
        .expect("validate_process_pre_pair_inputs guarantees mlkem_encapsulation_key is Some");
    let ecies_public_key = response
        .ecies_public_key
        .clone()
        .expect("validate_process_pre_pair_inputs guarantees ecies_public_key is Some");

    #[cfg(feature = "logging")]
    tracing::info!("NoKeys PrePair response accepted without hash verification");

    Ok(ProcessPrePairResult {
        mlkem_encapsulation_key,
        ecies_public_key,
        nonce: response.nonce,
        fingerprint_commitment: response
            .fingerprint_commitment
            .clone()
            .expect("validate_process_pre_pair_inputs guarantees fingerprint_commitment is Some"),
    })
}

fn validate_process_inputs(
    contact_message: &ContactMessage,
    response: &PairResponseMessage,
) -> Result<(), Error> {
    let res = response
        .result
        .as_ref()
        .ok_or(PairingError::InvalidPairResponseMessage("missing result"))?;

    if res.status != StatusEnum::Ok as i32 {
        #[cfg(feature = "logging")]
        tracing::warn!(status = res.status, memo = %res.memo, "pair response status is not Ok");

        return Err(PairingError::NonOkStatus {
            status: res.status,
            memo: res.memo.to_owned(),
        }
        .into());
    }

    let mlkem_present = contact_message
        .mlkem_encapsulation_key
        .as_ref()
        .is_some_and(|v| !v.is_empty());
    if !mlkem_present {
        #[cfg(feature = "logging")]
        tracing::warn!("contact message missing mlkem_encapsulation_key");
        return Err(PairingError::InvalidContactMessage("mlkem_encapsulation_key is empty").into());
    }

    let ecies_present = contact_message
        .ecies_public_key
        .as_ref()
        .is_some_and(|v| !v.is_empty());
    if !ecies_present {
        #[cfg(feature = "logging")]
        tracing::warn!("contact message missing ecies_public_key");
        return Err(PairingError::InvalidContactMessage("ecies_public_key is empty").into());
    }

    if response.nonce != contact_message.nonce {
        #[cfg(feature = "logging")]
        tracing::warn!("nonce mismatch; possible replay or wrong pairing session");
        return Err(PairingError::ProtocolViolation("nonce mismatch").into());
    }

    Ok(())
}

/// The creator's commitment, carried in the contact, and the nonce the
/// response reveals. Both are 32 bytes; a response without its nonce, or a
/// contact without the commitment, cannot complete pairing.
fn fingerprint_opening(
    contact_message: &ContactMessage,
    response: &PairResponseMessage,
) -> Result<(FingerprintCommitment, FingerprintNonce), Error> {
    let commitment = contact_message
        .fingerprint_commitment
        .as_deref()
        .and_then(|c| FingerprintCommitment::try_from(c).ok())
        .ok_or(PairingError::InvalidContactMessage(
            "contact carries no 32-byte fingerprint_commitment",
        ))?;
    let nonce = response
        .fingerprint_nonce
        .as_deref()
        .and_then(|n| FingerprintNonce::try_from(n).ok())
        .ok_or(PairingError::InvalidPairResponseMessage(
            "pair response carries no 32-byte fingerprint_nonce",
        ))?;
    Ok((commitment, nonce))
}

fn build_pairing_contact_material(
    contact_message: &ContactMessage,
) -> cryptography_pairing::PairingContactMessageMaterial {
    let mlkem_encapsulation_key = contact_message
        .mlkem_encapsulation_key
        .as_ref()
        .expect("validate_process_inputs guarantees mlkem_encapsulation_key is Some")
        .clone();
    let ecies_public_key = contact_message
        .ecies_public_key
        .as_ref()
        .expect("validate_process_inputs guarantees ecies_public_key is Some")
        .clone();
    cryptography_pairing::PairingContactMessageMaterial {
        mlkem_encapsulation_key,
        ecies_public_key,
    }
}

fn validate_rekeyed_channel_id(
    response: &PairResponseMessage,
    original_channel_id: ChannelId,
    shared_key: &SharedKey,
) -> Result<ChannelId, Error> {
    let expected_channel_id = derive_rekeyed_channel_id(original_channel_id, shared_key);
    if response.channel_id != u64::from(expected_channel_id) {
        #[cfg(feature = "logging")]
        tracing::warn!(
            advertised = response.channel_id,
            expected = u64::from(expected_channel_id),
            "channel id rekey mismatch"
        );
        return Err(PairingError::ProtocolViolation("channel_id rekey mismatch").into());
    }
    Ok(expected_channel_id)
}

fn validate_process_pre_pair_inputs(
    contact_message: &ContactMessage,
    response: &PrePairResponseMessage,
    expected_mode: ContactMode,
) -> Result<(), Error> {
    let res = response
        .result
        .as_ref()
        .ok_or(PairingError::InvalidPairResponseMessage("missing result"))?;

    if res.status != StatusEnum::Ok as i32 {
        #[cfg(feature = "logging")]
        tracing::warn!(
            status = res.status,
            memo = %res.memo,
            "PrePair response status is not Ok"
        );

        return Err(PairingError::NonOkStatus {
            status: res.status,
            memo: res.memo.to_owned(),
        }
        .into());
    }

    contact_message.validate_for_mode(expected_mode)?;

    let mlkem_present = response
        .mlkem_encapsulation_key
        .as_ref()
        .is_some_and(|v| !v.is_empty());
    if !mlkem_present {
        #[cfg(feature = "logging")]
        tracing::warn!("PrePair response missing mlkem_encapsulation_key");
        return Err(
            PairingError::InvalidPairResponseMessage("mlkem_encapsulation_key is empty").into(),
        );
    }

    let ecies_present = response
        .ecies_public_key
        .as_ref()
        .is_some_and(|v| !v.is_empty());
    if !ecies_present {
        #[cfg(feature = "logging")]
        tracing::warn!("PrePair response missing ecies_public_key");
        return Err(PairingError::InvalidPairResponseMessage("ecies_public_key is empty").into());
    }

    if response
        .fingerprint_commitment
        .as_ref()
        .is_none_or(|c| c.len() != 32)
    {
        #[cfg(feature = "logging")]
        tracing::warn!("PrePair response carries no 32-byte fingerprint_commitment");
        return Err(PairingError::InvalidPairResponseMessage(
            "fingerprint_commitment is not a SHA-256 digest",
        )
        .into());
    }

    if response.nonce != contact_message.nonce {
        #[cfg(feature = "logging")]
        tracing::warn!("nonce mismatch; possible replay or wrong pairing session");
        return Err(PairingError::ProtocolViolation("nonce mismatch").into());
    }

    Ok(())
}

/// The response's fingerprint commitment must be the one the contact
/// carries, when it carries one.
fn validate_pre_pair_fingerprint_commitment(
    contact_message: &ContactMessage,
    response: &PrePairResponseMessage,
) -> Result<(), Error> {
    let Some(expected) = contact_message.pre_pair_fingerprint_commitment.as_deref() else {
        return Ok(());
    };
    let received = response
        .fingerprint_commitment
        .as_deref()
        .expect("validate_process_pre_pair_inputs guarantees fingerprint_commitment is Some");

    let matched: bool = received.ct_eq(expected).into();
    if !matched {
        #[cfg(feature = "logging")]
        tracing::warn!("PrePair fingerprint commitment differs from the one the contact carries");
        return Err(PairingError::PrePairHashMismatch.into());
    }
    Ok(())
}

fn derive_rekeyed_channel_id(original_channel_id: ChannelId, shared_key: &SharedKey) -> ChannelId {
    let mut hasher = Sha384::new();
    hasher.update(u64::from(original_channel_id).to_be_bytes());
    hasher.update(shared_key.as_bytes());
    let digest = hasher.finalize();
    let prefix: [u8; 8] = digest[..8]
        .try_into()
        .expect("SHA-384 digest has at least 8 bytes");
    ChannelId(u64::from_be_bytes(prefix))
}

fn validate_contact_binding_hash(
    contact_message: &ContactMessage,
    response: &PrePairResponseMessage,
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mlkem_encapsulation_key = response
        .mlkem_encapsulation_key
        .clone()
        .expect("validate_process_pre_pair_inputs guarantees mlkem_encapsulation_key is Some");
    let ecies_public_key = response
        .ecies_public_key
        .clone()
        .expect("validate_process_pre_pair_inputs guarantees ecies_public_key is Some");
    let expected_hash = contact_message
        .contact_binding_hash
        .as_ref()
        .expect("validate_process_pre_pair_inputs guarantees contact_binding_hash is Some");

    let recomputed = cryptography_pairing::contact_binding_hash(
        &mlkem_encapsulation_key,
        &ecies_public_key,
        contact_message.nonce,
        contact_message.channel_id,
    )
    .map_err(|_e| {
        #[cfg(feature = "logging")]
        tracing::warn!(error = %_e, "published keys do not have the committed sizes");
        Error::from(PairingError::PrePairHashMismatch)
    })?;

    let matched: bool = recomputed.as_slice().ct_eq(expected_hash.as_slice()).into();
    if !matched {
        #[cfg(feature = "logging")]
        tracing::warn!(
            "contact binding hash mismatch; published keys do not match the contact commitment"
        );
        return Err(PairingError::PrePairHashMismatch.into());
    }

    Ok((mlkem_encapsulation_key, ecies_public_key))
}
