// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use super::parameter_range::check_compatibility;
use crate::extensions::advertised_endpoints::AdvertisedEndpoints as _;
use crate::extensions::contact_message::ContactMessageExt as _;
use crate::extensions::pair_request::PairRequestMessageExt as _;
use crate::extensions::transport_protocol::TransportProtocolExt as _;
use crate::pairing::PairingError;
use crate::utils::{verify_protocol_version, verify_timestamps};
use crate::{
    derec_message::{DeRecMessageBuilder, current_timestamp, open_plaintext_message},
    error::Error,
    utils::{generate_seed, random_u64},
};
use derec_cryptography::pairing::{
    self as cryptography_pairing, InitiatorSecretKeyMaterial, PairingContactMessageMaterial,
    PairingSecretKeyMaterial, envelope as pairing_envelope,
};
use derec_proto::{
    CommunicationInfo, ContactMessage, ContactMode, DeRecMessage, MessageBody, PairRequestMessage,
    ParameterRange, PrePairRequestMessage, SenderKind, TransportProtocol,
};
use derec_types::models::ChannelId;
use prost::Message;

/// What [`create_contact`] returns: the contact to hand over out of band,
/// and the secret half of its keys.
pub struct CreateContactResult {
    /// The contact to deliver out of band, typically as a QR code.
    pub contact_message: ContactMessage,
    /// Fresh pairing secret material tied to the keys the contact
    /// creator has committed to.
    ///
    /// - [`ContactMode::InlineKeys`] / [`ContactMode::HashedKeys`]:
    ///   `Some(...)`. Callers MUST persist it — it is required later
    ///   to finalize pairing (decrypt the incoming `PairRequest` and
    ///   derive the shared key).
    /// - [`ContactMode::NoKeys`]: `None`. No key material exists at
    ///   contact-creation time; the contact creator generates it on
    ///   the fly when the corresponding `PrePairRequest` arrives.
    pub secret_key: Option<PairingSecretKeyMaterial>,
}

/// What [`produce`] returns: the pair request to send, and what the
/// requester keeps to finish pairing when the response arrives.
pub struct ProduceResult {
    /// Serialized outer [`derec_proto::DeRecMessage`] wire bytes carrying an encrypted inner
    /// [`derec_proto::PairRequestMessage`]. Ready to send over transport.
    pub envelope: Vec<u8>,
    /// The contact this request answers. Pass it to
    /// [`response::process`](super::response::process) with the response.
    pub initiator_contact_message: ContactMessage,
    /// The requester's pairing key material. Keep it until the response
    /// arrives: it opens the response and finishes the key derivation.
    pub secret_key: PairingSecretKeyMaterial,
}

/// What [`extract`] returns.
pub struct ExtractResult {
    /// The decrypted pair request, validated against the contact's rules.
    pub request: PairRequestMessage,
}

/// What [`produce_pre_pair_request`] returns.
pub struct ProducePrePairResult {
    /// Serialized outer [`derec_proto::DeRecMessage`] wire bytes carrying a **plaintext**
    /// inner [`derec_proto::PrePairRequestMessage`]. Ready to send over transport.
    pub envelope: Vec<u8>,
}

/// What [`extract_pre_pair`] returns.
pub struct PrePairExtractResult {
    /// The `PrePair` request, read from the plaintext envelope.
    pub request: PrePairRequestMessage,
}

/// Creates a [`derec_proto::ContactMessage`] used to bootstrap the DeRec *pairing* flow.
///
/// In DeRec, pairing begins with an **out-of-band contact transfer** (typically QR or
/// another side channel). Unlike normal DeRec protocol traffic, the contact message is
/// **not wrapped in a `DeRecMessage` envelope** and is **not encrypted**. It is sent as
/// plain protobuf bytes: serialize the returned `contact_message` with [`encode_contact`],
/// and the recipient turns the bytes back into a contact with [`decode_contact`].
///
/// Single entry point for all three `contact_mode` variants. Mode-specific
/// assembly happens in private helpers (`create_contact_inlined_keys`,
/// `create_contact_hashed_keys`, `create_contact_no_keys`) invoked here.
///
/// # Arguments
///
/// * `channel_id` — Identifier embedded in the contact and copied into subsequent
///   pairing messages by the recipient.
/// * `contact_mode` — Selects how the initiator's public pairing material is delivered:
///   - [`ContactMode::InlineKeys`]: keys are embedded directly in the contact, with
///     the creator's fingerprint commitment.
///   - [`ContactMode::HashedKeys`]: only a SHA-384 binding hash is embedded; the peer
///     obtains the keys via a `PrePair` round-trip and verifies against the hash. The
///     transport endpoint advertised here MUST be ephemeral — the plaintext `PrePair*`
///     traffic must not be linkable to a long-lived endpoint.
///   - [`ContactMode::NoKeys`]: no key material and no commitment. Keys are generated
///     on the fly by the creator when the corresponding `PrePairRequest` arrives.
///     Trust rests entirely on the OOB delivery channel being fully trusted.
/// * `transport_protocol` — Endpoint the recipient uses to reach this initiator with
///   the next protocol message. The `uri` field must not be empty.
/// * `nonce` — Correlation nonce embedded in the contact.
///   - `None`: the library generates a fresh cryptographically-random `u64`. Suitable
///     default for `InlineKeys` / `HashedKeys` where the nonce is a security parameter.
///   - `Some(n)`: application-controlled value. Required for `NoKeys` where callers
///     typically pick a small human-typable value (4–6 decimal digits) for manual entry.
///     Also valid for `InlineKeys` / `HashedKeys` if the app wants deterministic control.
///
/// # Returns
///
/// [`CreateContactResult`] with:
///
/// - `contact_message`: decoded [`ContactMessage`] — serialize with [`encode_contact`]
///   before sending out-of-band.
/// - `secret_key`: `Some(...)` for `InlineKeys` and `HashedKeys` (must be persisted);
///   `None` for `NoKeys` (no key material at contact-creation time).
///
/// # Transport ordering
///
/// `own` carries every endpoint this application serves, in its own
/// preference order. The whole list travels in `supported_transports`.
///
/// The order is the application's to choose and is never reinterpreted
/// here.
///
/// # Errors
///
/// - [`PairingError::EmptyTransportUri`] if `own` is empty or its first
///   entry has an empty `uri`.
/// - [`PairingError::ContactMessageKeygen`] if pairing key generation fails
///   (`InlineKeys` / `HashedKeys` only — `NoKeys` skips keygen).
///
/// # Example
///
/// ```
/// use derec_primitives::pairing::request;
/// use derec_types::models::ChannelId;
/// use derec_proto::{ContactMode, Protocol, TransportProtocol};
///
/// let request::CreateContactResult {
///     contact_message,
///     secret_key,
/// } = request::create_contact(
///     ChannelId(42),
///     ContactMode::InlineKeys,
///     vec![TransportProtocol {
///         uri: "https://relay.example/derec".to_owned(),
///         protocol: Protocol::Https.into(),
///     }],
///     None,
/// ).expect("Failed to create contact message");
///
/// assert!(secret_key.is_some());
/// let _ = contact_message;
/// ```
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(channel_id = channel_id.0, contact_mode = contact_mode as i32))
)]
pub fn create_contact(
    channel_id: ChannelId,
    contact_mode: ContactMode,
    own: Vec<TransportProtocol>,
    nonce: Option<u64>,
) -> Result<CreateContactResult, Error> {
    let primary = own.first().ok_or_else(|| {
        #[cfg(feature = "logging")]
        tracing::warn!("no transport protocols supplied");

        Error::from(PairingError::EmptyTransportUri)
    })?;

    if primary.uri.trim().is_empty() {
        #[cfg(feature = "logging")]
        tracing::warn!("transport URI is empty");

        return Err(PairingError::EmptyTransportUri.into());
    }

    let nonce = nonce.unwrap_or_else(random_u64);

    let (contact_message, secret_key) = match contact_mode {
        ContactMode::InlineKeys => {
            let (pk, sk) = generate_pairing_keys()?;
            let commitment = sk
                .fingerprint_commitment()
                .map_err(|source| PairingError::ContactMessageKeygen { source })?;
            let msg = ContactMessage::inline_keys(channel_id, nonce, own, pk, commitment);
            (msg, Some(PairingSecretKeyMaterial::Initiator(sk)))
        }
        ContactMode::HashedKeys => {
            let (pk, sk) = generate_pairing_keys()?;
            let commitment = sk
                .fingerprint_commitment()
                .map_err(|source| PairingError::ContactMessageKeygen { source })?;
            let msg = ContactMessage::hashed_keys(channel_id, nonce, own, &pk, commitment)?;
            (msg, Some(PairingSecretKeyMaterial::Initiator(sk)))
        }
        ContactMode::NoKeys => {
            let msg = ContactMessage::no_keys(channel_id, nonce, own);
            (msg, None)
        }
    };

    #[cfg(feature = "logging")]
    tracing::info!("contact message created");

    Ok(CreateContactResult {
        contact_message,
        secret_key,
    })
}

/// Serializes a [`ContactMessage`] to the protobuf bytes delivered out of band
/// (typically as a QR code).
///
/// The contact is checked against the invariants of its declared
/// [`ContactMode`] before it is encoded, so a contact this side could not have
/// produced with [`create_contact`] never leaves the device:
///
/// - [`ContactMode::InlineKeys`]: both public keys present and non-empty, no
///   binding hash.
/// - [`ContactMode::HashedKeys`]: a SHA-384 binding hash, no inline keys.
/// - [`ContactMode::NoKeys`]: neither keys nor a binding hash.
///
/// The contact must also advertise at least one transport endpoint.
///
/// # Errors
///
/// - [`PairingError::InvalidContactMessage`] if the contact violates any of the
///   invariants above, including an unknown `contact_mode`.
///
/// # Example
///
/// ```
/// use derec_primitives::pairing::request;
/// use derec_types::models::ChannelId;
/// use derec_proto::{ContactMode, Protocol, TransportProtocol};
///
/// let request::CreateContactResult { contact_message, .. } = request::create_contact(
///     ChannelId(42),
///     ContactMode::InlineKeys,
///     vec![TransportProtocol {
///         uri: "https://relay.example/derec".to_owned(),
///         protocol: Protocol::Https.into(),
///     }],
///     None,
/// ).expect("create_contact failed");
///
/// let bytes = request::encode_contact(&contact_message).expect("encode_contact failed");
/// assert_eq!(request::decode_contact(&bytes).expect("decode_contact failed"), contact_message);
/// ```
pub fn encode_contact(contact_message: &ContactMessage) -> Result<Vec<u8>, Error> {
    contact_message.validate()?;
    Ok(contact_message.encode_to_vec())
}

/// Parses the out-of-band bytes produced by [`encode_contact`] back into the
/// [`ContactMessage`] the scanner pairs against.
///
/// The decoded contact is held to the same per-[`ContactMode`] invariants
/// [`encode_contact`] enforces, so a contact this returns is safe to hand to
/// [`produce`] or [`produce_pre_pair_request`].
///
/// # Errors
///
/// - [`crate::error::Error::ProtobufDecode`] if the bytes are not a `ContactMessage`.
/// - [`PairingError::InvalidContactMessage`] if the decoded contact violates the
///   invariants of its declared mode.
pub fn decode_contact(bytes: &[u8]) -> Result<ContactMessage, Error> {
    let contact_message = ContactMessage::decode(bytes).map_err(Error::ProtobufDecode)?;
    contact_message.validate()?;
    Ok(contact_message)
}

/// Produces a pairing request [`derec_proto::DeRecMessage`] envelope, continuing the DeRec
/// pairing flow.
///
/// This function is executed by the **Responder** (the party that scanned or otherwise
/// received the initiator's contact out-of-band).
///
/// Under the current protocol model:
///
/// 1. The initiator sends a [`derec_proto::ContactMessage`] out-of-band
/// 2. The responder decodes that contact, performs the responder-side pairing-request
///    cryptographic step, and constructs a [`derec_proto::PairRequestMessage`]
/// 3. The inner [`derec_proto::PairRequestMessage`] is protobuf-serialized and then encrypted
///    using the initiator's public ECIES key
/// 4. The encrypted bytes are placed into a plain [`derec_proto::DeRecMessage`] envelope
/// 5. The final result is serialized envelope bytes ready to be sent over the transport
///
/// Because pairing happens *before* a shared symmetric key exists, this function uses the
/// pairing-specific **asymmetric** encryption mechanism for the inner message.
///
/// The returned [`derec_cryptography::pairing::PairingSecretKeyMaterial`] must be retained
/// locally and later used to finalize pairing when the response arrives.
///
/// # Arguments
///
/// * `kind` - Role of the sender within the DeRec protocol (for example
///   `Owner`, `Helper`, or `Replica`)
/// * `transport_protocol` - Transport endpoint the initiator can use to reach this responder
///   for subsequent protocol traffic. The `uri` field must not be empty or whitespace-only.
/// * `contact_message` - The decoded [`derec_proto::ContactMessage`] received from the
///   initiator, as returned by [`create_contact`] and decoded by the caller.
/// * `communication_info` - Optional application-level identity metadata to advertise to the
///   peer (free-form key/value pairs). Pass `None` to send no metadata; the protocol treats
///   this as opaque.
///
/// # Returns
///
/// On success returns [`ProduceResult`] containing:
///
/// - `envelope`: serialized outer [`derec_proto::DeRecMessage`] envelope bytes
/// - `initiator_contact_message`: the decoded initiator [`derec_proto::ContactMessage`],
///   providing transport endpoint, public keys, channel identifier, and nonce
/// - `secret_key`: responder-side pairing secret state required later to derive the final
///   shared pairing key
///
/// # Errors
///
/// Returns [`crate::error::Error`] (specifically `Error::Pairing(...)`) in the following cases:
///
/// - [`PairingError::EmptyTransportUri`] if `transport_protocol.uri` is empty or whitespace
/// - [`PairingError::InvalidContactMessage`] if required contact fields are missing or the
///   contact transport protocol is absent or has an empty URI
/// - [`PairingError::PairRequestKeygen`] if ML-KEM encapsulation or key generation fails
/// - [`PairingError::PairingEncryption`] if inner-message encryption fails
///
/// # Security Notes
///
/// - The `contact_message` is peer-provided data; validate all required fields before use.
/// - The returned secret key material must be securely retained by the responder.
/// - The envelope is encrypted to the contact creator's ECIES public key, taken
///   from the contact, so only the holder of the matching secret key can read
///   it. The responder's own freshly generated public key travels inside the
///   request, in `ecies_public_key`, for the creator to complete the key
///   agreement; it is not the key the envelope is encrypted to.
///
/// # Example
///
/// ```
/// use derec_primitives::pairing::request;
/// use derec_types::models::ChannelId;
/// use derec_proto::{ContactMode, Protocol, SenderKind, TransportProtocol};
///
/// // Initiator side: create a contact message out-of-band.
/// let request::CreateContactResult { contact_message, .. } = request::create_contact(
///     ChannelId(42),
///     ContactMode::InlineKeys,
///     vec![TransportProtocol {
///         uri: "https://relay.example/initiator".to_owned(),
///         protocol: Protocol::Https.into(),
///     }],
///     None,
/// ).expect("create_contact failed");
///
/// // Responder side: build the pairing request envelope from the received contact.
/// let request::ProduceResult { envelope, .. } = request::produce(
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
/// assert!(!envelope.is_empty());
/// ```
///
/// # Transport ordering
///
/// `own` carries every endpoint this application serves, in its own
/// preference order. The whole list travels in `supported_transports`.
/// The order is never reinterpreted here.
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(channel_id = contact_message.channel_id, kind = kind as i32))
)]
pub fn produce(
    kind: SenderKind,
    own: Vec<TransportProtocol>,
    contact_message: &ContactMessage,
    communication_info: Option<CommunicationInfo>,
    parameter_range: Option<ParameterRange>,
) -> Result<ProduceResult, Error> {
    let transport_protocol = own.first().cloned().ok_or_else(|| {
        #[cfg(feature = "logging")]
        tracing::warn!("no transport protocols supplied");

        Error::from(PairingError::EmptyTransportUri)
    })?;
    validate_inputs(
        &transport_protocol,
        contact_message,
        ContactMode::InlineKeys,
    )?;

    let (pairing_request_key_material, secret_key) =
        create_pairing_request_material(contact_message)?;

    let timestamp = current_timestamp();

    let request = PairRequestMessage {
        sender_kind: kind.into(),
        mlkem_ciphertext: pairing_request_key_material.mlkem_ciphertext,
        ecies_public_key: pairing_request_key_material.ecies_public_key.clone(),
        nonce: contact_message.nonce,
        communication_info,
        parameter_range,
        timestamp: Some(timestamp),
        supported_transports: own,
    };

    let envelope = DeRecMessageBuilder::pairing()
        .channel_id(contact_message.channel_id.into())
        .timestamp(timestamp)
        .message_body(MessageBody::PairRequest(request))
        .encrypt_pairing(
            contact_message
                .ecies_public_key
                .as_ref()
                .expect("validate_inputs guarantees ecies_public_key is Some"),
        )?
        .build()?
        .encode_to_vec();

    #[cfg(feature = "logging")]
    tracing::info!("pairing request envelope produced");

    Ok(ProduceResult {
        envelope,
        initiator_contact_message: contact_message.clone(),
        secret_key: PairingSecretKeyMaterial::Responder(secret_key),
    })
}

/// Produces a `PrePairRequestMessage` envelope, the first step of the
/// [`ContactMode::HashedKeys`] pairing flow.
///
/// When a [`ContactMessage`] arrives with `contactMode == HASHED_KEYS`, it carries
/// only a SHA-384 commitment to the initiator's public keys (so the contact stays
/// small enough for a QR code) — the actual ML-KEM and ECIES keys must be fetched
/// over the wire via `PrePair` before a [`PairRequestMessage`] can be built. This
/// function builds that fetch envelope on the responder (scanner) side.
///
/// The inner [`PrePairRequestMessage`] is **plaintext** — no shared key exists yet
/// and the keys it asks for cannot themselves be used for encryption — so the outer
/// [`DeRecMessage`] envelope is constructed directly rather than via the
/// encryption-enforcing [`DeRecMessageBuilder`]. The envelope's `channelId` is
/// taken from the [`ContactMessage`] so the contact creator can correlate the
/// request with the right local pairing state.
///
/// # Arguments
///
/// * `transport_protocol` - Transport endpoint the contact creator should use to
///   send the [`derec_proto::PrePairResponseMessage`] back. The `uri` field must
///   not be empty or whitespace-only. Because [`PrePair`-messages][PrePairRequestMessage]
///   travel as plaintext, this endpoint MUST be ephemeral (see the security note
///   on `PrePairRequestMessage`).
/// * `contact_message` - The decoded [`ContactMessage`] received out-of-band. Its
///   `contact_mode` must be [`ContactMode::HashedKeys`]; for
///   [`ContactMode::InlineKeys`] the responder already has the keys and should
///   call [`produce`] directly instead.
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
/// - [`PairingError::EmptyTransportUri`] if `transport_protocol.uri` is empty or whitespace
/// - [`PairingError::InvalidContactMessage`] if `contact_message.contact_mode` is neither
///   [`ContactMode::HashedKeys`] nor [`ContactMode::NoKeys`] — including
///   [`ContactMode::InlineKeys`] (which carries the keys inline and has no
///   PrePair step) and any unknown enum value
///
/// # Security Notes
///
/// - The envelope is plaintext; do not include any sensitive material beyond
///   what `PrePairRequestMessage` already exposes.
/// - The transport endpoint advertised here is visible to passive observers.
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(channel_id = contact_message.channel_id))
)]
pub fn produce_pre_pair_request(
    own: Vec<TransportProtocol>,
    contact_message: &ContactMessage,
) -> Result<ProducePrePairResult, Error> {
    let primary = own.first().ok_or_else(|| {
        #[cfg(feature = "logging")]
        tracing::warn!("no transport protocols supplied");

        Error::from(PairingError::EmptyTransportUri)
    })?;

    validate_pre_pair_inputs(primary, contact_message)?;

    let timestamp = current_timestamp();
    let request = PrePairRequestMessage {
        nonce: contact_message.nonce,
        supported_transports: own,
        timestamp: Some(timestamp),
    };

    let envelope = DeRecMessageBuilder::plaintext()
        .channel_id(ChannelId(contact_message.channel_id))
        .timestamp(timestamp)
        .message_body(MessageBody::PrePairRequest(request))
        .build()?
        .encode_to_vec();

    #[cfg(feature = "logging")]
    tracing::info!("PrePair request envelope produced");

    Ok(ProducePrePairResult { envelope })
}

/// Decrypts and decodes an incoming [`derec_proto::PairRequestMessage`] from an outer
/// [`derec_proto::DeRecMessage`] envelope.
///
/// Because pairing happens *before* a shared symmetric key exists, the inner message is
/// decrypted using the pairing-specific **asymmetric** ECIES decryption mechanism.
///
/// This function:
///
/// 1. Decodes the outer [`derec_proto::DeRecMessage`] envelope from `envelope_bytes`
/// 2. Decrypts the inner message bytes using `ecies_secret_key`
/// 3. Decodes the decrypted bytes as a [`derec_proto::PairRequestMessage`]
/// 4. Validates the invariant `envelope.timestamp == request.timestamp`
///
/// # Arguments
///
/// * `envelope_bytes` - Serialized outer [`derec_proto::DeRecMessage`] bytes carrying an
///   asymmetrically-encrypted inner [`derec_proto::PairRequestMessage`], as produced by
///   [`produce`].
/// * `ecies_secret_key` - The initiator's ECIES secret key. Must correspond to the
///   `ecies_public_key` the initiator published in their [`derec_proto::ContactMessage`],
///   which is the key used by [`produce`] to encrypt the inner request.
/// * `parameter_range` - The [`derec_proto::ParameterRange`] this side accepts, the same
///   value it will pass to [`super::response::produce`]. `None` declares no constraints.
///
/// # Returns
///
/// On success returns [`ExtractResult`] containing:
///
/// - `request`: the decrypted inner [`derec_proto::PairRequestMessage`]
///
/// # Parameter-range compatibility
///
/// The requester's advertised range is checked against `parameter_range` here, before
/// the request is handed to the application, so a pairing the two sides could never
/// agree on is refused before anyone is asked to confirm it. The protocol answers such
/// a request with a `PairResponse` carrying status `INCOMPATIBLE_PARAMETER_RANGE`.
///
/// # Errors
///
/// Returns [`crate::error::Error`] if:
///
/// - `envelope_bytes` cannot be decoded as a valid [`derec_proto::DeRecMessage`]
/// - ECIES decryption fails
/// - the decrypted bytes cannot be decoded as a [`derec_proto::PairRequestMessage`]
/// - `envelope.timestamp != request.timestamp`
/// - the inner message is not a [`derec_proto::PairRequestMessage`]
/// - [`PairingError::IncompatibleParameterRange`] if the requester's advertised range
///   is malformed or does not overlap `parameter_range` on some field (a `max` of `0`
///   means no upper bound)
///
/// # Security: no freshness or replay protection
///
/// The timestamp check enforced here only binds the envelope to the
/// inner body (`envelope.timestamp == body.timestamp`). It does NOT
/// enforce a freshness window against the receiver's clock and does
/// NOT detect replays of a previously-captured ciphertext. Pairing
/// has a small extra mitigation (the per-channel `ContactMessage`
/// nonce is one-shot — once consumed by the initiator the same
/// `PairRequest` can no longer drive a fresh pairing forward), but
/// a recorded envelope can still be re-decoded and inspected at
/// any later time. Callers MUST add a freshness window and per-
/// channel anti-replay (monotonic counter or nonce log) on top
/// before driving any side-effecting state off the parsed body.
///
/// # Example
///
/// ```
/// use derec_primitives::pairing::request;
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
/// let request::ProduceResult { envelope, .. } = request::produce(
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
/// // Initiator: decrypt the pairing request with the ECIES secret key.
/// let request::ExtractResult { request: pair_request } =
///     request::extract(&envelope, initiator_key.as_ref().unwrap().ecies_secret_key(), None)
///         .expect("extract failed");
///
/// assert_eq!(pair_request.nonce, contact_message.nonce);
/// ```
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(envelope_len = envelope_bytes.len()))
)]
pub fn extract(
    envelope_bytes: &[u8],
    ecies_secret_key: &[u8],
    parameter_range: Option<&ParameterRange>,
) -> Result<ExtractResult, Error> {
    let envelope = DeRecMessage::decode(envelope_bytes).map_err(Error::ProtobufDecode)?;

    let plaintext = pairing_envelope::decrypt(&envelope.message, ecies_secret_key)
        .map_err(PairingError::PairingEncryption)?;

    let (body, version) =
        MessageBody::decode_versioned(plaintext.as_slice()).map_err(Error::ProtobufDecode)?;
    verify_protocol_version(&envelope, version)?;
    let request = match body {
        MessageBody::PairRequest(r) => r,
        _ => {
            #[cfg(feature = "logging")]
            tracing::warn!("unexpected message type; expected PairRequestMessage");

            return Err(Error::Invariant(
                "Invalid message. Expected: PairRequestMessage",
            ));
        }
    };

    verify_timestamps(envelope.timestamp, request.timestamp)?;

    request.validate()?;

    check_parameter_range(&request, parameter_range)?;

    #[cfg(feature = "logging")]
    tracing::info!("pairing request extracted and validated");

    Ok(ExtractResult { request })
}

/// Decodes a plaintext [`PrePairRequestMessage`] from an outer
/// [`DeRecMessage`] envelope produced by [`produce_pre_pair_request`].
///
/// The `PrePair` flow exchanges its messages **in plaintext** inside the
/// envelope (no shared key exists yet, and the keys the message is asking
/// for cannot themselves be used for encryption). This function performs
/// no decryption — it decodes the envelope, decodes the inner
/// [`MessageBody`], and validates the envelope-vs-body timestamp invariant.
///
/// # Arguments
///
/// * `envelope_bytes` - Serialized outer [`DeRecMessage`] wire bytes, as
///   produced by [`produce_pre_pair_request`].
///
/// # Returns
///
/// On success returns [`PrePairExtractResult`] containing the decoded inner
/// [`PrePairRequestMessage`]. The caller can recover the routing
/// `channel_id` by decoding the envelope separately if it is not already
/// known from context.
///
/// # Errors
///
/// Returns [`crate::error::Error`] if:
///
/// - `envelope_bytes` cannot be decoded as a valid [`DeRecMessage`]
/// - the inner [`MessageBody`] cannot be decoded
/// - the inner [`MessageBody`] is not a [`PrePairRequestMessage`]
/// - `envelope.timestamp != request.timestamp`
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

    let request = match open_plaintext_message(&envelope)? {
        MessageBody::PrePairRequest(r) => r,
        _ => {
            #[cfg(feature = "logging")]
            tracing::warn!("unexpected message type; expected PrePairRequestMessage");

            return Err(Error::Invariant(
                "Invalid message. Expected: PrePairRequestMessage",
            ));
        }
    };

    verify_timestamps(envelope.timestamp, request.timestamp)?;

    #[cfg(feature = "logging")]
    tracing::info!("PrePair request envelope decoded and validated");

    Ok(PrePairExtractResult { request })
}

/// Refuses a `PairRequest` whose advertised range does not overlap `local`.
///
/// Shared by [`extract`] and the protocol's own `PairRequest` handling, which
/// decrypts through a generic path and so never calls [`extract`]; both refuse
/// at the same point, before the request reaches the application.
///
/// `local` is this device's configured range; `None` accepts any request.
///
/// # Errors
///
/// [`PairingError::IncompatibleParameterRange`] for the first field on
/// which the two ranges do not overlap, or on which either side is
/// malformed; see [`parameter_range::check_compatibility`](super::parameter_range::check_compatibility).
pub fn check_parameter_range(
    request: &PairRequestMessage,
    local: Option<&ParameterRange>,
) -> Result<(), PairingError> {
    check_compatibility(local, request.parameter_range.as_ref())
}

fn validate_inputs(
    transport_protocol: &TransportProtocol,
    contact_message: &ContactMessage,
    expected_mode: ContactMode,
) -> Result<(), Error> {
    if transport_protocol.uri.trim().is_empty() {
        #[cfg(feature = "logging")]
        tracing::warn!("transport URI is empty");

        return Err(PairingError::EmptyTransportUri.into());
    }
    transport_protocol.validate()?;

    // `validate_for_mode` already refused a contact naming no endpoint at
    // all. What remains is checking that what it does name is structurally
    // sound.
    contact_message.validate_for_mode(expected_mode)?;

    for endpoint in contact_message.advertised_endpoints() {
        if endpoint.uri.trim().is_empty() {
            #[cfg(feature = "logging")]
            tracing::warn!("contact message advertises an empty transport uri");

            return Err(
                PairingError::InvalidContactMessage("transport_protocol.uri is empty").into(),
            );
        }
        endpoint.validate()?;
    }

    Ok(())
}

fn validate_pre_pair_inputs(
    transport_protocol: &TransportProtocol,
    contact_message: &ContactMessage,
) -> Result<(), Error> {
    let expected_mode = if contact_message.contact_mode == ContactMode::HashedKeys as i32 {
        ContactMode::HashedKeys
    } else if contact_message.contact_mode == ContactMode::NoKeys as i32 {
        ContactMode::NoKeys
    } else {
        return Err(PairingError::InvalidContactMessage(
            "contact_mode must be HashedKeys or NoKeys for PrePairRequest",
        )
        .into());
    };
    validate_inputs(transport_protocol, contact_message, expected_mode)
}

fn create_pairing_request_material(
    contact_message: &ContactMessage,
) -> Result<
    (
        cryptography_pairing::PairingRequestMessageMaterial,
        cryptography_pairing::ResponderSecretKeyMaterial,
    ),
    Error,
> {
    let mlkem_encapsulation_key = contact_message
        .mlkem_encapsulation_key
        .as_ref()
        .expect("validate_inputs guarantees mlkem_encapsulation_key is Some")
        .clone();
    let ecies_public_key = contact_message
        .ecies_public_key
        .as_ref()
        .expect("validate_inputs guarantees ecies_public_key is Some")
        .clone();

    let contact_pk = PairingContactMessageMaterial {
        mlkem_encapsulation_key,
        ecies_public_key,
    };
    let seed = generate_seed::<32>();
    cryptography_pairing::pairing_request_message(*seed, &contact_pk)
        .map_err(|e| PairingError::PairRequestKeygen { source: e }.into())
}

fn generate_pairing_keys()
-> Result<(PairingContactMessageMaterial, InitiatorSecretKeyMaterial), Error> {
    let seed = generate_seed::<32>();
    cryptography_pairing::contact_message(*seed)
        .map_err(|e| PairingError::ContactMessageKeygen { source: e }.into())
}
