// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Outer-envelope (`DeRecMessage`) parsing, building, and trace-id plumbing.
//!
//! # Security: no upper bound on inbound *byte size*
//!
//! This section is **only about how many bytes the parser will accept**.
//! Semantic validation of decoded content — transport-protocol scheme
//! consistency, contact-mode/field invariants, timestamp pairing,
//! `(nonce, secret_id, version)` binding for verification responses,
//! etc. — runs at the primitive `extract` layer and at the FFI/WASM
//! seams regardless of how big or small the envelope is. Don't read
//! this note as "the library skips validation"; it skips one specific
//! thing: a maximum-byte-length check.
//!
//! Every function in this module that ingests peer wire bytes —
//! [`extract_inner_message`], [`extract_inner_pairing_message`],
//! [`extract_inner_plaintext_message`], [`apply_trace_id`], [`read_trace_id`] —
//! parses whatever it's handed. No caller-side size cap is enforced anywhere
//! in the library, by design: legitimate envelopes span tens of bytes (acks)
//! through many MB (replica-secret sync), so any cap tight enough to be useful
//! against DoS would risk silently truncating a legitimate share or secret and
//! making the secret unrecoverable.
//!
//! The application's transport layer MUST bound inbound message size at a
//! ceiling consistent with its deployment's max secret size, helper count,
//! and replica fan-out before handing bytes to the library. See the security
//! note on `DeRecProtocol::process` for the canonical
//! statement of this contract.
//!
//! Malformed bytes surface as [`crate::error::Error::ProtobufDecode`]; recursion
//! depth is bounded by `prost`'s decoder, and the DeRec schema is shallow
//! enough that no additional caller-side recursion limit is needed.
//!
//! # Security: replay detection belongs to the transport
//!
//! The library processes a copy of a message as often as it is delivered
//! within the inbound window. Detecting copies, of what it received and of
//! what it sent, is the application's job; see the security note on
//! `DeRecProtocol::process`. [`encrypted_payload`] reads
//! the part of an envelope that is safe to key that detection on.

use crate::{
    error::Error,
    pairing::PairingError,
    utils::{random_u64, verify_protocol_version},
};
use derec_cryptography::channel;
use derec_cryptography::pairing::{PairingSecretKeyMaterial, envelope};
use derec_proto::{DeRecMessage, MessageBody};
use derec_types::models::SharedKey;
use prost::Message;

mod builder;
pub use builder::*;
mod error;
pub use error::*;

#[cfg(test)]
mod tests;

/// Decrypt and decode a channel envelope's payload under `shared_key`, and
/// check that the protocol version it carries equals the envelope's.
///
/// # Errors
///
/// - [`Error::DeRecMessage`] when the payload does not decrypt under
///   `shared_key`.
/// - [`Error::ProtobufDecode`] when the plaintext is not a `MessageBody`.
/// - [`Error::Invariant`] when the payload's protocol version differs from
///   the envelope's; see [`verify_protocol_version`].
pub fn open_channel_message(
    envelope: &DeRecMessage,
    shared_key: &SharedKey,
) -> Result<MessageBody, Error> {
    let decrypted = decrypt_inner_message(&envelope.message, shared_key)?;
    let (body, version) =
        MessageBody::decode_versioned(&decrypted).map_err(Error::ProtobufDecode)?;
    verify_protocol_version(envelope, version)?;
    Ok(body)
}

/// Decode a plaintext `PrePair` envelope's payload, and check that the
/// protocol version it carries equals the envelope's.
///
/// # Errors
///
/// - [`Error::ProtobufDecode`] when the payload is not a `MessageBody`.
/// - [`Error::Invariant`] when the payload's protocol version differs from
///   the envelope's; see [`verify_protocol_version`].
pub fn open_plaintext_message(envelope: &DeRecMessage) -> Result<MessageBody, Error> {
    let (body, version) =
        MessageBody::decode_versioned(&envelope.message).map_err(Error::ProtobufDecode)?;
    verify_protocol_version(envelope, version)?;
    Ok(body)
}

/// Decrypt and decode a channel envelope's `message` under `shared_key`,
/// without checking the protocol version it carries;
/// [`open_channel_message`] is the checked form.
///
/// # Errors
///
/// - [`Error::DeRecMessage`] when the payload does not decrypt under
///   `shared_key`.
/// - [`Error::ProtobufDecode`] when the plaintext is not a `MessageBody`.
pub fn extract_inner_message(
    message_bytes: &[u8],
    shared_key: &SharedKey,
) -> Result<MessageBody, Error> {
    let decrypted = decrypt_inner_message(message_bytes, shared_key)?;

    let inner = MessageBody::decode_from_vec(&decrypted).map_err(Error::ProtobufDecode)?;

    Ok(inner)
}

/// Decrypt a channel envelope's `message` under `shared_key`, without
/// decoding the plaintext.
///
/// Success authenticates the sender as the holder of the channel key, which
/// is what separates an undecryptable message (no one to answer) from an
/// authenticated one whose body cannot be decoded (answered with an
/// `ErrorResponseMessage`).
///
/// # Errors
///
/// [`Error::DeRecMessage`] when `message_bytes` does not decrypt under
/// `shared_key`: the sender does not hold the channel key, or the bytes
/// were altered.
pub fn decrypt_inner_message(
    message_bytes: &[u8],
    shared_key: &SharedKey,
) -> Result<Vec<u8>, Error> {
    Ok(
        channel::decrypt_message(message_bytes, shared_key.as_bytes())
            .map_err(DeRecMessageBuilderError::Encryption)?,
    )
}

/// Re-stamp the `trace_id` field on an already-produced DeRecMessage envelope.
///
/// The envelope's outer layer is plaintext, so this just decodes the
/// `DeRecMessage` protobuf, overwrites the `trace_id` field, and re-encodes.
/// The inner encrypted `message` payload is untouched — no crypto work.
///
/// Useful for consumers using primitives directly: the `*::request::produce`
/// functions emit envelopes with `trace_id = 0` (the protobuf default), so
/// callers who want correlation can produce + then [`apply_trace_id`] to set
/// their own. The orchestrator (`DeRecProtocol`) already does this
/// automatically on every outbound request.
pub fn apply_trace_id(envelope_bytes: &[u8], trace_id: u64) -> Result<Vec<u8>, Error> {
    let mut envelope = DeRecMessage::decode(envelope_bytes).map_err(Error::ProtobufDecode)?;
    envelope.trace_id = trace_id;
    Ok(envelope.encode_to_vec())
}

/// Draw a fresh correlation token for an outbound request envelope.
///
/// Mirrors [`DeRecMessageBuilder::auto_trace_id`] but for the case where the
/// envelope was built by a primitive and is then re-stamped via
/// [`apply_trace_id`]. A `0` return is indistinguishable from "unset", so
/// there is a 2^-64 chance of drawing a token downstream code might read as
/// "no correlation requested" — not worth coding around.
pub fn fresh_trace_id() -> u64 {
    random_u64()
}

/// Read the `trace_id` field off an inbound DeRecMessage envelope without
/// touching the encrypted inner payload.
///
/// Pair with [`apply_trace_id`] for request/response correlation when
/// driving the protocol through primitives directly.
pub fn read_trace_id(envelope_bytes: &[u8]) -> Result<u64, Error> {
    let envelope = DeRecMessage::decode(envelope_bytes).map_err(Error::ProtobufDecode)?;
    Ok(envelope.trace_id)
}

/// Read the `sequence` field off an inbound DeRecMessage envelope without
/// touching the encrypted inner payload.
///
/// On a channel envelope, `sequence` is the epoch of the channel key that
/// encrypted the payload. A caller driving the protocol through primitives
/// reads it to pick the key that opens the message: the key it holds at that
/// epoch, or one derived forward with [`crate::keychain::ChannelKeyDerive::derive`].
/// The field is not authenticated; a forged value only selects a key that
/// fails to decrypt.
pub fn read_sequence(envelope_bytes: &[u8]) -> Result<u32, Error> {
    let envelope = DeRecMessage::decode(envelope_bytes).map_err(Error::ProtobufDecode)?;
    Ok(envelope.sequence)
}

/// Read the encrypted `message` field off an envelope, without the channel
/// key.
///
/// This is the part of an envelope an application can key duplicate
/// detection on. It cannot be changed without failing decryption, and every
/// message is sealed under a fresh random nonce, so it is the same for every
/// copy of one message and different for every other message, even one with
/// the same body. The cleartext fields around it (`sequence`, `traceId`)
/// are not authenticated, and protobuf accepts more than one encoding of the
/// same envelope, so a copy can arrive as different bytes: a hash of the raw
/// envelope does not identify a message. How to key on these bytes (as they
/// are, or hashed) and for how long is the application's choice; see the
/// security note on `DeRecProtocol::process`.
///
/// A pairing envelope's `message` holds the sender's ephemeral public key
/// outside the AES-GCM ciphertext; decryption accepts it only at its fixed
/// length and in the one encoding of its point, so that part cannot be
/// changed either.
///
/// The plaintext `PrePair` leg of `HashedKeys` pairing is the exception: its
/// `message` field is not encrypted, so a copy re-encoded inside it reads
/// differently. That leg is not authenticated at all; the contact's nonce is
/// what binds it.
///
/// # Errors
///
/// [`Error::ProtobufDecode`] when the bytes are not an envelope.
pub fn encrypted_payload(envelope_bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let envelope = DeRecMessage::decode(envelope_bytes).map_err(Error::ProtobufDecode)?;
    Ok(envelope.message)
}

/// Decrypt and decode a pairing envelope's payload, returning the protocol
/// version it carries alongside it for the caller to check against the
/// envelope's.
///
/// `pairing_secret` is the key material of the side the envelope is
/// addressed to: the contact creator for a `PairRequest`, the initiator for
/// a `PairResponse`.
///
/// # Errors
///
/// - [`Error::Pairing`] ([`PairingError::PairingEncryption`]) when the
///   payload does not decrypt under `pairing_secret`.
/// - [`Error::ProtobufDecode`] when the plaintext is not a `MessageBody`.
pub fn decode_pairing_payload(
    message_bytes: &[u8],
    pairing_secret: &PairingSecretKeyMaterial,
) -> Result<(MessageBody, (u32, u32)), Error> {
    let decrypted = envelope::decrypt(message_bytes, pairing_secret.ecies_secret_key())
        .map_err(PairingError::PairingEncryption)?;
    MessageBody::decode_versioned(&decrypted).map_err(Error::ProtobufDecode)
}

/// Decrypt and decode a pairing envelope's `message` under the pairing key
/// material it is addressed to, discarding the protocol version it carries;
/// [`decode_pairing_payload`] returns the version for the caller to check.
///
/// # Errors
///
/// - [`Error::Pairing`] ([`PairingError::PairingEncryption`]) when the
///   payload does not decrypt under `pairing_secret`.
/// - [`Error::ProtobufDecode`] when the plaintext is not a `MessageBody`.
pub fn extract_inner_pairing_message(
    message_bytes: &[u8],
    pairing_secret: &PairingSecretKeyMaterial,
) -> Result<MessageBody, Error> {
    let decrypted = envelope::decrypt(message_bytes, pairing_secret.ecies_secret_key())
        .map_err(PairingError::PairingEncryption)?;

    let inner = MessageBody::decode_from_vec(&decrypted).map_err(Error::ProtobufDecode)?;

    Ok(inner)
}

/// Decodes the inner [`MessageBody`] from a plaintext envelope.
///
/// Used by the `HashedKeys` pre-pair leg, where the `message` field of the
/// outer [`DeRecMessage`] envelope carries a serialized `MessageBody`
/// directly — no encryption, because no shared or asymmetric key exists
/// yet at that point in the protocol.
///
/// Counterpart to the plaintext PrePair envelope builder path —
/// see [`crate::pairing::request::produce_pre_pair_request`]
/// and [`crate::pairing::response::produce_pre_pair`] for the
/// producers that emit the bytes this function decodes.
pub fn extract_inner_plaintext_message(message_bytes: &[u8]) -> Result<MessageBody, Error> {
    MessageBody::decode_from_vec(message_bytes).map_err(Error::ProtobufDecode)
}
