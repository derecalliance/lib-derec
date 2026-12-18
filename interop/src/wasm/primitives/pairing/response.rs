// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use super::{
    CommunicationInfo, ContactMessage, PairRequestMessage, PairResponseMessage,
    PrePairRequestMessage, PrePairResponseMessage, TransportProtocol,
    deserialize_pairing_secret_key_material, serialize_pairing_secret_key_material,
};
use crate::wasm::{
    primitives::helpers::{from_js, parse_shared_key, to_js},
    ts_bindings_utils::{js_error_from_lib, u64_arg},
};
use derec_cryptography::pairing::PairingSecretKeyMaterial;
use derec_library::{
    primitives::Error as PrimitivesError,
    primitives::pairing::{self, response},
    transport::TransportPolicy,
    types::ChannelId,
};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

#[derive(Serialize, Deserialize)]
pub struct ProduceResult {
    #[serde(with = "serde_bytes")]
    pub envelope: Vec<u8>,
    /// Every endpoint the requester advertised, in the order it offered
    /// them. The application chooses which to dial.
    pub peer_transports: Vec<TransportProtocol>,
    #[serde(with = "serde_bytes")]
    pub shared_key: Vec<u8>,
    /// Post-handshake rekey channel id the responder is committing to.
    /// Callers MUST atomically rename their local channel record from the
    /// pre-rekey id (the one passed to `pairing_response_produce`) to this
    /// value as part of accepting the response.
    pub channel_id: u64,
}

#[derive(Serialize, Deserialize)]
pub struct ExtractResult {
    pub response: PairResponseMessage,
}

#[derive(Serialize, Deserialize)]
pub struct ProcessResult {
    #[serde(with = "serde_bytes")]
    pub shared_key: Vec<u8>,
    /// Post-handshake rekey channel id — already validated against the
    /// caller's own derivation. Callers MUST atomically rename their local
    /// channel record from the pre-rekey id (the one in the contact) to
    /// this value.
    pub channel_id: u64,
}

/// [`response::produce`] or its legacy twin.
type ProduceResponse = fn(
    ChannelId,
    &derec_proto::PairRequestMessage,
    &PairingSecretKeyMaterial,
    Option<derec_proto::CommunicationInfo>,
    Option<derec_proto::ParameterRange>,
    TransportPolicy,
) -> Result<response::ProduceResult, PrimitivesError>;

/// [`response::process`] or its legacy twin.
type ProcessResponse = fn(
    &derec_proto::ContactMessage,
    &derec_proto::PairResponseMessage,
    &PairingSecretKeyMaterial,
    Option<&derec_proto::ParameterRange>,
) -> Result<response::ProcessResult, PrimitivesError>;

/// The handshake key combines the ML-KEM and ECDH shared secrets by binding
/// the ciphertexts; answer a requester that speaks a protocol version before
/// 1.0 with `pairing_response_produce_legacy`.
#[wasm_bindgen(js_name = "pairing_response_produce")]
pub fn produce(
    channel_id: i128,
    request: JsValue,
    secret_key: &[u8],
    communication_info: JsValue,
    parameter_range: JsValue,
    unsafe_connection: bool,
) -> Result<JsValue, JsValue> {
    produce_with(
        response::produce,
        channel_id,
        request,
        secret_key,
        communication_info,
        parameter_range,
        unsafe_connection,
    )
}

/// `pairing_response_produce` for a requester that speaks a protocol version
/// before 1.0: the handshake key is the ML-KEM shared secret XOR the ECDH
/// shared secret, the only combiner those versions know.
///
/// Deprecated: removed once protocol versions before 1.0 are no longer
/// supported.
#[wasm_bindgen(js_name = "pairing_response_produce_legacy")]
pub fn produce_legacy(
    channel_id: i128,
    request: JsValue,
    secret_key: &[u8],
    communication_info: JsValue,
    parameter_range: JsValue,
    unsafe_connection: bool,
) -> Result<JsValue, JsValue> {
    #[allow(deprecated)]
    let produce: ProduceResponse = response::produce_legacy;
    produce_with(
        produce,
        channel_id,
        request,
        secret_key,
        communication_info,
        parameter_range,
        unsafe_connection,
    )
}

fn produce_with(
    produce: ProduceResponse,
    channel_id: i128,
    request: JsValue,
    secret_key: &[u8],
    communication_info: JsValue,
    parameter_range: JsValue,
    unsafe_connection: bool,
) -> Result<JsValue, JsValue> {
    let channel_id = u64_arg(channel_id, "channel_id")?;
    let pairing_sk = deserialize_pairing_secret_key_material(secret_key)?;
    let request: PairRequestMessage = from_js(request)?;
    let request_proto: derec_proto::PairRequestMessage = request.into();
    let communication_info: Option<CommunicationInfo> =
        if communication_info.is_null() || communication_info.is_undefined() {
            None
        } else {
            Some(from_js(communication_info)?)
        };
    let communication_info_proto: Option<derec_proto::CommunicationInfo> =
        communication_info.map(Into::into);
    let parameter_range_proto = super::optional_parameter_range(parameter_range)?;

    let result = produce(
        ChannelId(channel_id),
        &request_proto,
        &pairing_sk,
        communication_info_proto,
        parameter_range_proto,
        TransportPolicy::new(unsafe_connection),
    )
    .map_err(js_error_from_lib)?;

    to_js(&ProduceResult {
        envelope: result.envelope,
        peer_transports: result.peer_transports.into_iter().map(Into::into).collect(),
        shared_key: result.shared_key.as_bytes().to_vec(),
        channel_id: result.channel_id.into(),
    })
}

#[wasm_bindgen(js_name = "pairing_response_extract")]
pub fn extract(envelope_bytes: &[u8], secret_key: &[u8]) -> Result<JsValue, JsValue> {
    let pairing_sk = deserialize_pairing_secret_key_material(secret_key)?;
    let result = response::extract(envelope_bytes, pairing_sk.ecies_secret_key())
        .map_err(js_error_from_lib)?;
    to_js(&ExtractResult {
        response: result.response.into(),
    })
}

/// The handshake key combines the ML-KEM and ECDH shared secrets by binding
/// the ciphertexts; finish a pairing with a contact creator that speaks a
/// protocol version before 1.0 with `pairing_response_process_legacy`.
#[wasm_bindgen(js_name = "pairing_response_process")]
pub fn process(
    contact_message: JsValue,
    response: JsValue,
    secret_key: &[u8],
    parameter_range: JsValue,
) -> Result<JsValue, JsValue> {
    process_with(
        response::process,
        contact_message,
        response,
        secret_key,
        parameter_range,
    )
}

/// `pairing_response_process` for a contact creator that speaks a protocol
/// version before 1.0: the handshake key is the ML-KEM shared secret XOR the
/// ECDH shared secret, the only combiner those versions know.
///
/// Deprecated: removed once protocol versions before 1.0 are no longer
/// supported.
#[wasm_bindgen(js_name = "pairing_response_process_legacy")]
pub fn process_legacy(
    contact_message: JsValue,
    response: JsValue,
    secret_key: &[u8],
    parameter_range: JsValue,
) -> Result<JsValue, JsValue> {
    #[allow(deprecated)]
    let process: ProcessResponse = response::process_legacy;
    process_with(
        process,
        contact_message,
        response,
        secret_key,
        parameter_range,
    )
}

fn process_with(
    process: ProcessResponse,
    contact_message: JsValue,
    response: JsValue,
    secret_key: &[u8],
    parameter_range: JsValue,
) -> Result<JsValue, JsValue> {
    let pairing_sk = deserialize_pairing_secret_key_material(secret_key)?;
    let contact_message: ContactMessage = from_js(contact_message)?;
    let contact_message_proto: derec_proto::ContactMessage = contact_message.into();
    let response: PairResponseMessage = from_js(response)?;
    let response_proto: derec_proto::PairResponseMessage = response.into();
    let parameter_range = super::optional_parameter_range(parameter_range)?;

    let result = process(
        &contact_message_proto,
        &response_proto,
        &pairing_sk,
        parameter_range.as_ref(),
    )
    .map_err(js_error_from_lib)?;

    to_js(&ProcessResult {
        shared_key: result.shared_key.as_bytes().to_vec(),
        channel_id: result.channel_id.into(),
    })
}

#[derive(Serialize, Deserialize)]
pub struct ProducePrePairResult {
    #[serde(with = "serde_bytes")]
    pub envelope: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
pub struct ProducePrePairNoKeysResult {
    #[serde(with = "serde_bytes")]
    pub envelope: Vec<u8>,
    /// The secret key material generated for this pairing. The caller MUST
    /// persist it: the `PairRequestMessage` that follows is encrypted to it.
    #[serde(with = "serde_bytes")]
    pub secret_key_material: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
pub struct PrePairExtractResult {
    pub response: PrePairResponseMessage,
}

#[derive(Serialize, Deserialize)]
pub struct ProcessPrePairResult {
    #[serde(with = "serde_bytes")]
    pub mlkem_encapsulation_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub ecies_public_key: Vec<u8>,
    pub nonce: u64,
    /// The creator's commitment to its fingerprint nonce. Carry it into the
    /// contact the pair request is built from, alongside the two keys.
    #[serde(with = "serde_bytes")]
    pub fingerprint_commitment: Vec<u8>,
}

/// Contact-creator side: publish the actual public keys back to the scanner.
#[wasm_bindgen(js_name = "pairing_response_produce_pre_pair")]
pub fn produce_pre_pair(
    channel_id: i128,
    request: JsValue,
    secret_key: &[u8],
) -> Result<JsValue, JsValue> {
    let channel_id = u64_arg(channel_id, "channel_id")?;
    let pairing_sk = deserialize_pairing_secret_key_material(secret_key)?;
    let request: PrePairRequestMessage = from_js(request)?;
    let request_proto: derec_proto::PrePairRequestMessage = request.into();

    let result = response::produce_pre_pair(ChannelId(channel_id), &request_proto, &pairing_sk)
        .map_err(js_error_from_lib)?;

    to_js(&ProducePrePairResult {
        envelope: result.envelope,
    })
}

/// Contact-creator side of a `NO_KEYS` pairing: generate key material and
/// answer the `PrePairRequest` with its public half.
///
/// The caller MUST first match the request's `nonce` against the contact it
/// issued, and MUST keep the resulting channel unusable until both sides
/// confirm `pairing_fingerprint` out of band.
#[wasm_bindgen(js_name = "pairing_response_produce_pre_pair_no_keys")]
pub fn produce_pre_pair_no_keys(channel_id: i128, request: JsValue) -> Result<JsValue, JsValue> {
    let channel_id = u64_arg(channel_id, "channel_id")?;
    let request: PrePairRequestMessage = from_js(request)?;
    let request_proto: derec_proto::PrePairRequestMessage = request.into();

    let result = response::produce_pre_pair_no_keys(ChannelId(channel_id), &request_proto)
        .map_err(js_error_from_lib)?;

    to_js(&ProducePrePairNoKeysResult {
        envelope: result.envelope,
        secret_key_material: serialize_pairing_secret_key_material(
            &result.pairing_secret_key_material,
        )?,
    })
}

/// Scanner-side: decode the inbound plaintext `PrePairResponse` envelope.
#[wasm_bindgen(js_name = "pairing_response_extract_pre_pair")]
pub fn extract_pre_pair(envelope_bytes: &[u8]) -> Result<JsValue, JsValue> {
    let result = response::extract_pre_pair(envelope_bytes).map_err(js_error_from_lib)?;
    to_js(&PrePairExtractResult {
        response: result.response.into(),
    })
}

/// Scanner-side: validate the `PrePairResponse` against the contact's
/// SHA-384 binding hash. Returns the validated keys + nonce on match.
#[wasm_bindgen(js_name = "pairing_response_process_pre_pair")]
pub fn process_pre_pair(contact_message: JsValue, response: JsValue) -> Result<JsValue, JsValue> {
    let contact_message: ContactMessage = from_js(contact_message)?;
    let contact_message_proto: derec_proto::ContactMessage = contact_message.into();
    let response: PrePairResponseMessage = from_js(response)?;
    let response_proto: derec_proto::PrePairResponseMessage = response.into();

    let result = response::process_pre_pair(&contact_message_proto, &response_proto)
        .map_err(js_error_from_lib)?;

    to_js(&ProcessPrePairResult {
        mlkem_encapsulation_key: result.mlkem_encapsulation_key,
        ecies_public_key: result.ecies_public_key,
        nonce: result.nonce,
        fingerprint_commitment: result.fingerprint_commitment,
    })
}

/// Scanner side of a `NO_KEYS` pairing: accept the contact creator's public
/// keys. There is no binding hash to check them against, so the channel this
/// leads to MUST stay unusable until both sides confirm `pairing_fingerprint`
/// out of band.
#[wasm_bindgen(js_name = "pairing_response_process_pre_pair_no_keys")]
pub fn process_pre_pair_no_keys(
    contact_message: JsValue,
    response: JsValue,
) -> Result<JsValue, JsValue> {
    let contact_message: ContactMessage = from_js(contact_message)?;
    let contact_message_proto: derec_proto::ContactMessage = contact_message.into();
    let response: PrePairResponseMessage = from_js(response)?;
    let response_proto: derec_proto::PrePairResponseMessage = response.into();

    let result = response::process_pre_pair_no_keys(&contact_message_proto, &response_proto)
        .map_err(js_error_from_lib)?;

    to_js(&ProcessPrePairResult {
        mlkem_encapsulation_key: result.mlkem_encapsulation_key,
        ecies_public_key: result.ecies_public_key,
        nonce: result.nonce,
        fingerprint_commitment: result.fingerprint_commitment,
    })
}

/// The human-readable fingerprint of a pairing's shared key. Both ends derive
/// the same value; comparing it out of band confirms the pairing.
#[wasm_bindgen(js_name = "pairing_fingerprint")]
pub fn fingerprint(shared_key: &[u8]) -> Result<String, JsValue> {
    let shared_key = parse_shared_key(shared_key)?;
    Ok(pairing::fingerprint(&shared_key))
}
