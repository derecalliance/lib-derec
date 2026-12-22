// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use crate::derec_message::current_timestamp;
use crate::error::Error;
use crate::pairing::PairingError;
use derec_cryptography::pairing::{
    FingerprintCommitment, PairingContactMessageMaterial, contact_binding_hash,
};
use derec_proto::{ContactMessage, ContactMode, TransportProtocol};
use derec_types::models::ChannelId;

/// Extension trait that attaches structural validation as a method on
/// the proto [`ContactMessage`].
///
/// The proto type lives in [`derec_proto`], so an inherent `impl` is
/// impossible from this crate — this trait sidesteps the orphan rule
/// the same way [`TransportProtocolExt`](super::transport_protocol::TransportProtocolExt) does for
/// [`derec_proto::TransportProtocol`]. Bring the trait into scope
/// (`use derec_primitives::extensions::contact_message::ContactMessageExt as _;`) at every parse
/// boundary that ingests an untrusted `ContactMessage` and call
/// `contact.validate()?` before handing it to protocol code.
pub trait ContactMessageExt {
    /// Structural validator for a decoded [`ContactMessage`]. Enforces
    /// the per-mode field-presence invariants the proto schema
    /// documents but cannot itself express:
    ///
    /// - The declared `contact_mode` must be a known [`ContactMode`]
    ///   value.
    /// - [`ContactMode::InlineKeys`]: `mlkem_encapsulation_key` and
    ///   `ecies_public_key` MUST be present and non-empty, and
    ///   `fingerprint_commitment` MUST be present with exactly 32 bytes;
    ///   `contact_binding_hash` MUST be absent (would mean the contact
    ///   is misshaped — keys present AND a commitment).
    /// - [`ContactMode::HashedKeys`]: both inline-key fields and
    ///   `fingerprint_commitment` MUST be absent, and
    ///   `contact_binding_hash` MUST be present with exactly 48 bytes
    ///   (SHA-384 digest size). `pre_pair_fingerprint_commitment`, when
    ///   present, MUST have exactly 32 bytes; a contact created before the
    ///   field was defined has none.
    /// - [`ContactMode::NoKeys`]: all of `mlkem_encapsulation_key`,
    ///   `ecies_public_key`, `contact_binding_hash` and
    ///   `fingerprint_commitment` MUST be absent. The contact carries
    ///   only `channel_id`, `nonce`, and `transport_protocol`; any
    ///   key-shaped field on a NoKeys contact is a protocol misuse.
    /// - `pre_pair_fingerprint_commitment` MUST be absent in
    ///   [`ContactMode::NoKeys`]. In [`ContactMode::InlineKeys`] it MUST be
    ///   absent or equal to `fingerprint_commitment`: a scanner that fetched
    ///   the keys of a hashed contact handles the completed contact as
    ///   inline.
    ///
    /// The two modes with a PrePair leg receive the fingerprint
    /// commitment with their keys, in the `PrePairResponse`.
    ///
    /// The bidirectional check matters most for `HashedKeys` and
    /// `NoKeys`: a malformed `HashedKeys` contact that carried inline
    /// keys could have its keys consumed downstream without the
    /// binding-hash recomputation that gives the mode its MITM
    /// resistance; a malformed `NoKeys` contact that carried
    /// unauthenticated key material would silently upgrade the flow to
    /// a mode the OOB channel wasn't trusted for.
    ///
    /// # Errors
    ///
    /// - [`PairingError::InvalidContactMessage`] naming the first field
    ///   that breaks the rules above.
    /// - [`PairingError::EmptyTransportUri`] when the contact advertises no
    ///   endpoint.
    fn validate(&self) -> Result<(), Error>;

    /// [`Self::validate`], plus the declared `contact_mode` must be the one
    /// the calling flow expects. A pairing step that accepts only one mode
    /// checks it here, so a contact whose `contact_mode` was altered between
    /// the out-of-band exchange and this point is refused rather than
    /// handled as another mode:
    ///
    /// - producing a pair request requires [`ContactMode::InlineKeys`]: the
    ///   responder needs the keys inline;
    /// - producing a PrePair request, and processing a PrePair response for a
    ///   hashed contact, require [`ContactMode::HashedKeys`]: the keys are
    ///   fetched and checked against the binding hash;
    /// - processing a PrePair response for a no-keys contact requires
    ///   [`ContactMode::NoKeys`]: no key material and no commitment, trust
    ///   rests on the out-of-band channel alone.
    ///
    /// # Errors
    ///
    /// [`PairingError::InvalidContactMessage`] when `contact_mode` is not
    /// `expected`, then any error of [`Self::validate`].
    fn validate_for_mode(&self, expected: ContactMode) -> Result<(), Error>;

    /// Returns `true` when this contact's mode requires a `PrePairRequest`
    /// round-trip before the responder can produce a `PairRequestMessage`.
    ///
    /// - [`ContactMode::HashedKeys`] and [`ContactMode::NoKeys`] return
    ///   `true` — both require the responder to fetch key material via
    ///   `PrePair` before the encrypted pairing handshake can begin.
    /// - [`ContactMode::InlineKeys`] returns `false` — the keys are
    ///   already carried in the contact itself.
    /// - Unknown enum values return `false`; downstream validation
    ///   (e.g. [`Self::validate`]) is responsible for rejecting them.
    fn requires_pre_pair(&self) -> bool;

    /// Build a [`ContactMode::InlineKeys`] [`ContactMessage`] carrying
    /// the given ML-KEM + ECIES public key material verbatim, and the
    /// creator's commitment to the fingerprint nonce it reveals in the
    /// pairing response.
    ///
    /// `own` is every endpoint the contact creator serves, in its own
    /// preference order. It fills `supported_transports` wholesale; callers
    /// reject an empty `own` before constructing a contact.
    ///
    /// Timestamp is stamped with the current wall-clock; callers that
    /// need deterministic timestamps must construct the proto struct
    /// directly.
    fn inline_keys(
        channel_id: ChannelId,
        nonce: u64,
        own: Vec<TransportProtocol>,
        pk: PairingContactMessageMaterial,
        fingerprint_commitment: FingerprintCommitment,
    ) -> ContactMessage;

    /// Build a [`ContactMode::HashedKeys`] [`ContactMessage`]: no key
    /// material inlined, but a SHA-384 commitment (`contact_binding_hash`)
    /// over `(mlkem_encapsulation_key || ecies_public_key || u64_be(nonce)
    /// || u64_be(channel_id))` so the scanner can verify keys received
    /// later via `PrePair` against the commitment.
    ///
    /// The creator's fingerprint commitment goes in
    /// `pre_pair_fingerprint_commitment`, so the scanner can also refuse a
    /// `PrePair` response carrying any other commitment.
    ///
    /// `own` is outside the binding hash.
    ///
    /// Timestamp is stamped with the current wall-clock.
    ///
    /// # Errors
    ///
    /// [`PairingError::ContactMessageKeygen`] if either public key in `pk`
    /// does not have the size the protocol fixes.
    fn hashed_keys(
        channel_id: ChannelId,
        nonce: u64,
        own: Vec<TransportProtocol>,
        pk: &PairingContactMessageMaterial,
        fingerprint_commitment: FingerprintCommitment,
    ) -> Result<ContactMessage, Error>;

    /// Build a [`ContactMode::NoKeys`] [`ContactMessage`]: no key
    /// material and no commitment — only `channel_id`, `nonce`, and
    /// `transport_protocol`. The contact creator generates key material
    /// on the fly when the corresponding `PrePairRequest` arrives; the
    /// scanner accepts the returned keys without cryptographic
    /// verification.
    ///
    /// Trust rests entirely on the out-of-band delivery channel being
    /// fully trusted. Applications MUST rate-limit inbound
    /// `PrePairRequest`s per channel and expire outstanding NoKeys
    /// contacts on a short timer.
    ///
    /// Timestamp is stamped with the current wall-clock.
    fn no_keys(channel_id: ChannelId, nonce: u64, own: Vec<TransportProtocol>) -> ContactMessage;
}

impl ContactMessageExt for ContactMessage {
    fn validate(&self) -> Result<(), Error> {
        let mode = ContactMode::try_from(self.contact_mode).map_err(|_| {
            #[cfg(feature = "logging")]
            tracing::warn!(
                contact_mode = self.contact_mode,
                "unknown contact_mode value"
            );
            PairingError::InvalidContactMessage("unknown contact_mode value")
        })?;

        let mlkem_present = self
            .mlkem_encapsulation_key
            .as_ref()
            .is_some_and(|v| !v.is_empty());
        let ecies_present = self
            .ecies_public_key
            .as_ref()
            .is_some_and(|v| !v.is_empty());
        let hash_present = self
            .contact_binding_hash
            .as_ref()
            .is_some_and(|v| !v.is_empty());
        let commitment = self.fingerprint_commitment.as_deref();
        let pre_pair_commitment = self.pre_pair_fingerprint_commitment.as_deref();

        match mode {
            ContactMode::InlineKeys => {
                check_inline_keys_fields(mlkem_present, ecies_present, hash_present)?;
                check_fingerprint_commitment(commitment)?;
                check_completed_pre_pair_commitment(pre_pair_commitment, commitment)?;
            }
            ContactMode::HashedKeys => {
                check_hashed_keys_fields(
                    mlkem_present,
                    ecies_present,
                    self.contact_binding_hash.as_deref(),
                )?;
                check_no_fingerprint_commitment(commitment)?;
                check_pre_pair_commitment(pre_pair_commitment)?;
            }
            ContactMode::NoKeys => {
                check_no_keys_fields(mlkem_present, ecies_present, hash_present)?;
                check_no_fingerprint_commitment(commitment)?;
                check_no_pre_pair_commitment(pre_pair_commitment)?;
            }
        }

        if self.supported_transports.is_empty() {
            #[cfg(feature = "logging")]
            tracing::warn!("contact advertises no usable transport endpoint");

            return Err(PairingError::EmptyTransportUri.into());
        }

        Ok(())
    }

    fn validate_for_mode(&self, expected: ContactMode) -> Result<(), Error> {
        if self.contact_mode != expected as i32 {
            #[cfg(feature = "logging")]
            tracing::warn!(
                contact_mode = self.contact_mode,
                expected = expected as i32,
                "contact_mode mismatch"
            );

            return Err(PairingError::InvalidContactMessage(match expected {
                ContactMode::InlineKeys => "expected INLINE_KEYS contact mode",
                ContactMode::HashedKeys => "expected HASHED_KEYS contact mode",
                ContactMode::NoKeys => "expected NO_KEYS contact mode",
            })
            .into());
        }

        self.validate()
    }

    fn requires_pre_pair(&self) -> bool {
        self.contact_mode == ContactMode::HashedKeys as i32
            || self.contact_mode == ContactMode::NoKeys as i32
    }

    fn inline_keys(
        channel_id: ChannelId,
        nonce: u64,
        own: Vec<TransportProtocol>,
        pk: PairingContactMessageMaterial,
        fingerprint_commitment: FingerprintCommitment,
    ) -> ContactMessage {
        ContactMessage {
            channel_id: channel_id.into(),
            contact_mode: ContactMode::InlineKeys as i32,
            mlkem_encapsulation_key: Some(pk.mlkem_encapsulation_key),
            ecies_public_key: Some(pk.ecies_public_key),
            contact_binding_hash: None,
            nonce,
            timestamp: Some(current_timestamp()),
            supported_transports: own,
            fingerprint_commitment: Some(fingerprint_commitment.to_vec()),
            pre_pair_fingerprint_commitment: None,
        }
    }

    fn hashed_keys(
        channel_id: ChannelId,
        nonce: u64,
        own: Vec<TransportProtocol>,
        pk: &PairingContactMessageMaterial,
        fingerprint_commitment: FingerprintCommitment,
    ) -> Result<ContactMessage, Error> {
        let binding_hash = contact_binding_hash(
            &pk.mlkem_encapsulation_key,
            &pk.ecies_public_key,
            nonce,
            channel_id.into(),
        )
        .map_err(|source| PairingError::ContactMessageKeygen { source })?;

        Ok(ContactMessage {
            channel_id: channel_id.into(),
            contact_mode: ContactMode::HashedKeys as i32,
            mlkem_encapsulation_key: None,
            ecies_public_key: None,
            contact_binding_hash: Some(binding_hash.to_vec()),
            nonce,
            timestamp: Some(current_timestamp()),
            supported_transports: own,
            fingerprint_commitment: None,
            pre_pair_fingerprint_commitment: Some(fingerprint_commitment.to_vec()),
        })
    }

    fn no_keys(channel_id: ChannelId, nonce: u64, own: Vec<TransportProtocol>) -> ContactMessage {
        ContactMessage {
            channel_id: channel_id.into(),
            contact_mode: ContactMode::NoKeys as i32,
            mlkem_encapsulation_key: None,
            ecies_public_key: None,
            contact_binding_hash: None,
            nonce,
            timestamp: Some(current_timestamp()),
            supported_transports: own,
            fingerprint_commitment: None,
            pre_pair_fingerprint_commitment: None,
        }
    }
}

/// [`ContactMode::InlineKeys`]: both keys inline, no binding hash.
fn check_inline_keys_fields(
    mlkem_present: bool,
    ecies_present: bool,
    hash_present: bool,
) -> Result<(), Error> {
    if !mlkem_present {
        return Err(PairingError::InvalidContactMessage(
            "inline_keys contact missing mlkem_encapsulation_key",
        )
        .into());
    }
    if !ecies_present {
        return Err(PairingError::InvalidContactMessage(
            "inline_keys contact missing ecies_public_key",
        )
        .into());
    }
    if hash_present {
        return Err(PairingError::InvalidContactMessage(
            "inline_keys contact must not carry contact_binding_hash",
        )
        .into());
    }
    Ok(())
}

/// [`ContactMode::HashedKeys`]: no inline keys, and a SHA-384 binding hash.
fn check_hashed_keys_fields(
    mlkem_present: bool,
    ecies_present: bool,
    contact_binding_hash: Option<&[u8]>,
) -> Result<(), Error> {
    const BINDING_HASH_LEN: usize = 48;
    if mlkem_present || ecies_present {
        return Err(PairingError::InvalidContactMessage(
            "hashed_keys contact must not carry inline keys",
        )
        .into());
    }
    let hash = contact_binding_hash.filter(|h| !h.is_empty()).ok_or(
        PairingError::InvalidContactMessage("hashed_keys contact missing contact_binding_hash"),
    )?;
    if hash.len() != BINDING_HASH_LEN {
        return Err(PairingError::InvalidContactMessage(
            "hashed_keys contact_binding_hash is not a SHA-384 digest",
        )
        .into());
    }
    Ok(())
}

/// [`ContactMode::InlineKeys`]: the fingerprint commitment travels with the
/// keys, so it is present and is a SHA-256 digest.
fn check_fingerprint_commitment(commitment: Option<&[u8]>) -> Result<(), Error> {
    const COMMITMENT_LEN: usize = 32;
    match commitment {
        Some(c) if c.len() == COMMITMENT_LEN => Ok(()),
        Some(_) => Err(PairingError::InvalidContactMessage(
            "inline_keys fingerprint_commitment is not a SHA-256 digest",
        )
        .into()),
        None => Err(PairingError::InvalidContactMessage(
            "inline_keys contact missing fingerprint_commitment",
        )
        .into()),
    }
}

/// [`ContactMode::HashedKeys`] and [`ContactMode::NoKeys`]: the commitment
/// arrives in the `PrePairResponse`, with the keys, never in the contact.
fn check_no_fingerprint_commitment(commitment: Option<&[u8]>) -> Result<(), Error> {
    if commitment.is_some() {
        return Err(PairingError::InvalidContactMessage(
            "only an inline_keys contact carries fingerprint_commitment",
        )
        .into());
    }
    Ok(())
}

/// [`ContactMode::HashedKeys`]: the creator's commitment, when the contact
/// carries one, is a SHA-256 digest.
fn check_pre_pair_commitment(commitment: Option<&[u8]>) -> Result<(), Error> {
    const COMMITMENT_LEN: usize = 32;
    match commitment {
        Some(c) if c.len() != COMMITMENT_LEN => Err(PairingError::InvalidContactMessage(
            "hashed_keys pre_pair_fingerprint_commitment is not a SHA-256 digest",
        )
        .into()),
        _ => Ok(()),
    }
}

/// [`ContactMode::InlineKeys`]: a hashed contact whose keys have been
/// fetched may keep its commitment, which is then the one it carries inline.
fn check_completed_pre_pair_commitment(
    pre_pair_commitment: Option<&[u8]>,
    commitment: Option<&[u8]>,
) -> Result<(), Error> {
    match pre_pair_commitment {
        Some(c) if Some(c) != commitment => Err(PairingError::InvalidContactMessage(
            "inline_keys pre_pair_fingerprint_commitment differs from fingerprint_commitment",
        )
        .into()),
        _ => Ok(()),
    }
}

/// [`ContactMode::NoKeys`]: the creator has no keys to commit to until the
/// `PrePairRequest` arrives.
fn check_no_pre_pair_commitment(commitment: Option<&[u8]>) -> Result<(), Error> {
    if commitment.is_some() {
        return Err(PairingError::InvalidContactMessage(
            "no_keys contact must not carry pre_pair_fingerprint_commitment",
        )
        .into());
    }
    Ok(())
}

/// [`ContactMode::NoKeys`]: no key material and no binding hash.
fn check_no_keys_fields(
    mlkem_present: bool,
    ecies_present: bool,
    hash_present: bool,
) -> Result<(), Error> {
    if mlkem_present || ecies_present {
        return Err(PairingError::InvalidContactMessage(
            "no_keys contact must not carry inline keys",
        )
        .into());
    }
    if hash_present {
        return Err(PairingError::InvalidContactMessage(
            "no_keys contact must not carry contact_binding_hash",
        )
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    use derec_proto::Protocol;
    use prost_types::Timestamp;

    fn ts(seconds: i64) -> Timestamp {
        Timestamp { seconds, nanos: 0 }
    }

    fn well_formed_inline_keys_contact() -> ContactMessage {
        ContactMessage {
            channel_id: 42,
            contact_mode: ContactMode::InlineKeys as i32,
            mlkem_encapsulation_key: Some(vec![1; 1184]),
            ecies_public_key: Some(vec![2; 33]),
            contact_binding_hash: None,
            nonce: 0xCAFE_BABE,
            timestamp: Some(ts(1_700_000_000)),
            supported_transports: vec![TransportProtocol {
                uri: "https://relay.example/alice".to_owned(),
                protocol: Protocol::Https.into(),
            }],
            fingerprint_commitment: Some(vec![3; 32]),
            pre_pair_fingerprint_commitment: None,
        }
    }

    fn well_formed_hashed_keys_contact() -> ContactMessage {
        ContactMessage {
            channel_id: 42,
            contact_mode: ContactMode::HashedKeys as i32,
            mlkem_encapsulation_key: None,
            ecies_public_key: None,
            contact_binding_hash: Some(vec![0xAB; 48]),
            nonce: 0xDEAD_BEEF,
            timestamp: Some(ts(1_700_000_000)),
            supported_transports: vec![TransportProtocol {
                uri: "https://relay.example/alice/ephemeral".to_owned(),
                protocol: Protocol::Https.into(),
            }],
            fingerprint_commitment: None,
            pre_pair_fingerprint_commitment: Some(vec![4; 32]),
        }
    }

    fn well_formed_no_keys_contact() -> ContactMessage {
        ContactMessage {
            channel_id: 1234,
            contact_mode: ContactMode::NoKeys as i32,
            mlkem_encapsulation_key: None,
            ecies_public_key: None,
            contact_binding_hash: None,
            nonce: 4321,
            timestamp: Some(ts(1_700_000_000)),
            supported_transports: vec![TransportProtocol {
                uri: "https://institution.example/pair".to_owned(),
                protocol: Protocol::Https.into(),
            }],
            fingerprint_commitment: None,
            pre_pair_fingerprint_commitment: None,
        }
    }

    fn assert_invalid_contact(result: Result<(), Error>, expected: &'static str) {
        match result {
            Err(Error::Pairing(PairingError::InvalidContactMessage(m))) => {
                assert_eq!(m, expected, "wrong InvalidContactMessage payload")
            }
            other => panic!("expected InvalidContactMessage({expected:?}), got {other:?}"),
        }
    }

    #[test]
    fn validate_accepts_well_formed_inline_keys() {
        well_formed_inline_keys_contact()
            .validate()
            .expect("well-formed inline_keys must pass");
    }

    #[test]
    fn validate_accepts_well_formed_hashed_keys() {
        well_formed_hashed_keys_contact()
            .validate()
            .expect("well-formed hashed_keys must pass");
    }

    #[test]
    fn validate_accepts_well_formed_no_keys() {
        well_formed_no_keys_contact()
            .validate()
            .expect("well-formed no_keys must pass");
    }

    #[test]
    fn validate_rejects_unknown_contact_mode() {
        let mut c = well_formed_inline_keys_contact();
        c.contact_mode = 7;
        assert_invalid_contact(c.validate(), "unknown contact_mode value");
    }

    #[test]
    fn validate_rejects_inline_missing_mlkem_key() {
        let mut c = well_formed_inline_keys_contact();
        c.mlkem_encapsulation_key = None;
        assert_invalid_contact(
            c.validate(),
            "inline_keys contact missing mlkem_encapsulation_key",
        );
    }

    #[test]
    fn validate_rejects_inline_missing_ecies_key() {
        let mut c = well_formed_inline_keys_contact();
        c.ecies_public_key = None;
        assert_invalid_contact(c.validate(), "inline_keys contact missing ecies_public_key");
    }

    #[test]
    fn validate_rejects_inline_with_binding_hash() {
        let mut c = well_formed_inline_keys_contact();
        c.contact_binding_hash = Some(vec![0xCD; 48]);
        assert_invalid_contact(
            c.validate(),
            "inline_keys contact must not carry contact_binding_hash",
        );
    }

    #[test]
    fn validate_rejects_hashed_with_inline_keys() {
        let mut c = well_formed_hashed_keys_contact();
        c.mlkem_encapsulation_key = Some(vec![1; 1184]);
        assert_invalid_contact(
            c.validate(),
            "hashed_keys contact must not carry inline keys",
        );
    }

    #[test]
    fn validate_rejects_hashed_missing_binding_hash() {
        let mut c = well_formed_hashed_keys_contact();
        c.contact_binding_hash = None;
        assert_invalid_contact(
            c.validate(),
            "hashed_keys contact missing contact_binding_hash",
        );
    }

    #[test]
    fn validate_rejects_hashed_empty_binding_hash() {
        let mut c = well_formed_hashed_keys_contact();
        c.contact_binding_hash = Some(Vec::new());
        assert_invalid_contact(
            c.validate(),
            "hashed_keys contact missing contact_binding_hash",
        );
    }

    #[test]
    fn validate_rejects_hashed_wrong_hash_length() {
        let mut c = well_formed_hashed_keys_contact();
        c.contact_binding_hash = Some(vec![0xAB; 32]);
        assert_invalid_contact(
            c.validate(),
            "hashed_keys contact_binding_hash is not a SHA-384 digest",
        );
    }

    #[test]
    fn validate_rejects_no_keys_with_mlkem_key() {
        let mut c = well_formed_no_keys_contact();
        c.mlkem_encapsulation_key = Some(vec![1; 1184]);
        assert_invalid_contact(c.validate(), "no_keys contact must not carry inline keys");
    }

    #[test]
    fn validate_rejects_no_keys_with_ecies_key() {
        let mut c = well_formed_no_keys_contact();
        c.ecies_public_key = Some(vec![2; 33]);
        assert_invalid_contact(c.validate(), "no_keys contact must not carry inline keys");
    }

    #[test]
    fn validate_rejects_no_keys_with_binding_hash() {
        let mut c = well_formed_no_keys_contact();
        c.contact_binding_hash = Some(vec![0xAB; 48]);
        assert_invalid_contact(
            c.validate(),
            "no_keys contact must not carry contact_binding_hash",
        );
    }

    #[test]
    fn validate_rejects_inline_missing_fingerprint_commitment() {
        let mut c = well_formed_inline_keys_contact();
        c.fingerprint_commitment = None;
        assert_invalid_contact(
            c.validate(),
            "inline_keys contact missing fingerprint_commitment",
        );
    }

    #[test]
    fn validate_rejects_inline_short_fingerprint_commitment() {
        let mut c = well_formed_inline_keys_contact();
        c.fingerprint_commitment = Some(vec![3; 31]);
        assert_invalid_contact(
            c.validate(),
            "inline_keys fingerprint_commitment is not a SHA-256 digest",
        );
    }

    #[test]
    fn validate_rejects_hashed_with_fingerprint_commitment() {
        let mut c = well_formed_hashed_keys_contact();
        c.fingerprint_commitment = Some(vec![3; 32]);
        assert_invalid_contact(
            c.validate(),
            "only an inline_keys contact carries fingerprint_commitment",
        );
    }

    #[test]
    fn validate_rejects_no_keys_with_fingerprint_commitment() {
        let mut c = well_formed_no_keys_contact();
        c.fingerprint_commitment = Some(vec![3; 32]);
        assert_invalid_contact(
            c.validate(),
            "only an inline_keys contact carries fingerprint_commitment",
        );
    }

    #[test]
    fn validate_accepts_hashed_without_pre_pair_fingerprint_commitment() {
        let mut c = well_formed_hashed_keys_contact();
        c.pre_pair_fingerprint_commitment = None;
        c.validate()
            .expect("a contact created before the field was defined has none");
    }

    #[test]
    fn validate_rejects_hashed_short_pre_pair_fingerprint_commitment() {
        let mut c = well_formed_hashed_keys_contact();
        c.pre_pair_fingerprint_commitment = Some(vec![4; 31]);
        assert_invalid_contact(
            c.validate(),
            "hashed_keys pre_pair_fingerprint_commitment is not a SHA-256 digest",
        );
    }

    #[test]
    fn validate_rejects_no_keys_with_pre_pair_fingerprint_commitment() {
        let mut c = well_formed_no_keys_contact();
        c.pre_pair_fingerprint_commitment = Some(vec![4; 32]);
        assert_invalid_contact(
            c.validate(),
            "no_keys contact must not carry pre_pair_fingerprint_commitment",
        );
    }

    #[test]
    fn validate_accepts_inline_with_the_same_pre_pair_fingerprint_commitment() {
        let mut c = well_formed_inline_keys_contact();
        c.pre_pair_fingerprint_commitment = c.fingerprint_commitment.clone();
        c.validate()
            .expect("a completed hashed contact keeps the commitment it carries inline");
    }

    #[test]
    fn validate_rejects_inline_with_another_pre_pair_fingerprint_commitment() {
        let mut c = well_formed_inline_keys_contact();
        c.pre_pair_fingerprint_commitment = Some(vec![4; 32]);
        assert_invalid_contact(
            c.validate(),
            "inline_keys pre_pair_fingerprint_commitment differs from fingerprint_commitment",
        );
    }
}
