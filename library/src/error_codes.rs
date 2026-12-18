// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The error vocabulary every binding reports.
//!
//! A library [`crate::Error`] is classified once, here, into a [`Category`]
//! (the layer or flow that failed) and a [`Code`] (the specific reason). The
//! C ABI carries the numeric discriminants; WASM carries the names. Both come
//! from this table, so the same failure reads the same in every SDK, and so
//! does the code a [`DeRecEvent::RequestFailed`](crate::protocol::DeRecEvent::RequestFailed)
//! carries.
//!
//! Errors a binding raises itself, before a value reaches the library, are
//! outside this table's library categories: the C ABI reports them under
//! [`Category::Ffi`] with the `ffi_*` codes, and WASM under its own `wasm`
//! category.

use crate::Error;
use crate::error::{
    DiscoveryError, PairingError, RecoveryError, SharingError, UnpairingError, VerificationError,
};
use crate::protocol::{SecretKind, SecretStoreError};

macro_rules! vocabulary {
    ($(#[$meta:meta])* $enum:ident { $($variant:ident = $value:literal => $name:literal,)* }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(i32)]
        pub enum $enum {
            $($variant = $value,)*
        }

        impl $enum {
            /// Every member, in discriminant order.
            pub const ALL: &'static [$enum] = &[$($enum::$variant,)*];

            /// The lowercase snake_case name every binding reports.
            pub fn name(self) -> &'static str {
                match self {
                    $($enum::$variant => $name,)*
                }
            }

            /// [`Self::name`], NUL-terminated for the C ABI.
            pub fn c_name(self) -> &'static str {
                match self {
                    $($enum::$variant => concat!($name, "\0"),)*
                }
            }

            /// The member with this discriminant, if any.
            pub fn from_i32(value: i32) -> Option<Self> {
                match value {
                    $($value => Some($enum::$variant),)*
                    _ => None,
                }
            }
        }
    };
}

vocabulary! {
    /// The layer or flow an error came from.
    Category {
        Ok = 0 => "ok",
        Ffi = 1 => "ffi",
        Pairing = 2 => "pairing",
        Sharing = 3 => "sharing",
        Recovery = 4 => "recovery",
        Verification = 5 => "verification",
        Discovery = 6 => "discovery",
        Unpairing = 7 => "unpairing",
        DeRecMessage = 8 => "derec_message",
        SecretStore = 9 => "secret_store",
        ChannelStore = 10 => "channel_store",
        ShareStore = 11 => "share_store",
        InvalidInput = 12 => "input",
        Protobuf = 13 => "protobuf",
        Invariant = 14 => "invariant",
        StateStore = 15 => "state_store",
        Transport = 16 => "transport",
    }
}

vocabulary! {
    /// The specific reason for an error. Codes are global: one value means
    /// the same thing in every category.
    Code {
        Ok = 0 => "ok",
        NonOkStatus = 1 => "non_ok_status",
        VersionMismatch = 2 => "version_mismatch",
        Invariant = 3 => "invariant",
        InvalidInput = 4 => "invalid_input",
        ProtobufDecode = 5 => "protobuf_decode",
        ProtobufEncode = 6 => "protobuf_encode",
        ProtocolViolation = 7 => "protocol_violation",
        StoreError = 8 => "store_error",
        BuilderError = 9 => "builder_error",
        MissingSharedKey = 10 => "missing_shared_key",
        RoleMismatch = 11 => "role_mismatch",
        ReplicaIdNotConfigured = 12 => "replica_id_not_configured",
        ChannelAlreadyPaired = 13 => "channel_already_paired",
        AlreadyRestored = 14 => "already_restored",
        RestoreConflict = 15 => "restore_conflict",
        ReplicaIdConflict = 16 => "replica_id_conflict",
        FingerprintMismatch = 17 => "fingerprint_mismatch",
        IncompatibleProtocolVersion = 18 => "incompatible_protocol_version",
        UnsupportedByPeer = 19 => "unsupported_by_peer",
        Encryption = 20 => "encryption",
        Keygen = 21 => "keygen",
        FinishPairingInitiator = 22 => "finish_pairing_initiator",
        FinishPairingResponder = 23 => "finish_pairing_responder",
        ContactInUse = 24 => "contact_in_use",
        CommunicationInfoRejected = 25 => "communication_info_rejected",
        EmptyTransportUri = 40 => "empty_transport_uri",
        InvalidContactMessage = 41 => "invalid_contact_message",
        InvalidPairRequestMessage = 42 => "invalid_pair_request_message",
        InvalidPairResponseMessage = 43 => "invalid_pair_response_message",
        PrePairHashMismatch = 44 => "prepair_hash_mismatch",
        MissingReplicaId = 45 => "missing_replica_id",
        UnexpectedReplicaId = 46 => "unexpected_replica_id",
        IncompatibleParameterRange = 47 => "incompatible_parameter_range",
        FingerprintCommitmentMismatch = 48 => "fingerprint_commitment_mismatch",
        PairingExpired = 49 => "pairing_expired",
        IncompatibleKeyRotation = 50 => "incompatible_key_rotation",
        EmptyChannels = 60 => "empty_channels",
        DuplicateChannelId = 61 => "duplicate_channel_id",
        InvalidThreshold = 62 => "invalid_threshold",
        EmptySecretData = 63 => "empty_secret_data",
        VssShareFailed = 64 => "vss_share_failed",
        InvalidWeight = 65 => "invalid_weight",
        TooManySubshares = 66 => "too_many_subshares",
        InvalidKeepVersion = 67 => "invalid_keep_version",
        VersionExhausted = 68 => "version_exhausted",
        EmptyResponses = 80 => "empty_responses",
        EmptyCommittedDeRecShare = 81 => "empty_committed_derec_share",
        DecodeCommittedDeRecShare = 82 => "decode_committed_derec_share",
        DecodeDeRecShare = 83 => "decode_derec_share",
        SecretIdMismatch = 84 => "secret_id_mismatch",
        ReconstructionFailed = 85 => "reconstruction_failed",
        MalformedRecoveredSecret = 86 => "malformed_recovered_secret",
        FfiNullPtr = 100 => "ffi_null_ptr",
        FfiBadLength = 101 => "ffi_bad_length",
        FfiBadUtf8 = 102 => "ffi_bad_utf8",
        FfiBadProto = 103 => "ffi_bad_proto",
        FfiInvalidEnum = 104 => "ffi_invalid_enum",
        FfiBadSharedKey = 105 => "ffi_bad_shared_key",
        FfiNulInString = 106 => "ffi_nul_in_string",
        TransportInvalid = 120 => "transport_invalid",
        NoUsableEndpoint = 121 => "no_usable_endpoint",
        TransportSendFailed = 123 => "transport_send_failed",
    }
}

/// Classifies a library error into the category and code every binding
/// reports for it.
pub fn classify(err: &Error) -> (Category, Code) {
    use crate::Error as E;
    match err {
        E::Pairing(e) => (Category::Pairing, pairing_code(e)),
        E::Recovery(e) => (Category::Recovery, recovery_code(e)),
        E::Discovery(e) => (Category::Discovery, discovery_code(e)),
        E::Sharing(e) => (Category::Sharing, sharing_code(e)),
        E::Verification(e) => (Category::Verification, verification_code(e)),
        E::Unpairing(e) => (Category::Unpairing, unpairing_code(e)),
        E::DeRecMessage(_) => (Category::DeRecMessage, Code::BuilderError),
        E::SecretStore(e) => {
            let code = match e {
                SecretStoreError::MissingEntries {
                    kind: SecretKind::SharedKey,
                    ..
                } => Code::MissingSharedKey,
                _ => Code::StoreError,
            };
            (Category::SecretStore, code)
        }
        E::ChannelStore(_) => (Category::ChannelStore, Code::StoreError),
        E::ShareStore(_) => (Category::ShareStore, Code::StoreError),
        E::StateStore(_) => (Category::StateStore, Code::StoreError),
        E::Transport(_) => (Category::InvalidInput, Code::TransportInvalid),
        E::NoUsableEndpoint { .. } => (Category::InvalidInput, Code::NoUsableEndpoint),
        E::TransportSendFailed => (Category::Transport, Code::TransportSendFailed),
        E::InvalidInput(_) => (Category::InvalidInput, Code::InvalidInput),
        E::ProtobufDecode(_) => (Category::Protobuf, Code::ProtobufDecode),
        E::ProtobufEncode(_) => (Category::Protobuf, Code::ProtobufEncode),
        E::Invariant(_) => (Category::Invariant, Code::Invariant),
        E::RoleMismatch { .. } => (Category::InvalidInput, Code::RoleMismatch),
        E::ReplicaIdNotConfigured => (Category::InvalidInput, Code::ReplicaIdNotConfigured),
        E::ReplicaIdConflict { .. } => (Category::InvalidInput, Code::ReplicaIdConflict),
        E::IncompatibleProtocolVersion { .. } => {
            (Category::InvalidInput, Code::IncompatibleProtocolVersion)
        }
        E::UnsupportedByPeer { .. } => (Category::InvalidInput, Code::UnsupportedByPeer),
        E::ChannelAlreadyPaired { .. } => (Category::InvalidInput, Code::ChannelAlreadyPaired),
        E::ContactInUse { .. } => (Category::InvalidInput, Code::ContactInUse),
        E::CommunicationInfoRejected { .. } => {
            (Category::InvalidInput, Code::CommunicationInfoRejected)
        }
        E::FingerprintMismatch { .. } => (Category::Pairing, Code::FingerprintMismatch),
        E::Restore(e) => {
            use crate::protocol::RestoreError;
            match e {
                RestoreError::AlreadyRestored => (Category::InvalidInput, Code::AlreadyRestored),
                RestoreError::Conflict(_) => (Category::InvalidInput, Code::RestoreConflict),
                RestoreError::Invariant(_) => (Category::Invariant, Code::Invariant),
                RestoreError::InvalidKeptChannel(_) => (Category::InvalidInput, Code::InvalidInput),
            }
        }
    }
}

fn pairing_code(e: &PairingError) -> Code {
    match e {
        PairingError::EmptyTransportUri => Code::EmptyTransportUri,
        PairingError::InvalidContactMessage(_) => Code::InvalidContactMessage,
        PairingError::InvalidPairRequestMessage(_) => Code::InvalidPairRequestMessage,
        PairingError::InvalidPairResponseMessage(_) => Code::InvalidPairResponseMessage,
        PairingError::NonOkStatus { .. } => Code::NonOkStatus,
        PairingError::ProtocolViolation(_) => Code::ProtocolViolation,
        PairingError::PrePairHashMismatch => Code::PrePairHashMismatch,
        PairingError::FingerprintCommitmentMismatch => Code::FingerprintCommitmentMismatch,
        PairingError::Expired(_) => Code::PairingExpired,
        PairingError::MissingReplicaId { .. } => Code::MissingReplicaId,
        PairingError::UnexpectedReplicaId { .. } => Code::UnexpectedReplicaId,
        PairingError::IncompatibleParameterRange { .. } => Code::IncompatibleParameterRange,
        PairingError::IncompatibleKeyRotation { .. } => Code::IncompatibleKeyRotation,
        PairingError::Invariant(_) => Code::Invariant,
        PairingError::ContactMessageKeygen { .. } => Code::Keygen,
        PairingError::PairRequestKeygen { .. } => Code::Keygen,
        PairingError::FinishPairingInitiator { .. } => Code::FinishPairingInitiator,
        PairingError::FinishPairingResponder { .. } => Code::FinishPairingResponder,
        PairingError::PairingEncryption(_) => Code::Encryption,
    }
}

fn recovery_code(e: &RecoveryError) -> Code {
    match e {
        RecoveryError::EmptyResponses => Code::EmptyResponses,
        RecoveryError::NonOkStatus { .. } => Code::NonOkStatus,
        RecoveryError::EmptyCommittedDeRecShare => Code::EmptyCommittedDeRecShare,
        RecoveryError::DecodeCommittedDeRecShare { .. } => Code::DecodeCommittedDeRecShare,
        RecoveryError::DecodeDeRecShare { .. } => Code::DecodeDeRecShare,
        RecoveryError::SecretIdMismatch => Code::SecretIdMismatch,
        RecoveryError::VersionMismatch { .. } => Code::VersionMismatch,
        RecoveryError::ReconstructionFailed { .. } => Code::ReconstructionFailed,
        RecoveryError::MalformedRecoveredSecret { .. } => Code::MalformedRecoveredSecret,
    }
}

fn discovery_code(e: &DiscoveryError) -> Code {
    match e {
        DiscoveryError::NonOkStatus { .. } => Code::NonOkStatus,
    }
}

fn sharing_code(e: &SharingError) -> Code {
    match e {
        SharingError::EmptyChannels => Code::EmptyChannels,
        SharingError::DuplicateChannelId(_) => Code::DuplicateChannelId,
        SharingError::InvalidThreshold { .. } => Code::InvalidThreshold,
        SharingError::EmptySecretData => Code::EmptySecretData,
        SharingError::VssShareFailed { .. } => Code::VssShareFailed,
        SharingError::InvalidWeight { .. } => Code::InvalidWeight,
        SharingError::TooManySubshares { .. } => Code::TooManySubshares,
        SharingError::InvalidKeepVersion { .. } => Code::InvalidKeepVersion,
        SharingError::VersionExhausted => Code::VersionExhausted,
        SharingError::NonOkStatus { .. } => Code::NonOkStatus,
        SharingError::VersionMismatch { .. } => Code::VersionMismatch,
    }
}

fn verification_code(e: &VerificationError) -> Code {
    match e {
        VerificationError::NonOkStatus { .. } => Code::NonOkStatus,
        // The response did not echo the outstanding request: validated wire
        // material that contradicts the session it claims to answer.
        VerificationError::ResponseBindingMismatch { .. } => Code::ProtocolViolation,
    }
}

fn unpairing_code(e: &UnpairingError) -> Code {
    match e {
        UnpairingError::NonOkStatus { .. } => Code::NonOkStatus,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{KeyRing, TransportError};
    use derec_types::models::KeyRingError;
    use std::collections::HashSet;

    /// A primitive's error converts to the library variant of the same name,
    /// with the same message, category and code: one case per variant of
    /// `derec_primitives::error::Error`, and one per flow-enum variant that
    /// carries no payload worth building.
    #[test]
    fn primitives_error_maps_to_the_library_variant_of_the_same_name() {
        use crate::derec_message::DeRecMessageBuilderError;
        use crate::transport::TransportValidationError;
        use derec_primitives::error::Error as P;
        use derec_primitives::{
            discovery::DiscoveryError as PDiscovery, pairing::PairingError as PPairing,
            recovery::RecoveryError as PRecovery, sharing::SharingError as PSharing,
            unpairing::UnpairingError as PUnpairing,
            verification::VerificationError as PVerification,
        };
        use prost::Message as _;

        let decode = || derec_proto::DeRecMessage::decode(&[0xff_u8][..]).unwrap_err();

        let cases: Vec<(P, Error)> = vec![
            (
                P::Pairing(PPairing::PrePairHashMismatch),
                Error::Pairing(PairingError::PrePairHashMismatch),
            ),
            (
                P::Pairing(PPairing::NonOkStatus {
                    status: 1,
                    memo: "refused".to_owned(),
                }),
                Error::Pairing(PairingError::NonOkStatus {
                    status: 1,
                    memo: "refused".to_owned(),
                }),
            ),
            (
                P::Recovery(PRecovery::EmptyResponses),
                Error::Recovery(RecoveryError::EmptyResponses),
            ),
            (
                P::Discovery(PDiscovery::NonOkStatus {
                    status: 1,
                    memo: "refused".to_owned(),
                }),
                Error::Discovery(DiscoveryError::NonOkStatus {
                    status: 1,
                    memo: "refused".to_owned(),
                }),
            ),
            (
                P::Sharing(PSharing::EmptyChannels),
                Error::Sharing(SharingError::EmptyChannels),
            ),
            (
                P::Verification(PVerification::ResponseBindingMismatch {
                    field: "nonce",
                    expected: 1,
                    got: 2,
                }),
                Error::Verification(VerificationError::ResponseBindingMismatch {
                    field: "nonce",
                    expected: 1,
                    got: 2,
                }),
            ),
            (
                P::Unpairing(PUnpairing::NonOkStatus {
                    status: 1,
                    memo: "refused".to_owned(),
                }),
                Error::Unpairing(UnpairingError::NonOkStatus {
                    status: 1,
                    memo: "refused".to_owned(),
                }),
            ),
            (
                P::DeRecMessage(DeRecMessageBuilderError::MissingChannelId),
                Error::DeRecMessage(DeRecMessageBuilderError::MissingChannelId),
            ),
            (
                P::Transport(TransportValidationError::EmptyUri),
                Error::Transport(TransportValidationError::EmptyUri),
            ),
            (P::InvalidInput("x"), Error::InvalidInput("x")),
            (P::ProtobufDecode(decode()), Error::ProtobufDecode(decode())),
            (P::Invariant("x"), Error::Invariant("x")),
            (
                P::NoUsableEndpoint { offered: 3 },
                Error::NoUsableEndpoint { offered: 3 },
            ),
        ];
        for (primitive, expected) in cases {
            let label = format!("{primitive:?}");
            let message = primitive.to_string();
            let converted = Error::from(primitive);
            assert_eq!(format!("{converted:?}"), format!("{expected:?}"), "{label}");
            assert_eq!(converted.to_string(), message, "{label}");
            assert_eq!(classify(&converted), classify(&expected), "{label}");
        }
    }

    #[test]
    fn every_member_round_trips_through_its_discriminant() {
        for &category in Category::ALL {
            assert_eq!(Category::from_i32(category as i32), Some(category));
        }
        for &code in Code::ALL {
            assert_eq!(Code::from_i32(code as i32), Some(code));
        }
        assert_eq!(Code::from_i32(9999), None);
    }

    #[test]
    fn names_are_lowercase_snake_case_and_unique() {
        let is_snake = |name: &str| {
            !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        };
        let mut seen = HashSet::new();
        for &code in Code::ALL {
            assert!(is_snake(code.name()), "{:?}", code);
            assert!(seen.insert(code.name()), "duplicate {}", code.name());
            assert_eq!(code.c_name(), format!("{}\0", code.name()));
        }
        for &category in Category::ALL {
            assert!(is_snake(category.name()), "{:?}", category);
        }
    }

    #[test]
    fn restore_errors_are_classified_like_every_other_error() {
        use crate::protocol::RestoreError;
        assert_eq!(
            classify(&Error::Restore(RestoreError::AlreadyRestored)),
            (Category::InvalidInput, Code::AlreadyRestored)
        );
        assert_eq!(
            classify(&Error::Restore(RestoreError::Conflict(Vec::new()))),
            (Category::InvalidInput, Code::RestoreConflict)
        );
    }

    /// The variants that name a channel report it, so every SDK can carry
    /// it on its error; the rest report none.
    #[test]
    fn errors_naming_a_channel_report_it() {
        use crate::types::ChannelId;
        use derec_proto::SenderKind;
        let channel = ChannelId(0xC0FFEE);
        for error in [
            Error::ChannelAlreadyPaired {
                channel_id: channel,
            },
            Error::ContactInUse {
                channel_id: channel,
            },
            Error::CommunicationInfoRejected {
                channel_id: channel,
                reason: "too long".to_owned(),
            },
            Error::FingerprintMismatch {
                channel_id: channel,
            },
            Error::RoleMismatch {
                channel_id: channel,
                expected: SenderKind::Owner,
                actual: SenderKind::Helper,
            },
        ] {
            assert_eq!(error.channel_id(), Some(channel), "{error:?}");
        }
        for error in [
            Error::TransportSendFailed,
            Error::ReplicaIdNotConfigured,
            Error::NoUsableEndpoint { offered: 1 },
        ] {
            assert_eq!(error.channel_id(), None, "{error:?}");
        }
    }

    /// A transport failure reads as the error every SDK has always reported
    /// for it: a failed send, or the library error a backend carried.
    #[test]
    fn transport_errors_keep_their_codes() {
        let failed = Error::from(TransportError::SendFailed);
        assert!(matches!(failed, Error::TransportSendFailed), "{failed:?}");
        assert_eq!(
            classify(&failed),
            (Category::Transport, Code::TransportSendFailed)
        );

        let carried = Error::from(TransportError::Backend(Box::new(Error::InvalidInput(
            "transport.send call failed",
        ))));
        assert_eq!(
            carried.to_string(),
            "invalid input: transport.send call failed"
        );
        assert_eq!(classify(&carried), classify(&Error::InvalidInput("x")));

        let foreign = Error::from(TransportError::Backend("connection refused".into()));
        assert!(matches!(foreign, Error::TransportSendFailed), "{foreign:?}");
    }

    /// A key ring failure reads as `InvalidInput` or `Invariant`, with the
    /// ring's own message.
    #[test]
    fn key_ring_errors_keep_their_codes_and_messages() {
        let invalid = KeyRing::from_bytes(&[]).expect_err("an empty ring");
        let error = Error::from(invalid);
        assert!(matches!(error, Error::InvalidInput(_)), "{error:?}");
        assert_eq!(error.to_string(), invalid.to_string());
        assert_eq!(error.to_string(), "invalid input: key ring is too short");

        let unencodable =
            KeyRingError::Unencodable("key ring holds more pins than its encoding can count");
        let error = Error::from(unencodable);
        assert!(matches!(error, Error::Invariant(_)), "{error:?}");
        assert_eq!(error.to_string(), unencodable.to_string());
    }
}
