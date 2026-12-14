// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use derec_proto::ContactMessage;
use derec_types::models::{
    ChannelId, KeyRing, PairingKeyMaterial, SecretKind, SecretValue, SharedKey, StateKey, StateKind,
};

use super::{
    CodecError, decode_channel, decode_secret_value, encode_secret_value, secret_kind_tag,
    state_key_columns, state_kind_tag,
};

#[test]
fn secret_value_roundtrips_every_kind() {
    let ring = KeyRing::from_parts(0, SharedKey::new([5u8; 32]), Vec::new(), Vec::new())
        .expect("a ring with no pins is valid");
    let cases = [
        SecretValue::SharedKey(SharedKey::new([7u8; 32])),
        SecretValue::PairingSecret(PairingKeyMaterial::from_bytes(vec![1, 2, 3, 4, 5])),
        SecretValue::PairingContact(ContactMessage {
            nonce: 42,
            ..Default::default()
        }),
        SecretValue::KeyRing(ring),
    ];

    for value in cases {
        let blob = encode_secret_value(&value).expect("encode");
        let decoded = decode_secret_value(&blob).expect("decode");
        match (&value, &decoded) {
            (SecretValue::SharedKey(a), SecretValue::SharedKey(b)) => {
                assert_eq!(blob[0], SecretKind::SharedKey as u8);
                assert_eq!(a, b);
            }
            (SecretValue::PairingSecret(a), SecretValue::PairingSecret(b)) => {
                assert_eq!(blob[0], SecretKind::PairingSecret as u8);
                assert_eq!(a.as_bytes(), b.as_bytes());
            }
            (SecretValue::PairingContact(a), SecretValue::PairingContact(b)) => {
                assert_eq!(blob[0], SecretKind::PairingContact as u8);
                assert_eq!(a, b);
            }
            (SecretValue::KeyRing(a), SecretValue::KeyRing(b)) => {
                assert_eq!(blob[0], SecretKind::KeyRing as u8);
                assert_eq!(a, b);
            }
            _ => panic!("decoded a different kind than was encoded"),
        }
    }
}

#[test]
fn unknown_secret_tag_is_an_error() {
    assert!(matches!(
        decode_secret_value(&[0xEE, 1, 2, 3]),
        Err(CodecError::UnknownSecretTag(0xEE))
    ));
    assert!(matches!(
        decode_secret_value(&[]),
        Err(CodecError::MissingSecretTag)
    ));
}

#[test]
fn truncated_channel_json_is_an_error() {
    assert!(matches!(
        decode_channel(br#"{"Helper":{"channel_id":"#),
        Err(CodecError::Json(_))
    ));
}

#[test]
fn secret_kind_tags_are_stable() {
    assert_eq!(secret_kind_tag(SecretKind::SharedKey), 0);
    assert_eq!(secret_kind_tag(SecretKind::PairingSecret), 1);
    assert_eq!(secret_kind_tag(SecretKind::PairingContact), 2);
    assert_eq!(secret_kind_tag(SecretKind::KeyRing), 3);
}

#[test]
fn state_kind_tags_are_stable() {
    assert_eq!(state_kind_tag(StateKind::PendingVerification), 0);
    assert_eq!(state_kind_tag(StateKind::PendingRecovery), 1);
    assert_eq!(state_kind_tag(StateKind::PendingUnpair), 2);
    assert_eq!(state_kind_tag(StateKind::SharingRound), 3);
    assert_eq!(state_kind_tag(StateKind::PendingReplicaDiscovery), 4);
}

#[test]
fn state_key_columns_are_stable() {
    let high = 1u64 << 63;
    assert_eq!(
        state_key_columns(&StateKey::PendingVerification {
            channel_id: ChannelId(high)
        }),
        (0, i64::MIN, 0)
    );
    assert_eq!(
        state_key_columns(&StateKey::PendingRecovery {
            secret_id: 9,
            version: 4
        }),
        (1, 9, 4)
    );
    assert_eq!(
        state_key_columns(&StateKey::PendingUnpair {
            channel_id: ChannelId(7)
        }),
        (2, 7, 0)
    );
    assert_eq!(
        state_key_columns(&StateKey::SharingRound { version: 6 }),
        (3, 6, 0)
    );
    assert_eq!(
        state_key_columns(&StateKey::PendingReplicaDiscovery),
        (4, 0, 0)
    );
}
