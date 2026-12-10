// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use super::*;

/// `0` is the wire's absent-value sentinel, so a member can never claim
/// it — otherwise it would be indistinguishable from a member that
/// announced no identity at all.
/// A stored or received `0` is refused when it is read, not only when it
/// is built: `ReplicaId` has no path that yields a zero.
#[cfg(feature = "serde")]
#[test]
fn a_replica_id_of_zero_does_not_deserialize() {
    assert!(serde_json::from_str::<ReplicaId>("0").is_err());
    assert_eq!(
        serde_json::from_str::<ReplicaId>("7").expect("non-zero"),
        ReplicaId::try_from(7u64).expect("non-zero")
    );
    assert_eq!(
        serde_json::to_string(&ReplicaId::try_from(7u64).expect("non-zero")).expect("encodes"),
        "7"
    );
}

/// The value a `ReplicaId` holds, read back unchanged.
#[test]
fn a_replica_id_reads_back_its_value() {
    let id = ReplicaId::try_from(1003u64).expect("non-zero");

    assert_eq!(id.get(), 1003);
    assert_eq!(u64::from(id), 1003);
}

#[test]
fn a_replica_id_of_zero_is_rejected() {
    assert_eq!(ReplicaId::try_from(0u64), Err(InvalidReplicaId));
    assert_eq!(InvalidReplicaId.to_string(), InvalidReplicaId::MESSAGE);
}

#[test]
fn a_non_zero_replica_id_round_trips() {
    let id = ReplicaId::try_from(1002u64).expect("1002 is a valid replica id");
    assert_eq!(u64::from(id), 1002);
    assert_eq!(id, 1002u64);
    assert_eq!(id.to_string(), "1002");
}

#[test]
fn a_channel_id_round_trips() {
    let id = ChannelId::from(7u64);
    assert_eq!(u64::from(id), 7);
    assert_eq!(id, 7u64);
}

/// The key is wiped when it is dropped.
#[test]
fn a_shared_key_is_zeroized_on_drop() {
    fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    wiped_on_drop::<SharedKey>();
}

/// `Debug` prints no key byte.
#[test]
fn a_shared_key_debug_prints_no_key_material() {
    let rendered = format!("{:?}", SharedKey::new([0xAB; 32]));
    assert_eq!(rendered, "SharedKey(<redacted>)");
}

/// Keys compare by their bytes.
#[test]
fn shared_keys_compare_by_their_bytes() {
    assert_eq!(SharedKey::new([1; 32]), SharedKey::from([1; 32]));
    let mut other = [1; 32];
    other[31] = 2;
    assert_ne!(SharedKey::new([1; 32]), SharedKey::new(other));
}

/// Only exactly 32 bytes read as a key.
#[test]
fn a_shared_key_is_read_only_from_32_bytes() {
    assert_eq!(
        SharedKey::try_from([7u8; 32].as_slice()).expect("32 bytes"),
        SharedKey::new([7; 32])
    );
    assert!(SharedKey::try_from([7u8; 31].as_slice()).is_err());
    assert!(SharedKey::try_from([7u8; 33].as_slice()).is_err());
}

/// A key serializes exactly as the `[u8; 32]` it wraps, so a key stored
/// through serde before the type existed reads back unchanged.
#[cfg(feature = "serde")]
#[test]
fn a_shared_key_serializes_as_its_bytes() {
    let bytes: [u8; 32] = std::array::from_fn(|i| i as u8);
    let as_array = serde_json::to_string(&bytes).expect("serialize array");
    let as_key = serde_json::to_string(&SharedKey::new(bytes)).expect("serialize key");
    assert_eq!(as_key, as_array);
    let read: SharedKey = serde_json::from_str(&as_array).expect("deserialize");
    assert_eq!(read, SharedKey::new(bytes));
}

/// The identifiers serialize as the bare numbers they wrap.
#[cfg(feature = "serde")]
#[test]
fn identifiers_serialize_as_their_numbers() {
    assert_eq!(
        serde_json::to_string(&ChannelId(9)).expect("serialize"),
        "9"
    );
    assert_eq!(
        serde_json::to_string(&ReplicaId(4)).expect("serialize"),
        "4"
    );
}

#[test]
fn a_channel_key_holds_its_epoch_and_key() {
    let key = ChannelKey::new(4, SharedKey::new([3; 32]));
    assert_eq!(key.epoch(), 4);
    assert_eq!(key.key(), &SharedKey::new([3; 32]));
    assert_eq!(key.into_key(), SharedKey::new([3; 32]));
}

#[test]
fn a_channel_key_debug_prints_no_key_material() {
    let rendered = format!("{:?}", ChannelKey::new(4, SharedKey::new([0xAB; 32])));
    assert!(!rendered.contains("171") && !rendered.to_lowercase().contains("ab, "));
    assert!(rendered.contains("epoch: 4"));
}

#[test]
fn a_channel_id_reads_back_what_it_writes() {
    let id = ChannelId(18446744073709551615);
    assert_eq!(id.to_string(), "18446744073709551615");
    assert_eq!(id.to_string().parse::<ChannelId>(), Ok(id));
    assert_eq!("0".parse::<ChannelId>(), Ok(ChannelId(0)));
}

#[test]
fn a_channel_id_refuses_text_that_is_not_a_decimal_u64() {
    for text in ["", "-1", "1.0", " 7", "0x10", "18446744073709551616"] {
        assert!(text.parse::<ChannelId>().is_err(), "{text:?}");
    }
}

#[test]
fn a_replica_id_reads_back_what_it_writes() {
    let id = ReplicaId(1002);
    assert_eq!(id.to_string().parse::<ReplicaId>(), Ok(id));
}

#[test]
fn a_replica_id_refuses_zero_and_text_that_is_not_a_decimal_u64() {
    assert_eq!(
        "0".parse::<ReplicaId>(),
        Err(ParseReplicaIdError::Reserved(InvalidReplicaId))
    );
    assert!(matches!(
        "seven".parse::<ReplicaId>(),
        Err(ParseReplicaIdError::NotDecimal(_))
    ));
    assert_eq!(
        "0".parse::<ReplicaId>().unwrap_err().to_string(),
        InvalidReplicaId::MESSAGE
    );
}

#[test]
fn a_shared_key_is_len_bytes() {
    assert_eq!(SharedKey::new([1; 32]).as_bytes().len(), SharedKey::LEN);
}
