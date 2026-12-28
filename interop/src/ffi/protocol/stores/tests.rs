use super::*;
use derec_library::interop_support::KeyRingChain;
use derec_library::protocol::KeyRing;
use derec_library::types::SharedKey;

fn ring() -> KeyRing {
    KeyRing::fresh(SharedKey::new([7u8; 32]))
}

#[test]
fn secret_value_record_round_trips_key_ring() {
    let value = SecretValue::KeyRing(ring());

    let record = SecretValueRecord::try_from(&value).expect("a key ring encodes");
    assert_eq!(record.kind, 3);
    assert_eq!(record.bytes, ring().as_bytes().unwrap());

    let json = serde_json::to_vec(&record).expect("record serializes");
    let decoded: SecretValueRecord = serde_json::from_slice(&json).expect("record deserializes");
    match decoded
        .into_value(SecretKind::KeyRing)
        .expect("a key ring decodes")
    {
        SecretValue::KeyRing(back) => assert_eq!(back, ring()),
        _ => panic!("kind 3 must decode to a key ring"),
    }
}

#[test]
fn a_key_ring_record_with_bad_bytes_is_refused() {
    for bytes in [Vec::new(), vec![1u8; 3], vec![0xFFu8; 40]] {
        let record = SecretValueRecord { kind: 3, bytes };
        let Err(err) = record.into_value(SecretKind::KeyRing) else {
            panic!("bad bytes are refused");
        };
        assert!(err.starts_with("failed to decode KeyRing"), "{err}");
    }
}

#[test]
fn the_key_ring_kind_maps_to_three() {
    assert_eq!(secret_kind_to_u32(SecretKind::KeyRing), 3);
}

#[test]
fn a_record_of_another_kind_than_requested_is_refused() {
    let shared_key = SecretValueRecord {
        kind: 0,
        bytes: vec![7; 32],
    };
    let Err(err) = shared_key.into_value(SecretKind::KeyRing) else {
        panic!("a SharedKey record answers no KeyRing request");
    };
    assert_eq!(
        err,
        "secret store returned a SharedKey record for a KeyRing request"
    );
}
