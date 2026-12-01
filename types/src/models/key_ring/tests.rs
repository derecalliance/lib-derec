use super::*;

fn key(byte: u8) -> SharedKey {
    SharedKey::new([byte; 32])
}

/// A ring at `epoch` with the given pins, whose old key at each of
/// `old_epochs` is `key(epoch)`. Callers name every old epoch in `pins`.
fn ring(epoch: u32, pins: &[(u32, u32)], old_epochs: &[u32]) -> KeyRing {
    KeyRing {
        epoch,
        key: key(epoch as u8),
        pins: pins.to_vec(),
        old: old_epochs.iter().map(|e| (*e, key(*e as u8))).collect(),
    }
}

#[test]
fn ring_bytes_round_trip() {
    let ring = KeyRing {
        epoch: 0x0102_0304,
        key: key(9),
        pins: vec![(1, 5), (9, 0x0102_0304), (12, 7)],
        old: vec![(5, key(1)), (7, key(2))],
    };
    let bytes = ring.as_bytes().unwrap();
    assert_eq!(bytes.len(), 1 + 4 + 32 + 2 + 3 * 8 + 2 + 2 * 36);
    assert_eq!(&bytes[..5], &[1, 1, 2, 3, 4]);
    assert_eq!(KeyRing::from_bytes(&bytes).unwrap(), ring);

    let fresh = KeyRing::from_parts(0, key(3), Vec::new(), Vec::new()).unwrap();
    assert_eq!(
        KeyRing::from_bytes(&fresh.as_bytes().unwrap()).unwrap(),
        fresh
    );
}

/// The exact bytes of a ring with pins and old keys, written out in full so
/// the encoding cannot drift in either the crate that writes it or the one
/// that reads it.
#[test]
fn ring_bytes_match_the_golden_vector() {
    #[rustfmt::skip]
    const GOLDEN: [u8; 137] = [
        // version, epoch 0x01020304
        0x01, 0x01, 0x02, 0x03, 0x04,
        // newest key
        0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
        0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
        0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
        0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09, 0x09,
        // pin count 3, then (version, epoch) pairs
        0x00, 0x03,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05,
        0x00, 0x00, 0x00, 0x09, 0x01, 0x02, 0x03, 0x04,
        0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x07,
        // old key count 2, then (epoch, key) pairs
        0x00, 0x02,
        0x00, 0x00, 0x00, 0x05,
        0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x00, 0x00, 0x00, 0x07,
        0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
        0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
        0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
        0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    ];
    let ring = KeyRing {
        epoch: 0x0102_0304,
        key: key(9),
        pins: vec![(1, 5), (9, 0x0102_0304), (12, 7)],
        old: vec![(5, key(1)), (7, key(2))],
    };
    assert_eq!(ring.as_bytes().unwrap(), GOLDEN);
    assert_eq!(KeyRing::from_bytes(&GOLDEN).unwrap(), ring);
}

#[test]
fn ring_from_bytes_rejects_malformed() {
    let good = ring(10, &[(1, 3), (2, 6)], &[3, 6]);
    let bytes = good.as_bytes().unwrap();
    assert!(KeyRing::from_bytes(&bytes).is_ok());
    let rejected = |ring: KeyRing| KeyRing::from_bytes(&ring.as_bytes().unwrap()).is_err();

    let mut bad = bytes.clone();
    bad[0] = 2;
    assert!(KeyRing::from_bytes(&bad).is_err(), "unknown version");

    assert!(
        KeyRing::from_bytes(&bytes[..bytes.len() - 1]).is_err(),
        "short"
    );
    let mut long = bytes.clone();
    long.push(0);
    assert!(KeyRing::from_bytes(&long).is_err(), "long");
    assert!(KeyRing::from_bytes(&[]).is_err(), "empty");
    assert!(KeyRing::from_bytes(&bytes[..10]).is_err(), "header only");

    let mut bad = good.clone();
    bad.pins.push((3, 11));
    assert!(rejected(bad), "pin epoch above the epoch");

    let mut bad = good.clone();
    bad.pins[1].0 = 1;
    assert!(rejected(bad), "duplicate pin versions");

    let mut bad = good.clone();
    bad.pins.swap(0, 1);
    assert!(rejected(bad), "unsorted pin versions");

    let mut bad = good.clone();
    bad.pins.push((3, 10));
    bad.old.push((10, key(10)));
    assert!(rejected(bad), "old epoch equal to the epoch");

    let mut bad = good.clone();
    bad.old.swap(0, 1);
    assert!(rejected(bad), "unsorted old epochs");

    let mut bad = good.clone();
    bad.old[1].0 = 3;
    assert!(rejected(bad), "duplicate old epochs");

    let mut bad = good.clone();
    bad.pins.pop();
    assert!(rejected(bad), "old key named by no pin");
}

/// `from_parts` applies the rules of `from_bytes` to parts that never went
/// through the encoding.
#[test]
fn from_parts_applies_the_decoding_rules() {
    assert!(KeyRing::from_parts(10, key(1), vec![(1, 3), (2, 6)], vec![(3, key(3))]).is_ok());
    assert_eq!(
        KeyRing::from_parts(10, key(1), vec![(1, 11)], Vec::new()),
        Err(KeyRingError::Invalid("key ring pin is above its epoch"))
    );
    assert_eq!(
        KeyRing::from_parts(10, key(1), vec![(1, 3)], vec![(4, key(4))]),
        Err(KeyRingError::Invalid("key ring old key is named by no pin"))
    );
}

/// A ring whose pins or old keys outnumber what a `u16` count expresses is
/// refused by the encoder rather than written with a wrapped count.
#[test]
fn a_ring_past_the_count_limit_does_not_encode() {
    let limit = u32::from(u16::MAX);
    let at_limit = KeyRing {
        epoch: 0,
        key: key(1),
        pins: (0..limit).map(|version| (version, 0)).collect(),
        old: Vec::new(),
    };
    let bytes = at_limit.as_bytes().expect("u16::MAX pins encode");
    assert_eq!(KeyRing::from_bytes(&bytes).unwrap(), at_limit);

    let mut too_many_pins = at_limit.clone();
    too_many_pins.pins.push((limit, 0));
    assert!(matches!(
        too_many_pins.as_bytes(),
        Err(KeyRingError::Unencodable(_))
    ));

    let too_many_old = KeyRing {
        epoch: limit + 1,
        key: key(1),
        pins: (0..=limit).map(|epoch| (epoch, epoch)).collect(),
        old: (0..=limit).map(|epoch| (epoch, key(2))).collect(),
    };
    assert!(matches!(
        too_many_old.as_bytes(),
        Err(KeyRingError::Unencodable(_))
    ));
}

/// The messages read as the library error a key ring failure becomes.
#[test]
fn errors_read_as_the_library_errors() {
    assert_eq!(
        KeyRing::from_bytes(&[]).unwrap_err().to_string(),
        "invalid input: key ring is too short"
    );
    assert_eq!(
        KeyRingError::Unencodable("key ring holds more pins than its encoding can count")
            .to_string(),
        "internal invariant violated: key ring holds more pins than its encoding can count"
    );
}

/// The serde form is the ring's fields, and reading it back applies the
/// rules of `from_bytes`.
#[cfg(feature = "serde")]
#[test]
fn a_deserialized_ring_is_checked() {
    let good = ring(10, &[(1, 3), (2, 6)], &[3, 6]);
    let json = serde_json::to_value(&good).unwrap();
    assert_eq!(
        json.as_object().unwrap().keys().collect::<Vec<_>>(),
        vec!["epoch", "key", "old", "pins"]
    );
    assert_eq!(
        serde_json::from_value::<KeyRing>(json.clone()).unwrap(),
        good
    );

    let mut bad = json.clone();
    bad["pins"] = serde_json::json!([[1, 11]]);
    assert!(
        serde_json::from_value::<KeyRing>(bad).is_err(),
        "pin above the epoch"
    );

    let mut bad = json;
    bad["pins"] = serde_json::json!([[1, 3]]);
    assert!(
        serde_json::from_value::<KeyRing>(bad).is_err(),
        "old key named by no pin"
    );
}

#[test]
fn debug_hides_every_key() {
    let ring = KeyRing {
        epoch: 3,
        key: key(0xE7),
        pins: vec![(1, 2)],
        old: vec![(2, key(0xF9))],
    };
    let shown = format!("{ring:?}");
    for hidden in ["e7", "E7", "231", "f9", "F9", "249"] {
        assert!(!shown.contains(hidden), "{hidden} leaked in {shown}");
    }
    assert!(shown.contains("epoch: 3"));
    assert!(shown.contains("(1, 2)"));
}
