use super::*;

/// Pins the discriminants callers are told they may store.
///
/// `library/tests/enum_fixture.rs` also checks these, but it checks them
/// against `enums.json` — a file that gets updated as part of responding to
/// the failure. Reorder an enum, run the suite, update the fixture the message
/// points you at, and it goes green with every deployed database now
/// misreading its own rows.
///
/// These assertions name the numbers directly, so there is nothing to update
/// but the assertion itself. Changing one is then a deliberate act with this
/// comment attached to it, which is the whole point: renumbering is not
/// forbidden, it is just never something to do by accident.
///
/// If you are here because one of these failed: appending a variant is fine
/// and needs a new line below. Renumbering an existing one breaks data at rest
/// in every deployment that has stored it, and no migration runs on our side
/// to fix it.
#[test]
fn secret_kind_discriminants_are_unchanged() {
    assert_eq!(SecretKind::SharedKey as u8, 0);
    assert_eq!(SecretKind::PairingSecret as u8, 1);
    assert_eq!(SecretKind::PairingContact as u8, 2);
    assert_eq!(SecretKind::KeyRing as u8, 3);
}

#[cfg(feature = "serde")]
mod serde_form {
    use super::*;

    /// Every `SecretValue` variant round-trips through serde — the path a
    /// store implementation takes when it opts for serde over the
    /// byte-level accessors. Exercises the custom `PairingKeyMaterial`
    /// impls and the prost `ContactMessage` adapter.
    #[test]
    fn secret_value_serde_round_trips_all_variants() {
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
            let json = serde_json::to_vec(&value).expect("serialize");
            let decoded: SecretValue = serde_json::from_slice(&json).expect("deserialize");
            match (&value, &decoded) {
                (SecretValue::SharedKey(a), SecretValue::SharedKey(b)) => assert_eq!(a, b),
                (SecretValue::PairingSecret(a), SecretValue::PairingSecret(b)) => {
                    assert_eq!(a.as_bytes(), b.as_bytes())
                }
                (SecretValue::PairingContact(a), SecretValue::PairingContact(b)) => {
                    assert_eq!(a, b)
                }
                (SecretValue::KeyRing(a), SecretValue::KeyRing(b)) => assert_eq!(a, b),
                _ => panic!("variant changed across serde round-trip"),
            }
        }
    }

    /// The serde form and the `from_bytes`/`as_bytes` form describe the
    /// same opaque blob, so a value serialized one way decodes the other.
    #[test]
    fn pairing_key_material_serde_matches_byte_accessors() {
        let material = PairingKeyMaterial::from_bytes(vec![9, 8, 7, 6]);
        let json = serde_json::to_vec(&material).expect("serialize");
        let decoded: PairingKeyMaterial = serde_json::from_slice(&json).expect("deserialize");
        assert_eq!(material.as_bytes(), decoded.as_bytes());
    }
}
