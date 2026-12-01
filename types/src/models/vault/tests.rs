use super::*;

/// Distinctive enough that a substring search cannot miss it, and not a
/// value any structural field would print by coincidence.
const PLAINTEXT: &[u8] = b"correct-horse-battery-staple";
const KEY: [u8; 32] = [0xA7; 32];

fn user_secret() -> UserSecret {
    UserSecret {
        id: vec![0xDE, 0xAD],
        name: "wallet".to_owned(),
        data: PLAINTEXT.to_vec(),
    }
}

/// The formatted bytes, as `tracing::debug!(?x)` would render them.
fn rendered(value: &impl fmt::Debug) -> String {
    format!("{value:?}")
}

/// A byte slice prints through `Debug` as `[222, 173]`, so searching for
/// the literal bytes is not enough — the decimal rendering is what would
/// actually land in a log line.
fn decimal_rendering(bytes: &[u8]) -> String {
    format!("{bytes:?}")
}

#[test]
fn a_user_secret_does_not_print_its_plaintext() {
    let out = rendered(&user_secret());

    assert!(!out.contains("correct-horse-battery-staple"));
    assert!(!out.contains(&decimal_rendering(PLAINTEXT)));
    assert!(out.contains("<redacted, 28 bytes>"), "{out}");
    // The label is the point of the line — redaction that hides
    // everything is redaction nobody keeps.
    assert!(out.contains("wallet"), "{out}");
}

#[test]
fn helper_and_replica_group_keys_are_not_printed() {
    let helper = HelperInfo {
        channel_id: 7,
        transports: vec![derec_proto::TransportProtocol {
            uri: "https://helper.example".to_owned(),
            protocol: derec_proto::Protocol::Https as i32,
        }],
        shared_key: KEY.to_vec(),
        communication_info: Default::default(),
        weight: 1,
        key_epoch: 0,
    };
    let out = rendered(&helper);
    assert!(!out.contains(&decimal_rendering(&KEY)), "{out}");
    assert!(out.contains("<redacted, 32 bytes>"), "{out}");
    assert!(out.contains("https://helper.example"), "{out}");

    let replicas = Replicas {
        members: Vec::new(),
        shared_key: KEY.to_vec(),
        channel_id: 9,
        key_epoch: 0,
    };
    let out = rendered(&replicas);
    assert!(!out.contains(&decimal_rendering(&KEY)), "{out}");
    assert!(out.contains("<redacted, 32 bytes>"), "{out}");
}

/// `Secret` has no impl of its own; this is what proves the derived one
/// delegates rather than reaching past the leaves and printing the bytes
/// itself. Nesting is where redaction usually leaks back out.
#[test]
fn a_secret_does_not_leak_through_its_nested_fields() {
    let secret = Secret {
        helpers: vec![HelperInfo {
            channel_id: 7,
            transports: vec![derec_proto::TransportProtocol {
                uri: "https://helper.example".to_owned(),
                protocol: derec_proto::Protocol::Https as i32,
            }],
            shared_key: KEY.to_vec(),
            communication_info: Default::default(),
            weight: 1,
            key_epoch: 0,
        }],
        secrets: vec![user_secret()],
        replicas: Some(Replicas {
            members: Vec::new(),
            shared_key: KEY.to_vec(),
            channel_id: 9,
            key_epoch: 0,
        }),
        threshold: None,
    };

    let out = rendered(&secret);
    assert!(!out.contains("correct-horse-battery-staple"), "{out}");
    assert!(!out.contains(&decimal_rendering(PLAINTEXT)), "{out}");
    assert!(!out.contains(&decimal_rendering(&KEY)), "{out}");
}

#[test]
fn a_weight_of_zero_counts_as_one() {
    let helper = |weight| HelperInfo {
        weight,
        ..HelperInfo::default()
    };
    assert_eq!(helper(0).effective_weight(), 1);
    assert_eq!(helper(1).effective_weight(), 1);
    assert_eq!(helper(3).effective_weight(), 3);
}
