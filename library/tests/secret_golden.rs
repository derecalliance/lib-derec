// Golden conformance vectors for the secret's JSON encoding.
//
// DO NOT edit the *.json fixtures to make a failing assertion pass — a
// mismatch means the encoder diverged from the format; fix the encoder.
// The one exception is a deliberate format version bump, which adds a new
// `secret_vN.json` rather than editing an existing one.
//
// The `secret_v2*.json` vectors are frozen: v2 is no longer produced, and
// they exist to prove an older secret still *decodes*. Regenerating them
// would destroy the only evidence that a secret protected before v3 remains
// recoverable.

use std::collections::HashMap;
use std::io::Read as _;
use std::str;

use derec_library::protocol::types::secret::{decode_secret, encode_secret};
use derec_library::protocol::types::{
    HelperInfo, ReplicaInfo, ReplicaRole, Replicas, Secret, UserSecret,
};
use derec_proto::{Protocol, TransportProtocol};
use flate2::read::GzDecoder;

fn assert_matches_golden(secret: &Secret, fixture: &[u8]) {
    let encoded = encode_secret(secret);
    let (&major, payload) = encoded.split_first().expect("non-empty encoding");
    assert_eq!(major, 3, "golden vector is version 3");
    let mut json = Vec::new();
    GzDecoder::new(payload)
        .read_to_end(&mut json)
        .expect("payload must be valid gzip");
    // Fixtures are stored with a trailing newline for tooling friendliness.
    let expected = fixture.strip_suffix(b"\n").unwrap_or(fixture);
    assert_eq!(
        str::from_utf8(&json).unwrap(),
        str::from_utf8(expected).unwrap(),
        "encoder JSON diverged from the golden vector",
    );
}

fn golden_secret() -> Secret {
    Secret {
        helpers: vec![HelperInfo {
            channel_id: 2,
            transports: vec![TransportProtocol {
                uri: "https://u.example/derec".to_owned(),
                protocol: Protocol::Https as i32,
            }],
            shared_key: vec![0x01, 0x02, 0x03],
            communication_info: HashMap::new(),
            weight: 1,
            key_epoch: 0,
        }],
        secrets: vec![UserSecret {
            id: vec![0x0A],
            name: "n".to_owned(),
            data: vec![0x0B, 0x0C],
        }],
        replicas: None,
        threshold: None,
    }
}

/// Exercises the full schema surface the minimal vector leaves unpinned: a
/// populated replica group carrying both roles, and non-empty
/// `communication_info`. Maps carry a single entry to keep serialization
/// deterministic (`HashMap` order is unspecified for multiple entries).
fn golden_secret_full() -> Secret {
    Secret {
        helpers: vec![HelperInfo {
            channel_id: 2,
            transports: vec![TransportProtocol {
                uri: "https://h.example/derec".to_owned(),
                protocol: Protocol::Https as i32,
            }],
            shared_key: vec![0x01, 0x02, 0x03],
            communication_info: HashMap::from([("k".to_owned(), "v".to_owned())]),
            weight: 1,
            key_epoch: 0,
        }],
        secrets: vec![UserSecret {
            id: vec![0x0A],
            name: "n".to_owned(),
            data: vec![0x0B, 0x0C],
        }],
        replicas: Some(Replicas {
            channel_id: 5,
            members: vec![
                ReplicaInfo {
                    replica_id: 4,
                    transports: vec![TransportProtocol {
                        uri: "https://r.example/derec".to_owned(),
                        protocol: Protocol::Https as i32,
                    }],
                    role: ReplicaRole::Source as i32,
                    communication_info: HashMap::from([("a".to_owned(), "b".to_owned())]),
                },
                ReplicaInfo {
                    replica_id: 6,
                    transports: vec![TransportProtocol {
                        uri: "https://r2.example/derec".to_owned(),
                        protocol: Protocol::Https as i32,
                    }],
                    role: ReplicaRole::Destination as i32,
                    communication_info: HashMap::new(),
                },
            ],
            shared_key: vec![0x04, 0x05, 0x06],
            key_epoch: 0,
        }),
        threshold: None,
    }
}

/// A roster whose helpers hold different numbers of subshares. `weight` is
/// written only when it is not `1`, which is what keeps the vectors above
/// unchanged.
fn golden_secret_weighted() -> Secret {
    let helper = |channel_id: u64, uri: &str, weight: u32| HelperInfo {
        channel_id,
        transports: vec![TransportProtocol {
            uri: uri.to_owned(),
            protocol: Protocol::Https as i32,
        }],
        shared_key: vec![0x01, 0x02, 0x03],
        communication_info: HashMap::new(),
        weight,
        key_epoch: 0,
    };
    Secret {
        helpers: vec![
            helper(2, "https://a.example/derec", 3),
            helper(3, "https://b.example/derec", 1),
        ],
        secrets: vec![UserSecret {
            id: vec![0x0A],
            name: "n".to_owned(),
            data: vec![0x0B, 0x0C],
        }],
        replicas: None,
        threshold: None,
    }
}

/// A roster that records the threshold its version was split with. The key
/// is written only when a threshold is recorded, which is what keeps the
/// vectors above unchanged.
fn golden_secret_threshold() -> Secret {
    Secret {
        threshold: Some(3),
        ..golden_secret()
    }
}

#[test]
fn encoder_matches_golden_json_threshold() {
    assert_matches_golden(
        &golden_secret_threshold(),
        include_bytes!("golden/secret_v3_threshold.json"),
    );
}

#[test]
fn golden_threshold_round_trips() {
    let secret = golden_secret_threshold();
    assert_eq!(decode_secret(&encode_secret(&secret)).unwrap(), secret);
}

/// A roster written after the owner's keys moved on: every helper and the
/// group carry the epoch of their key. `key_epoch` is written only when it is
/// not `0`, which is what keeps the vectors above unchanged.
fn golden_secret_key_epoch() -> Secret {
    let mut secret = golden_secret_full();
    secret.helpers[0].key_epoch = 16;
    if let Some(replicas) = secret.replicas.as_mut() {
        replicas.key_epoch = 3;
        replicas.members.truncate(1);
        replicas.members[0].communication_info = HashMap::new();
    }
    secret.helpers[0].communication_info = HashMap::new();
    secret
}

#[test]
fn encoder_matches_golden_json_key_epoch() {
    assert_matches_golden(
        &golden_secret_key_epoch(),
        include_bytes!("golden/secret_v3_key_epoch.json"),
    );
}

#[test]
fn golden_key_epoch_round_trips() {
    let secret = golden_secret_key_epoch();
    assert_eq!(decode_secret(&encode_secret(&secret)).unwrap(), secret);
}

#[test]
fn encoder_matches_golden_json_weighted() {
    assert_matches_golden(
        &golden_secret_weighted(),
        include_bytes!("golden/secret_v3_weighted.json"),
    );
}

#[test]
fn golden_weighted_round_trips() {
    let secret = golden_secret_weighted();
    assert_eq!(decode_secret(&encode_secret(&secret)).unwrap(), secret);
}

#[test]
fn encoder_matches_golden_json() {
    assert_matches_golden(&golden_secret(), include_bytes!("golden/secret_v3.json"));
}

#[test]
fn encoder_matches_golden_json_full() {
    assert_matches_golden(
        &golden_secret_full(),
        include_bytes!("golden/secret_v3_full.json"),
    );
}

#[test]
fn golden_round_trips() {
    let secret = golden_secret();
    assert_eq!(decode_secret(&encode_secret(&secret)).unwrap(), secret);
}

#[test]
fn golden_full_round_trips() {
    let secret = golden_secret_full();
    assert_eq!(decode_secret(&encode_secret(&secret)).unwrap(), secret);
}

/// A v2 payload must still decode. These are the frozen v2 vectors, fed
/// through the current decoder: if this breaks, a secret protected before
/// the v3 format became unrecoverable.
fn assert_v2_fixture_decodes(fixture: &[u8], expected_uris: &[&str]) {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write as _;

    let json = fixture.strip_suffix(b"\n").unwrap_or(fixture);
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(json).expect("gzip");
    let payload = enc.finish().expect("gzip");

    let mut encoded = vec![2u8];
    encoded.extend_from_slice(&payload);

    let secret = decode_secret(&encoded).expect("a v2 payload must still decode");

    let uris: Vec<String> = secret
        .helpers
        .iter()
        .flat_map(|h| h.transports.iter().map(|t| t.uri.clone()))
        .collect();
    assert_eq!(
        uris,
        expected_uris
            .iter()
            .map(|u| u.to_string())
            .collect::<Vec<_>>(),
        "each v2 transport_uri must lift into a one-element endpoint list",
    );
}

/// The frozen v2 vector stores `"u"` as its transport — a value with no URI
/// scheme, so no protocol can be honestly derived from it. It lifts to *no*
/// endpoint rather than a guessed one, which is the rule that keeps a
/// rehydrated peer from pointing somewhere nothing answers.
#[test]
fn v2_golden_still_decodes() {
    assert_v2_fixture_decodes(include_bytes!("golden/secret_v2.json"), &[]);
}
