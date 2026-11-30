use super::*;
use crate::transport::TransportPolicy;

fn info(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn v(major: u32, minor: u32) -> ProtocolVersion {
    ProtocolVersion { major, minor }
}

/// What a channel record stores for a peer that advertised `info`.
fn stored(info: &HashMap<String, String>) -> HashMap<String, String> {
    PeerCapabilities::from(info).into()
}

#[test]
fn capabilities_of_an_empty_map_are_the_defaults() {
    let caps = PeerCapabilities::from(&HashMap::new());
    assert_eq!(caps.min_version, v(0, 0));
    assert_eq!(caps.version, v(0, 0));
    assert_eq!(caps.deprecated_below, None);
    assert_eq!(caps.key_rotation, PeerKeyRotation::Unsupported);
    assert!(!caps.follows_rotation());
}

#[test]
fn reads_advertised_values() {
    let caps = PeerCapabilities::from(&info(&[
        (DEREC_MIN_PROTOCOL_VERSION_KEY, "1.0"),
        (DEREC_PROTOCOL_VERSION_KEY, "1.0"),
        (DEREC_DEPRECATED_BELOW_KEY, "0.9"),
        (DEREC_KEY_ROTATION_KEY, "enabled"),
    ]));
    assert_eq!(caps.min_version, v(1, 0));
    assert_eq!(caps.version, v(1, 0));
    assert_eq!(caps.deprecated_below, Some(v(0, 9)));
    assert_eq!(caps.key_rotation, PeerKeyRotation::Enabled);
    assert!(caps.is_1_0_or_later());
    assert!(caps.follows_rotation());
}

#[test]
fn malformed_values_read_as_defaults() {
    for bad in ["1", "a.b", "1.0.3", "", "1.0 ", " 1.0", "\t1.0"] {
        let caps = PeerCapabilities::from(&info(&[
            (DEREC_MIN_PROTOCOL_VERSION_KEY, bad),
            (DEREC_PROTOCOL_VERSION_KEY, bad),
            (DEREC_DEPRECATED_BELOW_KEY, bad),
        ]));
        assert_eq!(caps.min_version, v(0, 0), "{bad:?}");
        assert_eq!(caps.version, v(0, 0), "{bad:?}");
        assert_eq!(caps.deprecated_below, None, "{bad:?}");
    }
    for bad in ["ENABLED", "yes", " enabled"] {
        let caps = PeerCapabilities::from(&info(&[(DEREC_KEY_ROTATION_KEY, bad)]));
        assert_eq!(caps.key_rotation, PeerKeyRotation::Unsupported, "{bad:?}");
    }
}

#[test]
fn a_0x_peer_never_follows_rotation() {
    let caps = PeerCapabilities::from(&info(&[
        (DEREC_PROTOCOL_VERSION_KEY, "0.1"),
        (DEREC_KEY_ROTATION_KEY, "enabled"),
    ]));
    assert!(!caps.follows_rotation());
}

#[test]
fn a_member_leaves_when_told_from_0_1() {
    let leaves = |version: Option<&str>| {
        let pairs: Vec<(&str, &str)> = version
            .map(|v| (DEREC_PROTOCOL_VERSION_KEY, v))
            .into_iter()
            .collect();
        PeerCapabilities::from(&info(&pairs)).leaves_when_told()
    };
    assert!(!leaves(None));
    assert!(!leaves(Some("0.0")));
    assert!(leaves(Some("0.1")));
    assert!(leaves(Some("1.0")));
}

#[test]
fn storing_a_map_fills_defaults() {
    let entries = stored(&info(&[("name", "x")]));
    assert_eq!(
        entries,
        info(&[
            (DEREC_MIN_PROTOCOL_VERSION_KEY, "0.0"),
            (DEREC_PROTOCOL_VERSION_KEY, "0.0"),
            (DEREC_DEPRECATED_BELOW_KEY, "0.0"),
            (DEREC_KEY_ROTATION_KEY, "unsupported"),
        ])
    );
}

#[test]
fn storing_a_map_keeps_valid_values() {
    let entries = stored(&info(&[
        (DEREC_PROTOCOL_VERSION_KEY, "1.0"),
        (DEREC_DEPRECATED_BELOW_KEY, "0.9"),
        (DEREC_KEY_ROTATION_KEY, "disabled"),
    ]));
    assert_eq!(entries[DEREC_PROTOCOL_VERSION_KEY], "1.0");
    assert_eq!(entries[DEREC_DEPRECATED_BELOW_KEY], "0.9");
    assert_eq!(entries[DEREC_KEY_ROTATION_KEY], "disabled");
}

#[test]
fn an_advertisement_writes_the_four_reserved_entries() {
    let entries = |rotation| {
        HashMap::<String, String>::from(Advertisement {
            min_version: v(0, 0),
            key_rotation: rotation,
        })
    };
    let off = entries(KeyRotation::Off);
    assert_eq!(off[DEREC_KEY_ROTATION_KEY], "disabled");
    assert_eq!(off[DEREC_PROTOCOL_VERSION_KEY], "1.0");
    assert_eq!(off[DEREC_MIN_PROTOCOL_VERSION_KEY], "0.0");
    assert_eq!(off[DEREC_DEPRECATED_BELOW_KEY], "0.0");
    assert_eq!(off.len(), 4);
    for r in [KeyRotation::Preferred, KeyRotation::Required] {
        assert_eq!(entries(r)[DEREC_KEY_ROTATION_KEY], "enabled");
    }
}

#[test]
fn local_advertises_its_floor_and_rotation() {
    let own_transports = [];
    let communication_info = HashMap::new();
    let local = Local {
        secret_id: 0,
        replica_id: None,
        own_transports: &own_transports,
        policy: TransportPolicy::new(false),
        communication_info: &communication_info,
        parameter_range: None,
        key_rotation: KeyRotation::Required,
        min_protocol_version: v(0, 1),
    };
    assert_eq!(
        local.advertisement(),
        Advertisement {
            min_version: v(0, 1),
            key_rotation: KeyRotation::Required,
        }
    );
}

#[test]
fn storing_a_map_replaces_malformed_values() {
    let entries = stored(&info(&[
        (DEREC_PROTOCOL_VERSION_KEY, "x"),
        (DEREC_MIN_PROTOCOL_VERSION_KEY, "1.0.3"),
        (DEREC_DEPRECATED_BELOW_KEY, ""),
        (DEREC_KEY_ROTATION_KEY, "ENABLED"),
    ]));
    assert_eq!(entries[DEREC_PROTOCOL_VERSION_KEY], "0.0");
    assert_eq!(entries[DEREC_MIN_PROTOCOL_VERSION_KEY], "0.0");
    assert_eq!(entries[DEREC_DEPRECATED_BELOW_KEY], "0.0");
    assert_eq!(entries[DEREC_KEY_ROTATION_KEY], "unsupported");
}

#[test]
fn stored_entries_read_back_as_the_same_capabilities() {
    let inputs = [
        HashMap::new(),
        info(&[
            (DEREC_MIN_PROTOCOL_VERSION_KEY, "0.1"),
            (DEREC_PROTOCOL_VERSION_KEY, "1.0"),
            (DEREC_DEPRECATED_BELOW_KEY, "0.9"),
            (DEREC_KEY_ROTATION_KEY, "enabled"),
        ]),
        info(&[
            (DEREC_PROTOCOL_VERSION_KEY, "x"),
            (DEREC_KEY_ROTATION_KEY, "yes"),
        ]),
    ];
    for input in inputs {
        let stored = PeerCapabilities::from(&stored(&input));
        let direct = PeerCapabilities::from(&input);
        assert_eq!(stored.min_version, direct.min_version);
        assert_eq!(stored.version, direct.version);
        assert_eq!(stored.key_rotation, direct.key_rotation);
        assert_eq!(
            stored.deprecated_below,
            Some(direct.deprecated_below.unwrap_or(v(0, 0)))
        );
    }
}

#[test]
fn an_advertisement_reads_back_as_advertised() {
    for (rotation, expected) in [
        (KeyRotation::Off, PeerKeyRotation::Disabled),
        (KeyRotation::Preferred, PeerKeyRotation::Enabled),
        (KeyRotation::Required, PeerKeyRotation::Enabled),
    ] {
        let advertisement = Advertisement {
            min_version: v(0, 1),
            key_rotation: rotation,
        };
        let advertised = PeerCapabilities {
            min_version: v(0, 1),
            version: CURRENT,
            deprecated_below: Some(DEPRECATED_BELOW),
            key_rotation: expected,
        };
        assert_eq!(PeerCapabilities::from(advertisement), advertised);
        let entries: HashMap<String, String> = advertisement.into();
        assert_eq!(PeerCapabilities::from(&entries), advertised);
    }
}

const ALL_STANCES: [(PeerKeyRotation, &str); 3] = [
    (PeerKeyRotation::Unsupported, "unsupported"),
    (PeerKeyRotation::Disabled, "disabled"),
    (PeerKeyRotation::Enabled, "enabled"),
];

#[test]
fn an_unstated_stance_defaults_to_unsupported() {
    assert_eq!(PeerKeyRotation::default(), PeerKeyRotation::Unsupported);
}

#[test]
fn every_stance_writes_its_wire_form() {
    for (stance, wire) in ALL_STANCES {
        assert_eq!(stance.as_str(), wire);
        assert_eq!(stance.to_string(), wire);
        let as_str: &'static str = stance.into();
        assert_eq!(as_str, wire);
    }
}

#[test]
fn every_wire_form_parses_back_to_its_stance() {
    for (stance, wire) in ALL_STANCES {
        assert_eq!(wire.parse::<PeerKeyRotation>().unwrap(), stance);
    }
}

#[test]
fn an_unrecognised_wire_form_is_refused() {
    for bad in [
        "", "ENABLED", "Disabled", " enabled", "enabled ", "yes", "true",
    ] {
        assert!(
            matches!(bad.parse::<PeerKeyRotation>(), Err(Error::InvalidInput(_))),
            "{bad:?}"
        );
    }
}

#[test]
fn a_setting_maps_to_the_stance_it_advertises() {
    for (setting, stance) in [
        (KeyRotation::Off, PeerKeyRotation::Disabled),
        (KeyRotation::Preferred, PeerKeyRotation::Enabled),
        (KeyRotation::Required, PeerKeyRotation::Enabled),
    ] {
        assert_eq!(PeerKeyRotation::from(setting), stance);
        let into: PeerKeyRotation = setting.into();
        assert_eq!(into, stance);
    }
}

#[test]
fn capabilities_write_exactly_the_four_reserved_entries() {
    let caps = PeerCapabilities {
        min_version: v(0, 1),
        version: v(1, 0),
        deprecated_below: Some(v(0, 9)),
        key_rotation: PeerKeyRotation::Disabled,
    };
    assert_eq!(
        HashMap::from(caps),
        info(&[
            (DEREC_MIN_PROTOCOL_VERSION_KEY, "0.1"),
            (DEREC_PROTOCOL_VERSION_KEY, "1.0"),
            (DEREC_DEPRECATED_BELOW_KEY, "0.9"),
            (DEREC_KEY_ROTATION_KEY, "disabled"),
        ])
    );
    let unstated: HashMap<String, String> = PeerCapabilities {
        deprecated_below: None,
        ..caps
    }
    .into();
    assert_eq!(unstated[DEREC_DEPRECATED_BELOW_KEY], "0.0");
}

#[test]
fn a_peer_that_advertised_nothing_reads_as_the_default() {
    assert_eq!(
        PeerCapabilities::default(),
        PeerCapabilities {
            min_version: v(0, 0),
            version: v(0, 0),
            deprecated_below: None,
            key_rotation: PeerKeyRotation::Unsupported,
        }
    );
    assert_eq!(
        PeerCapabilities::from(&HashMap::new()),
        PeerCapabilities::default()
    );
}

#[test]
fn capabilities_iterate_as_their_four_stored_entries() {
    let caps = PeerCapabilities {
        min_version: v(0, 1),
        version: v(1, 0),
        deprecated_below: None,
        key_rotation: PeerKeyRotation::Enabled,
    };
    let entries: Vec<_> = caps.into_iter().collect();
    assert_eq!(entries.len(), 4);
    assert_eq!(
        entries.into_iter().collect::<HashMap<_, _>>(),
        HashMap::from(caps)
    );
}

#[test]
fn an_advertisement_in_wire_form_holds_the_same_four_entries() {
    let advertisement = Advertisement {
        min_version: v(0, 1),
        key_rotation: KeyRotation::Preferred,
    };
    let wire = CommunicationInfo::from(advertisement);
    let entries: HashMap<String, String> = wire
        .communication_info_entries
        .into_iter()
        .map(|e| match e.value {
            Some(Value::StringValue(value)) => (e.key, value),
            other => panic!("{} carries {other:?}", e.key),
        })
        .collect();
    assert_eq!(entries.len(), 4);
    assert_eq!(entries, HashMap::from(advertisement));
}

fn peer(key_rotation: PeerKeyRotation, version: ProtocolVersion) -> PeerCapabilities {
    PeerCapabilities {
        version,
        key_rotation,
        ..PeerCapabilities::default()
    }
}

#[test]
fn only_required_refuses_a_peer_that_cannot_follow_rotation() {
    let cannot_follow = [
        peer(PeerKeyRotation::Unsupported, v(1, 0)),
        peer(PeerKeyRotation::Disabled, v(1, 0)),
        peer(PeerKeyRotation::Enabled, v(0, 1)),
        PeerCapabilities::default(),
    ];
    for capabilities in cannot_follow {
        assert!(matches!(
            rotation_refusal(KeyRotation::Required, &capabilities, false),
            Some(PairingError::IncompatibleKeyRotation { .. })
        ));
        assert!(rotation_refusal(KeyRotation::Preferred, &capabilities, false).is_none());
        assert!(rotation_refusal(KeyRotation::Off, &capabilities, false).is_none());
    }
}

#[test]
fn a_rotated_group_refuses_a_peer_below_1_0_whatever_the_setting() {
    let cannot_follow = peer(PeerKeyRotation::Unsupported, v(0, 0));
    for own in [
        KeyRotation::Off,
        KeyRotation::Preferred,
        KeyRotation::Required,
    ] {
        assert!(matches!(
            rotation_refusal(own, &cannot_follow, true),
            Some(PairingError::IncompatibleKeyRotation { .. })
        ));
        for stance in [PeerKeyRotation::Enabled, PeerKeyRotation::Disabled] {
            let reads_epoch = peer(stance, v(1, 0));
            let refused = rotation_refusal(own, &reads_epoch, true).is_some();
            assert_eq!(
                refused,
                own == KeyRotation::Required && stance == PeerKeyRotation::Disabled
            );
        }
    }
}

#[test]
fn required_accepts_a_peer_that_follows_rotation() {
    let capabilities = peer(PeerKeyRotation::Enabled, v(1, 0));
    assert!(rotation_refusal(KeyRotation::Required, &capabilities, false).is_none());
}

#[test]
fn a_peer_minimum_above_ours_is_a_version_refusal() {
    let above = PeerCapabilities {
        min_version: v(2, 0),
        ..PeerCapabilities::default()
    };
    assert!(matches!(
        version_refusal(&above),
        Some(Error::IncompatibleProtocolVersion {
            peer_major: 2,
            peer_minor: 0
        })
    ));
    let equal = PeerCapabilities {
        min_version: CURRENT,
        ..PeerCapabilities::default()
    };
    assert!(version_refusal(&equal).is_none());
    assert!(version_refusal(&PeerCapabilities::default()).is_none());
}

#[test]
fn an_update_reads_padded_values_as_pairing_does() {
    let incoming = HashMap::from([
        (
            DEREC_MIN_PROTOCOL_VERSION_KEY.to_owned(),
            " 1.0 ".to_owned(),
        ),
        (DEREC_DEPRECATED_BELOW_KEY.to_owned(), "0.1\n".to_owned()),
        (DEREC_KEY_ROTATION_KEY.to_owned(), " enabled".to_owned()),
    ]);
    assert_eq!(
        announced_info(&incoming),
        HashMap::from([
            (DEREC_MIN_PROTOCOL_VERSION_KEY.to_owned(), "1.0".to_owned()),
            (DEREC_DEPRECATED_BELOW_KEY.to_owned(), "0.1".to_owned()),
            (DEREC_KEY_ROTATION_KEY.to_owned(), "enabled".to_owned()),
        ])
    );
}
