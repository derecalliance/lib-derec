use super::*;

fn every_kind() -> Vec<StateItem> {
    vec![
        StateItem::PendingVerification {
            channel_id: ChannelId(7),
            request: VerifyShareRequestMessage::default(),
        },
        StateItem::PendingRecovery {
            secret_id: 11,
            version: 3,
            shares: Vec::new(),
            pending: [ChannelId(4)].into_iter().collect(),
            started_at: 100,
        },
        StateItem::PendingUnpair {
            channel_id: ChannelId(9),
            started_at: 100,
            drop_on_rejection: false,
        },
        StateItem::PendingReplicaDiscovery {
            local_version: 5,
            pending: [ReplicaId(21)].into_iter().collect(),
            reported: [(ReplicaId(22), 6)].into_iter().collect(),
            started_at: 100,
        },
        StateItem::SharingRound(Box::new(SharingRoundState {
            version: 4,
            pending: Default::default(),
            confirmed: Default::default(),
            failed: Default::default(),
            pending_replicas: Default::default(),
            synced_replicas: Default::default(),
            behind_replicas: Default::default(),
            started_at: 100,
            keep_version: None,
            threshold: None,
            threshold_met: None,
        })),
        StateItem::PendingUnpair {
            channel_id: ChannelId(10),
            started_at: 100,
            drop_on_rejection: true,
        },
    ]
}

#[test]
fn an_item_carries_exactly_its_keys_fields() {
    for item in every_kind() {
        let record = StateItemRecord::from(&item);
        let key = StateKeyRecord::from(&item.key());
        assert_eq!(record.kind, key.kind, "{item:?}");
        assert_eq!(record.channel_id, key.channel_id, "channel_id of {item:?}");
        assert_eq!(record.secret_id, key.secret_id, "secret_id of {item:?}");
        assert_eq!(record.version, key.version, "version of {item:?}");
    }
}

#[test]
fn a_recovery_row_round_trips_with_the_channel_of_each_share() {
    let response = |version| GetShareResponseMessage {
        secret_id: 11,
        version,
        ..Default::default()
    };
    let item = StateItem::PendingRecovery {
        secret_id: 11,
        version: 3,
        shares: vec![
            CollectedShare {
                channel_id: ChannelId(u64::MAX),
                response: response(3),
            },
            CollectedShare {
                channel_id: ChannelId(5),
                response: response(3),
            },
        ],
        pending: [ChannelId(6), ChannelId(u64::MAX - 1)]
            .into_iter()
            .collect(),
        started_at: 1_700_000_000,
    };
    let json = serde_json::to_string(&StateItemRecord::from(&item)).expect("encodes");
    let back: StateItemRecord = serde_json::from_str(&json).expect("decodes");
    match back.into_item().expect("valid row") {
        StateItem::PendingRecovery {
            shares,
            pending,
            started_at,
            ..
        } => {
            let channels: Vec<ChannelId> = shares.iter().map(|s| s.channel_id).collect();
            assert_eq!(channels, vec![ChannelId(u64::MAX), ChannelId(5)]);
            assert!(shares.iter().all(|s| s.response == response(3)));
            assert_eq!(
                pending,
                [ChannelId(6), ChannelId(u64::MAX - 1)]
                    .into_iter()
                    .collect()
            );
            assert_eq!(started_at, 1_700_000_000);
        }
        other => panic!("decoded as {other:?}"),
    }
}

#[test]
fn a_recovery_row_without_share_channels_decodes_as_nothing_collected() {
    let blob = GetShareResponseMessage::default().encode_to_vec();
    let record: StateItemRecord = serde_json::from_value(serde_json::json!({
        "kind": 1,
        "secret_id": "11",
        "version": 3,
        "shares": [blob],
    }))
    .expect("a row written before share_channels existed parses");
    match record.into_item().expect("valid row") {
        StateItem::PendingRecovery { shares, .. } => assert!(shares.is_empty()),
        other => panic!("decoded as {other:?}"),
    }
}

/// A row written before a recovery tracked who was asked decodes as none
/// pending, sent at `0`: the next sweep settles it on the shares it holds.
#[test]
fn a_recovery_row_without_pending_decodes_as_due() {
    let record: StateItemRecord = serde_json::from_value(serde_json::json!({
        "kind": 1,
        "secret_id": "11",
        "version": 3,
        "shares": [],
        "share_channels": [],
    }))
    .expect("a row written before pending existed parses");
    match record.into_item().expect("valid row") {
        StateItem::PendingRecovery {
            pending,
            started_at,
            ..
        } => {
            assert!(pending.is_empty());
            assert_eq!(started_at, 0);
        }
        other => panic!("decoded as {other:?}"),
    }
}

#[test]
fn a_recovery_row_whose_channels_do_not_match_its_shares_is_rejected() {
    let blob = GetShareResponseMessage::default().encode_to_vec();
    let record: StateItemRecord = serde_json::from_value(serde_json::json!({
        "kind": 1,
        "secret_id": "11",
        "version": 3,
        "shares": [blob.clone(), blob],
        "share_channels": ["1"],
    }))
    .expect("parses");
    assert!(record.into_item().is_err());
}

#[test]
fn a_catch_up_row_round_trips() {
    let item = &every_kind()[3];
    let json = serde_json::to_string(&StateItemRecord::from(item)).expect("encodes");
    let back: StateItemRecord = serde_json::from_str(&json).expect("decodes");
    match back.into_item().expect("valid row") {
        StateItem::PendingReplicaDiscovery {
            local_version,
            pending,
            reported,
            started_at,
        } => {
            assert_eq!(local_version, 5);
            assert!(pending.contains(&ReplicaId(21)));
            assert_eq!(reported.get(&ReplicaId(22)), Some(&6));
            assert_eq!(started_at, 100);
        }
        other => panic!("decoded as {other:?}"),
    }
}

#[test]
fn a_catch_up_row_from_before_0_0_6_still_decodes() {
    let json =
        r#"{"kind":4,"version":5,"started_at":"100","pending_replicas":["21"],"reported":[]}"#;
    let row: StateItemRecord = serde_json::from_str(json).expect("decodes");
    assert!(matches!(
        row.into_item(),
        Ok(StateItem::PendingReplicaDiscovery {
            local_version: 5,
            ..
        })
    ));
}

#[test]
fn a_sharing_round_row_round_trips_its_keep_version() {
    let round = SharingRoundState {
        version: 4,
        pending: [ChannelId(u64::MAX)].into_iter().collect(),
        confirmed: Default::default(),
        failed: Default::default(),
        pending_replicas: Default::default(),
        synced_replicas: Default::default(),
        behind_replicas: Default::default(),
        started_at: 100,
        keep_version: Some(2),
        threshold: None,
        threshold_met: None,
    };
    let item = StateItem::SharingRound(Box::new(round.clone()));
    let json = serde_json::to_string(&StateItemRecord::from(&item)).expect("encodes");
    let back: StateItemRecord = serde_json::from_str(&json).expect("decodes");
    match back.into_item().expect("valid row") {
        StateItem::SharingRound(decoded) => assert_eq!(*decoded, round),
        other => panic!("decoded as {other:?}"),
    }
}

#[test]
fn a_sharing_round_row_with_a_keep_list_decodes_without_a_keep_version() {
    let json = r#"{"kind":3,"version":4,"started_at":"100","pending":["7"],"confirmed":[],"failed":[],"pending_replicas":[],"synced_replicas":[],"behind_replicas":[],"keep_list":[2,4]}"#;
    let row: StateItemRecord = serde_json::from_str(json).expect("decodes");
    match row.into_item().expect("valid row") {
        StateItem::SharingRound(round) => {
            assert_eq!(round.keep_version, None);
            assert!(round.pending.contains(&ChannelId(7)));
        }
        other => panic!("decoded as {other:?}"),
    }
}

#[test]
fn a_pending_unpair_row_carries_drop_on_rejection_only_when_set() {
    let item = |drop_on_rejection| StateItem::PendingUnpair {
        channel_id: ChannelId(9),
        started_at: 100,
        drop_on_rejection,
    };
    let set = serde_json::to_value(StateItemRecord::from(&item(true))).expect("encodes");
    assert_eq!(set["drop_on_rejection"], true, "{set}");
    let unset = serde_json::to_value(StateItemRecord::from(&item(false))).expect("encodes");
    assert!(unset.get("drop_on_rejection").is_none(), "{unset}");

    let older: StateItemRecord =
        serde_json::from_str(r#"{"kind":2,"channel_id":"9","started_at":"100"}"#).expect("decodes");
    assert!(matches!(
        older.into_item().expect("valid row"),
        StateItem::PendingUnpair {
            drop_on_rejection: false,
            ..
        }
    ));
}

#[test]
fn a_sharing_round_row_round_trips_its_threshold() {
    let round = SharingRoundState {
        version: 4,
        pending: [ChannelId(7)].into_iter().collect(),
        confirmed: Default::default(),
        failed: Default::default(),
        pending_replicas: Default::default(),
        synced_replicas: Default::default(),
        behind_replicas: Default::default(),
        started_at: 100,
        keep_version: None,
        threshold: Some(3),
        threshold_met: None,
    };
    let item = StateItem::SharingRound(Box::new(round.clone()));
    let json = serde_json::to_value(StateItemRecord::from(&item)).expect("encodes");
    assert_eq!(json["threshold"], 3, "{json}");
    let back: StateItemRecord = serde_json::from_value(json).expect("decodes");
    match back.into_item().expect("valid row") {
        StateItem::SharingRound(decoded) => assert_eq!(*decoded, round),
        other => panic!("decoded as {other:?}"),
    }
}

#[test]
fn a_sharing_round_row_without_a_threshold_decodes_as_none() {
    let json =
        r#"{"kind":3,"version":4,"started_at":"100","pending":["7"],"confirmed":[],"failed":[]}"#;
    let row: StateItemRecord = serde_json::from_str(json).expect("decodes");
    match row.into_item().expect("valid row") {
        StateItem::SharingRound(round) => assert_eq!(round.threshold, None),
        other => panic!("decoded as {other:?}"),
    }
    let round = SharingRoundState {
        version: 4,
        pending: Default::default(),
        confirmed: Default::default(),
        failed: Default::default(),
        pending_replicas: Default::default(),
        synced_replicas: Default::default(),
        behind_replicas: Default::default(),
        started_at: 100,
        keep_version: None,
        threshold: None,
        threshold_met: None,
    };
    let json = serde_json::to_value(StateItemRecord::from(&StateItem::SharingRound(Box::new(
        round,
    ))))
    .expect("encodes");
    assert!(json.get("threshold").is_none(), "{json}");
}

#[test]
fn a_sharing_round_row_round_trips_its_outcome() {
    for threshold_met in [None, Some(false), Some(true)] {
        let round = SharingRoundState {
            version: 4,
            pending: Default::default(),
            confirmed: Default::default(),
            failed: Default::default(),
            pending_replicas: Default::default(),
            synced_replicas: Default::default(),
            behind_replicas: Default::default(),
            started_at: 100,
            keep_version: None,
            threshold: None,
            threshold_met,
        };
        let item = StateItem::SharingRound(Box::new(round.clone()));
        let json = serde_json::to_value(StateItemRecord::from(&item)).expect("encodes");
        match threshold_met {
            Some(met) => assert_eq!(json["threshold_met"], met, "{json}"),
            None => assert!(json.get("threshold_met").is_none(), "{json}"),
        }
        let back: StateItemRecord = serde_json::from_value(json).expect("decodes");
        match back.into_item().expect("valid row") {
            StateItem::SharingRound(decoded) => assert_eq!(*decoded, round),
            other => panic!("decoded as {other:?}"),
        }
    }
}

#[test]
fn a_pending_unpair_row_round_trips_drop_on_rejection() {
    for drop_on_rejection in [false, true] {
        let item = StateItem::PendingUnpair {
            channel_id: ChannelId(u64::MAX),
            started_at: 100,
            drop_on_rejection,
        };
        let json = serde_json::to_value(StateItemRecord::from(&item)).expect("encodes");
        assert_eq!(
            json.get("drop_on_rejection").is_some(),
            drop_on_rejection,
            "written only when set: {json}"
        );
        let back: StateItemRecord = serde_json::from_value(json).expect("decodes");
        assert!(matches!(
            back.into_item(),
            Ok(StateItem::PendingUnpair { drop_on_rejection: d, .. }) if d == drop_on_rejection
        ));
    }
}

#[test]
fn a_pending_unpair_row_without_the_flag_keeps_the_channel_on_rejection() {
    let json = r#"{"kind":2,"channel_id":"9","started_at":"100"}"#;
    let row: StateItemRecord = serde_json::from_str(json).expect("decodes");
    assert!(matches!(
        row.into_item(),
        Ok(StateItem::PendingUnpair {
            drop_on_rejection: false,
            ..
        })
    ));
}

/// Bindings forward state rows verbatim, so every per-kind requirement
/// is enforced here: a missing required field or an unknown kind is
/// refused, never defaulted.
#[test]
fn a_row_missing_what_its_kind_requires_is_refused() {
    for json in [
        r#"{"kind":0,"bytes":[]}"#,
        r#"{"kind":0,"channel_id":"7"}"#,
        r#"{"kind":1,"version":3,"shares":[]}"#,
        r#"{"kind":1,"secret_id":"11","shares":[]}"#,
        r#"{"kind":1,"secret_id":"11","version":3}"#,
        r#"{"kind":2,"started_at":"100"}"#,
        r#"{"kind":2,"channel_id":"9"}"#,
        r#"{"kind":3,"started_at":"100","pending":[],"confirmed":[],"failed":[]}"#,
        r#"{"kind":3,"version":2,"started_at":"100","confirmed":[],"failed":[]}"#,
        r#"{"kind":4,"started_at":"100"}"#,
        r#"{"kind":4,"local_version":5}"#,
        r#"{"kind":9}"#,
    ] {
        let row: StateItemRecord = serde_json::from_str(json).expect("parses");
        assert!(row.into_item().is_err(), "{json} must be refused");
    }
}
