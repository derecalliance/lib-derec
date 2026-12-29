// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use crate::protocol::events::{
    DeRecEvent, RecoverFailureReason, ReplicaSyncFailureReason, ShareRejectReason,
};
use crate::protocol::keychain::KeyRingChain;
use crate::protocol::types::secret::encode_secret;
use crate::protocol::types::{StateItem, StateKey};
use crate::protocol::{DeRecChannelStore, DeRecProtocol, DeRecStateStore};
use crate::types::ChannelId;
use crate::utils::now_secs;

mod sharing_round_outcome {
    use super::*;
    use crate::protocol::DeRecSecretStore as _;
    use crate::protocol::builder::DeRecProtocolBuilder;
    use crate::protocol::tests::{
        InMemChannelStore, InMemPersistedStateStore, InMemSecretStore, InMemShareStore,
        InMemUserSecretStore, NoopTransport, run_async,
    };
    use crate::types::ReplicaId;

    use crate::primitives::sharing::request;
    use crate::protocol::CollectedShare;
    use crate::protocol::types::{Secret, UserSecret};
    use derec_proto::{DeRecResult, DeRecSecret, GetShareResponseMessage};
    use std::collections::{HashMap, HashSet};
    use std::time::Duration;

    const SECRET_ID: u64 = 0xF00D;

    // The persisting double: the accumulator reads back what it wrote, so a
    // no-op state store would make every assertion here vacuous.
    type TestProtocol = DeRecProtocol<
        InMemChannelStore,
        InMemShareStore,
        InMemSecretStore,
        InMemUserSecretStore,
        InMemPersistedStateStore,
        NoopTransport,
    >;

    fn build(threshold: usize) -> TestProtocol {
        DeRecProtocolBuilder::new(SECRET_ID)
            .with_channel_store(InMemChannelStore::default())
            .with_share_store(InMemShareStore::default())
            .with_secret_store(InMemSecretStore::default())
            .with_user_secret_store(InMemUserSecretStore::default())
            .with_transport(NoopTransport)
            .with_state_store(InMemPersistedStateStore::default())
            .with_own_transports(["https://owner.example.com"])
            .with_threshold(threshold)
            .build()
            .expect("test protocol builds")
    }

    async fn seed_round(
        protocol: &mut TestProtocol,
        version: u32,
        helpers: &[u64],
        members: &[u64],
    ) {
        protocol
            .state_store
            .save(
                SECRET_ID,
                StateItem::SharingRound(Box::new(crate::protocol::types::SharingRoundState {
                    version,
                    pending: helpers.iter().copied().map(ChannelId).collect(),
                    confirmed: HashSet::new(),
                    failed: HashSet::new(),
                    pending_replicas: members
                        .iter()
                        .map(|&id| ReplicaId::new(id).expect("non-zero replica id"))
                        .collect(),
                    synced_replicas: HashSet::new(),
                    behind_replicas: HashSet::new(),
                    started_at: now_secs(),
                    keep_version: None,
                    threshold: None,
                    threshold_met: None,
                })),
            )
            .await
            .expect("seed round");
    }

    /// Two rounds open at once each settle on their own.
    ///
    /// Rounds are not started only by `start(ProtectSecret)`: the
    /// pair-completion hook and the promotion inside `verify_fingerprint` both
    /// publish while handling an *inbound* message, so a second round can open
    /// under an application that never asked for one. When the row was keyed by
    /// `secret_id` alone the newcomer replaced its predecessor and **neither**
    /// finished — responses for the replaced round landed against state that no
    /// longer existed, and no `SharingComplete` was emitted for either. The
    /// application could not defend against it, having no view of round state.
    #[test]
    fn two_open_rounds_settle_independently() {
        run_async(async {
            let mut protocol = build(2);
            seed_round(&mut protocol, 7, &[9001], &[]).await;
            seed_round(&mut protocol, 8, &[9002], &[]).await;

            // Both rows survive; the second did not displace the first.
            for version in [7u32, 8] {
                assert!(
                    protocol
                        .state_store
                        .load(SECRET_ID, StateKey::SharingRound { version })
                        .await
                        .expect("load")
                        .is_some(),
                    "round v{version} must still be in flight"
                );
            }

            // Answer only v7. Its event carries the version, so v8 must ignore it.
            let mut events = vec![DeRecEvent::ShareConfirmed {
                channel_id: ChannelId(9001),
                version: 7,
            }];
            protocol
                .update_sharing_round(&mut events)
                .await
                .expect("the rounds are settled");

            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::SharingComplete { version: 7, .. })),
                "v7 completes once its only helper confirms; got {events:?}"
            );
            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::SharingComplete { version: 8, .. })),
                "v8 has an outstanding helper and must not complete; got {events:?}"
            );
            assert!(
                protocol
                    .state_store
                    .load(SECRET_ID, StateKey::SharingRound { version: 7 })
                    .await
                    .expect("load")
                    .is_some_and(|item| matches!(
                        item,
                        StateItem::SharingRound(round) if round.threshold_met.is_some()
                    )),
                "a completed round keeps only its outcome"
            );

            // v8 is untouched and still settles on its own answer.
            let mut events = vec![DeRecEvent::ShareConfirmed {
                channel_id: ChannelId(9002),
                version: 8,
            }];
            protocol
                .update_sharing_round(&mut events)
                .await
                .expect("the rounds are settled");
            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::SharingComplete { version: 8, .. })),
                "v8 completes when its own helper answers; got {events:?}"
            );
            assert!(
                protocol
                    .state_store
                    .load(SECRET_ID, StateKey::SharingRound { version: 8 })
                    .await
                    .expect("load")
                    .is_some_and(|item| matches!(
                        item,
                        StateItem::SharingRound(round) if round.threshold_met.is_some()
                    )),
                "a completed round keeps only its outcome"
            );
        });
    }

    /// A round with no further traffic still reaches a terminal state.
    ///
    /// Timeouts are otherwise only evaluated inside `process`, so a publish
    /// whose helpers all go quiet has nothing left to trigger it. `tick` is
    /// the entry point a scheduler calls, and it must both fail the silent
    /// participants *and* close the round: reporting failures while leaving
    /// the round open would still strand an application waiting on
    /// `SharingComplete`.
    #[test]
    fn a_tick_loads_the_open_rounds_once() {
        run_async(async {
            let mut protocol = build(2);
            protocol.timeouts.sharing_round = std::time::Duration::from_secs(60);
            seed_round(&mut protocol, 3, &[9001], &[]).await;
            seed_round(&mut protocol, 4, &[9002], &[]).await;
            for version in [3u32, 4] {
                let key = StateKey::SharingRound { version };
                let Some(StateItem::SharingRound(mut round)) = protocol
                    .state_store
                    .load(SECRET_ID, key)
                    .await
                    .expect("load")
                else {
                    panic!("round {version} seeded");
                };
                if version == 3 {
                    round.started_at = now_secs().saturating_sub(600);
                }
                protocol
                    .state_store
                    .save(SECRET_ID, StateItem::SharingRound(round))
                    .await
                    .expect("save");
            }

            let events = protocol.tick().await;

            assert_eq!(
                protocol.state_store.load_all_calls.lock().unwrap()
                    [&crate::protocol::types::StateKind::SharingRound],
                1,
                "timeouts and the tally share one load"
            );
            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::SharingComplete { version: 3, .. })),
                "the expired round times out and closes; got {events:?}"
            );
            assert!(
                protocol
                    .state_store
                    .load(SECRET_ID, StateKey::SharingRound { version: 4 })
                    .await
                    .expect("load")
                    .is_some(),
                "the round inside its window stays open"
            );
        });
    }

    #[test]
    fn tick_closes_a_round_that_no_message_will_ever_finish() {
        run_async(async {
            let mut protocol = build(2);
            protocol.timeouts.sharing_round = std::time::Duration::from_secs(60);

            // A round started well outside the timeout window, with one helper
            // and one member that never answered.
            protocol
                .state_store
                .save(
                    SECRET_ID,
                    StateItem::SharingRound(Box::new(crate::protocol::types::SharingRoundState {
                        version: 3,
                        pending: [ChannelId(9001)].into_iter().collect(),
                        confirmed: [ChannelId(9002)].into_iter().collect(),
                        failed: HashSet::new(),
                        pending_replicas: [ReplicaId::new(1002).expect("non-zero replica id")]
                            .into_iter()
                            .collect(),
                        synced_replicas: HashSet::new(),
                        behind_replicas: HashSet::new(),
                        started_at: now_secs().saturating_sub(600),
                        keep_version: None,
                        threshold: None,
                        threshold_met: None,
                    })),
                )
                .await
                .expect("seed round");

            let events = protocol.tick().await;

            assert!(
                events.iter().any(|e| matches!(
                    e,
                    DeRecEvent::ShareRejected { channel_id, reason, .. }
                        if *channel_id == ChannelId(9001) && *reason == ShareRejectReason::TimedOut
                )),
                "the silent helper is failed; got {events:?}"
            );
            assert!(
                events.iter().any(|e| matches!(
                    e,
                    DeRecEvent::ReplicaSyncFailed { replica_id, reason, .. }
                        if *replica_id == 1002 && *reason == ReplicaSyncFailureReason::TimedOut
                )),
                "the silent member is reported behind; got {events:?}"
            );
            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::SharingComplete { version: 3, .. })),
                "the round must actually close, not just report failures; got {events:?}"
            );
            assert!(
                protocol
                    .state_store
                    .load(SECRET_ID, StateKey::SharingRound { version: 3 })
                    .await
                    .expect("load")
                    .is_some_and(|item| matches!(
                        item,
                        StateItem::SharingRound(round) if round.threshold_met.is_some()
                    )),
                "a closed round keeps only its outcome"
            );
        });
    }

    /// The sweep inside `process` saves the failed participants before the
    /// message is even decoded, so a message that then fails must still
    /// hand back the timeouts and the closed round.
    #[test]
    fn a_failing_process_still_reports_the_timeouts_it_settled() {
        run_async(async {
            let mut protocol = build(2);
            protocol.timeouts.sharing_round = std::time::Duration::from_secs(60);
            protocol
                .state_store
                .save(
                    SECRET_ID,
                    StateItem::SharingRound(Box::new(crate::protocol::types::SharingRoundState {
                        version: 3,
                        pending: [ChannelId(9001)].into_iter().collect(),
                        confirmed: [ChannelId(9002)].into_iter().collect(),
                        failed: HashSet::new(),
                        pending_replicas: HashSet::new(),
                        synced_replicas: HashSet::new(),
                        behind_replicas: HashSet::new(),
                        started_at: now_secs().saturating_sub(600),
                        keep_version: None,
                        threshold: None,
                        threshold_met: None,
                    })),
                )
                .await
                .expect("seed round");

            let error = protocol
                .process(&[0xFF, 0xFF, 0xFF])
                .await
                .expect_err("garbage bytes do not decode");

            assert!(error.channel_id.is_none());
            assert!(
                error.events.iter().any(|e| matches!(
                    e,
                    DeRecEvent::ShareRejected { channel_id, reason, .. }
                        if *channel_id == ChannelId(9001) && *reason == ShareRejectReason::TimedOut
                )),
                "the timeout travels with the error; got {:?}",
                error.events
            );
            assert!(
                error
                    .events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::SharingComplete { version: 3, .. })),
                "the round closes on the failing call; got {:?}",
                error.events
            );
            assert!(
                protocol.tick().await.is_empty(),
                "settled deadlines are not reported twice"
            );
        });
    }

    /// Rounds that complete in the same pass close together: one read of
    /// their weights and one write of their outcomes. They are reported in
    /// version order.
    #[test]
    fn rounds_completing_together_close_in_one_pass() {
        run_async(async {
            let mut protocol = build(2);
            seed_round(&mut protocol, 8, &[9002], &[1003]).await;
            seed_round(&mut protocol, 7, &[9001], &[1003]).await;

            let mut events = Vec::new();
            for (channel, version) in [(9001u64, 7u32), (9002, 8)] {
                events.push(DeRecEvent::ShareConfirmed {
                    channel_id: ChannelId(channel),
                    version,
                });
                events.push(DeRecEvent::ReplicaSecretAcked {
                    channel_id: ChannelId(5001),
                    from_replica_id: 1003,
                    secret_id: SECRET_ID,
                    version,
                    status: 0,
                    memo: String::new(),
                });
            }
            protocol
                .update_sharing_round(&mut events)
                .await
                .expect("the rounds are settled");

            let reported: Vec<String> = events
                .iter()
                .filter_map(|e| match e {
                    DeRecEvent::SharingComplete { version, .. } => {
                        Some(format!("complete v{version}"))
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(reported, ["complete v7", "complete v8"]);
            assert_eq!(*protocol.share_store.load_many_calls.lock().unwrap(), 1);
            assert_eq!(*protocol.state_store.save_many_calls.lock().unwrap(), 1);
            for version in [7u32, 8] {
                assert!(
                    protocol
                        .state_store
                        .load(SECRET_ID, StateKey::SharingRound { version })
                        .await
                        .expect("load")
                        .is_some_and(|item| matches!(
                            item,
                            StateItem::SharingRound(round) if round.threshold_met.is_some()
                        )),
                    "v{version} keeps only its outcome"
                );
            }
        });
    }

    /// `tick` runs the unpair sweep too, not only the sharing round.
    ///
    /// An unpair sent under `UnpairAck::Required` keeps local state alive
    /// until the peer acknowledges. A peer that never answers would otherwise
    /// pin that state forever, since nothing else would arrive to trigger the
    /// check.
    #[test]
    fn tick_expires_an_unacknowledged_unpair() {
        run_async(async {
            let mut protocol = build(2);
            protocol.timeouts.unpair_ack = std::time::Duration::from_secs(60);

            protocol
                .state_store
                .save(
                    SECRET_ID,
                    StateItem::PendingUnpair {
                        channel_id: ChannelId(4242),
                        started_at: now_secs().saturating_sub(600),
                        drop_on_rejection: false,
                    },
                )
                .await
                .expect("seed pending unpair");

            let events = protocol.tick().await;

            assert!(
                events.iter().any(|e| matches!(
                    e,
                    DeRecEvent::Unpaired { channel_id, acknowledged: false }
                        if *channel_id == ChannelId(4242)
                )),
                "the unacknowledged unpair completes on the timeout; got {events:?}"
            );
            assert!(
                protocol
                    .state_store
                    .load(
                        SECRET_ID,
                        StateKey::PendingUnpair {
                            channel_id: ChannelId(4242)
                        }
                    )
                    .await
                    .expect("load")
                    .is_none(),
                "the pending row is consumed"
            );
        });
    }

    /// Seed an unpair on `channel` whose acknowledgement window has elapsed.
    async fn seed_expired_unpair(protocol: &mut TestProtocol, channel: ChannelId) {
        protocol.timeouts.unpair_ack = std::time::Duration::from_secs(60);
        protocol
            .state_store
            .save(
                SECRET_ID,
                StateItem::PendingUnpair {
                    channel_id: channel,
                    started_at: now_secs().saturating_sub(600),
                    drop_on_rejection: false,
                },
            )
            .await
            .expect("seed pending unpair");
    }

    async fn still_pending(protocol: &TestProtocol, channel: ChannelId) -> bool {
        protocol
            .state_store
            .load(
                SECRET_ID,
                StateKey::PendingUnpair {
                    channel_id: channel,
                },
            )
            .await
            .expect("load")
            .is_some()
    }

    fn unpaired(events: &[DeRecEvent], channel: ChannelId) -> usize {
        events
            .iter()
            .filter(
                |e| matches!(e, DeRecEvent::Unpaired { channel_id, .. } if *channel_id == channel),
            )
            .count()
    }

    /// Dropping a channel removes its key ring with the rest of its secrets.
    #[test]
    fn dropping_a_channel_removes_its_key_ring() {
        run_async(async {
            let mut protocol = build(2);
            let channel = ChannelId(4242);
            protocol
                .secret_store
                .save(
                    SECRET_ID,
                    channel,
                    crate::protocol::SecretValue::KeyRing(crate::protocol::KeyRing::fresh(
                        crate::types::SharedKey::new([3u8; 32]),
                    )),
                )
                .await
                .expect("seed ring");
            seed_expired_unpair(&mut protocol, channel).await;

            protocol.tick().await;

            assert!(
                protocol
                    .secret_store
                    .load(SECRET_ID, channel, crate::protocol::SecretKind::KeyRing)
                    .await
                    .expect("load")
                    .is_none()
            );
        });
    }

    /// A timed-out unpair whose channel cannot be dropped keeps its pending
    /// entry and reports nothing; the next sweep drops it and reports it.
    #[test]
    fn a_timed_out_unpair_that_cannot_be_dropped_is_dropped_next_time() {
        run_async(async {
            let mut protocol = build(2);
            let channel = ChannelId(4242);
            seed_expired_unpair(&mut protocol, channel).await;

            *protocol.channel_store.fail_remove_many.lock().unwrap() = true;
            let events = protocol.tick().await;
            assert_eq!(unpaired(&events, channel), 0, "got {events:?}");
            assert!(
                still_pending(&protocol, channel).await,
                "the entry survives"
            );

            *protocol.channel_store.fail_remove_many.lock().unwrap() = false;
            let events = protocol.tick().await;
            assert_eq!(unpaired(&events, channel), 1, "got {events:?}");
            assert!(!still_pending(&protocol, channel).await);
        });
    }

    /// A timed-out unpair dropped but whose entry cannot be removed reports
    /// nothing; the next sweep removes it and reports it, once.
    #[test]
    fn a_timed_out_unpair_whose_entry_stays_is_reported_once() {
        run_async(async {
            let mut protocol = build(2);
            let channel = ChannelId(4242);
            seed_expired_unpair(&mut protocol, channel).await;

            *protocol.state_store.fail_writes.lock().unwrap() = true;
            let events = protocol.tick().await;
            assert_eq!(unpaired(&events, channel), 0, "got {events:?}");
            assert!(
                still_pending(&protocol, channel).await,
                "the entry survives"
            );

            *protocol.state_store.fail_writes.lock().unwrap() = false;
            let events = protocol.tick().await;
            assert_eq!(unpaired(&events, channel), 1, "got {events:?}");
            assert!(!still_pending(&protocol, channel).await);

            let events = protocol.tick().await;
            assert_eq!(
                unpaired(&events, channel),
                0,
                "reported once; got {events:?}"
            );
        });
    }

    /// A pending unpair still inside its window survives a `tick`.
    #[test]
    fn tick_leaves_a_recent_unpair_pending() {
        run_async(async {
            let mut protocol = build(2);
            protocol.timeouts.unpair_ack = std::time::Duration::from_secs(600);

            protocol
                .state_store
                .save(
                    SECRET_ID,
                    StateItem::PendingUnpair {
                        channel_id: ChannelId(4242),
                        started_at: now_secs(),
                        drop_on_rejection: false,
                    },
                )
                .await
                .expect("seed pending unpair");

            let events = protocol.tick().await;

            assert!(events.is_empty(), "got {events:?}");
            assert!(
                protocol
                    .state_store
                    .load(
                        SECRET_ID,
                        StateKey::PendingUnpair {
                            channel_id: ChannelId(4242)
                        }
                    )
                    .await
                    .expect("load")
                    .is_some(),
                "the acknowledgement window has not elapsed"
            );
        });
    }

    /// Expired-channel cleanup is part of `tick`, and follows the same
    /// configuration `process` honours rather than a rule of its own.
    ///
    /// Disabled is the default, so a `tick` on a protocol that never opted in
    /// must leave a stale pending channel alone; `remove_expired_channels`
    /// stays available for callers that want to sweep explicitly.
    #[test]
    fn tick_honours_the_expired_channel_policy() {
        run_async(async {
            for (cleanup, expect_removed) in [
                (crate::protocol::ExpiredChannelCleanup::Disabled, false),
                (
                    crate::protocol::ExpiredChannelCleanup::Enabled { timeout_in_secs: 1 },
                    true,
                ),
            ] {
                let mut protocol = build(2);
                protocol.timeouts.expired_channels = cleanup;
                protocol
                    .channel_store
                    .save(
                        SECRET_ID,
                        crate::protocol::types::ChannelRecord::Helper(
                            crate::protocol::types::HelperChannel {
                                channel_id: ChannelId(77),
                                transports: derec_proto::TransportProtocol {
                                    uri: "https://stale.example".to_owned(),
                                    protocol: derec_proto::Protocol::Https as i32,
                                }
                                .into(),
                                communication_info: std::collections::HashMap::new(),
                                peer_role: derec_proto::SenderKind::Helper,
                                status: crate::protocol::types::ChannelStatus::Pending,
                                created_at: now_secs().saturating_sub(3600),
                                weight: 1,
                            },
                        ),
                    )
                    .await
                    .expect("seed stale pending channel");

                let _ = protocol.tick().await;

                let gone = protocol
                    .channel_store
                    .helpers(SECRET_ID, crate::protocol::types::HelperFilter::default())
                    .await
                    .expect("helpers")
                    .is_empty();
                assert_eq!(
                    gone, expect_removed,
                    "cleanup {cleanup:?}: expected removed={expect_removed}"
                );
            }
        });
    }

    /// `tick` is safe to call on an idle protocol — the common case for a
    /// scheduler firing on a quiet partition.
    #[test]
    fn tick_on_an_idle_protocol_does_nothing() {
        run_async(async {
            let mut protocol = build(2);
            let events = protocol.tick().await;
            assert!(events.is_empty(), "got {events:?}");
        });
    }

    /// A round still inside its window is left alone: `tick` must not cut
    /// short a publish whose helpers are merely slow.
    #[test]
    fn tick_leaves_a_round_inside_its_window_open() {
        run_async(async {
            let mut protocol = build(2);
            protocol.timeouts.sharing_round = std::time::Duration::from_secs(600);
            seed_round(&mut protocol, 4, &[9001], &[1002]).await;

            let events = protocol.tick().await;

            assert!(events.is_empty(), "got {events:?}");
            assert!(
                protocol
                    .state_store
                    .load(SECRET_ID, StateKey::SharingRound { version: 4 })
                    .await
                    .expect("load")
                    .is_some(),
                "the round is still in flight"
            );
        });
    }

    /// The regression a shared group channel creates: two members answering on
    /// one channel must settle independently. Keyed on `ChannelId` they would
    /// collapse, and the first ack would complete the round for both.
    #[test]
    fn members_on_one_channel_settle_independently() {
        run_async(async {
            let mut protocol = build(2);
            seed_round(&mut protocol, 4, &[9001], &[1002, 1003]).await;

            // Only member 1002 answers.
            let mut events = vec![
                DeRecEvent::ShareConfirmed {
                    channel_id: ChannelId(9001),
                    version: 4,
                },
                DeRecEvent::ReplicaSecretAcked {
                    channel_id: ChannelId(5001),
                    from_replica_id: 1002,
                    secret_id: SECRET_ID,
                    version: 4,
                    status: 0,
                    memo: String::new(),
                },
            ];
            protocol
                .update_sharing_round(&mut events)
                .await
                .expect("the rounds are settled");

            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::SharingComplete { .. })),
                "the round must stay open while member 1003 has not answered"
            );

            // 1003 answers on the same channel; now the round closes.
            let mut events = vec![DeRecEvent::ReplicaSecretAcked {
                channel_id: ChannelId(5001),
                from_replica_id: 1003,
                secret_id: SECRET_ID,
                version: 4,
                status: 0,
                memo: String::new(),
            }];
            protocol
                .update_sharing_round(&mut events)
                .await
                .expect("the rounds are settled");

            let sync = events
                .iter()
                .find_map(|e| match e {
                    DeRecEvent::ReplicaSyncComplete { synced, behind, .. } => {
                        Some((synced.clone(), behind.clone()))
                    }
                    _ => None,
                })
                .expect("replica leg must report its own completion");
            assert_eq!(sync, (vec![1002, 1003], vec![]));
        });
    }

    /// F2: a member that never answers is `behind`, and does not fail the
    /// round — the helper leg alone decides `threshold_met`.
    #[test]
    fn an_unreachable_member_leaves_the_round_successful() {
        run_async(async {
            let mut protocol = build(2);
            seed_round(&mut protocol, 4, &[9001, 9002], &[1003]).await;

            let mut events = vec![
                DeRecEvent::ShareConfirmed {
                    channel_id: ChannelId(9001),
                    version: 4,
                },
                DeRecEvent::ShareConfirmed {
                    channel_id: ChannelId(9002),
                    version: 4,
                },
                DeRecEvent::ReplicaSyncFailed {
                    replica_id: 1003,
                    version: 4,
                    reason: ReplicaSyncFailureReason::DispatchFailed,
                    error: "transport unreachable".to_owned(),
                },
            ];
            // A dispatch failure never entered `pending_replicas`, so the round
            // is settled by the helper leg alone; drain the member by hand to
            // mirror what `start` records at dispatch time.
            protocol
                .state_store
                .save(
                    SECRET_ID,
                    StateItem::SharingRound(Box::new(crate::protocol::types::SharingRoundState {
                        version: 4,
                        pending: HashSet::from([ChannelId(9001), ChannelId(9002)]),
                        confirmed: HashSet::new(),
                        failed: HashSet::new(),
                        pending_replicas: HashSet::new(),
                        synced_replicas: HashSet::new(),
                        behind_replicas: HashSet::from([
                            ReplicaId::new(1003).expect("non-zero replica id")
                        ]),
                        started_at: now_secs(),
                        keep_version: None,
                        threshold: None,
                        threshold_met: None,
                    })),
                )
                .await
                .expect("seed");
            protocol
                .update_sharing_round(&mut events)
                .await
                .expect("the rounds are settled");

            let complete = events
                .iter()
                .find_map(|e| match e {
                    DeRecEvent::SharingComplete { threshold_met, .. } => Some(*threshold_met),
                    _ => None,
                })
                .expect("helper leg must complete");
            assert!(
                complete,
                "an unreachable replica must not fail the helper round"
            );

            let sync = events
                .iter()
                .find_map(|e| match e {
                    DeRecEvent::ReplicaSyncComplete { synced, behind, .. } => {
                        Some((synced.clone(), behind.clone()))
                    }
                    _ => None,
                })
                .expect("replica leg must report its own completion");
            assert_eq!(sync, (vec![], vec![1003]), "the member is reported behind");
        });
    }

    /// F1: a member refusing with a conflict lands in `behind`, reported
    /// separately from the helper leg's own verdict.
    #[test]
    fn a_conflicting_member_is_reported_behind() {
        run_async(async {
            let mut protocol = build(3);
            seed_round(&mut protocol, 4, &[9001, 9002, 9003], &[1002, 1003]).await;

            let mut events = vec![
                DeRecEvent::ShareConfirmed {
                    channel_id: ChannelId(9001),
                    version: 4,
                },
                DeRecEvent::ShareConfirmed {
                    channel_id: ChannelId(9002),
                    version: 4,
                },
                DeRecEvent::ShareRejected {
                    channel_id: ChannelId(9003),
                    version: 4,
                    reason: ShareRejectReason::Refused,
                    status: derec_proto::StatusEnum::VersionConflict as i32,
                    memo: "conflict".to_owned(),
                },
                DeRecEvent::ReplicaSyncRejected {
                    replica_id: 1002,
                    secret_id: SECRET_ID,
                    version: 4,
                    status: derec_proto::StatusEnum::VersionConflict as i32,
                    memo: "conflict".to_owned(),
                },
                DeRecEvent::ReplicaSecretAcked {
                    channel_id: ChannelId(5001),
                    from_replica_id: 1003,
                    secret_id: SECRET_ID,
                    version: 4,
                    status: 0,
                    memo: String::new(),
                },
            ];
            protocol
                .update_sharing_round(&mut events)
                .await
                .expect("the rounds are settled");

            let (confirmed, failed, threshold_met) = events
                .iter()
                .find_map(|e| match e {
                    DeRecEvent::SharingComplete {
                        confirmed_count,
                        failed_count,
                        threshold_met,
                        ..
                    } => Some((*confirmed_count, *failed_count, *threshold_met)),
                    _ => None,
                })
                .expect("helper leg must complete");
            assert_eq!((confirmed, failed), (2, 1));
            assert!(!threshold_met, "2 of 3 helpers is under a threshold of 3");

            let sync = events
                .iter()
                .find_map(|e| match e {
                    DeRecEvent::ReplicaSyncComplete { synced, behind, .. } => {
                        Some((synced.clone(), behind.clone()))
                    }
                    _ => None,
                })
                .expect("replica leg must report its own completion");
            assert_eq!(sync, (vec![1003], vec![1002]));
        });
    }

    /// A publish with no replica group stays silent on the replica leg rather
    /// than reporting an empty one.
    #[test]
    fn a_helpers_only_round_emits_no_replica_summary() {
        run_async(async {
            let mut protocol = build(2);
            seed_round(&mut protocol, 2, &[9001], &[]).await;

            let mut events = vec![DeRecEvent::ShareConfirmed {
                channel_id: ChannelId(9001),
                version: 2,
            }];
            protocol
                .update_sharing_round(&mut events)
                .await
                .expect("the rounds are settled");

            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::SharingComplete { .. })),
                "the helper leg still completes"
            );
            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::ReplicaSyncComplete { .. })),
                "a round with no replica leg must not report one"
            );
        });
    }

    /// An answer for the round's version from member `replica_id`.
    fn acked(replica_id: u64, version: u32) -> DeRecEvent {
        DeRecEvent::ReplicaSecretAcked {
            channel_id: ChannelId(5001),
            from_replica_id: replica_id,
            secret_id: SECRET_ID,
            version,
            status: 0,
            memo: String::new(),
        }
    }

    /// A refusal of the round's version from member `replica_id`.
    fn refused(replica_id: u64, version: u32) -> DeRecEvent {
        DeRecEvent::ReplicaSyncRejected {
            replica_id,
            secret_id: SECRET_ID,
            version,
            status: derec_proto::StatusEnum::VersionConflict as i32,
            memo: "conflict".to_owned(),
        }
    }

    /// The `(synced, behind)` lists of the replica summary in `events`, if any.
    fn replica_sync(events: &[DeRecEvent]) -> Option<(Vec<u64>, Vec<u64>)> {
        events.iter().find_map(|e| match e {
            DeRecEvent::ReplicaSyncComplete { synced, behind, .. } => {
                Some((synced.clone(), behind.clone()))
            }
            _ => None,
        })
    }

    /// A member handed the version after the round opened answers for it; the
    /// round counts only the members it sent to.
    #[test]
    fn answers_from_members_the_round_did_not_send_to_are_not_counted() {
        run_async(async {
            let mut protocol = build(2);
            seed_round(&mut protocol, 4, &[9001], &[1002]).await;

            let mut events = vec![
                DeRecEvent::ShareConfirmed {
                    channel_id: ChannelId(9001),
                    version: 4,
                },
                acked(1004, 4),
                refused(1005, 4),
                acked(1002, 4),
            ];
            protocol
                .update_sharing_round(&mut events)
                .await
                .expect("the rounds are settled");

            assert_eq!(replica_sync(&events), Some((vec![1002], vec![])));
            assert!(
                events.iter().any(
                    |e| matches!(e, DeRecEvent::ReplicaSecretAcked { from_replica_id, .. } if *from_replica_id == 1004)
                ),
                "the answer still reaches the app"
            );
        });
    }

    /// A member that refused the version and then acknowledges it stays
    /// `behind`: a member is in at most one list.
    #[test]
    fn an_ack_after_a_refusal_leaves_the_member_behind() {
        run_async(async {
            let mut protocol = build(2);
            seed_round(&mut protocol, 4, &[9001, 9002], &[1002, 1003]).await;

            let mut events = vec![
                DeRecEvent::ShareConfirmed {
                    channel_id: ChannelId(9001),
                    version: 4,
                },
                refused(1002, 4),
            ];
            protocol
                .update_sharing_round(&mut events)
                .await
                .expect("the rounds are settled");
            assert_eq!(replica_sync(&events), None, "the round is still open");

            let mut events = vec![
                acked(1002, 4),
                acked(1003, 4),
                DeRecEvent::ShareConfirmed {
                    channel_id: ChannelId(9002),
                    version: 4,
                },
            ];
            protocol
                .update_sharing_round(&mut events)
                .await
                .expect("the rounds are settled");

            assert_eq!(replica_sync(&events), Some((vec![1003], vec![1002])));
        });
    }

    /// A round that sent to no member stays a helpers-only round when a member
    /// answers for its version: no replica summary, so no group-key cleanup.
    #[test]
    fn a_stray_ack_does_not_give_a_helpers_only_round_a_replica_leg() {
        run_async(async {
            let mut protocol = build(2);
            seed_round(&mut protocol, 2, &[9001], &[]).await;

            let mut events = vec![
                acked(1002, 2),
                DeRecEvent::ShareConfirmed {
                    channel_id: ChannelId(9001),
                    version: 2,
                },
            ];
            protocol
                .update_sharing_round(&mut events)
                .await
                .expect("the rounds are settled");

            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::SharingComplete { .. })),
                "the helper leg still completes"
            );
            assert_eq!(replica_sync(&events), None);
        });
    }

    /// Shares of a recoverable secret named `name`, split at threshold 2
    /// over `channels`, as the Helpers on those channels would answer them.
    fn recovery_shares(name: &str, channels: &[u64]) -> Vec<CollectedShare> {
        use crate::extensions::derec_result::DeRecResultExt as _;
        use prost::Message as _;
        let secret = Secret {
            secrets: vec![UserSecret {
                id: vec![0x01],
                name: name.to_owned(),
                data: b"seed".to_vec(),
            }],
            threshold: Some(2),
            ..Default::default()
        };
        let payload = DeRecSecret {
            secret_data: encode_secret(&secret),
            creation_time: None,
            helper_threshold_for_recovery: 2,
            helper_threshold_for_confirming_share_receipt: 2,
            helpers: Vec::new(),
        }
        .encode_to_vec();
        let weighted: Vec<_> = channels.iter().map(|&c| (ChannelId(c), 1)).collect();
        let split = request::split(&weighted, 77, 1, &payload, 2).expect("split");
        channels
            .iter()
            .map(|&c| CollectedShare {
                channel_id: ChannelId(c),
                response: GetShareResponseMessage {
                    result: Some(DeRecResult::ok()),
                    committed_de_rec_share: split.shares[&ChannelId(c)].encode_to_vec(),
                    secret_id: 77,
                    version: 1,
                    ..Default::default()
                },
            })
            .collect()
    }

    /// A recovery whose Helpers go quiet still decides. `tick` reports each
    /// silent Helper as timed out and settles on the shares already in hand.
    #[test]
    fn tick_settles_a_recovery_whose_helpers_went_silent() {
        run_async(async {
            let mut protocol = build(2);
            protocol.timeouts.get_share_response = Duration::from_secs(60);

            protocol
                .state_store
                .save(
                    SECRET_ID,
                    StateItem::PendingRecovery {
                        secret_id: 77,
                        version: 1,
                        shares: recovery_shares("real", &[9001, 9002]),
                        pending: [ChannelId(9003)].into_iter().collect(),
                        started_at: now_secs().saturating_sub(600),
                    },
                )
                .await
                .expect("seed pending recovery");

            let events = protocol.tick().await;

            match events.as_slice() {
                [
                    DeRecEvent::RecoverSecretFailed {
                        channel_id,
                        version: 1,
                        reason,
                        ..
                    },
                    DeRecEvent::SecretRecovered { secret },
                ] => {
                    assert_eq!(*channel_id, ChannelId(9003));
                    assert_eq!(*reason, RecoverFailureReason::TimedOut);
                    assert_eq!(secret.secrets[0].name, "real");
                }
                other => panic!("expected a timeout then SecretRecovered, got {other:?}"),
            }
            assert!(
                protocol
                    .state_store
                    .load(
                        SECRET_ID,
                        StateKey::PendingRecovery {
                            secret_id: 77,
                            version: 1
                        }
                    )
                    .await
                    .expect("load")
                    .is_none(),
                "the recovery is closed"
            );
        });
    }

    /// A recovery row whose store lost `pending` and `started_at` decodes as
    /// none pending, sent at `0`, and the next `tick` closes it on the shares
    /// it holds. Refusing the row instead would fail every load of open
    /// recoveries, so no other recovery could time out either; closing it
    /// ends in an event the application already handles, and the user can
    /// start the recovery again.
    #[test]
    fn tick_closes_a_recovery_row_that_lost_its_timing() {
        use crate::protocol::types::StateItemRecord;

        run_async(async {
            let mut protocol = build(2);
            let mut shares = recovery_shares("real", &[9001, 9002]);
            shares.truncate(1);
            let mut stored =
                serde_json::to_value(StateItemRecord::from(&StateItem::PendingRecovery {
                    secret_id: 77,
                    version: 1,
                    shares,
                    pending: [ChannelId(9002)].into_iter().collect(),
                    started_at: now_secs(),
                }))
                .expect("encodes");
            let fields = stored.as_object_mut().expect("an object");
            assert!(fields.remove("pending").is_some());
            assert!(fields.remove("started_at").is_some());
            let item = serde_json::from_value::<StateItemRecord>(stored)
                .expect("parses")
                .into_item()
                .expect("a row without its timing still decodes");
            protocol
                .state_store
                .save(SECRET_ID, item)
                .await
                .expect("seed pending recovery");

            let events = protocol.tick().await;

            match events.as_slice() {
                [
                    DeRecEvent::RecoveryIncomplete {
                        secret_id: 77,
                        version: 1,
                        shares_received: 1,
                    },
                ] => {}
                other => panic!("expected RecoveryIncomplete on the one share, got {other:?}"),
            }
            assert!(
                protocol
                    .state_store
                    .load(
                        SECRET_ID,
                        StateKey::PendingRecovery {
                            secret_id: 77,
                            version: 1
                        }
                    )
                    .await
                    .expect("load")
                    .is_none(),
                "the recovery is closed"
            );
        });
    }

    /// A recovery still inside its window survives a `tick`.
    #[test]
    fn tick_leaves_a_recent_recovery_open() {
        run_async(async {
            let mut protocol = build(2);
            protocol.timeouts.get_share_response = Duration::from_secs(600);

            protocol
                .state_store
                .save(
                    SECRET_ID,
                    StateItem::PendingRecovery {
                        secret_id: 77,
                        version: 1,
                        shares: recovery_shares("real", &[9001, 9002]),
                        pending: [ChannelId(9003)].into_iter().collect(),
                        started_at: now_secs(),
                    },
                )
                .await
                .expect("seed pending recovery");

            let events = protocol.tick().await;

            assert!(events.is_empty(), "got {events:?}");
            assert!(
                protocol
                    .state_store
                    .load(
                        SECRET_ID,
                        StateKey::PendingRecovery {
                            secret_id: 77,
                            version: 1
                        }
                    )
                    .await
                    .expect("load")
                    .is_some(),
                "a Helper's answer is still due"
            );
        });
    }

    /// The timeout settles a recovery holding two complete secrets as a
    /// conflict, never by picking one.
    #[test]
    fn tick_settles_conflicting_shares_as_a_conflict() {
        run_async(async {
            let mut protocol = build(2);
            protocol.timeouts.get_share_response = Duration::from_secs(60);

            let mut shares = recovery_shares("forged", &[9001, 9002]);
            shares.extend(recovery_shares("real", &[9003, 9004]));
            protocol
                .state_store
                .save(
                    SECRET_ID,
                    StateItem::PendingRecovery {
                        secret_id: 77,
                        version: 1,
                        shares,
                        pending: [ChannelId(9005)].into_iter().collect(),
                        started_at: now_secs().saturating_sub(600),
                    },
                )
                .await
                .expect("seed pending recovery");

            let events = protocol.tick().await;

            assert!(
                matches!(
                    events.as_slice(),
                    [
                        DeRecEvent::RecoverSecretFailed { .. },
                        DeRecEvent::RecoveryConflict { version: 1, candidates, disputed_by },
                    ] if candidates.len() == 2 && disputed_by.is_empty()
                ),
                "got {events:?}"
            );
        });
    }

    /// A version check whose members go quiet still concludes. Past
    /// `get_share_response`, `tick` closes it on the versions already
    /// reported; a member that never answered contributes nothing.
    #[test]
    fn tick_concludes_a_discovery_whose_members_went_silent() {
        run_async(async {
            let mut protocol = build(2);
            protocol.timeouts.get_share_response = Duration::from_secs(60);

            protocol
                .state_store
                .save(
                    SECRET_ID,
                    StateItem::PendingReplicaDiscovery {
                        local_version: 3,
                        pending: HashSet::from(
                            [ReplicaId::new(1003).expect("non-zero replica id")],
                        ),
                        reported: HashMap::from([(
                            ReplicaId::new(1002).expect("non-zero replica id"),
                            2,
                        )]),
                        started_at: now_secs().saturating_sub(600),
                    },
                )
                .await
                .expect("seed pending discovery");

            let events = protocol.tick().await;

            assert!(
                matches!(
                    events.as_slice(),
                    [DeRecEvent::ReplicaDiscoveryComplete {
                        local_version: 3,
                        group_version: 2,
                        fetched_from: None,
                    }]
                ),
                "got {events:?}"
            );
            assert!(
                protocol
                    .state_store
                    .load(SECRET_ID, StateKey::PendingReplicaDiscovery)
                    .await
                    .expect("load")
                    .is_none(),
                "the check is closed"
            );
        });
    }

    /// A version check still inside its window survives a `tick`.
    #[test]
    fn tick_leaves_a_recent_discovery_open() {
        run_async(async {
            let mut protocol = build(2);
            protocol.timeouts.get_share_response = Duration::from_secs(600);

            protocol
                .state_store
                .save(
                    SECRET_ID,
                    StateItem::PendingReplicaDiscovery {
                        local_version: 3,
                        pending: HashSet::from(
                            [ReplicaId::new(1003).expect("non-zero replica id")],
                        ),
                        reported: HashMap::new(),
                        started_at: now_secs(),
                    },
                )
                .await
                .expect("seed pending discovery");

            let events = protocol.tick().await;

            assert!(events.is_empty(), "got {events:?}");
            assert!(
                protocol
                    .state_store
                    .load(SECRET_ID, StateKey::PendingReplicaDiscovery)
                    .await
                    .expect("load")
                    .is_some(),
                "a member's answer is still due"
            );
        });
    }
}

mod timeout {
    use super::*;
    use crate::extensions::derec_message::DeRecMessageExt as _;
    use crate::protocol::builder::DeRecProtocolBuilder;
    use crate::protocol::tests::{
        InMemChannelStore, InMemPersistedStateStore, InMemSecretStore, InMemShareStore,
        InMemUserSecretStore, NoopTransport, run_async,
    };
    use crate::protocol::types::Timeouts;
    use derec_proto::DeRecMessage;
    use std::collections::HashSet;
    use std::time::Duration;

    const SECRET_ID: u64 = 0x7180;

    type TestProtocol = DeRecProtocol<
        InMemChannelStore,
        InMemShareStore,
        InMemSecretStore,
        InMemUserSecretStore,
        InMemPersistedStateStore,
        NoopTransport,
    >;

    fn build_with(timeouts: Timeouts) -> TestProtocol {
        DeRecProtocolBuilder::new(SECRET_ID)
            .with_channel_store(InMemChannelStore::default())
            .with_share_store(InMemShareStore::default())
            .with_secret_store(InMemSecretStore::default())
            .with_user_secret_store(InMemUserSecretStore::default())
            .with_transport(NoopTransport)
            .with_state_store(InMemPersistedStateStore::default())
            .with_own_transports(["https://owner.example.com"])
            .with_threshold(2)
            .with_timeouts(timeouts)
            .build()
            .expect("test protocol builds")
    }

    /// An envelope whose timestamp is `age_secs` in the past.
    fn envelope_aged(age_secs: u64) -> DeRecMessage {
        DeRecMessage {
            timestamp: Some(prost_types::Timestamp {
                seconds: now_secs().saturating_sub(age_secs) as i64,
                nanos: 0,
            }),
            ..Default::default()
        }
    }

    /// The defaults are load-bearing — every binding omits fields and relies
    /// on these, so a change here changes behaviour for all seven surfaces.
    #[test]
    fn defaults_are_the_documented_values() {
        let d = Timeouts::default();
        assert_eq!(d.inbound_message, Duration::from_secs(300));
        assert_eq!(d.sharing_round, Duration::from_secs(60));
        assert_eq!(d.unpair_ack, Duration::from_secs(60));
        assert_eq!(
            d.expired_channels,
            crate::protocol::ExpiredChannelCleanup::Enabled {
                timeout_in_secs: 300
            }
        );
    }

    /// The staleness boundary had no test at all before the split, despite
    /// being the replay-defence window.
    #[test]
    fn inbound_message_bounds_how_stale_an_envelope_may_be() {
        let protocol = build_with(Timeouts {
            inbound_message: Duration::from_secs(120),
            ..Default::default()
        });

        assert!(
            !envelope_aged(60).is_expired(now_secs(), protocol.timeouts.inbound_message),
            "an envelope inside the window is accepted"
        );
        assert!(
            !envelope_aged(120).is_expired(now_secs(), protocol.timeouts.inbound_message),
            "the boundary itself is inclusive"
        );
        assert!(
            envelope_aged(121).is_expired(now_secs(), protocol.timeouts.inbound_message),
            "an envelope past the window is discarded"
        );
    }

    /// **The point of the split.** Shortening the liveness budgets must not
    /// narrow the security boundary. Under the old single knob, asking for a
    /// 1-second sharing round also meant refusing every message more than a
    /// second old.
    #[test]
    fn shortening_the_liveness_budgets_leaves_the_replay_window_alone() {
        let protocol = build_with(Timeouts {
            sharing_round: Duration::from_secs(1),
            unpair_ack: Duration::from_secs(1),
            ..Default::default()
        });

        assert_eq!(protocol.timeouts.inbound_message, Duration::from_secs(300));
        assert!(
            !envelope_aged(290).is_expired(now_secs(), protocol.timeouts.inbound_message),
            "a message well inside the default replay window is still accepted \
             even though both liveness budgets are one second"
        );
    }

    /// And the converse: a long replay window does not keep a stalled round
    /// open. Both directions matter — one knob meant either mistake was
    /// reachable by tuning the other concern.
    #[test]
    fn a_long_replay_window_does_not_extend_the_sharing_round() {
        run_async(async {
            let mut protocol = build_with(Timeouts {
                inbound_message: Duration::from_secs(3600),
                sharing_round: Duration::from_secs(1),
                ..Default::default()
            });

            protocol
                .state_store
                .save(
                    SECRET_ID,
                    StateItem::SharingRound(Box::new(crate::protocol::types::SharingRoundState {
                        version: 1,
                        pending: [ChannelId(9001)].into_iter().collect(),
                        confirmed: HashSet::new(),
                        failed: HashSet::new(),
                        pending_replicas: HashSet::new(),
                        synced_replicas: HashSet::new(),
                        behind_replicas: HashSet::new(),
                        started_at: now_secs().saturating_sub(30),
                        keep_version: None,
                        threshold: None,
                        threshold_met: None,
                    })),
                )
                .await
                .expect("seed round");

            let events = protocol.tick().await;
            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::SharingComplete { version: 1, .. })),
                "the round times out on its own budget, not the replay window; got {events:?}"
            );
        });
    }
}
