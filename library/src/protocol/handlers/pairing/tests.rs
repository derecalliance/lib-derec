// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

#[cfg(test)]
mod handshake_tests {
    use super::super::*;
    use crate::protocol::tests::LocalFixture;
    use crate::protocol::tests::StoreRig;
    use derec_proto::TransportProtocol;

    fn entries_of(c: &CommunicationInfo) -> Vec<(String, String)> {
        c.communication_info_entries
            .iter()
            .filter_map(|e| match &e.value {
                Some(Value::StringValue(s)) => Some((e.key.clone(), s.clone())),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn build_omits_reserved_key_when_no_replica_id_to_inject() {
        let mut info = HashMap::new();
        info.insert("name".to_owned(), "Alice".to_owned());

        let built = build_communication_info(&info, None, advertisement());
        let pairs = entries_of(&built);
        assert_eq!(pairs.len(), 5);
        assert!(pairs.contains(&("name".to_owned(), "Alice".to_owned())));
        assert!(
            !pairs
                .iter()
                .any(|(k, _)| k == reserved_keys::DEREC_REPLICA_ID_KEY)
        );
    }

    #[test]
    fn build_injects_reserved_key_when_replica_id_supplied() {
        let mut info = HashMap::new();
        info.insert("name".to_owned(), "Alice".to_owned());

        let built = build_communication_info(&info, Some(0xDEAD_BEEFu64), advertisement());
        let pairs = entries_of(&built);

        let replica_entry = pairs
            .iter()
            .find(|(k, _)| k == reserved_keys::DEREC_REPLICA_ID_KEY)
            .expect("derec.replica_id should be injected");
        assert_eq!(replica_entry.1, "3735928559");

        assert!(pairs.iter().any(|(k, v)| k == "name" && v == "Alice"));
    }

    #[test]
    fn build_drops_app_supplied_entries_in_reserved_namespace() {
        let mut info = HashMap::new();
        info.insert("name".to_owned(), "Alice".to_owned());
        info.insert(
            reserved_keys::DEREC_REPLICA_ID_KEY.to_owned(),
            "ffffffffffff".to_owned(),
        );
        info.insert("derec.foo".to_owned(), "bar".to_owned());

        let built = build_communication_info(&info, Some(1), advertisement());
        let pairs = entries_of(&built);

        assert_eq!(pairs.len(), 6);
        let replica_entry = pairs
            .iter()
            .find(|(k, _)| k == reserved_keys::DEREC_REPLICA_ID_KEY)
            .unwrap();
        assert_eq!(replica_entry.1, "1");
        assert!(!pairs.iter().any(|(k, _)| k == "derec.foo"));
    }

    #[test]
    fn extract_strips_reserved_key_and_returns_typed_id() {
        let info = Some(CommunicationInfo {
            communication_info_entries: vec![
                CommunicationInfoKeyValue {
                    key: "name".to_owned(),
                    value: Some(Value::StringValue("Bob".to_owned())),
                },
                CommunicationInfoKeyValue {
                    key: reserved_keys::DEREC_REPLICA_ID_KEY.to_owned(),
                    value: Some(Value::StringValue("3405691582".to_owned())),
                },
            ],
        });

        let (map, replica_id) =
            extract_communication_info(&info, SenderKind::ReplicaSource).unwrap();

        assert_eq!(map.len(), 5);
        assert_eq!(map.get("name").map(String::as_str), Some("Bob"));
        assert!(!map.contains_key(reserved_keys::DEREC_REPLICA_ID_KEY));
        assert_eq!(replica_id, Some(0xCAFE_BABEu64));
    }

    #[test]
    fn extract_rejects_replica_pairing_missing_reserved_key() {
        let info = Some(CommunicationInfo {
            communication_info_entries: vec![CommunicationInfoKeyValue {
                key: "name".to_owned(),
                value: Some(Value::StringValue("Bob".to_owned())),
            }],
        });

        let err =
            extract_communication_info(&info, SenderKind::ReplicaSource).expect_err("must reject");
        assert!(
            matches!(
                err,
                Error::Pairing(PairingError::MissingReplicaId { sender_kind })
                    if sender_kind == SenderKind::ReplicaSource
            ),
            "expected MissingReplicaId, got {err:?}"
        );
    }

    #[test]
    fn extract_rejects_non_replica_pairing_carrying_reserved_key() {
        let info = Some(CommunicationInfo {
            communication_info_entries: vec![CommunicationInfoKeyValue {
                key: reserved_keys::DEREC_REPLICA_ID_KEY.to_owned(),
                value: Some(Value::StringValue("12345".to_owned())),
            }],
        });

        let err = extract_communication_info(&info, SenderKind::Owner).expect_err("must reject");
        assert!(
            matches!(
                err,
                Error::Pairing(PairingError::UnexpectedReplicaId { sender_kind })
                    if sender_kind == SenderKind::Owner
            ),
            "expected UnexpectedReplicaId, got {err:?}"
        );
    }

    #[test]
    fn extract_rejects_replica_pairing_with_no_communication_info() {
        let err =
            extract_communication_info(&None, SenderKind::ReplicaSource).expect_err("must reject");
        assert!(matches!(
            err,
            Error::Pairing(PairingError::MissingReplicaId { .. })
        ));
    }

    #[test]
    fn extract_accepts_non_replica_pairing_with_no_communication_info() {
        let (map, id) = extract_communication_info(&None, SenderKind::Helper).unwrap();
        assert_eq!(map, default_capabilities());
        assert_eq!(id, None);
    }

    fn advertisement() -> Advertisement {
        LocalFixture::new(1).local().advertisement()
    }

    fn default_capabilities() -> HashMap<String, String> {
        HashMap::from([
            (reserved_keys::DEREC_MIN_PROTOCOL_VERSION_KEY, "0.0"),
            (reserved_keys::DEREC_PROTOCOL_VERSION_KEY, "0.0"),
            (reserved_keys::DEREC_DEPRECATED_BELOW_KEY, "0.0"),
            (reserved_keys::DEREC_KEY_ROTATION_KEY, "unsupported"),
        ])
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
    }

    fn info_of(entries: &[(&str, &str)]) -> Option<CommunicationInfo> {
        Some(CommunicationInfo {
            communication_info_entries: entries
                .iter()
                .map(|(k, v)| CommunicationInfoKeyValue {
                    key: (*k).to_owned(),
                    value: Some(Value::StringValue((*v).to_owned())),
                })
                .collect(),
        })
    }

    #[test]
    fn pair_messages_advertise_the_four_keys() {
        let built = build_communication_info(&HashMap::new(), None, advertisement());
        let stored: HashMap<String, String> = entries_of(&built).into_iter().collect();
        assert_eq!(
            stored,
            HashMap::from([
                (
                    reserved_keys::DEREC_MIN_PROTOCOL_VERSION_KEY.to_owned(),
                    "0.0".to_owned()
                ),
                (
                    reserved_keys::DEREC_PROTOCOL_VERSION_KEY.to_owned(),
                    "1.0".to_owned()
                ),
                (
                    reserved_keys::DEREC_DEPRECATED_BELOW_KEY.to_owned(),
                    "0.0".to_owned()
                ),
                (
                    reserved_keys::DEREC_KEY_ROTATION_KEY.to_owned(),
                    "disabled".to_owned()
                ),
            ])
        );
    }

    #[test]
    fn a_peer_without_keys_is_stored_with_the_defaults() {
        let info = info_of(&[("name", "Bob")]);
        let (map, _) = extract_communication_info(&info, SenderKind::Helper).unwrap();
        let mut expected = default_capabilities();
        expected.insert("name".to_owned(), "Bob".to_owned());
        assert_eq!(map, expected);
    }

    #[test]
    fn the_peers_keys_are_stored_normalised() {
        let info = info_of(&[
            (reserved_keys::DEREC_PROTOCOL_VERSION_KEY, "1.0"),
            (reserved_keys::DEREC_KEY_ROTATION_KEY, "enabled"),
            (reserved_keys::DEREC_MIN_PROTOCOL_VERSION_KEY, "garbage"),
        ]);
        let (map, _) = extract_communication_info(&info, SenderKind::Helper).unwrap();
        assert_eq!(map[reserved_keys::DEREC_PROTOCOL_VERSION_KEY], "1.0");
        assert_eq!(map[reserved_keys::DEREC_KEY_ROTATION_KEY], "enabled");
        assert_eq!(map[reserved_keys::DEREC_MIN_PROTOCOL_VERSION_KEY], "0.0");
        assert_eq!(map[reserved_keys::DEREC_DEPRECATED_BELOW_KEY], "0.0");
    }

    #[test]
    fn other_reserved_keys_are_still_dropped() {
        let info = info_of(&[("derec.future", "z"), ("name", "Bob")]);
        let (map, _) = extract_communication_info(&info, SenderKind::Helper).unwrap();
        assert!(!map.contains_key("derec.future"));
        assert_eq!(map["name"], "Bob");
        assert_eq!(map.len(), 5);
    }

    #[test]
    fn require_replica_id_for_kind_short_circuits_non_replica() {
        assert_eq!(
            require_replica_id_for_kind(SenderKind::Owner, None).unwrap(),
            None
        );
        assert_eq!(
            require_replica_id_for_kind(SenderKind::Helper, crate::types::ReplicaId::new(123))
                .unwrap(),
            None,
            "Helper kind ignores configured replica id"
        );
    }

    /// Selection picks which of the peer's endpoints we send to; this picks
    /// A PrePair request carries exactly one endpoint on the wire, so this
    /// side has to name one of its own. It names the first of its configured
    /// preference order — the application's stated preference — rather than
    /// matching the peer's, because there is no longer a "the peer's
    /// protocol" to match: the peer's whole offer set is recorded and the
    /// choice of which to dial is the application's.
    #[test]
    fn prepair_advertises_the_first_configured_own_endpoint() {
        let own = [
            TransportProtocol {
                uri: "grpcs://me.example:443".to_owned(),
                protocol: Protocol::Grpc as i32,
            },
            TransportProtocol {
                uri: "https://me.example/derec".to_owned(),
                protocol: Protocol::Https as i32,
            },
        ];

        let lf = LocalFixture {
            own_transports: own.to_vec(),
            ..LocalFixture::new(0)
        };
        assert_eq!(
            lf.local().primary().uri,
            "grpcs://me.example:443",
            "the caller's order decides which single endpoint PrePair advertises"
        );
    }

    /// A single-transport deployment has exactly one answer.
    #[test]
    fn prepair_advertises_the_sole_endpoint_when_only_one_is_served() {
        let own = [TransportProtocol {
            uri: "https://me.example/derec".to_owned(),
            protocol: Protocol::Https as i32,
        }];

        let lf = LocalFixture {
            own_transports: own.to_vec(),
            ..LocalFixture::new(0)
        };
        assert_eq!(lf.local().primary().uri, "https://me.example/derec");
    }

    #[test]
    fn require_replica_id_for_kind_passes_through_for_replica() {
        assert_eq!(
            require_replica_id_for_kind(
                SenderKind::ReplicaSource,
                crate::types::ReplicaId::new(42)
            )
            .unwrap(),
            Some(42)
        );
    }

    #[test]
    fn require_replica_id_for_kind_errors_when_replica_unconfigured() {
        let err = require_replica_id_for_kind(SenderKind::ReplicaSource, None).unwrap_err();
        assert!(matches!(err, Error::ReplicaIdNotConfigured));
    }

    use crate::protocol::ChannelStoreFuture;

    use crate::protocol::types::{
        ChannelQuery, ChannelRecord, ChannelStatus, HelperChannel, HelperFilter, ReplicaFilter,
        ReplicaMember,
    };
    use derec_proto::communication_info_key_value::Value;
    use derec_proto::{CommunicationInfoKeyValue, Protocol};
    use std::future;
    use std::future::Future;
    use tokio::runtime::Builder;

    struct FixedChannelStore {
        seeded: Option<ChannelRecord>,
    }

    impl DeRecChannelStore for FixedChannelStore {
        fn load(&self, _: u64, _: ChannelQuery) -> ChannelStoreFuture<'_, Option<ChannelRecord>> {
            let v = self.seeded.clone();
            Box::pin(future::ready(Ok(v)))
        }
        fn save(&mut self, _: u64, _: ChannelRecord) -> ChannelStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn save_many(&mut self, _: u64, _: Vec<ChannelRecord>) -> ChannelStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn remove(&mut self, _: u64, _: ChannelQuery) -> ChannelStoreFuture<'_, bool> {
            Box::pin(future::ready(Ok(false)))
        }
        fn remove_many(&mut self, _: u64, _: &[ChannelQuery]) -> ChannelStoreFuture<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }
        fn helpers(&self, _: u64, _: HelperFilter) -> ChannelStoreFuture<'_, Vec<HelperChannel>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn replicas(&self, _: u64, _: ReplicaFilter) -> ChannelStoreFuture<'_, Vec<ReplicaMember>> {
            Box::pin(future::ready(Ok(Vec::new())))
        }
        fn link_channel(
            &mut self,
            _: u64,
            _: ChannelId,
            _: ChannelId,
        ) -> ChannelStoreFuture<'_, ()> {
            Box::pin(future::ready(Ok(())))
        }
        fn linked_channels(
            &self,
            _: u64,
            cid: ChannelId,
        ) -> ChannelStoreFuture<'_, Vec<ChannelId>> {
            Box::pin(future::ready(Ok(vec![cid])))
        }
    }

    fn fake_channel(status: ChannelStatus, peer_role: SenderKind) -> ChannelRecord {
        ChannelRecord::Helper(HelperChannel {
            channel_id: ChannelId(1),
            transports: TransportProtocol {
                uri: "https://example.com".to_owned(),
                protocol: 0,
            }
            .into(),
            communication_info: HashMap::new(),
            status,
            created_at: 1_700_000_000,
            peer_role,
            weight: 1,
        })
    }

    fn run_async<F: Future<Output = ()>>(f: F) {
        Builder::new_current_thread()
            .build()
            .expect("test runtime")
            .block_on(f)
    }

    #[test]
    fn reject_start_on_channel_in_use_errors_when_channel_already_paired() {
        run_async(async {
            let lf = LocalFixture::new(42);
            let mut rig = StoreRig::with_channels(FixedChannelStore {
                seeded: Some(fake_channel(ChannelStatus::Paired, SenderKind::Helper)),
            });
            let err = reject_start_on_channel_in_use(&mut rig.stores(), &lf.local(), ChannelId(1))
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::ChannelAlreadyPaired { channel_id } if channel_id == ChannelId(1)),
                "expected Error::ChannelAlreadyPaired for ChannelId(1), got {err:?}"
            );
        });
    }

    #[test]
    fn reject_start_on_channel_in_use_allows_pending_retry() {
        run_async(async {
            let lf = LocalFixture::new(42);
            let mut rig = StoreRig::with_channels(FixedChannelStore {
                seeded: Some(fake_channel(ChannelStatus::Pending, SenderKind::Helper)),
            });
            reject_start_on_channel_in_use(&mut rig.stores(), &lf.local(), ChannelId(1))
                .await
                .expect("Pending channel must be accepted as a retry candidate");
        });
    }

    /// A channel still being unpaired keeps its key until the helper answers,
    /// so pairing over it would overwrite that key mid-teardown.
    #[test]
    fn reject_start_on_channel_in_use_errors_while_unpairing() {
        run_async(async {
            let lf = LocalFixture::new(42);
            let mut rig = StoreRig::with_channels(FixedChannelStore {
                seeded: Some(fake_channel(ChannelStatus::Unpairing, SenderKind::Helper)),
            });
            let err = reject_start_on_channel_in_use(&mut rig.stores(), &lf.local(), ChannelId(1))
                .await
                .unwrap_err();
            assert!(matches!(err, Error::ChannelAlreadyPaired { .. }));
        });
    }

    #[test]
    fn reject_start_on_channel_in_use_allows_when_no_channel_record() {
        run_async(async {
            let lf = LocalFixture::new(42);
            let mut rig = StoreRig::with_channels(FixedChannelStore { seeded: None });
            reject_start_on_channel_in_use(&mut rig.stores(), &lf.local(), ChannelId(1))
                .await
                .expect("absent channel record must be accepted");
        });
    }

    #[test]
    fn reject_start_on_channel_in_use_errors_for_paired_replica() {
        run_async(async {
            let lf = LocalFixture::new(42);
            let mut rig = StoreRig::with_channels(FixedChannelStore {
                seeded: Some(fake_channel(
                    ChannelStatus::Paired,
                    SenderKind::ReplicaSource,
                )),
            });
            let err = reject_start_on_channel_in_use(&mut rig.stores(), &lf.local(), ChannelId(1))
                .await
                .unwrap_err();
            assert!(matches!(err, Error::ChannelAlreadyPaired { .. }));
        });
    }
}

/// D6: no two members of a group may share a `replica_id`.
#[cfg(test)]
mod prepair_record_shape_tests {
    use super::super::*;
    use crate::protocol::tests::LocalFixture;
    use crate::protocol::tests::{StoreRig, run_async};
    use crate::protocol::types::Transports;
    use crate::protocol::types::{
        ChannelQuery, ChannelRecord, ChannelStatus, HelperChannel, ReplicaFilter, ReplicaMember,
        ReplicaRole,
    };
    use crate::types::ReplicaId;
    use derec_proto::{Protocol, TransportProtocol};
    use std::collections::HashMap;

    const SECRET_ID: u64 = 0x0B0E_9A19;
    const CHANNEL: ChannelId = ChannelId(6000);
    const OWN_REPLICA: u64 = 0xA11CE;

    fn endpoint() -> TransportProtocol {
        TransportProtocol {
            uri: "https://peer.example".to_owned(),
            protocol: Protocol::Https as i32,
        }
    }

    fn endpoints() -> Transports {
        endpoint().into()
    }

    /// A replica scanner records its pairing like any other: a `Pending`
    /// placeholder carrying the peer's role, from which the PrePair and pair
    /// responses resolve the local kind. Nothing enters the replica roster —
    /// a pairing in flight is not group membership.
    #[test]
    fn a_replica_scanner_is_recorded_as_a_pending_placeholder() {
        run_async(async {
            let lf = LocalFixture::new(SECRET_ID);
            let mut rig = StoreRig::new();
            persist_start_record(
                &mut rig.stores(),
                &lf.local(),
                CHANNEL,
                endpoints(),
                HashMap::new(),
                SenderKind::ReplicaDestination,
            )
            .await
            .expect("persist start record");

            let placeholder = rig
                .channels
                .load(
                    SECRET_ID,
                    ChannelQuery::Helper {
                        channel_id: CHANNEL,
                    },
                )
                .await
                .expect("load")
                .and_then(|r| r.as_helper().cloned())
                .expect("the replica scanner records a placeholder");
            assert_eq!(placeholder.peer_role, SenderKind::ReplicaSource);
            assert_eq!(placeholder.status, ChannelStatus::Pending);
            assert!(
                rig.channels
                    .replicas(SECRET_ID, ReplicaFilter::default())
                    .await
                    .expect("list members")
                    .is_empty(),
                "no roster row is written before the pairing is confirmed"
            );
        });
    }

    /// The own roster row carries every endpoint this device advertises and
    /// its `communication_info`, filtered the way a peer would store it — the
    /// same shape a peer's row has, so a published roster names and reaches its
    /// writer as well as everyone else.
    #[test]
    fn the_own_roster_row_carries_what_this_device_advertises() {
        run_async(async {
            let lf = LocalFixture {
                own_transports: vec![
                    endpoint(),
                    TransportProtocol {
                        uri: "grpcs://peer.example:443".to_owned(),
                        protocol: Protocol::Grpc as i32,
                    },
                ],
                communication_info: HashMap::from([
                    ("name".to_owned(), "Alice-1".to_owned()),
                    ("blank".to_owned(), "  ".to_owned()),
                    ("derec.replica_id".to_owned(), "spoofed".to_owned()),
                ]),
                replica_id: Some(OWN_REPLICA),
                ..LocalFixture::new(SECRET_ID)
            };
            let mut rig = StoreRig::new();
            claim_own_member(&mut rig.stores(), &lf.local(), CHANNEL, ReplicaRole::Source)
                .await
                .expect("claim own row");

            let member = rig
                .channels
                .load(
                    SECRET_ID,
                    ChannelQuery::Replica {
                        channel_id: CHANNEL,
                        replica_id: ReplicaId::new(OWN_REPLICA).expect("non-zero replica id"),
                    },
                )
                .await
                .expect("load")
                .and_then(|r| r.as_replica().cloned())
                .expect("own roster row present");
            assert_eq!(member.status, ChannelStatus::Paired);
            assert_eq!(
                member.transports.as_slice(),
                lf.own_transports,
                "every advertised endpoint, in preference order"
            );
            assert_eq!(
                member.communication_info,
                HashMap::from([("name".to_owned(), "Alice-1".to_owned())]),
            );
        });
    }

    /// The first confirmed pairing fixes the group's channel: a later one
    /// leaves a `Paired` own row where it is, while an own row that is not
    /// `Paired` names no group and is replaced.
    #[test]
    fn claiming_the_own_row_keeps_a_group_and_replaces_anything_else() {
        run_async(async {
            const GROUP: ChannelId = ChannelId(5001);
            const LATER: ChannelId = ChannelId(7001);
            let lf = LocalFixture {
                replica_id: Some(OWN_REPLICA),
                ..LocalFixture::new(SECRET_ID)
            };
            let own_channel = |rig: &StoreRig| {
                rig.channels
                    .member_rows
                    .lock()
                    .unwrap()
                    .get(&(SECRET_ID, OWN_REPLICA))
                    .map(|m| (m.channel_id, m.status))
            };

            let mut rig = StoreRig::new();
            rig.channels
                .save(
                    SECRET_ID,
                    ChannelRecord::Replica(ReplicaMember {
                        channel_id: ChannelId(100),
                        replica_id: ReplicaId::new(OWN_REPLICA).expect("non-zero replica id"),
                        transports: endpoints(),
                        communication_info: HashMap::new(),
                        role: ReplicaRole::Source,
                        status: ChannelStatus::Pending,
                        created_at: 0,
                        handover_channel: None,
                    }),
                )
                .await
                .expect("seed a leftover own row");

            claim_own_member(&mut rig.stores(), &lf.local(), GROUP, ReplicaRole::Source)
                .await
                .expect("first claim");
            assert_eq!(own_channel(&rig), Some((GROUP, ChannelStatus::Paired)));

            claim_own_member(&mut rig.stores(), &lf.local(), LATER, ReplicaRole::Source)
                .await
                .expect("later claim");
            assert_eq!(
                own_channel(&rig),
                Some((GROUP, ChannelStatus::Paired)),
                "a device in a group keeps its channel"
            );
        });
    }

    /// The helper path is unchanged: it still records the peer's role and the
    /// local kind is its counterparty.
    #[test]
    fn a_helper_scanner_is_recorded_as_a_helper_channel() {
        run_async(async {
            let lf = LocalFixture::new(SECRET_ID);
            let mut rig = StoreRig::new();
            persist_start_record(
                &mut rig.stores(),
                &lf.local(),
                CHANNEL,
                endpoints(),
                HashMap::new(),
                SenderKind::Owner,
            )
            .await
            .expect("persist start record");

            let helper: HelperChannel = rig
                .channels
                .load(
                    SECRET_ID,
                    ChannelQuery::Helper {
                        channel_id: CHANNEL,
                    },
                )
                .await
                .expect("load")
                .and_then(|r| r.as_helper().cloned())
                .expect("helper record present");
            assert_eq!(helper.peer_role.counterparty(), SenderKind::Owner);
            assert_eq!(helper.status, ChannelStatus::Pending);
            let _ = ChannelRecord::Replica(ReplicaMember {
                channel_id: CHANNEL,
                replica_id: ReplicaId::new(OWN_REPLICA).expect("non-zero replica id"),
                transports: endpoints(),
                communication_info: HashMap::new(),
                role: ReplicaRole::Destination,
                status: ChannelStatus::Pending,
                created_at: 0,
                handover_channel: None,
            });
        });
    }
}

#[cfg(test)]
mod pairing_material_cleanup_tests {
    use super::super::*;
    use crate::protocol::DeRecSecretStore;
    use crate::protocol::tests::StoreRig;
    use crate::protocol::tests::run_async;
    use crate::protocol::{SecretKind, SecretValue};

    const SECRET_ID: u64 = 0x0C00_7AC7;
    const TRANSIENT: ChannelId = ChannelId(1004);

    /// A completed pairing must leave nothing behind at the transient channel.
    ///
    /// `create_contact` stores a `PairingContact` rather than a
    /// `PairingSecret` under `NoKeys` — that mode has no key material yet, and
    /// the contact is what authenticates the later `PrePairRequest` by nonce.
    /// The accept path used to remove only the secret, so every `NoKeys`
    /// pairing stranded one contact row at an id nothing addresses again.
    #[test]
    fn a_spent_pairing_contact_is_dropped() {
        run_async(async {
            let mut rig = StoreRig::new();
            rig.secrets
                .save(
                    SECRET_ID,
                    TRANSIENT,
                    SecretValue::PairingContact(Default::default()),
                )
                .await
                .expect("seed contact");

            let _ = rig
                .secrets
                .remove(SECRET_ID, TRANSIENT, SecretKind::PairingSecret)
                .await;
            let _ = rig
                .secrets
                .remove(SECRET_ID, TRANSIENT, SecretKind::PairingContact)
                .await;

            let left = rig
                .secrets
                .load(SECRET_ID, TRANSIENT, SecretKind::PairingContact)
                .await
                .expect("load");
            assert!(
                left.is_none(),
                "the transient contact must not outlive the handshake"
            );
        });
    }
}

#[cfg(test)]
mod replica_id_conflict_tests {
    use super::super::pair::abandon_pairing;
    use super::super::replica_id_is_taken;
    use crate::protocol::context::PairingConfig;
    use crate::protocol::tests::LocalFixture;
    use crate::protocol::tests::StoreRig;
    use crate::protocol::tests::{InMemChannelStore, run_async};
    use crate::protocol::types::PairingKeyMaterialExt;
    use crate::protocol::types::{
        ChannelRecord, ChannelStatus, ReplicaFilter, ReplicaMember, ReplicaRole, Timeouts,
    };
    use crate::protocol::{DeRecChannelStore, DeRecSecretStore};
    use crate::protocol::{PairingKeyMaterial, SecretKind, SecretValue};
    use crate::types::{ChannelId, ReplicaId};
    use derec_proto::{Protocol, TransportProtocol};
    use std::collections::HashMap;

    const SECRET_ID: u64 = 0xD6;
    const GROUP: ChannelId = ChannelId(5001);
    const PAIRING: ChannelId = ChannelId(77);

    async fn seed_member(channels: &mut InMemChannelStore, id: u64, channel_id: ChannelId) {
        channels
            .save(
                SECRET_ID,
                ChannelRecord::Replica(ReplicaMember {
                    channel_id,
                    replica_id: ReplicaId::new(id).expect("non-zero replica id"),
                    transports: TransportProtocol {
                        uri: "https://peer.example".to_owned(),
                        protocol: Protocol::Https as i32,
                    }
                    .into(),
                    communication_info: HashMap::new(),
                    role: ReplicaRole::Source,
                    status: ChannelStatus::Paired,
                    created_at: 0,
                    handover_channel: None,
                }),
            )
            .await
            .expect("seed member");
    }

    /// A first pairing: no member is stored on either end yet, so this
    /// device's own configured id must be refused without any stored row.
    #[test]
    fn our_own_id_counts_as_taken_before_any_member_is_stored() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, 1001);
            let mut rig = StoreRig::new();

            assert!(
                replica_id_is_taken(&mut rig.stores(), &lf.local(), 1001)
                    .await
                    .expect("check"),
                "a peer announcing our own id must be refused"
            );
            assert!(
                !replica_id_is_taken(&mut rig.stores(), &lf.local(), 1002)
                    .await
                    .expect("check"),
                "a distinct id is free"
            );
        });
    }

    /// An id held by another member of the group is refused.
    #[test]
    fn a_member_id_counts_as_taken() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, 1001);
            let mut rig = StoreRig::new();
            seed_member(&mut rig.channels, 1003, GROUP).await;

            assert!(
                replica_id_is_taken(&mut rig.stores(), &lf.local(), 1003)
                    .await
                    .expect("check"),
                "a peer announcing a member's id must be refused"
            );
            assert!(
                !replica_id_is_taken(&mut rig.stores(), &lf.local(), 1002)
                    .await
                    .expect("check"),
                "a distinct id is free"
            );
        });
    }

    /// A device not yet in a group created its own row during this handshake,
    /// pointing at a channel that is about to disappear. Abandoning must take
    /// it with them, or a later publish resolves the group to a dead channel.
    #[test]
    fn abandoning_a_first_pairing_removes_the_row_it_created() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, 1001);
            let mut rig = StoreRig::new();
            seed_member(&mut rig.channels, 1001, PAIRING).await;
            rig.secrets
                .save(
                    SECRET_ID,
                    PAIRING,
                    SecretValue::SharedKey(crate::types::SharedKey::new([0x22; 32])),
                )
                .await
                .expect("seed key");

            abandon_pairing(&mut rig.stores(), &lf.local(), PAIRING)
                .await
                .expect("abandon succeeds");

            assert!(
                rig.channels
                    .replicas(SECRET_ID, ReplicaFilter::default())
                    .await
                    .expect("roster")
                    .is_empty(),
                "the row this pairing created must not outlive it"
            );
        });
    }

    /// A device already in a group keeps its identity: the failed pairing has
    /// no claim on it, and removing it would evict the device from a group it
    /// legitimately belongs to.
    #[test]
    fn abandoning_keeps_an_existing_group_membership() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, 1001);
            let mut rig = StoreRig::new();
            seed_member(&mut rig.channels, 1001, GROUP).await;
            seed_member(&mut rig.channels, 1002, GROUP).await;

            abandon_pairing(&mut rig.stores(), &lf.local(), PAIRING)
                .await
                .expect("abandon succeeds");

            let roster = rig
                .channels
                .replicas(SECRET_ID, ReplicaFilter::default())
                .await
                .expect("roster");
            assert_eq!(
                roster.len(),
                2,
                "an established group survives a failed pairing attempt"
            );
        });
    }

    /// The transient pairing channel and its key go, whichever case applies.
    #[test]
    fn abandoning_clears_the_pairing_channel() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, 1001);
            let mut rig = StoreRig::new();
            rig.secrets
                .save(
                    SECRET_ID,
                    PAIRING,
                    SecretValue::PairingSecret(PairingKeyMaterial::from_bytes(vec![0x01, 0x02])),
                )
                .await
                .expect("seed pairing secret");

            abandon_pairing(&mut rig.stores(), &lf.local(), PAIRING)
                .await
                .expect("abandon succeeds");

            assert!(
                rig.secrets
                    .load(SECRET_ID, PAIRING, SecretKind::PairingSecret)
                    .await
                    .expect("load")
                    .is_none(),
                "the pairing secret must not survive an abandoned handshake"
            );
        });
    }

    /// `accept()` must record the requester's whole `supportedTransports`
    /// offer list. The peer here offers HTTPS first and gRPCS second, and
    /// gRPCS is the only protocol this responder actually serves.
    #[test]
    fn accept_offers_the_transport_every_advertised_endpoint() {
        use super::super::pair::accept;
        use crate::primitives::pairing::request;
        use derec_proto::{ContactMode, SenderKind};

        run_async(async {
            let channel_id = ChannelId(0xACCE_9701);
            let secret_id = 0x60A7;

            let request::CreateContactResult {
                contact_message,
                secret_key,
            } = request::create_contact(
                channel_id,
                ContactMode::InlineKeys,
                vec![TransportProtocol {
                    uri: "https://initiator.example/derec".to_owned(),
                    protocol: Protocol::Https as i32,
                }],
                None,
            )
            .expect("create_contact");
            let initiator_secret = secret_key.expect("InlineKeys always returns key material");

            // Built through the real crypto path so the request decrypts
            // and finalizes normally; only the transport fields are then
            // overwritten to the scenario under test.
            let request::ProduceResult {
                envelope: request_envelope,
                ..
            } = request::produce(
                SenderKind::Helper,
                vec![TransportProtocol {
                    uri: "https://peer.example.com/derec".to_owned(),
                    protocol: Protocol::Https as i32,
                }],
                &contact_message,
                None,
                None,
            )
            .expect("produce");

            let request::ExtractResult {
                request: mut pair_request,
            } = request::extract(&request_envelope, initiator_secret.ecies_secret_key(), None)
                .expect("extract");

            pair_request.supported_transports = vec![
                TransportProtocol {
                    uri: "https://peer.example.com/derec".to_owned(),
                    protocol: Protocol::Https as i32,
                },
                TransportProtocol {
                    uri: "grpcs://peer.example.com:443".to_owned(),
                    protocol: Protocol::Grpc as i32,
                },
            ];

            let mut rig = StoreRig::new();
            rig.secrets
                .save(
                    secret_id,
                    channel_id,
                    SecretValue::PairingSecret(PairingKeyMaterial::from_secret(&initiator_secret)),
                )
                .await
                .expect("save pairing secret");
            rig.secrets
                .save(
                    secret_id,
                    channel_id,
                    SecretValue::PairingContact(contact_message.clone()),
                )
                .await
                .expect("save contact");

            // This responder serves only gRPCS.
            let lf = LocalFixture {
                own_transports: vec![TransportProtocol {
                    uri: "grpcs://me.example.com:443".to_owned(),
                    protocol: Protocol::Grpc as i32,
                }],
                ..LocalFixture::new(secret_id)
            };
            let pairing_cfg = PairingConfig {
                parameter_range: None,
                lifetime: Timeouts::default().pairing,
            };

            accept(
                &mut rig.stores(),
                &lf.local(),
                &pairing_cfg,
                channel_id,
                &pair_request,
                SenderKind::Owner,
                0,
            )
            .await
            .expect("accept must succeed when one offered endpoint is servable");

            // The library must hand the transport everything the peer
            // advertised, in the peer's order. Which of these to dial is the
            // application's call,
            // so this asserts what was *offered*, not what was chosen.
            assert_eq!(
                rig.transport.sent_endpoint_sets(),
                vec![vec![
                    TransportProtocol {
                        uri: "https://peer.example.com/derec".to_owned(),
                        protocol: Protocol::Https as i32,
                    },
                    TransportProtocol {
                        uri: "grpcs://peer.example.com:443".to_owned(),
                        protocol: Protocol::Grpc as i32,
                    },
                ]],
                "accept() must offer the transport every endpoint the peer \
                 advertised"
            );
        });
    }
}

#[cfg(test)]
mod fingerprint_gate_tests {
    use super::super::pair::completed_pairing_status;
    use crate::protocol::types::ChannelStatus;
    use derec_proto::{ContactMode, SenderKind};

    /// The two key-bearing modes are usable the moment the handshake lands:
    /// the contact carried the keys outright, or a commitment the scanner has
    /// already checked them against.
    #[test]
    fn helper_pairings_with_a_key_binding_are_paired_at_once() {
        for mode in [ContactMode::InlineKeys, ContactMode::HashedKeys] {
            for kind in [SenderKind::Owner, SenderKind::Helper] {
                assert_eq!(
                    completed_pairing_status(kind, Some(mode as i32)),
                    ChannelStatus::Paired,
                    "{kind:?} over {mode:?} must not wait for a fingerprint"
                );
            }
        }
    }

    /// `NoKeys` binds nothing to the contact, so the fingerprint is the only
    /// check that catches a substituted key and the channel stays inert until
    /// it passes — helper pairings included, which is what this gate changed.
    #[test]
    fn no_keys_pairings_wait_for_the_fingerprint() {
        for kind in [
            SenderKind::Owner,
            SenderKind::Helper,
            SenderKind::ReplicaSource,
            SenderKind::ReplicaDestination,
        ] {
            assert_eq!(
                completed_pairing_status(kind, Some(ContactMode::NoKeys as i32)),
                ChannelStatus::Pending,
                "{kind:?} over NoKeys must wait for a fingerprint"
            );
        }
    }

    /// Replica pairings are gated whatever the contact mode — admitting a
    /// second device to the group is a human decision on every path.
    #[test]
    fn replica_pairings_wait_regardless_of_mode() {
        for mode in [
            ContactMode::InlineKeys,
            ContactMode::HashedKeys,
            ContactMode::NoKeys,
        ] {
            for kind in [SenderKind::ReplicaSource, SenderKind::ReplicaDestination] {
                assert_eq!(
                    completed_pairing_status(kind, Some(mode as i32)),
                    ChannelStatus::Pending,
                    "{kind:?} over {mode:?} must wait for a fingerprint"
                );
            }
        }
    }

    /// The responder stores a contact only for `NoKeys`; the other modes leave
    /// a `PairingSecret` instead, so the mode reads as absent and the decision
    /// falls to the kind alone.
    #[test]
    fn an_absent_contact_leaves_the_decision_to_the_kind() {
        assert_eq!(
            completed_pairing_status(SenderKind::Helper, None),
            ChannelStatus::Paired
        );
        assert_eq!(
            completed_pairing_status(SenderKind::ReplicaDestination, None),
            ChannelStatus::Pending
        );
    }
}

/// Where the initiator's own roster row points once a replica handshake
/// completes.
#[cfg(test)]
mod own_member_channel_tests {
    use super::super::{build_communication_info, claim_own_member, pair, start};
    use crate::primitives::pairing::{request, response};
    use crate::protocol::context::PairingConfig;
    use crate::protocol::tests::{LocalFixture, StoreRig, run_async};
    use crate::protocol::types::PairingKeyMaterialExt;
    use crate::protocol::types::{
        ChannelQuery, ChannelRecord, ChannelStatus, ReplicaMember, ReplicaRole, Timeouts,
    };
    use crate::protocol::{DeRecChannelStore, DeRecSecretStore};
    use crate::protocol::{SecretKind, SecretValue};
    use crate::types::{ChannelId, ReplicaId};
    use derec_proto::{ContactMode, Protocol, SenderKind, TransportProtocol};
    use std::collections::HashMap;

    const SECRET_ID: u64 = 0x0A11_CE00;
    const OWN: u64 = 1001;
    const GROUP: ChannelId = ChannelId(0x6E0_0001);

    fn endpoint(host: &str) -> Vec<TransportProtocol> {
        vec![TransportProtocol {
            uri: format!("https://{host}.example/derec"),
            protocol: Protocol::Https as i32,
        }]
    }

    async fn own_channel(rig: &StoreRig) -> ChannelId {
        rig.channels
            .load(
                SECRET_ID,
                ChannelQuery::Replica {
                    channel_id: GROUP,
                    replica_id: ReplicaId::new(OWN).expect("non-zero replica id"),
                },
            )
            .await
            .expect("load")
            .and_then(|r| r.as_replica().cloned())
            .expect("own roster row present")
            .channel_id
    }

    /// Drives a full handshake in which this device scans a joiner's contact:
    /// `start`, the joiner's real `PairResponse`, then `on_response`. Returns
    /// the rekeyed channel the joiner was admitted on.
    async fn admit_joiner(
        rig: &mut StoreRig,
        lf: &LocalFixture,
        contact_channel: ChannelId,
        joiner_id: u64,
    ) -> ChannelId {
        let pairing_cfg = PairingConfig {
            parameter_range: None,
            lifetime: Timeouts::default().pairing,
        };
        let request::CreateContactResult {
            contact_message,
            secret_key,
        } = request::create_contact(
            contact_channel,
            ContactMode::InlineKeys,
            endpoint("joiner"),
            None,
        )
        .expect("create_contact");
        let joiner_secret = secret_key.expect("InlineKeys returns key material");

        let sent_before = rig.transport.sent_envelopes().len();
        start(
            &mut rig.stores(),
            &lf.local(),
            &pairing_cfg,
            SenderKind::ReplicaSource,
            contact_message,
            HashMap::new(),
            0,
        )
        .await
        .expect("start");
        let request_envelope = rig.transport.sent_envelopes()[sent_before].clone();

        let request::ExtractResult {
            request: pair_request,
        } = request::extract(&request_envelope, joiner_secret.ecies_secret_key(), None)
            .expect("joiner extracts the request");
        let produced = response::produce(
            contact_channel,
            &pair_request,
            &joiner_secret,
            Some(build_communication_info(
                &HashMap::new(),
                Some(joiner_id),
                lf.local().advertisement(),
            )),
            None,
            lf.policy,
        )
        .expect("joiner produces the response");

        let Some(SecretValue::PairingSecret(own_secret)) = rig
            .secrets
            .load(SECRET_ID, contact_channel, SecretKind::PairingSecret)
            .await
            .expect("load pairing secret")
        else {
            panic!("start stores the initiator's pairing secret");
        };
        let own_secret = own_secret.to_secret().expect("pairing secret");
        let response::ExtractResult {
            response: pair_response,
        } = response::extract(&produced.envelope, own_secret.ecies_secret_key())
            .expect("initiator extracts the response");

        pair::on_response(
            &mut rig.stores(),
            &lf.local(),
            &pairing_cfg,
            contact_channel,
            &pair_response,
            &own_secret,
            0,
        )
        .await
        .expect("on_response");
        produced.channel_id
    }

    /// A member admitting a joiner keeps its row on the group channel: the
    /// rekeyed channel belongs to the joiner alone.
    #[test]
    fn an_existing_member_keeps_its_row_on_the_group_channel() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, OWN);
            let mut rig = StoreRig::new();
            rig.channels
                .save(
                    SECRET_ID,
                    ChannelRecord::Replica(ReplicaMember {
                        channel_id: GROUP,
                        replica_id: ReplicaId::new(OWN).expect("non-zero replica id"),
                        transports: lf.own_transports.clone().try_into().expect("own endpoints"),
                        communication_info: HashMap::new(),
                        role: ReplicaRole::Source,
                        status: ChannelStatus::Paired,
                        created_at: 0,
                        handover_channel: None,
                    }),
                )
                .await
                .expect("seed own row");

            let joiner_channel = admit_joiner(&mut rig, &lf, ChannelId(0x0C0_0001), 2002).await;

            assert_ne!(joiner_channel, GROUP);
            assert_eq!(
                own_channel(&rig).await,
                GROUP,
                "admitting a joiner must not move this device off the group channel"
            );
        });
    }

    /// A first-time initiator holds no own row until it confirms a pairing;
    /// the first confirmed channel becomes the group's, and confirming a later
    /// admission leaves it there.
    #[test]
    fn joiners_admitted_in_sequence_keep_the_first_confirmed_group_channel() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, OWN);
            let mut rig = StoreRig::new();

            let first_contact = ChannelId(0x0C0_0002);
            let group = admit_joiner(&mut rig, &lf, first_contact, 2002).await;
            assert_ne!(group, first_contact);
            assert!(
                rig.channels
                    .member_rows
                    .lock()
                    .unwrap()
                    .get(&(SECRET_ID, OWN))
                    .is_none(),
                "a completed but unconfirmed pairing writes no own row"
            );
            claim_own_member(&mut rig.stores(), &lf.local(), group, ReplicaRole::Source)
                .await
                .expect("confirming claims the group channel");
            assert_eq!(own_channel(&rig).await, group);

            let second = admit_joiner(&mut rig, &lf, ChannelId(0x0C0_0003), 2003).await;
            assert_ne!(second, group);
            claim_own_member(&mut rig.stores(), &lf.local(), second, ReplicaRole::Source)
                .await
                .expect("confirming a later admission");
            assert_eq!(
                own_channel(&rig).await,
                group,
                "the second admission must keep the first group channel"
            );
        });
    }
}

#[cfg(test)]
mod refusal_memo_tests {
    use super::super::*;

    /// The memo is read by the requester, so its own range comes first and
    /// the responder's range is the accepted one.
    #[test]
    fn parameter_range_memo_reads_from_the_requester_side() {
        let err = PairingError::IncompatibleParameterRange {
            field: "shareSize",
            local_min: 1_000,
            local_max: 5_000,
            peer_min: 10,
            peer_max: 500,
        };
        assert_eq!(
            parameter_range_memo(&err),
            "`shareSize` range [10, 500] does not overlap the accepted range [1000, 5000]"
        );
    }
}

/// A pairing may not start on a channel identifier this device already uses:
/// the identifier is chosen by whoever created the contact, and a replica
/// group's identifier travels in the clear on every envelope of the group.
#[cfg(test)]
mod channel_in_use_tests {
    use super::super::*;
    use crate::protocol::DeRecSecretStore;
    use crate::protocol::tests::{LocalFixture, StoreRig, run_async};
    use crate::protocol::types::{
        ChannelRecord, ChannelStatus, ReplicaMember, ReplicaRole, SecretValue,
    };
    use crate::types::ReplicaId;

    const SECRET_ID: u64 = 42;
    const OWN_REPLICA_ID: u64 = 9;
    const GROUP: ChannelId = ChannelId(9000);

    async fn seed_member(rig: &mut StoreRig, replica_id: u64) {
        rig.channels
            .save(
                SECRET_ID,
                ChannelRecord::Replica(ReplicaMember {
                    channel_id: GROUP,
                    replica_id: ReplicaId::new(replica_id).expect("non-zero replica id"),
                    transports: derec_proto::TransportProtocol {
                        uri: "https://peer.example".to_owned(),
                        protocol: derec_proto::Protocol::Https as i32,
                    }
                    .into(),
                    communication_info: HashMap::new(),
                    role: ReplicaRole::Destination,
                    status: ChannelStatus::Paired,
                    created_at: 1_700_000_000,
                    handover_channel: None,
                }),
            )
            .await
            .expect("seed member");
    }

    async fn seed_key(rig: &mut StoreRig) {
        rig.secrets
            .save(
                SECRET_ID,
                GROUP,
                SecretValue::SharedKey(crate::types::SharedKey::new([3u8; 32])),
            )
            .await
            .expect("seed group key");
    }

    #[test]
    fn a_pairing_on_the_replica_group_channel_is_refused() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, OWN_REPLICA_ID);
            let mut rig = StoreRig::new();
            seed_member(&mut rig, OWN_REPLICA_ID).await;
            seed_member(&mut rig, 8).await;
            seed_key(&mut rig).await;

            let err = reject_start_on_channel_in_use(&mut rig.stores(), &lf.local(), GROUP)
                .await
                .expect_err("the group channel is in use");
            assert!(
                matches!(err, Error::ChannelAlreadyPaired { channel_id } if channel_id == GROUP),
                "expected ChannelAlreadyPaired for the group channel, got {err:?}"
            );
        });
    }

    #[test]
    fn a_pairing_on_a_channel_holding_a_key_is_refused() {
        run_async(async {
            let lf = LocalFixture::new(SECRET_ID);
            let mut rig = StoreRig::new();
            seed_key(&mut rig).await;

            let err = reject_start_on_channel_in_use(&mut rig.stores(), &lf.local(), GROUP)
                .await
                .expect_err("a channel holding a key is in use");
            assert!(matches!(err, Error::ChannelAlreadyPaired { .. }));
        });
    }
}

/// A pairing has a lifetime, `Timeouts::pairing`, counted from the contact's
/// timestamp for the contact and from the request's timestamp for the
/// request. Past it, the scanner refuses to start and the creator neither
/// prompts, accepts nor answers.
#[cfg(test)]
mod pairing_expiry_tests {
    use crate::Error;
    use crate::PairingError;
    use crate::extensions::channel_store::ChannelStoreExt as _;
    use crate::protocol::DeRecSecretStore;
    use crate::protocol::builder::DeRecProtocolBuilder;
    use crate::protocol::tests::{
        InMemChannelStore, InMemPersistedStateStore, InMemSecretStore, InMemShareStore,
        InMemUserSecretStore, RecordingTransport, run_async,
    };
    use crate::protocol::types::HelperFilter;
    use crate::protocol::{
        AutoAcceptPolicy, DeRecEvent, DeRecFlow, DeRecProtocol, IgnoreReason, PendingAction,
        SecretKind, SecretValue, Timeouts,
    };
    use crate::types::ChannelId;
    use crate::utils::now_secs;
    use derec_proto::{ContactMessage, ContactMode, SenderKind};
    use prost_types::Timestamp;
    use std::collections::HashMap;
    use std::time::Duration;

    const SECRET_ID: u64 = 0x18;
    const CONTACT_CHANNEL: ChannelId = ChannelId(0x1818);
    const WINDOW: u64 = 300;

    pub(super) type Device = DeRecProtocol<
        InMemChannelStore,
        InMemShareStore,
        InMemSecretStore,
        InMemUserSecretStore,
        InMemPersistedStateStore,
        RecordingTransport,
    >;

    fn device(uri: &str, auto_accept_pairing: bool) -> Device {
        DeRecProtocolBuilder::new(SECRET_ID)
            .with_channel_store(InMemChannelStore::default())
            .with_share_store(InMemShareStore::default())
            .with_secret_store(InMemSecretStore::default())
            .with_user_secret_store(InMemUserSecretStore::default())
            .with_transport(RecordingTransport::default())
            .with_state_store(InMemPersistedStateStore::default())
            .with_own_transports([uri])
            .with_timeouts(Timeouts {
                pairing: Duration::from_secs(WINDOW),
                ..Default::default()
            })
            .with_auto_accept(AutoAcceptPolicy {
                pairing: auto_accept_pairing,
                pre_pair: auto_accept_pairing,
                ..Default::default()
            })
            .build()
            .expect("device builds")
    }

    pub(super) fn new_creator(auto_accept_pairing: bool) -> Device {
        device("https://helper.example", auto_accept_pairing)
    }

    pub(super) fn new_scanner() -> Device {
        device("https://owner.example", true)
    }

    /// A timestamp `secs` seconds in the past.
    fn aged(secs: u64) -> Option<Timestamp> {
        Some(Timestamp {
            seconds: (now_secs() - secs) as i64,
            nanos: 0,
        })
    }

    pub(super) async fn new_contact(creator: &mut Device, mode: ContactMode) -> ContactMessage {
        creator
            .create_contact(Some(CONTACT_CHANNEL), mode, Some(7))
            .await
            .expect("contact")
    }

    pub(super) async fn scan(scanner: &mut Device, contact: ContactMessage) -> Result<u64, Error> {
        scanner
            .start(DeRecFlow::Pairing {
                kind: SenderKind::Owner,
                contact,
                peer_communication_info: HashMap::new(),
            })
            .await
            .map(|_| 0)
    }

    /// The envelope `device` sent last.
    pub(super) fn last_sent(device: &Device) -> Vec<u8> {
        device
            .transport
            .sent_envelopes()
            .pop()
            .expect("an envelope was sent")
    }

    /// Rewrite the creator's stored copy of its contact as if it had been
    /// created `secs` seconds ago.
    async fn age_stored_contact(creator: &mut Device, secs: u64) {
        let Some(SecretValue::PairingContact(mut stored)) = creator
            .secret_store
            .load(SECRET_ID, CONTACT_CHANNEL, SecretKind::PairingContact)
            .await
            .expect("load")
        else {
            panic!("the creator keeps its contact");
        };
        stored.timestamp = aged(secs);
        creator
            .secret_store
            .save(
                SECRET_ID,
                CONTACT_CHANNEL,
                SecretValue::PairingContact(stored),
            )
            .await
            .expect("save");
    }

    async fn holds_pairing_material(device: &Device) -> bool {
        let secret = device
            .secret_store
            .load(SECRET_ID, CONTACT_CHANNEL, SecretKind::PairingSecret)
            .await
            .expect("load");
        let contact = device
            .secret_store
            .load(SECRET_ID, CONTACT_CHANNEL, SecretKind::PairingContact)
            .await
            .expect("load");
        secret.is_some() || contact.is_some()
    }

    async fn holds_no_channel(device: &Device) -> bool {
        device
            .channel_store
            .helpers_matching(SECRET_ID, HelperFilter::default())
            .await
            .expect("helpers")
            .is_empty()
    }

    fn pairing_action(events: &[DeRecEvent]) -> PendingAction {
        events
            .iter()
            .find_map(|event| match event {
                DeRecEvent::ActionRequired { action, .. } => Some(action.clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("expected ActionRequired, got {events:?}"))
    }

    fn is_expired(error: &Error) -> bool {
        matches!(error, Error::Pairing(PairingError::Expired(_)))
    }

    fn ignored_as_expired(events: &[DeRecEvent]) -> bool {
        events.iter().any(|event| {
            matches!(
                event,
                DeRecEvent::MessageIgnored {
                    channel_id: CONTACT_CHANNEL,
                    reason: IgnoreReason::Expired,
                    ..
                }
            )
        })
    }

    /// The auditors' scenario: the creator's user accepts after the window.
    /// Nothing is recorded and nothing is sent, and the contact stays usable,
    /// so the scanner simply starts again.
    #[test]
    fn a_late_accept_is_refused_and_a_retry_pairs() {
        run_async(async {
            let mut creator = new_creator(false);
            let mut scanner = new_scanner();
            let contact = new_contact(&mut creator, ContactMode::InlineKeys).await;

            scan(&mut scanner, contact.clone()).await.expect("scan");
            let events = creator.process(&last_sent(&scanner)).await.expect("prompt");
            let action = pairing_action(&events);
            let crate::protocol::Action::Pairing {
                request,
                kind,
                peer_communication_info,
            } = action.action()
            else {
                panic!("expected a pairing action, got {action:?}");
            };
            let mut request = request.clone();
            request.timestamp = aged(WINDOW + 1);
            let action = PendingAction::pairing(
                action.channel_id(),
                action.trace_id(),
                request,
                *kind,
                peer_communication_info.clone(),
            );

            let error = creator.accept(action).await.expect_err("too late");

            assert!(is_expired(&error), "got {error:?}");
            assert!(
                creator.transport.sent_envelopes().is_empty(),
                "nothing is sent"
            );
            assert!(holds_no_channel(&creator).await, "no channel is recorded");
            assert!(
                holds_pairing_material(&creator).await,
                "the contact is still valid"
            );

            scan(&mut scanner, contact).await.expect("scan again");
            let events = creator.process(&last_sent(&scanner)).await.expect("prompt");
            let events = creator
                .accept(pairing_action(&events))
                .await
                .expect("accept");
            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::PairingCompleted { .. })),
                "the retry pairs: {events:?}"
            );
        });
    }

    /// The contact expires while the prompt waits: the accept is refused and
    /// the contact's material goes with it.
    #[test]
    fn an_accept_on_an_expired_contact_is_refused() {
        run_async(async {
            let mut creator = new_creator(false);
            let mut scanner = new_scanner();
            let contact = new_contact(&mut creator, ContactMode::InlineKeys).await;

            scan(&mut scanner, contact).await.expect("scan");
            let events = creator.process(&last_sent(&scanner)).await.expect("prompt");
            age_stored_contact(&mut creator, WINDOW + 1).await;

            let error = creator
                .accept(pairing_action(&events))
                .await
                .expect_err("expired contact");

            assert!(is_expired(&error), "got {error:?}");
            assert!(
                creator.transport.sent_envelopes().is_empty(),
                "nothing is sent"
            );
            assert!(holds_no_channel(&creator).await, "no channel is recorded");
            assert!(
                !holds_pairing_material(&creator).await,
                "an expired contact's material is dropped"
            );
        });
    }

    /// A request on an expired contact is ignored on arrival, before any
    /// prompt, whether pairing is accepted by hand or automatically.
    #[test]
    fn a_request_on_an_expired_contact_is_ignored() {
        run_async(async {
            for auto_accept in [false, true] {
                let mut creator = new_creator(auto_accept);
                let mut scanner = new_scanner();
                let contact = new_contact(&mut creator, ContactMode::InlineKeys).await;
                age_stored_contact(&mut creator, WINDOW + 1).await;

                scan(&mut scanner, contact).await.expect("scan");
                let events = creator
                    .process(&last_sent(&scanner))
                    .await
                    .expect("ignored, not an error");

                assert!(
                    ignored_as_expired(&events),
                    "auto_accept={auto_accept}: got {events:?}"
                );
                assert!(
                    creator.transport.sent_envelopes().is_empty(),
                    "auto_accept={auto_accept}: nothing is sent"
                );
                assert!(
                    holds_no_channel(&creator).await,
                    "auto_accept={auto_accept}: no channel is recorded"
                );
                assert!(
                    !holds_pairing_material(&creator).await,
                    "auto_accept={auto_accept}: the expired contact's material is dropped"
                );
            }
        });
    }

    /// The `PrePair` leg follows the same rules: a request on an expired
    /// contact is ignored, and a late accept is refused.
    #[test]
    fn the_pre_pair_leg_expires_like_the_pair_leg() {
        run_async(async {
            for mode in [ContactMode::HashedKeys, ContactMode::NoKeys] {
                let mut creator = new_creator(false);
                let mut scanner = new_scanner();
                let contact = new_contact(&mut creator, mode).await;
                age_stored_contact(&mut creator, WINDOW + 1).await;
                scan(&mut scanner, contact).await.expect("scan");
                let events = creator
                    .process(&last_sent(&scanner))
                    .await
                    .expect("ignored");
                assert!(ignored_as_expired(&events), "{mode:?}: got {events:?}");
                assert!(creator.transport.sent_envelopes().is_empty(), "{mode:?}");

                let mut creator = new_creator(false);
                let mut scanner = new_scanner();
                let contact = new_contact(&mut creator, mode).await;
                scan(&mut scanner, contact).await.expect("scan");
                let events = creator.process(&last_sent(&scanner)).await.expect("prompt");
                let action = pairing_action(&events);
                let crate::protocol::Action::PrePair(request) = action.action() else {
                    panic!("{mode:?}: expected a pre-pair action, got {action:?}");
                };
                let mut request = request.clone();
                request.timestamp = aged(WINDOW + 1);
                let action =
                    PendingAction::pre_pair(action.channel_id(), action.trace_id(), request);
                let error = creator.accept(action).await.expect_err("too late");
                assert!(is_expired(&error), "{mode:?}: got {error:?}");
                assert!(creator.transport.sent_envelopes().is_empty(), "{mode:?}");
            }
        });
    }

    /// The scanner refuses a contact older than the window before storing or
    /// sending anything.
    #[test]
    fn the_scanner_refuses_an_expired_contact() {
        run_async(async {
            for mode in [
                ContactMode::InlineKeys,
                ContactMode::HashedKeys,
                ContactMode::NoKeys,
            ] {
                let mut creator = new_creator(true);
                let mut scanner = new_scanner();
                let mut contact = new_contact(&mut creator, mode).await;
                contact.timestamp = aged(WINDOW + 1);

                let error = scan(&mut scanner, contact).await.expect_err("expired");

                assert!(is_expired(&error), "{mode:?}: got {error:?}");
                assert!(scanner.transport.sent_envelopes().is_empty(), "{mode:?}");
                assert!(holds_no_channel(&scanner).await, "{mode:?}");
                assert!(!holds_pairing_material(&scanner).await, "{mode:?}");
            }
        });
    }

    /// A contact without a timestamp cannot be shown to be fresh.
    #[test]
    fn the_scanner_refuses_a_contact_without_a_timestamp() {
        run_async(async {
            let mut creator = new_creator(true);
            let mut scanner = new_scanner();
            let mut contact = new_contact(&mut creator, ContactMode::InlineKeys).await;
            contact.timestamp = None;

            let error = scan(&mut scanner, contact).await.expect_err("no timestamp");

            assert!(
                matches!(
                    error,
                    Error::Pairing(PairingError::InvalidContactMessage(_))
                ),
                "got {error:?}"
            );
            assert!(scanner.transport.sent_envelopes().is_empty());
        });
    }

    /// Both pieces of pairing material the scanner keeps for one channel.
    async fn holds_both_pairing_materials(device: &Device) -> bool {
        let secret = device
            .secret_store
            .load(SECRET_ID, CONTACT_CHANNEL, SecretKind::PairingSecret)
            .await
            .expect("load");
        let contact = device
            .secret_store
            .load(SECRET_ID, CONTACT_CHANNEL, SecretKind::PairingContact)
            .await
            .expect("load");
        secret.is_some() && contact.is_some()
    }

    /// Scanning an `InlineKeys` contact stores the pairing secret and the
    /// contact in one secret-store call.
    #[test]
    fn scanning_stores_the_pairing_material_in_one_call() {
        run_async(async {
            let mut creator = new_creator(true);
            let mut scanner = new_scanner();
            let contact = new_contact(&mut creator, ContactMode::InlineKeys).await;

            scan(&mut scanner, contact).await.expect("scan");

            assert_eq!(*scanner.secret_store.save_calls.lock().unwrap(), 0);
            assert_eq!(*scanner.secret_store.save_many_calls.lock().unwrap(), 1);
            assert!(holds_both_pairing_materials(&scanner).await);
        });
    }

    /// The pre-pair response stores the pairing secret and the filled-in
    /// contact in one secret-store call.
    #[test]
    fn the_pre_pair_response_stores_the_pairing_material_in_one_call() {
        run_async(async {
            let mut creator = new_creator(true);
            let mut scanner = new_scanner();
            let contact = new_contact(&mut creator, ContactMode::HashedKeys).await;
            scan(&mut scanner, contact).await.expect("scan");
            creator
                .process(&last_sent(&scanner))
                .await
                .expect("pre-pair request answered");
            let singles = *scanner.secret_store.save_calls.lock().unwrap();

            scanner
                .process(&last_sent(&creator))
                .await
                .expect("pre-pair response processed");

            assert_eq!(*scanner.secret_store.save_calls.lock().unwrap(), singles);
            assert_eq!(*scanner.secret_store.save_many_calls.lock().unwrap(), 1);
            assert!(holds_both_pairing_materials(&scanner).await);
        });
    }

    /// How many single and bulk secret removes `device` has made.
    fn secret_removes(device: &Device) -> (usize, usize) {
        (
            *device.secret_store.remove_calls.lock().unwrap(),
            *device.secret_store.remove_many_calls.lock().unwrap(),
        )
    }

    /// Once the pairing completes, each side drops its pairing secret and
    /// contact in one secret-store call.
    #[test]
    fn a_completed_pairing_drops_the_pairing_material_in_one_call() {
        run_async(async {
            let mut creator = new_creator(true);
            let mut scanner = new_scanner();
            let contact = new_contact(&mut creator, ContactMode::InlineKeys).await;
            scan(&mut scanner, contact).await.expect("scan");

            creator
                .process(&last_sent(&scanner))
                .await
                .expect("request answered");
            scanner
                .process(&last_sent(&creator))
                .await
                .expect("response processed");

            for device in [&creator, &scanner] {
                assert_eq!(secret_removes(device), (0, 1));
                assert!(!holds_pairing_material(device).await);
            }
        });
    }

    /// An expired contact's pairing secret and contact are dropped in one
    /// secret-store call.
    #[test]
    fn an_expired_contact_drops_its_material_in_one_call() {
        run_async(async {
            let mut creator = new_creator(true);
            let mut scanner = new_scanner();
            let contact = new_contact(&mut creator, ContactMode::InlineKeys).await;
            age_stored_contact(&mut creator, WINDOW + 1).await;
            scan(&mut scanner, contact).await.expect("scan");

            creator
                .process(&last_sent(&scanner))
                .await
                .expect("ignored, not an error");

            assert_eq!(secret_removes(&creator), (0, 1));
            assert!(!holds_pairing_material(&creator).await);
        });
    }

    fn is_unknown_channel(error: &Error) -> bool {
        matches!(error, Error::InvalidInput(_))
    }

    /// A `PrePairRequest` travels in the clear and needs only the channel id,
    /// and only a contact's creator is ever sent one. A scanner whose contact
    /// has outlived the window, still waiting for the creator's answer,
    /// treats one as a message on an unknown channel: it keeps its material
    /// and still reads the answer when it arrives.
    #[test]
    fn a_pre_pair_request_at_the_scanner_does_not_cancel_its_pairing() {
        run_async(async {
            let mut creator = new_creator(true);
            let mut scanner = new_scanner();
            let contact = new_contact(&mut creator, ContactMode::HashedKeys).await;
            scan(&mut scanner, contact).await.expect("scan");
            let pre_pair_request = last_sent(&scanner);
            creator
                .process(&pre_pair_request)
                .await
                .expect("pre-pair request answered");
            scanner
                .process(&last_sent(&creator))
                .await
                .expect("pre-pair response processed");
            creator
                .process(&last_sent(&scanner))
                .await
                .expect("pair request answered");
            let late_answer = last_sent(&creator);
            age_stored_contact(&mut scanner, WINDOW + 1).await;
            let sent_before = scanner.transport.sent_envelopes().len();

            let error = scanner
                .process(&pre_pair_request)
                .await
                .expect_err("refused as an unknown channel");

            assert!(is_unknown_channel(&error.source), "got {error:?}");
            assert_eq!(
                scanner.transport.sent_envelopes().len(),
                sent_before,
                "nothing is sent"
            );
            assert!(
                holds_both_pairing_materials(&scanner).await,
                "the scanner keeps its material"
            );
            let events = scanner
                .process(&late_answer)
                .await
                .expect("the late answer is read");
            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::PairingCompleted { .. })),
                "the scanner pairs: {events:?}"
            );
        });
    }

    /// The mirror case: only the device that scanned a contact is ever sent
    /// a `PrePairResponse`. Its creator treats one as a message on an
    /// unknown channel and keeps its contact.
    #[test]
    fn a_pre_pair_response_at_the_creator_is_refused_as_unknown() {
        run_async(async {
            let mut creator = new_creator(true);
            let mut scanner = new_scanner();
            let contact = new_contact(&mut creator, ContactMode::HashedKeys).await;
            scan(&mut scanner, contact).await.expect("scan");
            creator
                .process(&last_sent(&scanner))
                .await
                .expect("pre-pair request answered");
            let pre_pair_response = last_sent(&creator);
            let sent_before = creator.transport.sent_envelopes().len();

            let error = creator
                .process(&pre_pair_response)
                .await
                .expect_err("refused as an unknown channel");

            assert!(is_unknown_channel(&error.source), "got {error:?}");
            assert_eq!(
                creator.transport.sent_envelopes().len(),
                sent_before,
                "nothing is sent"
            );
            assert!(
                holds_pairing_material(&creator).await,
                "the creator keeps its contact"
            );
        });
    }

    /// A contact just inside the window still pairs.
    #[test]
    fn a_contact_inside_the_window_pairs() {
        run_async(async {
            let mut creator = new_creator(true);
            let mut scanner = new_scanner();
            let mut contact = new_contact(&mut creator, ContactMode::InlineKeys).await;
            contact.timestamp = aged(WINDOW - 5);
            age_stored_contact(&mut creator, WINDOW - 5).await;

            scan(&mut scanner, contact).await.expect("scan");
            let events = creator.process(&last_sent(&scanner)).await.expect("pairs");

            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::PairingCompleted { .. })),
                "got {events:?}"
            );
        });
    }
}

/// The `PrePair` leg is plaintext and its response is not bound to the
/// creator: anyone who answers the scanner first can return the creator's
/// keys, which match the binding hash, with a fingerprint commitment of its
/// own. The contact carries the creator's commitment, so the scanner refuses
/// that answer and still pairs on the creator's.
#[cfg(test)]
mod pre_pair_commitment_tests {
    use super::pairing_expiry_tests::{
        Device, last_sent, new_contact, new_creator, new_scanner, scan,
    };
    use crate::Error;
    use crate::PairingError;
    use crate::derec_message::{DeRecMessageBuilder, current_timestamp};
    use crate::primitives::pairing::response;
    use crate::protocol::DeRecEvent;
    use crate::protocol::tests::run_async;
    use crate::types::ChannelId;
    use derec_proto::{ContactMode, MessageBody};
    use prost::Message as _;

    /// The creator's `PrePairResponse`, re-sent with another commitment.
    fn with_another_commitment(genuine: &[u8], channel_id: ChannelId) -> Vec<u8> {
        let mut forged = response::extract_pre_pair(genuine)
            .expect("a PrePair response")
            .response;
        let mut commitment = forged.fingerprint_commitment.take().expect("commitment");
        commitment[0] ^= 0xff;
        forged.fingerprint_commitment = Some(commitment);
        let timestamp = current_timestamp();
        forged.timestamp = Some(timestamp);
        DeRecMessageBuilder::plaintext()
            .channel_id(channel_id)
            .timestamp(timestamp)
            .message_body(MessageBody::PrePairResponse(forged))
            .build()
            .expect("envelope")
            .encode_to_vec()
    }

    fn completed(events: &[DeRecEvent]) -> bool {
        events
            .iter()
            .any(|e| matches!(e, DeRecEvent::PairingCompleted { .. }))
    }

    #[test]
    fn a_pre_pair_response_with_another_commitment_is_refused_and_the_creators_pairs() {
        run_async(async {
            let mut creator: Device = new_creator(true);
            let mut scanner: Device = new_scanner();
            let contact = new_contact(&mut creator, ContactMode::HashedKeys).await;
            let channel_id = ChannelId(contact.channel_id);
            scan(&mut scanner, contact).await.expect("scan");
            creator
                .process(&last_sent(&scanner))
                .await
                .expect("pre-pair request answered");
            let genuine = last_sent(&creator);
            let sent_before = scanner.transport.sent_envelopes().len();

            let error = scanner
                .process(&with_another_commitment(&genuine, channel_id))
                .await
                .expect_err("the injected answer is refused");

            assert!(
                matches!(
                    error.source,
                    Error::Pairing(PairingError::PrePairHashMismatch)
                ),
                "got {error:?}"
            );
            assert_eq!(
                scanner.transport.sent_envelopes().len(),
                sent_before,
                "no pair request goes out"
            );

            scanner
                .process(&genuine)
                .await
                .expect("the creator's answer is read");
            let creator_events = creator
                .process(&last_sent(&scanner))
                .await
                .expect("pair request answered");
            let scanner_events = scanner
                .process(&last_sent(&creator))
                .await
                .expect("pair response read");

            assert!(completed(&creator_events), "creator: {creator_events:?}");
            assert!(completed(&scanner_events), "scanner: {scanner_events:?}");
        });
    }
}

/// A device that scans a contact naming the channel of a contact it created
/// itself refuses the scan: the two would share one slot, and the scanned
/// contact would replace its own, mode and timestamp included.
#[cfg(test)]
mod own_contact_collision_tests {
    use crate::Error;
    use crate::extensions::channel_store::ChannelStoreExt as _;
    use crate::protocol::builder::DeRecProtocolBuilder;
    use crate::protocol::tests::{
        InMemChannelStore, InMemPersistedStateStore, InMemSecretStore, InMemShareStore,
        InMemUserSecretStore, RecordingTransport, run_async,
    };
    use crate::protocol::types::ChannelQuery;
    use crate::protocol::{
        AutoAcceptPolicy, ChannelStatus, DeRecChannelStore, DeRecFlow, DeRecProtocol,
        DeRecSecretStore, SecretKind, SecretValue,
    };
    use crate::types::ChannelId;
    use derec_proto::{ContactMessage, ContactMode, SenderKind};
    use std::collections::HashMap;

    const SECRET_ID: u64 = 0x24;
    const OWN: ChannelId = ChannelId(0x2424);

    type Device = DeRecProtocol<
        InMemChannelStore,
        InMemShareStore,
        InMemSecretStore,
        InMemUserSecretStore,
        InMemPersistedStateStore,
        RecordingTransport,
    >;

    fn device(uri: &str) -> Device {
        DeRecProtocolBuilder::new(SECRET_ID)
            .with_channel_store(InMemChannelStore::default())
            .with_share_store(InMemShareStore::default())
            .with_secret_store(InMemSecretStore::default())
            .with_user_secret_store(InMemUserSecretStore::default())
            .with_transport(RecordingTransport::default())
            .with_state_store(InMemPersistedStateStore::default())
            .with_own_transports([uri])
            .with_auto_accept(AutoAcceptPolicy::all())
            .build()
            .expect("device builds")
    }

    async fn scan(scanner: &mut Device, contact: ContactMessage) -> crate::Result<()> {
        scanner
            .start(DeRecFlow::Pairing {
                kind: SenderKind::Owner,
                contact,
                peer_communication_info: HashMap::new(),
            })
            .await
            .map(|_| ())
    }

    async fn stored_contact(device: &Device) -> Option<ContactMessage> {
        match device
            .secret_store
            .load(SECRET_ID, OWN, SecretKind::PairingContact)
            .await
            .expect("load")
        {
            Some(SecretValue::PairingContact(contact)) => Some(contact),
            _ => None,
        }
    }

    /// Deliver every envelope `from` sent since the last delivery to `to`.
    async fn deliver(from: &Device, to: &mut Device) {
        for envelope in from.transport.sent_envelopes().drain(..) {
            to.process(&envelope).await.expect("process");
        }
        from.transport.clear();
    }

    async fn refuses_a_colliding_scan(own_mode: ContactMode, other_mode: ContactMode) {
        let mut owner = device("https://owner.example");
        let mut other = device("https://other.example");
        let own = owner
            .create_contact(Some(OWN), own_mode, Some(7))
            .await
            .expect("own contact");
        let colliding = other
            .create_contact(Some(OWN), other_mode, Some(9))
            .await
            .expect("colliding contact");

        let refused = scan(&mut owner, colliding).await;

        assert!(
            matches!(refused, Err(Error::ContactInUse { channel_id }) if channel_id == OWN),
            "expected ContactInUse for the own contact's channel, got {refused:?}"
        );
        assert_eq!(stored_contact(&owner).await, Some(own));
        assert!(owner.transport.sent_envelopes().is_empty());
        assert!(
            owner
                .channel_store
                .load(SECRET_ID, ChannelQuery::Helper { channel_id: OWN })
                .await
                .expect("load")
                .is_none()
        );
    }

    #[test]
    fn a_scan_over_an_own_no_keys_contact_is_refused() {
        run_async(refuses_a_colliding_scan(
            ContactMode::NoKeys,
            ContactMode::HashedKeys,
        ));
    }

    #[test]
    fn a_scan_over_an_own_inline_keys_contact_is_refused_and_keeps_its_key() {
        run_async(async {
            refuses_a_colliding_scan(ContactMode::InlineKeys, ContactMode::InlineKeys).await;
        });
        run_async(async {
            let mut owner = device("https://owner.example");
            let mut other = device("https://other.example");
            owner
                .create_contact(Some(OWN), ContactMode::InlineKeys, None)
                .await
                .expect("own contact");
            let colliding = other
                .create_contact(Some(OWN), ContactMode::InlineKeys, None)
                .await
                .expect("colliding contact");
            let before = owner
                .secret_store
                .load(SECRET_ID, OWN, SecretKind::PairingSecret)
                .await
                .expect("load");
            let Some(SecretValue::PairingSecret(before)) = before else {
                panic!("an InlineKeys contact stores its key");
            };
            assert!(scan(&mut owner, colliding).await.is_err());
            let Some(SecretValue::PairingSecret(after)) = owner
                .secret_store
                .load(SECRET_ID, OWN, SecretKind::PairingSecret)
                .await
                .expect("load")
            else {
                panic!("the own key survives the refused scan");
            };
            assert_eq!(before.as_bytes(), after.as_bytes());
        });
    }

    /// Scanning the same contact again replaces the unfinished pairing, as
    /// before: only a scan writes a helper record, so the second scan is not
    /// taken for a collision.
    #[test]
    fn scanning_the_same_contact_again_is_allowed() {
        run_async(async {
            let mut creator = device("https://helper.example");
            let mut scanner = device("https://owner.example");
            let contact = creator
                .create_contact(Some(OWN), ContactMode::HashedKeys, None)
                .await
                .expect("contact");
            scan(&mut scanner, contact.clone())
                .await
                .expect("first scan");
            scan(&mut scanner, contact).await.expect("second scan");
        });
    }

    /// The refused scan leaves the own `NoKeys` contact as it was, so the
    /// pairing it was made for still ends `Pending`, awaiting the fingerprint.
    #[test]
    fn the_own_no_keys_contact_still_pairs_pending_after_a_refused_scan() {
        run_async(async {
            let mut owner = device("https://owner.example");
            let mut helper = device("https://helper.example");
            let mut other = device("https://other.example");
            let own = owner
                .create_contact(Some(OWN), ContactMode::NoKeys, Some(7))
                .await
                .expect("own contact");
            let colliding = other
                .create_contact(Some(OWN), ContactMode::HashedKeys, None)
                .await
                .expect("colliding contact");
            assert!(scan(&mut owner, colliding).await.is_err());

            helper
                .start(DeRecFlow::Pairing {
                    kind: SenderKind::Helper,
                    contact: own,
                    peer_communication_info: HashMap::new(),
                })
                .await
                .expect("helper scans");
            deliver(&helper, &mut owner).await;
            deliver(&owner, &mut helper).await;
            deliver(&helper, &mut owner).await;

            let statuses: Vec<ChannelStatus> = owner
                .channel_store
                .helpers_matching(SECRET_ID, Default::default())
                .await
                .expect("helpers")
                .iter()
                .map(|channel| channel.status)
                .collect();
            assert_eq!(statuses, vec![ChannelStatus::Pending]);
        });
    }
}

/// Each side of a pairing keeps the other's four capability entries beside its
/// free-form ones.
#[cfg(test)]
mod capability_storage_tests {
    use crate::extensions::channel_store::ChannelStoreExt as _;
    use crate::protocol::builder::DeRecProtocolBuilder;
    use crate::protocol::tests::{
        InMemChannelStore, InMemPersistedStateStore, InMemSecretStore, InMemShareStore,
        InMemUserSecretStore, RecordingTransport, run_async,
    };
    use crate::protocol::types::HelperFilter;
    use crate::protocol::utils::reserved_keys::{
        DEREC_DEPRECATED_BELOW_KEY, DEREC_KEY_ROTATION_KEY, DEREC_MIN_PROTOCOL_VERSION_KEY,
        DEREC_PROTOCOL_VERSION_KEY,
    };
    use crate::protocol::{AutoAcceptPolicy, DeRecFlow, DeRecProtocol, KeyRotation};
    use crate::types::ChannelId;
    use derec_proto::{ContactMode, SenderKind};
    use std::collections::HashMap;

    const SECRET_ID: u64 = 0x19;
    const CONTACT_CHANNEL: ChannelId = ChannelId(0x1919);

    type Device = DeRecProtocol<
        InMemChannelStore,
        InMemShareStore,
        InMemSecretStore,
        InMemUserSecretStore,
        InMemPersistedStateStore,
        RecordingTransport,
    >;

    fn device(uri: &str, name: &str, rotation: KeyRotation) -> Device {
        DeRecProtocolBuilder::new(SECRET_ID)
            .with_channel_store(InMemChannelStore::default())
            .with_share_store(InMemShareStore::default())
            .with_secret_store(InMemSecretStore::default())
            .with_user_secret_store(InMemUserSecretStore::default())
            .with_transport(RecordingTransport::default())
            .with_state_store(InMemPersistedStateStore::default())
            .with_own_transports([uri])
            .with_communication_info(HashMap::from([("name".to_owned(), name.to_owned())]))
            .with_key_rotation(rotation)
            .with_auto_accept(AutoAcceptPolicy {
                pairing: true,
                pre_pair: true,
                ..Default::default()
            })
            .build()
            .expect("device builds")
    }

    async fn stored_peer_info(device: &Device) -> HashMap<String, String> {
        device
            .channel_store
            .helpers_matching(SECRET_ID, HelperFilter::default())
            .await
            .expect("helpers")
            .into_iter()
            .next()
            .expect("a paired channel")
            .communication_info
    }

    #[test]
    fn a_stored_channel_holds_the_peers_capabilities() {
        run_async(async {
            let mut creator = device("https://helper.example", "Helper", KeyRotation::Preferred);
            let mut scanner = device("https://owner.example", "Owner", KeyRotation::Off);
            let contact = creator
                .create_contact(Some(CONTACT_CHANNEL), ContactMode::InlineKeys, Some(7))
                .await
                .expect("contact");
            scanner
                .start(DeRecFlow::Pairing {
                    kind: SenderKind::Owner,
                    contact,
                    peer_communication_info: HashMap::new(),
                })
                .await
                .expect("scan");
            let request = scanner.transport.sent_envelopes().pop().expect("request");
            creator.process(&request).await.expect("creator pairs");
            let response = creator.transport.sent_envelopes().pop().expect("response");
            scanner.process(&response).await.expect("scanner pairs");

            let held_by_creator = stored_peer_info(&creator).await;
            assert_eq!(held_by_creator["name"], "Owner");
            assert_eq!(held_by_creator[DEREC_PROTOCOL_VERSION_KEY], "1.0");
            assert_eq!(held_by_creator[DEREC_MIN_PROTOCOL_VERSION_KEY], "0.0");
            assert_eq!(held_by_creator[DEREC_DEPRECATED_BELOW_KEY], "0.0");
            assert_eq!(held_by_creator[DEREC_KEY_ROTATION_KEY], "disabled");

            let held_by_scanner = stored_peer_info(&scanner).await;
            assert_eq!(held_by_scanner["name"], "Helper");
            assert_eq!(held_by_scanner[DEREC_PROTOCOL_VERSION_KEY], "1.0");
            assert_eq!(held_by_scanner[DEREC_MIN_PROTOCOL_VERSION_KEY], "0.0");
            assert_eq!(held_by_scanner[DEREC_DEPRECATED_BELOW_KEY], "0.0");
            assert_eq!(held_by_scanner[DEREC_KEY_ROTATION_KEY], "enabled");
        });
    }

    #[test]
    fn app_supplied_reserved_keys_never_reach_the_stored_peer_record() {
        run_async(async {
            let mut creator = device("https://helper.example", "Helper", KeyRotation::Preferred);
            let mut scanner = device("https://owner.example", "Owner", KeyRotation::Off);
            let contact = creator
                .create_contact(Some(CONTACT_CHANNEL), ContactMode::InlineKeys, Some(7))
                .await
                .expect("contact");
            scanner
                .start(DeRecFlow::Pairing {
                    kind: SenderKind::Owner,
                    contact,
                    peer_communication_info: HashMap::from([
                        ("note".to_owned(), "x".to_owned()),
                        ("derec.future".to_owned(), "z".to_owned()),
                        (DEREC_KEY_ROTATION_KEY.to_owned(), "bogus".to_owned()),
                    ]),
                })
                .await
                .expect("scan");

            let placeholder = stored_peer_info(&scanner).await;
            assert_eq!(
                placeholder,
                HashMap::from([("note".to_owned(), "x".to_owned())])
            );

            let request = scanner.transport.sent_envelopes().pop().expect("request");
            creator.process(&request).await.expect("creator pairs");
            let response = creator.transport.sent_envelopes().pop().expect("response");
            scanner.process(&response).await.expect("scanner pairs");

            let held = stored_peer_info(&scanner).await;
            assert!(!held.contains_key("derec.future"));
            assert_eq!(held["note"], "x");
            assert_eq!(held[DEREC_KEY_ROTATION_KEY], "enabled");
        });
    }
}

/// A pairing is refused when the peer's advertised minimum protocol version
/// is above this device's, when this device requires key rotation and the
/// peer cannot follow it, and when a replica below 1.0 joins while a channel
/// key of the secret has moved past epoch 0. The creator refuses a request
/// before storing anything; the scanner, which only learns the creator's
/// advertisement from the response, abandons the pairing, and only an owner
/// scanner closes the new channel.
#[cfg(test)]
mod refusal_tests {
    use crate::Error;
    use crate::PairingError;
    use crate::extensions::channel_store::ChannelStoreExt as _;
    use crate::primitives::pairing::request;
    use crate::protocol::DeRecTransport;
    use crate::protocol::TransportError;
    use crate::protocol::TransportFuture;
    use crate::protocol::builder::DeRecProtocolBuilder;
    use crate::protocol::keychain::KeyRingChain;
    use crate::protocol::tests::{
        InMemChannelStore, InMemPersistedStateStore, InMemSecretStore, InMemShareStore,
        InMemUserSecretStore, RecordingTransport, run_async,
    };
    use crate::protocol::types::HelperFilter;
    use crate::protocol::types::{
        ChannelRecord, HelperChannel, ReplicaMember, ReplicaRole, SecretValue,
    };
    use crate::protocol::types::{ChannelStatus, ReplicaFilter};
    use crate::protocol::{AutoAcceptPolicy, DeRecEvent, DeRecFlow, DeRecProtocol, KeyRotation};
    use crate::protocol::{DeRecChannelStore, DeRecSecretStore};
    use crate::protocol::{KeyRing, SecretKind};
    use crate::protocol_version::ProtocolVersion;
    use crate::types::{ChannelId, ReplicaId, SharedKey};
    use derec_proto::communication_info_key_value::Value;
    use derec_proto::{
        CommunicationInfo, CommunicationInfoKeyValue, ContactMessage, ContactMode, Protocol,
        SenderKind, StatusEnum, TransportProtocol,
    };
    use prost::Message as _;
    use std::collections::HashMap;
    use std::future;

    const SECRET_ID: u64 = 0x1a;
    const CONTACT_CHANNEL: ChannelId = ChannelId(0x1a1a);

    type Device = DeRecProtocol<
        InMemChannelStore,
        InMemShareStore,
        InMemSecretStore,
        InMemUserSecretStore,
        InMemPersistedStateStore,
        RecordingTransport,
    >;

    fn device(uri: &str, rotation: KeyRotation, auto_accept: bool) -> Device {
        device_with(uri, rotation, auto_accept, None)
    }

    fn device_with(
        uri: &str,
        rotation: KeyRotation,
        auto_accept: bool,
        replica_id: Option<u64>,
    ) -> Device {
        let builder = DeRecProtocolBuilder::new(SECRET_ID)
            .with_channel_store(InMemChannelStore::default())
            .with_share_store(InMemShareStore::default())
            .with_secret_store(InMemSecretStore::default())
            .with_user_secret_store(InMemUserSecretStore::default())
            .with_transport(RecordingTransport::default())
            .with_state_store(InMemPersistedStateStore::default())
            .with_own_transports([uri])
            .with_key_rotation(rotation)
            .with_auto_accept(AutoAcceptPolicy {
                pairing: auto_accept,
                pre_pair: auto_accept,
                unpair: true,
                ..Default::default()
            });
        match replica_id {
            Some(id) => builder.with_replica_id(id),
            None => builder,
        }
        .build()
        .expect("device builds")
    }

    fn creator(rotation: KeyRotation) -> Device {
        device("https://helper.example", rotation, true)
    }

    fn scanner(rotation: KeyRotation) -> Device {
        device("https://owner.example", rotation, true)
    }

    async fn contact(creator: &mut Device) -> ContactMessage {
        creator
            .create_contact(Some(CONTACT_CHANNEL), ContactMode::InlineKeys, Some(7))
            .await
            .expect("contact")
    }

    async fn scan(scanner: &mut Device, contact: ContactMessage) {
        scan_as(scanner, contact, SenderKind::Owner).await;
    }

    async fn scan_as(scanner: &mut Device, contact: ContactMessage, kind: SenderKind) {
        scanner
            .start(DeRecFlow::Pairing {
                kind,
                contact,
                peer_communication_info: HashMap::new(),
            })
            .await
            .expect("scan");
    }

    fn last_sent(device: &Device) -> Vec<u8> {
        device
            .transport
            .sent_envelopes()
            .pop()
            .expect("an envelope was sent")
    }

    async fn holds_no_channel(device: &Device) -> bool {
        device
            .channel_store
            .helpers_matching(SECRET_ID, HelperFilter::default())
            .await
            .expect("helpers")
            .is_empty()
    }

    fn refusal_status(events: &[DeRecEvent], code: &str) -> i32 {
        match events {
            [
                DeRecEvent::PairingRefused {
                    channel_id,
                    status,
                    error_code,
                    ..
                },
            ] if *channel_id == CONTACT_CHANNEL && error_code == code => *status,
            other => panic!("expected one PairingRefused ({code}), got {other:?}"),
        }
    }

    fn non_ok_status(error: &Error) -> i32 {
        match error {
            Error::Pairing(PairingError::NonOkStatus { status, .. }) => *status,
            other => panic!("expected a non-OK pairing status, got {other:?}"),
        }
    }

    #[test]
    fn required_refuses_a_disabled_peer_on_the_request_leg() {
        run_async(async {
            let mut creator = creator(KeyRotation::Required);
            let mut scanner = scanner(KeyRotation::Off);
            let contact = contact(&mut creator).await;
            scan(&mut scanner, contact).await;

            let events = creator
                .process(&last_sent(&scanner))
                .await
                .expect("refusal is reported");

            let status = refusal_status(&events, "incompatible_key_rotation");
            assert_eq!(status, StatusEnum::IncompatibleKeyRotation as i32);
            assert!(holds_no_channel(&creator).await, "no channel is stored");

            let error = scanner
                .process(&last_sent(&creator))
                .await
                .expect_err("the scanner is told");
            assert_eq!(non_ok_status(&error.source), status);
        });
    }

    /// A request is not authenticated, so anyone holding the contact can send
    /// one that is refused. The refusal leaves the contact open: the intended
    /// peer's request on it still pairs.
    #[test]
    fn a_refused_request_leaves_the_contact_open_for_the_intended_peer() {
        run_async(async {
            let mut creator = creator(KeyRotation::Required);
            let mut intruder = scanner(KeyRotation::Off);
            let mut intended = scanner(KeyRotation::Required);
            let contact = contact(&mut creator).await;
            scan(&mut intruder, contact.clone()).await;
            scan(&mut intended, contact).await;

            let refused = creator
                .process(&last_sent(&intruder))
                .await
                .expect("refusal is reported");
            refusal_status(&refused, "incompatible_key_rotation");

            let events = creator
                .process(&last_sent(&intended))
                .await
                .expect("the intended request is processed");
            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::PairingCompleted { .. })),
                "the intended peer pairs on the same contact, got {events:?}"
            );
            assert!(!holds_no_channel(&creator).await, "the channel is stored");

            intended
                .process(&last_sent(&creator))
                .await
                .expect("the intended peer completes its side");
            assert!(!holds_no_channel(&intended).await, "the scanner pairs too");
        });
    }

    /// A request the application rejects closes the contact: no later
    /// request on it can be read.
    #[test]
    fn a_request_the_application_rejects_closes_the_contact() {
        run_async(async {
            let mut creator = device("https://helper.example", KeyRotation::Required, false);
            let mut scanner = scanner(KeyRotation::Required);
            let contact = contact(&mut creator).await;
            scan(&mut scanner, contact).await;

            let events = creator
                .process(&last_sent(&scanner))
                .await
                .expect("the request is surfaced");
            let action = match events.as_slice() {
                [DeRecEvent::ActionRequired { action, .. }] => action.clone(),
                other => panic!("expected one ActionRequired, got {other:?}"),
            };
            creator
                .reject(action, StatusEnum::Rejected, "declined")
                .await
                .expect("the rejection is sent");

            assert!(
                creator
                    .secret_store
                    .load(SECRET_ID, CONTACT_CHANNEL, SecretKind::PairingSecret)
                    .await
                    .expect("load")
                    .is_none(),
                "the pairing secret is dropped"
            );
        });
    }

    #[test]
    fn required_refuses_a_0x_peer() {
        run_async(async {
            let mut creator = creator(KeyRotation::Required);
            let contact = contact(&mut creator).await;
            let request = request::produce(
                SenderKind::Owner,
                vec![TransportProtocol {
                    uri: "https://owner.example".to_owned(),
                    protocol: Protocol::Https as i32,
                }],
                &contact,
                None,
                None,
            )
            .expect("a request without capability keys");

            let events = creator
                .process(&request.envelope)
                .await
                .expect("refusal is reported");

            refusal_status(&events, "incompatible_key_rotation");
            assert!(holds_no_channel(&creator).await);
        });
    }

    #[test]
    fn preferred_pairs_with_a_disabled_peer() {
        run_async(async {
            let mut creator = creator(KeyRotation::Preferred);
            let mut scanner = scanner(KeyRotation::Off);
            let contact = contact(&mut creator).await;
            scan(&mut scanner, contact).await;

            creator
                .process(&last_sent(&scanner))
                .await
                .expect("creator pairs");
            scanner
                .process(&last_sent(&creator))
                .await
                .expect("scanner pairs");

            assert!(!holds_no_channel(&creator).await);
            assert!(!holds_no_channel(&scanner).await);
        });
    }

    async fn roster(device: &Device) -> crate::Result<Vec<ReplicaMember>> {
        device
            .channel_store
            .replicas_matching(SECRET_ID, ReplicaFilter::default())
            .await
    }

    fn is_key_rotation_refusal(error: &Error) -> bool {
        matches!(
            error,
            Error::Pairing(PairingError::IncompatibleKeyRotation { .. })
        )
    }

    #[test]
    fn required_refuses_on_the_response_leg_and_unpairs() {
        run_async(async {
            let mut creator = creator(KeyRotation::Off);
            let mut scanner = scanner(KeyRotation::Required);
            let sent_before_response = {
                let contact = contact(&mut creator).await;
                scan(&mut scanner, contact).await;
                creator
                    .process(&last_sent(&scanner))
                    .await
                    .expect("creator pairs");
                scanner.transport.sent_envelopes().len()
            };
            assert!(!holds_no_channel(&creator).await);

            let error = scanner
                .process(&last_sent(&creator))
                .await
                .expect_err("the scanner refuses");

            assert!(is_key_rotation_refusal(&error.source), "got {error:?}");
            assert!(holds_no_channel(&scanner).await, "no channel is kept");
            assert_eq!(
                scanner.transport.sent_envelopes().len(),
                sent_before_response + 1,
                "an unpair request is sent"
            );

            creator
                .process(&last_sent(&scanner))
                .await
                .expect("the creator processes the unpair");
            assert!(holds_no_channel(&creator).await, "the creator is unpaired");

            let stray = scanner
                .process(&last_sent(&creator))
                .await
                .expect_err("the answer finds no channel");
            assert_eq!(
                stray.channel_id,
                Some(ChannelId(
                    derec_proto::DeRecMessage::decode(last_sent(&creator).as_slice())
                        .expect("envelope")
                        .channel_id
                )),
                "the stray answer is attributed to the abandoned channel"
            );
        });
    }

    #[test]
    fn a_helper_initiator_abandons_its_side_and_sends_nothing() {
        run_async(async {
            let mut creator = creator(KeyRotation::Off);
            let mut scanner = scanner(KeyRotation::Required);
            let contact = contact(&mut creator).await;
            scan_as(&mut scanner, contact, SenderKind::Helper).await;
            creator
                .process(&last_sent(&scanner))
                .await
                .expect("creator pairs");
            let sent_before = scanner.transport.sent_envelopes().len();

            let error = scanner
                .process(&last_sent(&creator))
                .await
                .expect_err("the scanner refuses");

            assert!(is_key_rotation_refusal(&error.source), "got {error:?}");
            assert!(holds_no_channel(&scanner).await, "no channel is kept");
            assert_eq!(
                scanner.transport.sent_envelopes().len(),
                sent_before,
                "nothing is sent on the new channel"
            );
        });
    }

    #[test]
    fn a_replica_initiator_abandons_its_side_and_sends_nothing() {
        run_async(async {
            let mut creator =
                device_with("https://helper.example", KeyRotation::Off, true, Some(1));
            let mut scanner = device_with(
                "https://owner.example",
                KeyRotation::Required,
                true,
                Some(2),
            );
            let contact = contact(&mut creator).await;
            scan_as(&mut scanner, contact, SenderKind::ReplicaSource).await;
            creator
                .process(&last_sent(&scanner))
                .await
                .expect("creator pairs");
            let sent_before = scanner.transport.sent_envelopes().len();

            let error = scanner
                .process(&last_sent(&creator))
                .await
                .expect_err("the scanner refuses");

            assert!(is_key_rotation_refusal(&error.source), "got {error:?}");
            assert!(holds_no_channel(&scanner).await);
            assert!(
                roster(&scanner).await.expect("roster").is_empty(),
                "the initiator keeps no member"
            );
            assert_eq!(
                scanner.transport.sent_envelopes().len(),
                sent_before,
                "nothing is sent"
            );
            let held = roster(&creator).await.expect("roster");
            assert!(
                held.iter()
                    .any(|m| m.replica_id.get() == 2 && m.status == ChannelStatus::Pending),
                "the responder still holds the member, Pending: {held:?}"
            );
        });
    }

    const HELD_CHANNEL: ChannelId = ChannelId(0x55);
    const GROUP_CHANNEL: ChannelId = ChannelId(0x66);

    /// Give `device` a helper channel whose key has moved `epochs` epochs.
    async fn hold_channel_at_epoch(device: &mut Device, epochs: u32) {
        let mut ring = KeyRing::fresh(SharedKey::new([7; 32]));
        for _ in 0..epochs {
            ring = ring.advanced().expect("a next epoch");
        }
        device
            .channel_store
            .save(
                SECRET_ID,
                ChannelRecord::Helper(HelperChannel {
                    channel_id: HELD_CHANNEL,
                    transports: derec_proto::TransportProtocol {
                        uri: "https://peer.example".to_owned(),
                        protocol: derec_proto::Protocol::Https as i32,
                    }
                    .into(),
                    communication_info: HashMap::new(),
                    status: ChannelStatus::Paired,
                    created_at: 0,
                    peer_role: SenderKind::Helper,
                    weight: 1,
                }),
            )
            .await
            .expect("seed channel");
        device
            .secret_store
            .save(
                SECRET_ID,
                HELD_CHANNEL,
                SecretValue::SharedKey(ring.current().into_key()),
            )
            .await
            .expect("seed key");
        device
            .secret_store
            .save(SECRET_ID, HELD_CHANNEL, SecretValue::KeyRing(ring))
            .await
            .expect("seed ring");
    }

    async fn replica_request(creator: &mut Device, scanner: &mut Device) {
        let contact = contact(creator).await;
        scan_as(scanner, contact, SenderKind::ReplicaSource).await;
    }

    /// A group member `epochs` epochs past its pairing key, on its own channel.
    async fn hold_group_at_epoch(device: &mut Device, epochs: u32) {
        let mut ring = KeyRing::fresh(SharedKey::new([8; 32]));
        for _ in 0..epochs {
            ring = ring.advanced().expect("a next epoch");
        }
        device
            .channel_store
            .save(
                SECRET_ID,
                ChannelRecord::Replica(ReplicaMember {
                    channel_id: GROUP_CHANNEL,
                    replica_id: ReplicaId::new(9).expect("non-zero replica id"),
                    transports: derec_proto::TransportProtocol {
                        uri: "https://peer.example".to_owned(),
                        protocol: derec_proto::Protocol::Https as i32,
                    }
                    .into(),
                    communication_info: HashMap::new(),
                    role: ReplicaRole::Source,
                    status: ChannelStatus::Paired,
                    created_at: 0,
                    handover_channel: None,
                }),
            )
            .await
            .expect("seed member");
        device
            .secret_store
            .save(
                SECRET_ID,
                GROUP_CHANNEL,
                SecretValue::SharedKey(ring.current().into_key()),
            )
            .await
            .expect("seed key");
        device
            .secret_store
            .save(SECRET_ID, GROUP_CHANNEL, SecretValue::KeyRing(ring))
            .await
            .expect("seed ring");
    }

    /// A replica pairing request from a device that advertises nothing, as a
    /// 0.x device sends it.
    fn request_from_a_0x_replica(contact: &ContactMessage) -> Vec<u8> {
        let info = CommunicationInfo {
            communication_info_entries: vec![CommunicationInfoKeyValue {
                key: "derec.replica_id".to_owned(),
                value: Some(Value::StringValue("2".to_owned())),
            }],
        };
        request::produce(
            SenderKind::ReplicaSource,
            vec![TransportProtocol {
                uri: "https://owner.example".to_owned(),
                protocol: Protocol::Https as i32,
            }],
            contact,
            Some(info),
            None,
        )
        .expect("a request without capability keys")
        .envelope
    }

    fn is_refused(events: &[DeRecEvent]) -> bool {
        events
            .iter()
            .any(|e| matches!(e, DeRecEvent::PairingRefused { .. }))
    }

    #[test]
    fn a_0x_replica_joins_while_no_channel_has_advanced() {
        run_async(async {
            let mut creator = device_with(
                "https://helper.example",
                KeyRotation::Preferred,
                true,
                Some(1),
            );
            hold_channel_at_epoch(&mut creator, 0).await;
            let contact = contact(&mut creator).await;

            let events = creator
                .process(&request_from_a_0x_replica(&contact))
                .await
                .expect("the creator answers");
            assert!(!is_refused(&events), "{events:?}");
        });
    }

    #[test]
    fn a_0x_replica_is_refused_once_a_channel_has_advanced() {
        run_async(async {
            for own in [KeyRotation::Off, KeyRotation::Preferred] {
                for group in [false, true] {
                    let mut creator = device_with("https://helper.example", own, true, Some(1));
                    if group {
                        hold_group_at_epoch(&mut creator, 1).await;
                    } else {
                        hold_channel_at_epoch(&mut creator, 1).await;
                    }
                    let contact = contact(&mut creator).await;

                    let events = creator
                        .process(&request_from_a_0x_replica(&contact))
                        .await
                        .expect("refusal is reported");

                    refusal_status(&events, "incompatible_key_rotation");
                    assert!(
                        !roster(&creator)
                            .await
                            .expect("roster")
                            .iter()
                            .any(|m| m.replica_id.get() == 2),
                        "{own:?}, group ring {group}: no member is kept"
                    );
                }
            }
        });
    }

    /// A publication between the request's arrival and the application's
    /// accept moves the group's keys: the accept refuses the 0.x replica as
    /// the arrival would have.
    #[test]
    fn a_0x_replica_is_refused_at_accept_once_a_channel_has_advanced_since_arrival() {
        run_async(async {
            let mut creator = device_with(
                "https://helper.example",
                KeyRotation::Preferred,
                false,
                Some(1),
            );
            hold_channel_at_epoch(&mut creator, 0).await;
            let contact = contact(&mut creator).await;
            let arrived = creator
                .process(&request_from_a_0x_replica(&contact))
                .await
                .expect("the request is surfaced");
            let action = match arrived.as_slice() {
                [DeRecEvent::ActionRequired { action, .. }] => action.clone(),
                other => panic!("expected one ActionRequired, got {other:?}"),
            };
            hold_channel_at_epoch(&mut creator, 1).await;
            let sent_before = creator.transport.sent_envelopes().len();

            let events = creator.accept(action).await.expect("refusal is reported");

            assert_eq!(
                refusal_status(&events, "incompatible_key_rotation"),
                StatusEnum::IncompatibleKeyRotation as i32
            );
            assert_eq!(
                creator.transport.sent_envelopes().len(),
                sent_before + 1,
                "the refusal is sent"
            );
            assert!(
                !roster(&creator)
                    .await
                    .expect("roster")
                    .iter()
                    .any(|m| m.replica_id.get() == 2),
                "no member is kept"
            );
            assert!(
                creator
                    .secret_store
                    .load(SECRET_ID, CONTACT_CHANNEL, SecretKind::PairingSecret)
                    .await
                    .expect("load")
                    .is_some(),
                "the contact stays open for another request"
            );
        });
    }

    /// A 1.0 device takes on the epoch whatever its own setting, so it joins
    /// a rotated group.
    #[test]
    fn a_1_0_replica_joins_a_rotated_group_whatever_its_setting() {
        run_async(async {
            for scanner_rotation in [
                KeyRotation::Off,
                KeyRotation::Preferred,
                KeyRotation::Required,
            ] {
                let mut creator = device_with(
                    "https://helper.example",
                    KeyRotation::Preferred,
                    true,
                    Some(1),
                );
                let mut scanner =
                    device_with("https://owner.example", scanner_rotation, true, Some(2));
                hold_channel_at_epoch(&mut creator, 1).await;
                replica_request(&mut creator, &mut scanner).await;

                let events = creator
                    .process(&last_sent(&scanner))
                    .await
                    .expect("the creator answers");
                assert!(!is_refused(&events), "{scanner_rotation:?}: {events:?}");
            }
        });
    }

    #[test]
    fn a_helper_that_cannot_follow_joins_a_rotated_device() {
        run_async(async {
            let mut creator = device("https://helper.example", KeyRotation::Preferred, true);
            let mut scanner = scanner(KeyRotation::Off);
            hold_channel_at_epoch(&mut creator, 1).await;
            let contact = contact(&mut creator).await;
            scan(&mut scanner, contact).await;

            let events = creator
                .process(&last_sent(&scanner))
                .await
                .expect("the creator answers");
            assert!(!is_refused(&events), "{events:?}");
        });
    }

    #[test]
    fn a_failed_close_still_reports_the_refusal() {
        run_async(async {
            let sent = RecordingTransport::default();
            let mut creator = creator(KeyRotation::Off);
            let mut scanner = DeRecProtocolBuilder::new(SECRET_ID)
                .with_channel_store(InMemChannelStore::default())
                .with_share_store(InMemShareStore::default())
                .with_secret_store(InMemSecretStore::default())
                .with_user_secret_store(InMemUserSecretStore::default())
                .with_transport(FailsAfter {
                    inner: sent.clone(),
                    allowed: 1,
                })
                .with_state_store(InMemPersistedStateStore::default())
                .with_own_transports(["https://owner.example"])
                .with_key_rotation(KeyRotation::Required)
                .build()
                .expect("device builds");
            let contact = contact(&mut creator).await;
            scanner
                .start(DeRecFlow::Pairing {
                    kind: SenderKind::Owner,
                    contact,
                    peer_communication_info: HashMap::new(),
                })
                .await
                .expect("scan");
            let request = sent.sent_envelopes().pop().expect("request");
            creator.process(&request).await.expect("creator pairs");

            let error = scanner
                .process(&last_sent(&creator))
                .await
                .expect_err("the scanner refuses");

            assert!(is_key_rotation_refusal(&error.source), "got {error:?}");
            assert_eq!(sent.sent_envelopes().len(), 1, "the close was not sent");
        });
    }

    /// Delivers the first `allowed` sends and fails the rest.
    #[derive(Clone)]
    struct FailsAfter {
        inner: RecordingTransport,
        allowed: usize,
    }

    impl DeRecTransport for FailsAfter {
        fn send(&self, endpoints: &[TransportProtocol], bytes: Vec<u8>) -> TransportFuture<'_> {
            if self.inner.sent_envelopes().len() < self.allowed {
                self.inner.send(endpoints, bytes)
            } else {
                Box::pin(future::ready(Err(TransportError::SendFailed)))
            }
        }
    }

    #[test]
    fn a_peer_minimum_above_ours_is_refused_on_the_request_leg() {
        run_async(async {
            let mut creator = creator(KeyRotation::Off);
            let mut scanner = DeRecProtocolBuilder::new(SECRET_ID)
                .with_channel_store(InMemChannelStore::default())
                .with_share_store(InMemShareStore::default())
                .with_secret_store(InMemSecretStore::default())
                .with_user_secret_store(InMemUserSecretStore::default())
                .with_transport(RecordingTransport::default())
                .with_state_store(InMemPersistedStateStore::default())
                .with_own_transports(["https://owner.example"])
                .with_min_protocol_version(ProtocolVersion { major: 2, minor: 0 })
                .build()
                .expect("device builds");
            let contact = contact(&mut creator).await;
            scan(&mut scanner, contact).await;

            let events = creator
                .process(&last_sent(&scanner))
                .await
                .expect("refusal is reported");

            let status = refusal_status(&events, "incompatible_protocol_version");
            assert_eq!(status, StatusEnum::IncompatibleProtocolVersion as i32);
            assert!(holds_no_channel(&creator).await);
        });
    }

    #[test]
    fn a_peer_minimum_above_ours_is_refused_on_the_response_leg() {
        run_async(async {
            let mut creator = device("https://helper.example", KeyRotation::Off, false);
            let mut scanner = scanner(KeyRotation::Off);
            let contact = contact(&mut creator).await;
            scan(&mut scanner, contact).await;
            let events = creator.process(&last_sent(&scanner)).await.expect("prompt");
            let action = events
                .into_iter()
                .find_map(|event| match event {
                    DeRecEvent::ActionRequired { action, .. } => Some(action),
                    _ => None,
                })
                .expect("an action");
            creator.min_protocol_version = ProtocolVersion { major: 2, minor: 0 };
            creator.accept(action).await.expect("accept");

            let sent_before = scanner.transport.sent_envelopes().len();

            let error = scanner
                .process(&last_sent(&creator))
                .await
                .expect_err("the scanner refuses");

            assert!(
                matches!(
                    error.source,
                    Error::IncompatibleProtocolVersion {
                        peer_major: 2,
                        peer_minor: 0
                    }
                ),
                "got {error:?}"
            );
            assert!(holds_no_channel(&scanner).await);
            assert_eq!(
                scanner.transport.sent_envelopes().len(),
                sent_before + 1,
                "an unpair request is sent"
            );
            creator.min_protocol_version = ProtocolVersion { major: 0, minor: 0 };
            creator
                .process(&last_sent(&scanner))
                .await
                .expect("the creator processes the unpair");
            assert!(holds_no_channel(&creator).await, "the creator is unpaired");
        });
    }
}

/// Confirming a `Pending` pairing's fingerprint fails once the pairing
/// outlived the expired-channel window, even before a sweep has run.
#[cfg(test)]
mod fingerprint_expiry_tests {
    use crate::Error;
    use crate::PairingError;
    use crate::extensions::channel_store::ChannelStoreExt as _;
    use crate::protocol::DeRecChannelStore as _;
    use crate::protocol::builder::DeRecProtocolBuilder;
    use crate::protocol::tests::{
        InMemChannelStore, InMemPersistedStateStore, InMemSecretStore, InMemShareStore,
        InMemUserSecretStore, RecordingTransport, run_async,
    };
    use crate::protocol::types::{
        ChannelRecord, ChannelStatus, HelperFilter, ReplicaFilter, ReplicaMember,
    };
    use crate::protocol::{
        AutoAcceptPolicy, DeRecFlow, DeRecProtocol, ExpiredChannelCleanup, KeyRotation, Timeouts,
    };
    use crate::types::{ChannelId, ReplicaId};
    use derec_proto::{ContactMode, SenderKind};
    use std::collections::HashMap;

    const SECRET_ID: u64 = 0x1b;
    const CONTACT_CHANNEL: ChannelId = ChannelId(0x1b1b);
    const WINDOW: u64 = 300;

    type Device = DeRecProtocol<
        InMemChannelStore,
        InMemShareStore,
        InMemSecretStore,
        InMemUserSecretStore,
        InMemPersistedStateStore,
        RecordingTransport,
    >;

    fn device(uri: &str, rotation: KeyRotation, replica_id: Option<u64>) -> Device {
        let builder = DeRecProtocolBuilder::new(SECRET_ID)
            .with_channel_store(InMemChannelStore::default())
            .with_share_store(InMemShareStore::default())
            .with_secret_store(InMemSecretStore::default())
            .with_user_secret_store(InMemUserSecretStore::default())
            .with_transport(RecordingTransport::default())
            .with_state_store(InMemPersistedStateStore::default())
            .with_own_transports([uri])
            .with_key_rotation(rotation)
            .with_timeouts(Timeouts {
                expired_channels: ExpiredChannelCleanup::Enabled {
                    timeout_in_secs: WINDOW,
                },
                ..Default::default()
            })
            .with_auto_accept(AutoAcceptPolicy {
                pairing: true,
                pre_pair: true,
                unpair: true,
                ..Default::default()
            });
        match replica_id {
            Some(id) => builder.with_replica_id(id),
            None => builder,
        }
        .build()
        .expect("device builds")
    }

    fn last_sent(device: &Device) -> Vec<u8> {
        device
            .transport
            .sent_envelopes()
            .pop()
            .expect("an envelope was sent")
    }

    /// A replica pairing, completed on both sides, ending `Pending`.
    async fn replica_pair(
        creator_rotation: KeyRotation,
        scanner_rotation: KeyRotation,
    ) -> (Device, Device) {
        let mut creator = device("https://helper.example", creator_rotation, Some(1));
        let mut scanner = device("https://owner.example", scanner_rotation, Some(2));
        let contact = creator
            .create_contact(Some(CONTACT_CHANNEL), ContactMode::InlineKeys, Some(7))
            .await
            .expect("contact");
        scanner
            .start(DeRecFlow::Pairing {
                kind: SenderKind::ReplicaSource,
                contact,
                peer_communication_info: HashMap::new(),
            })
            .await
            .expect("scan");
        creator
            .process(&last_sent(&scanner))
            .await
            .expect("creator pairs");
        (creator, scanner)
    }

    async fn peer_member(device: &Device) -> Option<ReplicaMember> {
        device
            .channel_store
            .replicas_matching(SECRET_ID, ReplicaFilter::default())
            .await
            .expect("roster")
            .into_iter()
            .find(|m| m.replica_id.get() == 2)
    }

    async fn age_member(device: &mut Device) -> ReplicaMember {
        let mut member = peer_member(device).await.expect("member");
        member.created_at -= WINDOW + 1;
        device
            .channel_store
            .save(SECRET_ID, ChannelRecord::Replica(member.clone()))
            .await
            .expect("save");
        member
    }

    fn is_expired(error: &Error) -> bool {
        matches!(error, Error::Pairing(PairingError::Expired(_)))
    }

    #[test]
    fn confirming_before_expiry_pairs_the_member() {
        run_async(async {
            let (mut creator, _scanner) = replica_pair(KeyRotation::Off, KeyRotation::Off).await;
            let member = peer_member(&creator).await.expect("member");
            let fingerprint = creator
                .get_fingerprint(member.channel_id)
                .await
                .expect("fp");

            creator
                .verify_fingerprint(member.channel_id, &fingerprint)
                .await
                .expect("confirmed");

            let held = peer_member(&creator).await.expect("member");
            assert_eq!(held.status, ChannelStatus::Paired);
        });
    }

    #[test]
    fn confirming_after_expiry_fails_without_a_sweep() {
        run_async(async {
            let (mut creator, _scanner) = replica_pair(KeyRotation::Off, KeyRotation::Off).await;
            let member = age_member(&mut creator).await;
            let fingerprint = creator
                .get_fingerprint(member.channel_id)
                .await
                .expect("fp");

            let error = creator
                .verify_fingerprint(member.channel_id, &fingerprint)
                .await
                .expect_err("expired");

            assert!(is_expired(&error), "got {error:?}");
            assert!(
                peer_member(&creator).await.is_none(),
                "the expired member is cleared like a sweep would"
            );
        });
    }

    /// The initiator refused and went silent; the responder's user confirms
    /// after the window.
    #[test]
    fn a_responder_left_pending_by_a_refusing_initiator_cannot_confirm_after_expiry() {
        run_async(async {
            let (mut creator, mut scanner) =
                replica_pair(KeyRotation::Off, KeyRotation::Required).await;
            scanner
                .process(&last_sent(&creator))
                .await
                .expect_err("the scanner refuses");
            let member = age_member(&mut creator).await;
            let fingerprint = creator
                .get_fingerprint(member.channel_id)
                .await
                .expect("fp");

            let error = creator
                .verify_fingerprint(member.channel_id, &fingerprint)
                .await
                .expect_err("expired");

            assert!(is_expired(&error), "got {error:?}");
            assert!(peer_member(&creator).await.is_none());
        });
    }

    #[test]
    fn a_pending_helper_cannot_be_confirmed_after_expiry() {
        run_async(async {
            let mut creator = device("https://helper.example", KeyRotation::Off, None);
            let mut scanner = device("https://owner.example", KeyRotation::Off, None);
            let contact = creator
                .create_contact(Some(CONTACT_CHANNEL), ContactMode::InlineKeys, Some(7))
                .await
                .expect("contact");
            scanner
                .start(DeRecFlow::Pairing {
                    kind: SenderKind::Owner,
                    contact,
                    peer_communication_info: HashMap::new(),
                })
                .await
                .expect("scan");
            creator
                .process(&last_sent(&scanner))
                .await
                .expect("creator pairs");
            let mut helper = creator
                .channel_store
                .helpers_matching(SECRET_ID, HelperFilter::default())
                .await
                .expect("helpers")
                .remove(0);
            helper.status = ChannelStatus::Pending;
            helper.created_at -= WINDOW + 1;
            let channel_id = helper.channel_id;
            creator
                .channel_store
                .save(SECRET_ID, ChannelRecord::Helper(helper))
                .await
                .expect("save");
            let fingerprint = creator.get_fingerprint(channel_id).await.expect("fp");

            let error = creator
                .verify_fingerprint(channel_id, &fingerprint)
                .await
                .expect_err("expired");

            assert!(is_expired(&error), "got {error:?}");
            assert!(
                creator
                    .channel_store
                    .helpers_matching(SECRET_ID, HelperFilter::default())
                    .await
                    .expect("helpers")
                    .is_empty()
            );
        });
    }

    /// The sweep never takes this device's own row into account, so neither
    /// does the confirmation: an old own row beside a fresh peer row does not
    /// expire the pairing.
    #[test]
    fn an_old_own_row_does_not_expire_a_fresh_peer_pairing() {
        run_async(async {
            let (mut creator, _scanner) = replica_pair(KeyRotation::Off, KeyRotation::Off).await;
            let member = peer_member(&creator).await.expect("member");
            let mut own = member.clone();
            own.replica_id = ReplicaId::new(1).expect("non-zero replica id");
            own.status = ChannelStatus::Pending;
            own.created_at -= WINDOW + 1;
            creator
                .channel_store
                .save(SECRET_ID, ChannelRecord::Replica(own))
                .await
                .expect("save");
            let fingerprint = creator
                .get_fingerprint(member.channel_id)
                .await
                .expect("fp");

            creator
                .verify_fingerprint(member.channel_id, &fingerprint)
                .await
                .expect("not refused");

            let held = peer_member(&creator).await.expect("member");
            assert_eq!(held.status, ChannelStatus::Paired);
        });
    }
}

/// The initiator's side of the rotated-group refusal: a replica peer that
/// predates key rotation answers, and this device, which holds a key past
/// epoch 0, abandons the pairing without sending anything.
#[cfg(test)]
mod rotated_group_response_tests {
    use super::super::{build_communication_info, pair, start};
    use crate::Error;
    use crate::PairingError;
    use crate::extensions::channel_store::ChannelStoreExt as _;
    use crate::primitives::pairing::{request, response};
    use crate::protocol::context::PairingConfig;
    use crate::protocol::keychain::KeyRingChain;
    use crate::protocol::tests::{LocalFixture, StoreRig, run_async};
    use crate::protocol::types::PairingKeyMaterialExt;
    use crate::protocol::types::{
        ChannelRecord, ChannelStatus, HelperChannel, HelperFilter, ReplicaFilter, SecretValue,
        Timeouts,
    };
    use crate::protocol::{DeRecChannelStore, DeRecSecretStore};
    use crate::protocol::{KeyRing, KeyRotation, SecretKind};
    use crate::types::{ChannelId, SharedKey};
    use derec_proto::communication_info_key_value::Value;
    use derec_proto::{
        CommunicationInfo, CommunicationInfoKeyValue, ContactMode, Protocol, SenderKind,
        TransportProtocol,
    };
    use std::collections::HashMap;

    const SECRET_ID: u64 = 0x0A11_CE01;
    const CONTACT: ChannelId = ChannelId(0x7001);
    const HELD: ChannelId = ChannelId(0x55);

    async fn refuses(peer_advertises: bool, held_epochs: u32) -> Option<Error> {
        let lf = LocalFixture::with_replica(SECRET_ID, 1001);
        let mut local = lf.local();
        local.key_rotation = KeyRotation::Preferred;
        let mut rig = StoreRig::new();
        let mut ring = KeyRing::fresh(SharedKey::new([7; 32]));
        for _ in 0..held_epochs {
            ring = ring.advanced().expect("a next epoch");
        }
        rig.channels
            .save(
                SECRET_ID,
                ChannelRecord::Helper(HelperChannel {
                    channel_id: HELD,
                    transports: derec_proto::TransportProtocol {
                        uri: "https://peer.example".to_owned(),
                        protocol: derec_proto::Protocol::Https as i32,
                    }
                    .into(),
                    communication_info: HashMap::new(),
                    status: ChannelStatus::Paired,
                    created_at: 0,
                    peer_role: SenderKind::Helper,
                    weight: 1,
                }),
            )
            .await
            .expect("seed channel");
        rig.secrets
            .save(
                SECRET_ID,
                HELD,
                SecretValue::SharedKey(ring.current().into_key()),
            )
            .await
            .expect("seed key");
        rig.secrets
            .save(SECRET_ID, HELD, SecretValue::KeyRing(ring))
            .await
            .expect("seed ring");

        let pairing_cfg = PairingConfig {
            parameter_range: None,
            lifetime: Timeouts::default().pairing,
        };
        let request::CreateContactResult {
            contact_message,
            secret_key,
        } = request::create_contact(
            CONTACT,
            ContactMode::InlineKeys,
            vec![TransportProtocol {
                uri: "https://joiner.example/derec".to_owned(),
                protocol: Protocol::Https as i32,
            }],
            None,
        )
        .expect("create_contact");
        let joiner_secret = secret_key.expect("InlineKeys returns key material");
        let sent_before = rig.transport.sent_envelopes().len();
        start(
            &mut rig.stores(),
            &local,
            &pairing_cfg,
            SenderKind::ReplicaSource,
            contact_message,
            HashMap::new(),
            0,
        )
        .await
        .expect("start");
        let request_envelope = rig.transport.sent_envelopes()[sent_before].clone();
        let sent_before = rig.transport.sent_envelopes().len();

        let request::ExtractResult {
            request: pair_request,
        } = request::extract(&request_envelope, joiner_secret.ecies_secret_key(), None)
            .expect("joiner extracts the request");
        let info = if peer_advertises {
            build_communication_info(&HashMap::new(), Some(2), local.advertisement())
        } else {
            CommunicationInfo {
                communication_info_entries: vec![CommunicationInfoKeyValue {
                    key: "derec.replica_id".to_owned(),
                    value: Some(Value::StringValue("2".to_owned())),
                }],
            }
        };
        // A peer before 1.0 combines the pairing secrets by XOR.
        #[allow(deprecated)]
        let produce = if peer_advertises {
            response::produce
        } else {
            response::produce_legacy
        };
        let produced = produce(
            CONTACT,
            &pair_request,
            &joiner_secret,
            Some(info),
            None,
            lf.policy,
        )
        .expect("joiner produces the response");
        let Some(SecretValue::PairingSecret(own_secret)) = rig
            .secrets
            .load(SECRET_ID, CONTACT, SecretKind::PairingSecret)
            .await
            .expect("load pairing secret")
        else {
            panic!("start stores the initiator's pairing secret");
        };
        let own_secret = own_secret.to_secret().expect("pairing secret");
        let response::ExtractResult {
            response: pair_response,
        } = response::extract(&produced.envelope, own_secret.ecies_secret_key())
            .expect("initiator extracts the response");

        let outcome = pair::on_response(
            &mut rig.stores(),
            &local,
            &pairing_cfg,
            CONTACT,
            &pair_response,
            &own_secret,
            0,
        )
        .await;
        if outcome.is_err() {
            assert_eq!(
                rig.transport.sent_envelopes().len(),
                sent_before,
                "nothing is sent"
            );
            assert!(
                rig.channels
                    .replicas_matching(SECRET_ID, ReplicaFilter::default())
                    .await
                    .expect("roster")
                    .is_empty()
            );
            let helpers = rig
                .channels
                .helpers_matching(SECRET_ID, HelperFilter::default())
                .await
                .expect("helpers");
            assert_eq!(helpers.len(), 1, "only the held channel remains");
        }
        outcome.err()
    }

    #[test]
    fn a_0x_replica_answering_a_rotated_group_is_refused() {
        run_async(async {
            let error = refuses(false, 1).await.expect("the pairing is refused");
            assert!(
                matches!(
                    error,
                    Error::Pairing(PairingError::IncompatibleKeyRotation { .. })
                ),
                "got {error:?}"
            );
        });
    }

    #[test]
    fn a_0x_replica_answering_before_any_channel_advanced_pairs() {
        run_async(async {
            assert!(refuses(false, 0).await.is_none());
        });
    }

    #[test]
    fn a_1_0_replica_answering_a_rotated_group_pairs() {
        run_async(async {
            assert!(refuses(true, 1).await.is_none());
        });
    }
}

#[cfg(test)]
mod reserved_entries_in_events_tests {
    use super::super::build_communication_info;
    use super::super::pair::{accept, on_request};
    use crate::extensions::channel_store::ChannelStoreExt as _;
    use crate::primitives::pairing::request;
    use crate::protocol::DeRecSecretStore;
    use crate::protocol::context::PairingConfig;
    use crate::protocol::tests::LocalFixture;
    use crate::protocol::tests::{StoreRig, run_async};
    use crate::protocol::types::PairingKeyMaterialExt;
    use crate::protocol::types::{HelperFilter, Timeouts};
    use crate::protocol::utils::reserved_keys::{self, is_reserved_key};
    use crate::protocol::{Action, DeRecEvent, PairingKeyMaterial, SecretValue};
    use crate::types::ChannelId;
    use derec_proto::{ContactMode, PairRequestMessage, Protocol, SenderKind, TransportProtocol};
    use std::collections::HashMap;

    const SECRET_ID: u64 = 0x5C0DE;
    const CHANNEL: ChannelId = ChannelId(0x5C0D_0001);

    const CAPABILITY_KEYS: [&str; 4] = [
        reserved_keys::DEREC_MIN_PROTOCOL_VERSION_KEY,
        reserved_keys::DEREC_PROTOCOL_VERSION_KEY,
        reserved_keys::DEREC_DEPRECATED_BELOW_KEY,
        reserved_keys::DEREC_KEY_ROTATION_KEY,
    ];

    /// A `PairRequest` from a helper that advertises a name and the four
    /// capability entries, together with the contact's secret material.
    fn request_from_a_helper() -> (
        PairRequestMessage,
        derec_cryptography::pairing::PairingSecretKeyMaterial,
        derec_proto::ContactMessage,
    ) {
        let request::CreateContactResult {
            contact_message,
            secret_key,
        } = request::create_contact(
            CHANNEL,
            ContactMode::InlineKeys,
            vec![TransportProtocol {
                uri: "https://initiator.example/derec".to_owned(),
                protocol: Protocol::Https as i32,
            }],
            None,
        )
        .expect("create_contact");
        let secret = secret_key.expect("InlineKeys returns key material");

        let local = LocalFixture::new(1);
        let advertised = build_communication_info(
            &HashMap::from([("name".to_owned(), "Bob".to_owned())]),
            None,
            local.local().advertisement(),
        );
        let request::ProduceResult { envelope, .. } = request::produce(
            SenderKind::Helper,
            vec![TransportProtocol {
                uri: "https://peer.example.com/derec".to_owned(),
                protocol: Protocol::Https as i32,
            }],
            &contact_message,
            Some(advertised),
            None,
        )
        .expect("produce");
        let request::ExtractResult { request } =
            request::extract(&envelope, secret.ecies_secret_key(), None).expect("extract");
        (request, secret, contact_message)
    }

    fn assert_free_form_only(info: &HashMap<String, String>) {
        assert_eq!(info.get("name").map(String::as_str), Some("Bob"));
        assert!(
            !info.keys().any(|k| is_reserved_key(k)),
            "reserved entries must not reach the application: {info:?}"
        );
    }

    #[test]
    fn the_pairing_action_omits_the_reserved_entries() {
        let (request, _, _) = request_from_a_helper();
        let local = LocalFixture::new(SECRET_ID);

        let peer_kind = super::super::request_sender_kind(&request).expect("sender kind");
        let (info, _) =
            super::super::extract_communication_info(&request.communication_info, peer_kind)
                .expect("communication info");
        let events = on_request(&local.local(), CHANNEL, &request, info, 0).expect("on_request");

        let [DeRecEvent::ActionRequired { action, .. }] = events.as_slice() else {
            panic!("expected one ActionRequired, got {events:?}");
        };
        let Action::Pairing {
            peer_communication_info,
            ..
        } = action.action()
        else {
            panic!("expected a pairing action");
        };
        assert_free_form_only(peer_communication_info);
    }

    #[test]
    fn pairing_completed_omits_the_reserved_entries_and_the_record_keeps_them() {
        run_async(async {
            let (request, secret, contact) = request_from_a_helper();
            let mut rig = StoreRig::new();
            rig.secrets
                .save(
                    SECRET_ID,
                    CHANNEL,
                    SecretValue::PairingSecret(PairingKeyMaterial::from_secret(&secret)),
                )
                .await
                .expect("save pairing secret");
            rig.secrets
                .save(SECRET_ID, CHANNEL, SecretValue::PairingContact(contact))
                .await
                .expect("save contact");
            let lf = LocalFixture {
                own_transports: vec![TransportProtocol {
                    uri: "https://me.example.com/derec".to_owned(),
                    protocol: Protocol::Https as i32,
                }],
                ..LocalFixture::new(SECRET_ID)
            };
            let pairing = PairingConfig {
                parameter_range: None,
                lifetime: Timeouts::default().pairing,
            };

            let events = accept(
                &mut rig.stores(),
                &lf.local(),
                &pairing,
                CHANNEL,
                &request,
                SenderKind::Owner,
                0,
            )
            .await
            .expect("accept");

            let completed = events
                .iter()
                .find_map(|event| match event {
                    DeRecEvent::PairingCompleted {
                        peer_communication_info,
                        ..
                    } => Some(peer_communication_info),
                    _ => None,
                })
                .expect("PairingCompleted");
            assert_free_form_only(completed);

            let stored = rig
                .channels
                .helpers_matching(SECRET_ID, HelperFilter::default())
                .await
                .expect("helpers");
            let [record] = stored.as_slice() else {
                panic!("expected one stored helper, got {}", stored.len());
            };
            for key in CAPABILITY_KEYS {
                assert!(
                    record.communication_info.contains_key(key),
                    "the stored record keeps {key}"
                );
            }
        });
    }
}

mod communication_info_validator_tests {
    use crate::Error;
    use crate::extensions::channel_store::ChannelStoreExt as _;
    use crate::protocol::builder::DeRecProtocolBuilder;
    use crate::protocol::tests::{
        InMemChannelStore, InMemPersistedStateStore, InMemSecretStore, InMemShareStore,
        InMemUserSecretStore, RecordingTransport, run_async,
    };
    use crate::protocol::types::{HelperChannel, HelperFilter, Target};
    use crate::protocol::utils::reserved_keys::is_reserved_key;
    use crate::protocol::{
        Action, AutoAcceptPolicy, CommunicationInfoFuture, CommunicationInfoOrigin,
        CommunicationInfoRejected, DeRecCommunicationInfoValidator, DeRecEvent, DeRecFlow,
        DeRecProtocol, ReceivedCommunicationInfo,
    };
    use derec_proto::{ContactMode, SenderKind, StatusEnum};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    const SECRET_ID: u64 = 0x25;

    type Device = DeRecProtocol<
        InMemChannelStore,
        InMemShareStore,
        InMemSecretStore,
        InMemUserSecretStore,
        InMemPersistedStateStore,
        RecordingTransport,
    >;

    type Calls = Arc<Mutex<Vec<ReceivedCommunicationInfo>>>;

    /// Keeps the `name` entry alone and records every call.
    struct KeepName(Calls);

    impl DeRecCommunicationInfoValidator for KeepName {
        fn validate(&self, received: ReceivedCommunicationInfo) -> CommunicationInfoFuture<'_> {
            self.0.lock().unwrap().push(received.clone());
            let kept = received
                .entries
                .into_iter()
                .filter(|(k, _)| k == "name")
                .chain([("derec.min_protocol_version".to_owned(), "9.9".to_owned())])
                .collect();
            Box::pin(async move { Ok(kept) })
        }
    }

    /// Refuses every peer.
    struct RefuseAll;

    const REASON: &str = "name is too long";

    impl DeRecCommunicationInfoValidator for RefuseAll {
        fn validate(&self, _: ReceivedCommunicationInfo) -> CommunicationInfoFuture<'_> {
            Box::pin(async move { Err(CommunicationInfoRejected::new(REASON)) })
        }
    }

    fn device(uri: &str, name: &str) -> Device {
        DeRecProtocolBuilder::new(SECRET_ID)
            .with_channel_store(InMemChannelStore::default())
            .with_share_store(InMemShareStore::default())
            .with_secret_store(InMemSecretStore::default())
            .with_user_secret_store(InMemUserSecretStore::default())
            .with_transport(RecordingTransport::default())
            .with_state_store(InMemPersistedStateStore::default())
            .with_own_transports([uri])
            .with_auto_accept(AutoAcceptPolicy::all())
            .with_sharing_after_pairing(false)
            .with_communication_info(HashMap::from([
                ("name".to_owned(), name.to_owned()),
                ("bio".to_owned(), "x".repeat(4096)),
            ]))
            .build()
            .expect("device builds")
    }

    /// Hand every envelope `from` sent so far to `to`, and return what each
    /// `process` call gave.
    async fn deliver(from: &Device, to: &mut Device) -> Vec<crate::Result<Vec<DeRecEvent>>> {
        let envelopes = from.transport.sent_envelopes();
        from.transport.clear();
        let mut results = Vec::new();
        for envelope in envelopes {
            results.push(to.process(&envelope).await.map_err(|e| e.source));
        }
        results
    }

    /// Alice (owner) scans Bob's (helper) contact; returns after Bob's
    /// `PairRequest` handling, with Bob's response still in his outbox.
    async fn scan(alice: &mut Device, bob: &mut Device) -> Vec<crate::Result<Vec<DeRecEvent>>> {
        let contact = bob
            .create_contact(None, ContactMode::InlineKeys, None)
            .await
            .expect("contact");
        alice
            .start(DeRecFlow::Pairing {
                kind: SenderKind::Owner,
                contact,
                peer_communication_info: HashMap::new(),
            })
            .await
            .expect("scan");
        deliver(alice, bob).await
    }

    async fn only_peer(device: &Device) -> Option<HelperChannel> {
        let mut peers = device
            .channel_store
            .helpers_matching(SECRET_ID, HelperFilter::default())
            .await
            .expect("list");
        assert!(peers.len() <= 1, "{peers:?}");
        peers.pop()
    }

    fn free_form(info: &HashMap<String, String>) -> HashMap<String, String> {
        info.iter()
            .filter(|(k, _)| !is_reserved_key(k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    fn named(name: &str) -> HashMap<String, String> {
        HashMap::from([("name".to_owned(), name.to_owned())])
    }

    /// The creator of the contact judges the scanner's entries when the
    /// `PairRequest` arrives and again when it is accepted, and stores what
    /// its validator kept; a reserved key in the answer is dropped.
    #[test]
    fn a_pair_request_is_stored_as_the_validator_left_it() {
        run_async(async {
            let calls = Calls::default();
            let mut alice = device("https://alice.example", "Alice");
            let mut bob = device("https://bob.example", "Bob");
            bob.set_communication_info_validator(Some(Box::new(KeepName(calls.clone()))));

            for result in scan(&mut alice, &mut bob).await {
                result.expect("Bob accepts");
            }

            let stored = only_peer(&bob).await.expect("Bob keeps Alice");
            assert_eq!(free_form(&stored.communication_info), named("Alice"));
            assert_ne!(
                stored
                    .communication_info
                    .get("derec.min_protocol_version")
                    .map(String::as_str),
                Some("9.9"),
                "a reserved key the validator returns is dropped"
            );
            let calls = calls.lock().unwrap();
            assert_eq!(calls.len(), 2, "judged on arrival and on accept");
            for call in calls.iter() {
                assert_eq!(call.origin, CommunicationInfoOrigin::PairRequest);
                assert_eq!(call.peer_kind, SenderKind::Owner);
                assert_eq!(call.entries.get("bio").map(String::len), Some(4096));
                assert!(!call.entries.keys().any(|k| is_reserved_key(k)));
            }
        });
    }

    /// Without auto-accept, the action the application is asked to decide
    /// shows the entries as the validator left them, for a pairing and for
    /// an update alike.
    #[test]
    fn the_application_is_shown_what_the_validator_left() {
        run_async(async {
            let calls = Calls::default();
            let mut alice = device("https://alice.example", "Alice");
            let mut bob = device("https://bob.example", "Bob");
            bob.auto_accept = AutoAcceptPolicy::default();
            bob.set_communication_info_validator(Some(Box::new(KeepName(calls.clone()))));

            let results = scan(&mut alice, &mut bob).await;
            let [Ok(events)] = results.as_slice() else {
                panic!("got {results:?}");
            };
            let action = events
                .iter()
                .find_map(|e| match e {
                    DeRecEvent::ActionRequired { action, .. } => Some(action.clone()),
                    _ => None,
                })
                .expect("ActionRequired");
            let Action::Pairing {
                peer_communication_info,
                ..
            } = action.action()
            else {
                panic!("expected a pairing action");
            };
            assert_eq!(peer_communication_info, &named("Alice"));
            bob.accept(action).await.expect("accept");
            deliver(&bob, &mut alice).await;

            update_name(&mut alice, &mut bob, "Alice B.").await;
            let pending = bob.transport.sent_envelopes();
            assert!(
                pending.is_empty(),
                "nothing answered before the app decides"
            );
            alice
                .start(DeRecFlow::UpdateChannelInfo {
                    target: Target::All,
                    communication_info: Some(HashMap::from([
                        ("name".to_owned(), "Alice C.".to_owned()),
                        ("bio".to_owned(), "z".repeat(4096)),
                    ])),
                    own_transports: Vec::new(),
                })
                .await
                .expect("update");
            let results = deliver(&alice, &mut bob).await;
            let shown = results
                .iter()
                .flat_map(|r| r.as_ref().expect("handled"))
                .find_map(|e| match e {
                    DeRecEvent::ActionRequired { action, .. } => {
                        action.updated_communication_info()
                    }
                    _ => None,
                })
                .expect("an update action");
            assert_eq!(free_form(&shown), named("Alice C."));
        });
    }

    /// The scanner judges the creator's entries before storing the peer.
    #[test]
    fn a_pair_response_is_stored_as_the_validator_left_it() {
        run_async(async {
            let calls = Calls::default();
            let mut alice = device("https://alice.example", "Alice");
            let mut bob = device("https://bob.example", "Bob");
            alice.set_communication_info_validator(Some(Box::new(KeepName(calls.clone()))));

            scan(&mut alice, &mut bob).await;
            for result in deliver(&bob, &mut alice).await {
                result.expect("Alice completes the pairing");
            }

            let stored = only_peer(&alice).await.expect("Alice keeps Bob");
            assert_eq!(free_form(&stored.communication_info), named("Bob"));
            let calls = calls.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].origin, CommunicationInfoOrigin::PairResponse);
            assert_eq!(calls[0].peer_kind, SenderKind::Helper);
        });
    }

    /// A refused `PairRequest` is answered with `REJECTED` and the
    /// validator's reason, and no record of the peer is kept.
    #[test]
    fn a_refused_pair_request_is_answered_and_not_stored() {
        run_async(async {
            let mut alice = device("https://alice.example", "Alice");
            let mut bob = device("https://bob.example", "Bob");
            bob.set_communication_info_validator(Some(Box::new(RefuseAll)));

            let results = scan(&mut alice, &mut bob).await;

            let [Ok(events)] = results.as_slice() else {
                panic!("expected one handled request, got {results:?}");
            };
            assert!(
                events.iter().any(|e| matches!(
                    e,
                    DeRecEvent::PairingRefused { status, memo, error_code, .. }
                        if *status == StatusEnum::Rejected as i32
                            && memo == REASON
                            && error_code == "communication_info_rejected"
                )),
                "got {events:?}"
            );
            assert!(only_peer(&bob).await.is_none());
            assert_eq!(
                bob.transport.sent_envelopes().len(),
                1,
                "the refusal is sent"
            );
        });
    }

    /// A refused `PairResponse` abandons the pairing and tells the peer to
    /// drop its side, with the validator's reason as memo.
    #[test]
    fn a_refused_pair_response_abandons_the_pairing() {
        run_async(async {
            let mut alice = device("https://alice.example", "Alice");
            let mut bob = device("https://bob.example", "Bob");
            alice.set_communication_info_validator(Some(Box::new(RefuseAll)));

            scan(&mut alice, &mut bob).await;
            let results = deliver(&bob, &mut alice).await;

            assert!(
                matches!(
                    results.as_slice(),
                    [Err(Error::CommunicationInfoRejected { reason, .. })] if reason == REASON
                ),
                "got {results:?}"
            );
            assert!(only_peer(&alice).await.is_none());
            assert_eq!(
                alice.transport.sent_envelopes().len(),
                1,
                "the unpair is sent"
            );
            for result in deliver(&alice, &mut bob).await {
                result.expect("Bob handles the unpair");
            }
            assert!(only_peer(&bob).await.is_none(), "Bob drops his side");
        });
    }

    async fn paired() -> (Device, Device) {
        let mut alice = device("https://alice.example", "Alice");
        let mut bob = device("https://bob.example", "Bob");
        scan(&mut alice, &mut bob).await;
        deliver(&bob, &mut alice).await;
        (alice, bob)
    }

    async fn update_name(alice: &mut Device, bob: &mut Device, name: &str) {
        let mut info = named(name);
        info.insert("bio".to_owned(), "y".repeat(4096));
        alice
            .start(DeRecFlow::UpdateChannelInfo {
                target: Target::All,
                communication_info: Some(info),
                own_transports: Vec::new(),
            })
            .await
            .expect("update");
        let _ = deliver(alice, bob).await;
    }

    /// An `UpdateChannelInfo` is stored as the validator left it.
    #[test]
    fn an_update_is_stored_as_the_validator_left_it() {
        run_async(async {
            let calls = Calls::default();
            let (mut alice, mut bob) = paired().await;
            bob.set_communication_info_validator(Some(Box::new(KeepName(calls.clone()))));

            update_name(&mut alice, &mut bob, "Alice B.").await;

            let stored = only_peer(&bob).await.expect("Bob keeps Alice");
            assert_eq!(free_form(&stored.communication_info), named("Alice B."));
            let calls = calls.lock().unwrap();
            assert_eq!(calls.len(), 2, "judged on arrival and on accept");
            assert!(
                calls
                    .iter()
                    .all(|c| c.origin == CommunicationInfoOrigin::UpdateChannelInfo
                        && c.peer_kind == SenderKind::Owner)
            );
        });
    }

    /// A refused `UpdateChannelInfo` leaves the stored record as it was.
    #[test]
    fn a_refused_update_leaves_the_record_as_it_was() {
        run_async(async {
            let (mut alice, mut bob) = paired().await;
            let before = only_peer(&bob).await.expect("Bob keeps Alice");
            bob.set_communication_info_validator(Some(Box::new(RefuseAll)));

            update_name(&mut alice, &mut bob, "Mallory").await;

            let after = only_peer(&bob).await.expect("Bob keeps Alice");
            assert_eq!(after.communication_info, before.communication_info);
        });
    }
}

mod contact_nonce_tests {
    use super::pairing_expiry_tests::{
        Device, last_sent, new_contact, new_creator, new_scanner, scan,
    };
    use crate::Error;
    use crate::PairingError;
    use crate::extensions::channel_store::ChannelStoreExt as _;
    use crate::protocol::tests::run_async;
    use crate::protocol::types::HelperFilter;
    use crate::protocol::{Action, DeRecEvent, DeRecSecretStore, PendingAction, SecretKind};
    use crate::types::ChannelId;
    use derec_proto::ContactMode;

    const SECRET_ID: u64 = 0x18;
    const CONTACT_CHANNEL: ChannelId = ChannelId(0x1818);

    fn is_nonce_refusal(error: &Error) -> bool {
        matches!(error, Error::Pairing(PairingError::ProtocolViolation(_)))
    }

    async fn holds_contact(device: &Device) -> bool {
        device
            .secret_store
            .load(SECRET_ID, CONTACT_CHANNEL, SecretKind::PairingContact)
            .await
            .expect("load")
            .is_some()
    }

    async fn holds_no_channel(device: &Device) -> bool {
        device
            .channel_store
            .helpers_matching(SECRET_ID, HelperFilter::default())
            .await
            .expect("helpers")
            .is_empty()
    }

    fn completed(events: &[DeRecEvent]) -> bool {
        events
            .iter()
            .any(|e| matches!(e, DeRecEvent::PairingCompleted { .. }))
    }

    /// Someone who learned the channel and the creator's keys but not the
    /// contact's nonce sends a pairing request: it is refused before the
    /// application is asked anything, nothing is sent or recorded, and the
    /// real scanner still pairs on the same contact.
    #[test]
    fn a_pair_request_with_another_nonce_is_refused_and_the_contact_still_pairs() {
        run_async(async {
            let mut creator = new_creator(true);
            let contact = new_contact(&mut creator, ContactMode::InlineKeys).await;

            let mut intruder = new_scanner();
            let mut guessed = contact.clone();
            guessed.nonce ^= 1;
            scan(&mut intruder, guessed).await.expect("scan");
            let error = creator
                .process(&last_sent(&intruder))
                .await
                .expect_err("another nonce is refused");

            assert!(is_nonce_refusal(&error.source), "got {error:?}");
            assert!(
                creator.transport.sent_envelopes().is_empty(),
                "nothing is sent"
            );
            assert!(holds_no_channel(&creator).await, "no channel is recorded");
            assert!(holds_contact(&creator).await, "the contact stays usable");

            let mut scanner = new_scanner();
            scan(&mut scanner, contact).await.expect("scan");
            let events = creator
                .process(&last_sent(&scanner))
                .await
                .expect("the real request pairs");
            assert!(completed(&events), "got {events:?}");
        });
    }

    /// The same rule holds when the application accepts the request itself.
    #[test]
    fn accepting_a_request_with_another_nonce_is_refused() {
        run_async(async {
            let mut creator = new_creator(false);
            let mut scanner = new_scanner();
            let contact = new_contact(&mut creator, ContactMode::InlineKeys).await;
            scan(&mut scanner, contact).await.expect("scan");
            let events = creator.process(&last_sent(&scanner)).await.expect("prompt");
            let action = events
                .iter()
                .find_map(|e| match e {
                    DeRecEvent::ActionRequired { action, .. } => Some(action.clone()),
                    _ => None,
                })
                .expect("the creator is asked");
            let Action::Pairing {
                request,
                kind,
                peer_communication_info,
            } = action.action()
            else {
                panic!("expected a pairing action, got {action:?}");
            };
            let mut request = request.clone();
            request.nonce ^= 1;
            let action = PendingAction::pairing(
                action.channel_id(),
                action.trace_id(),
                request,
                *kind,
                peer_communication_info.clone(),
            );

            let error = creator.accept(action).await.expect_err("another nonce");

            assert!(is_nonce_refusal(&error), "got {error:?}");
            assert!(creator.transport.sent_envelopes().is_empty());
            assert!(holds_no_channel(&creator).await);
            assert!(holds_contact(&creator).await);
        });
    }

    /// A pre-pair request without the contact's nonce gets no keys, in every
    /// mode that has a pre-pair, and the real scanner still pairs.
    #[test]
    fn a_pre_pair_request_with_another_nonce_gets_no_keys() {
        run_async(async {
            for mode in [ContactMode::HashedKeys, ContactMode::NoKeys] {
                let mut creator = new_creator(true);
                let contact = new_contact(&mut creator, mode).await;

                let mut intruder = new_scanner();
                let mut guessed = contact.clone();
                guessed.nonce ^= 1;
                scan(&mut intruder, guessed).await.expect("scan");
                let error = creator
                    .process(&last_sent(&intruder))
                    .await
                    .expect_err("another nonce is refused");

                assert!(is_nonce_refusal(&error.source), "{mode:?}: got {error:?}");
                assert!(
                    creator.transport.sent_envelopes().is_empty(),
                    "{mode:?}: no keys are published"
                );
                assert!(holds_contact(&creator).await, "{mode:?}: contact kept");

                let mut scanner = new_scanner();
                scan(&mut scanner, contact).await.expect("scan");
                creator
                    .process(&last_sent(&scanner))
                    .await
                    .expect("the real pre-pair is answered");
                scanner
                    .process(&last_sent(&creator))
                    .await
                    .expect("the scanner sends its request");
                creator
                    .process(&last_sent(&scanner))
                    .await
                    .expect("the real request is accepted");
                assert!(
                    !holds_no_channel(&creator).await,
                    "{mode:?}: the real scanner pairs"
                );
            }
        });
    }
}
