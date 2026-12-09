// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! End-to-end lifecycle over Postgres, with **no protocol state held between
//! operations**.
//!
//! Every peer here is a [`StatelessPeer`]: it owns a database, an endpoint and
//! its configuration, and builds a throwaway `DeRecProtocol` for each
//! operation. That is the deployment shape of a service running as serverless
//! functions, where nothing survives an invocation but what was written down.
//! If any flow depended on in-process state, it would fail here rather than in
//! production.
//!
//! The cast is a realistic one — one owner, seven helper devices (five paired
//! at any time) and three replica devices — driven through the sequence a real
//! user would produce over the life of an account:
//!
//! | Step | What happens |
//! |---|---|
//! | 1 | Owner pairs with five helpers |
//! | 2 | Owner protects three secrets across two versions |
//! | 3 | Owner loses its device and recovers from the helpers |
//! | 4 | Owner unpairs two helpers and pairs two replacements |
//! | 5 | Owner admits its first replica device |
//! | 6 | Owner loses its device again and recovers, roster included |
//! | 7 | Owner admits two more replica devices |
//! | 8 | Owner protects two further secrets, syncing helpers and replicas |
//! | 9 | Owner removes a replica from the group |
//! | 10 | A helper goes silent; a scheduled `tick` closes the stranded round |
//!
//! After every step each participant's **whole** row-set is asserted — all
//! seven tables at once, not just the one the step was expected to touch, so a
//! step that writes where it should not is caught rather than ignored.

use std::collections::HashMap;
use std::iter;
use std::time::Duration;

use derec_library::protocol::events::{DeRecEvent, ShareRejectReason};
use derec_library::protocol::types::{ChannelQuery, ChannelStatus, Secret, Target, UserSecret};
use derec_library::protocol::{DeRecChannelStore, DeRecFlow, DeRecUserSecretStore};
use derec_library::types::ChannelId;
use derec_proto::{ContactMode, SenderKind};
use tokio::time::sleep;

use crate::db::Database;
use crate::flows::assertions::{
    Tables, assert_tables, replica_ids, share_versions, snapshot, snapshot_threshold,
    snapshot_version,
};
use crate::peer::PeerOptions;
use crate::stateless::{StatelessPeer, deliver, pump};

/// The partition every peer in this scenario stores under.
const SECRET_ID: u64 = 0x0005_CE1A;
/// Five helpers, threshold three: the secret survives losing two of them.
const THRESHOLD: usize = 3;

/// How each helper's contact delivers the initiator's keys. All three modes
/// are represented so no flow below is only ever proven over the simplest one.
/// One replica admitted per contact mode, so replica pairing — which alone
/// carries the fingerprint gate — is proven over all three rather than only
/// the simplest.
const REPLICA_CONTACT_MODES: [ContactMode; 3] = [
    ContactMode::InlineKeys,
    ContactMode::HashedKeys,
    ContactMode::NoKeys,
];

const HELPER_CONTACT_MODES: [ContactMode; 5] = [
    ContactMode::InlineKeys,
    ContactMode::InlineKeys,
    ContactMode::HashedKeys,
    ContactMode::HashedKeys,
    ContactMode::NoKeys,
];

const REPLICA_OWNER: u64 = 0x0A11_CE01;
const REPLICA_TWO: u64 = 0x0A11_CE02;
const REPLICA_THREE: u64 = 0x0A11_CE03;
const REPLICA_FOUR: u64 = 0x0A11_CE04;

/// A helper device: its database plus the peer that speaks for it.
struct HelperDevice {
    /// Held for the lifetime of the scenario: the schema is this device's
    /// entire persistent storage.
    #[allow(dead_code)]
    db: Database,
    peer: StatelessPeer,
    /// Set once paired; the channel the owner reaches it on.
    channel: Option<ChannelId>,
}

impl HelperDevice {
    async fn new(label: &str, uri: &str) -> Self {
        let db = Database::open_isolated().await;
        let peer = StatelessPeer::new(
            db.client(),
            label,
            uri,
            PeerOptions {
                secret_id: SECRET_ID,
                threshold: THRESHOLD,
                replica_id: None,
            },
        );
        Self {
            db,
            peer,
            channel: None,
        }
    }
}

/// A replica device — another device belonging to the same user, holding the
/// whole secret rather than a share.
struct ReplicaDevice {
    /// Held for the lifetime of the scenario: the schema is this device's
    /// entire persistent storage.
    #[allow(dead_code)]
    db: Database,
    peer: StatelessPeer,
    replica_id: u64,
}

impl ReplicaDevice {
    async fn new(label: &str, uri: &str, replica_id: u64) -> Self {
        let db = Database::open_isolated().await;
        let peer = StatelessPeer::new(
            db.client(),
            label,
            uri,
            PeerOptions {
                secret_id: SECRET_ID,
                threshold: THRESHOLD,
                replica_id: Some(replica_id),
            },
        );
        Self {
            db,
            peer,
            replica_id,
        }
    }
}

pub async fn run() {
    println!("=== [E2E stateless] full account lifecycle, protocol rebuilt per operation ===");

    let mut owner_db = Database::open_isolated().await;
    let mut owner = StatelessPeer::new(
        owner_db.client(),
        "Owner",
        "https://owner.example.com",
        PeerOptions {
            secret_id: SECRET_ID,
            threshold: THRESHOLD,
            replica_id: Some(REPLICA_OWNER),
        },
    );

    let mut helpers: Vec<HelperDevice> = Vec::new();
    for i in 1..=5u32 {
        helpers.push(
            HelperDevice::new(
                Box::leak(format!("Helper{i}").into_boxed_str()),
                &format!("https://helper-{i}.example.com"),
            )
            .await,
        );
    }
    // Two spare devices, paired in step 4 to replace the two dropped there.
    let mut spares: Vec<HelperDevice> = Vec::new();
    for i in 6..=7u32 {
        spares.push(
            HelperDevice::new(
                Box::leak(format!("Helper{i}").into_boxed_str()),
                &format!("https://helper-{i}.example.com"),
            )
            .await,
        );
    }

    let mut replicas: Vec<ReplicaDevice> = Vec::new();
    for (i, rid) in [REPLICA_TWO, REPLICA_THREE, REPLICA_FOUR]
        .into_iter()
        .enumerate()
    {
        replicas.push(
            ReplicaDevice::new(
                Box::leak(format!("Replica{}", i + 2).into_boxed_str()),
                &format!("https://replica-{}.example.com", i + 2),
                rid,
            )
            .await,
        );
    }

    step_1_pair_helpers(&owner, &mut helpers).await;
    let secrets = step_2_protect_secrets(&owner, &helpers).await;
    step_3_recover_after_device_loss(&mut owner, &mut owner_db, &mut helpers, &secrets).await;
    let retired = step_4_rotate_helpers(&owner, &mut helpers, &mut spares).await;
    step_5_admit_first_replica(&owner, &helpers, &mut replicas).await;
    step_6_recover_with_a_replica_in_the_roster(
        &mut owner,
        &mut owner_db,
        &mut helpers,
        &mut replicas[..1],
        &secrets,
    )
    .await;
    step_7_admit_remaining_replicas(&owner, &helpers, &mut replicas).await;
    let secrets = step_8_protect_more_secrets(&owner, &helpers, &replicas, secrets).await;
    step_9_remove_a_replica(&owner, &helpers, &mut replicas).await;
    step_10_a_silent_helper_is_resolved_by_a_scheduled_tick(
        &mut owner, &helpers, &replicas, &secrets,
    )
    .await;
    assert!(!retired.is_empty(), "step 4 retired two helper devices");

    let total: usize = owner.invocations()
        + helpers.iter().map(|h| h.peer.invocations()).sum::<usize>()
        + replicas.iter().map(|r| r.peer.invocations()).sum::<usize>();
    println!(
        "  {total} protocol instances built across the scenario ({} by the owner) — \
         one per operation, none reused",
        owner.invocations()
    );

    println!("✓ E2E stateless flow passed.\n");
}

/// Drop two helpers and take on two replacements — routine hygiene when a
/// helper is decommissioned or a friend changes phone.
///
/// Unpairing is destructive on both sides but strictly per-channel: the
/// remaining helpers, and every other channel on the leaving helper, are
/// untouched.
async fn step_4_rotate_helpers(
    owner: &StatelessPeer,
    helpers: &mut Vec<HelperDevice>,
    spares: &mut Vec<HelperDevice>,
) -> Vec<HelperDevice> {
    let mut retired: Vec<HelperDevice> = Vec::new();

    for _ in 0..2 {
        let helper = helpers.pop().expect("five helpers were paired");
        let channel = helper.channel.expect("helper is paired");

        owner
            .session()
            .start(DeRecFlow::Unpair {
                channel_id: channel,
                memo: Some("rotating this helper out".to_owned()),
                linked_channel_id: None,
            })
            .await
            .unwrap_or_else(|e| panic!("[{}] start(Unpair) failed: {e}", helper.peer.label));

        let mut cast: Vec<&StatelessPeer> = vec![owner, &helper.peer];
        cast.extend(helpers.iter().map(|h| &h.peer));
        pump(&cast).await;

        retired.push(helper);
    }

    assert_tables(
        &owner.client(),
        SECRET_ID,
        "owner",
        "step 4 (after unpairing 2)",
        Tables {
            channels: 3,
            secrets: 6,
            shares: 0,
            user_secrets: 1,
            ..Default::default()
        },
    )
    .await;

    for (i, spare) in spares.drain(..).enumerate() {
        let mut spare = spare;
        let transient = ChannelId(3000 + i as u64);
        let channel = {
            let cast: Vec<&StatelessPeer> = iter::once(owner)
                .chain(helpers.iter().map(|h| &h.peer))
                .chain(iter::once(&spare.peer))
                .collect();
            // The replacements come in on the two modes with a PrePair leg,
            // so rotation is never proven only over InlineKeys.
            let mode = if i == 0 {
                ContactMode::HashedKeys
            } else {
                ContactMode::NoKeys
            };
            pair_helper(owner, &spare.peer, transient, &cast, mode).await
        };
        spare.channel = Some(channel);
        helpers.push(spare);
    }

    // Admitting a helper republishes, so the newcomer is never left holding
    // nothing. Each pairing is therefore a version, and each keeps the one
    // before it:
    //   v3 goes to the 3 survivors + spare #6   → 4 rows
    //   v4 goes to those 4 + spare #7           → 5 rows
    // The recovered v2 left the owner no rows of its own.
    assert_tables(
        &owner.client(),
        SECRET_ID,
        "owner",
        "step 4",
        Tables {
            channels: 5,
            secrets: 10,
            shares: 4 + 5,
            user_secrets: 1,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(
        share_versions(&owner.client(), SECRET_ID).await,
        vec![3, 4],
        "one version per admission; the recovered v2 has none"
    );

    // Each helper holds the newest version and the one kept with it: v4
    // keeps v3, so the survivors dropped v1 and v2, spare #6 holds v3 and v4,
    // and spare #7 joined at v4 alone.
    let expected_shares = [2, 2, 2, 2, 1];
    for (helper, shares) in helpers.iter().zip(expected_shares) {
        assert_tables(
            &helper.peer.client(),
            SECRET_ID,
            &helper.peer.label,
            "step 4",
            Tables {
                channels: 1,
                secrets: 2,
                shares,
                ..Default::default()
            },
        )
        .await;
        assert!(
            share_versions(&helper.peer.client(), SECRET_ID)
                .await
                .contains(&4),
            "[{}] every paired helper holds the newest version",
            helper.peer.label
        );
    }

    // The retired devices kept nothing: unpair is destructive on both sides.
    for helper in retired.iter() {
        assert_tables(
            &helper.peer.client(),
            SECRET_ID,
            &helper.peer.label,
            "step 4 (retired)",
            Tables::default(),
        )
        .await;
    }
    println!(
        "  step 4: 2 helpers retired (state fully dropped) and 2 admitted at v3/v4 — \
         all 5 current helpers hold the newest version  ✓"
    );

    retired
}

/// Admit a second device of the same user into a replica group.
///
/// Unlike a helper, a replica holds the **whole** secret, so admission is
/// followed by a full sync: the new device ends up able to publish on its own.
async fn step_5_admit_first_replica(
    owner: &StatelessPeer,
    helpers: &[HelperDevice],
    replicas: &mut [ReplicaDevice],
) {
    let replica = &replicas[0];
    admit_replica(
        owner,
        helpers,
        &[],
        replica,
        ChannelId(4000),
        REPLICA_CONTACT_MODES[0],
    )
    .await;

    assert_eq!(
        replica_ids(&owner.client(), SECRET_ID).await,
        vec![REPLICA_OWNER, REPLICA_TWO],
        "the owner's roster names itself and the admitted device"
    );
    assert_eq!(
        replica_ids(&replica.peer.client(), SECRET_ID).await,
        vec![REPLICA_OWNER, REPLICA_TWO],
        "the admitted device holds the same roster"
    );
    assert_eq!(
        snapshot_version(&replica.peer.client(), SECRET_ID).await,
        snapshot_version(&owner.client(), SECRET_ID).await,
        "the replica is at the owner's version after admission"
    );
    // The owner gains two `secrets` rows — the group channel key and its key
    // ring — and the admission publish (v5), which keeps v4, adds one share
    // row per helper and drops the v3 rows.
    assert_tables(
        &owner.client(),
        SECRET_ID,
        "owner",
        "step 5",
        Tables {
            channels: 5,
            replica_members: 2,
            secrets: 12,
            shares: 5 + 5,
            user_secrets: 1,
            ..Default::default()
        },
    )
    .await;
    assert_replica(replica, "step 5", 2, 5).await;
    assert_helpers(helpers, "step 5").await;
    println!("  step 5: replica admitted — roster of 2 on both devices, replica synced  ✓");
}

/// Lose the owner device again, now that the protected secret carries a
/// replica roster.
///
/// The roster travels inside the secret, but restore does not carry the group
/// forward: restoring means the owner lost its devices. Each member is
/// reported as dropped, and a device the owner still has joins again by
/// pairing — here the surviving replica, reinstalled clean.
async fn step_6_recover_with_a_replica_in_the_roster(
    owner: &mut StatelessPeer,
    owner_db: &mut Database,
    helpers: &mut [HelperDevice],
    replicas: &mut [ReplicaDevice],
    expected: &[UserSecret],
) {
    let before = replica_ids(&owner.client(), SECRET_ID).await;
    assert_eq!(before.len(), 2, "precondition: a two-member group exists");

    let fresh_db = Database::open_isolated().await;
    owner.reinstall(fresh_db.client());
    *owner_db = fresh_db;

    let (version, recovered) = recover_from_helpers(owner, helpers, 5000).await;
    assert_secrets_round_tripped(&recovered, expected, "step 6");
    assert_eq!(
        recovered.replicas.as_ref().map(|g| g.members.len()),
        Some(2),
        "the recovered secret still names the group's members"
    );
    assert!(
        replica_ids(&owner.client(), SECRET_ID).await.is_empty(),
        "restore drops the recovered group"
    );
    assert_eq!(
        snapshot_version(&owner.client(), SECRET_ID).await,
        Some(version),
        "the recovered version becomes the owner's snapshot"
    );

    let replica = &mut replicas[0];
    let clean_db = Database::open_isolated().await;
    replica.peer.reinstall(clean_db.client());
    replica.db = clean_db;
    admit_replica(
        owner,
        helpers,
        &[],
        replica,
        ChannelId(5500),
        REPLICA_CONTACT_MODES[0],
    )
    .await;
    assert_eq!(
        replica_ids(&owner.client(), SECRET_ID).await,
        before,
        "the surviving device pairs again into a group of two"
    );
    assert_eq!(
        replica_ids(&replica.peer.client(), SECRET_ID).await,
        before,
        "the re-paired device holds the same roster"
    );
    assert_helpers(helpers, "step 6").await;
    println!(
        "  step 6: owner recovered v{version} again — group dropped, surviving replica re-paired  ✓"
    );
}

async fn step_7_admit_remaining_replicas(
    owner: &StatelessPeer,
    helpers: &[HelperDevice],
    replicas: &mut [ReplicaDevice],
) {
    let (admitted, rest) = replicas.split_at(1);
    admit_replica(
        owner,
        helpers,
        admitted,
        &rest[0],
        ChannelId(6000),
        REPLICA_CONTACT_MODES[1],
    )
    .await;
    let (admitted, rest) = replicas.split_at(2);
    admit_replica(
        owner,
        helpers,
        admitted,
        &rest[0],
        ChannelId(6001),
        REPLICA_CONTACT_MODES[2],
    )
    .await;

    let expected = vec![REPLICA_OWNER, REPLICA_TWO, REPLICA_THREE, REPLICA_FOUR];
    assert_eq!(
        replica_ids(&owner.client(), SECRET_ID).await,
        expected,
        "the owner's roster names all four devices"
    );
    for replica in replicas.iter() {
        assert_eq!(
            replica_ids(&replica.peer.client(), SECRET_ID).await,
            expected,
            "[{}] every member converges on the same roster",
            replica.peer.label
        );
    }
    assert_tables(
        &owner.client(),
        SECRET_ID,
        "owner",
        "step 7",
        Tables {
            channels: 5,
            replica_members: 4,
            secrets: 12,
            shares: 5 + 5,
            user_secrets: 1,
            ..Default::default()
        },
    )
    .await;
    // The last device admitted still holds its pairing key: the owner keeps
    // sending to it there until its answer on the group channel arrives, and
    // it drops the key once the owner reaches it on the group channel, which
    // the next publish does. Every earlier joiner has already been reached
    // there by the round that admitted the next one.
    for (replica, shares, secrets) in [
        (&replicas[0], 15, 12),
        (&replicas[1], 10, 12),
        (&replicas[2], 5, 13),
    ] {
        assert_replica_holding(replica, "step 7", 4, shares, secrets).await;
    }
    assert_helpers(helpers, "step 7").await;
    println!("  step 7: two more replicas admitted — all 4 devices share one roster  ✓");
}

async fn step_8_protect_more_secrets(
    owner: &StatelessPeer,
    helpers: &[HelperDevice],
    replicas: &[ReplicaDevice],
    mut secrets: Vec<UserSecret>,
) -> Vec<UserSecret> {
    secrets.push(UserSecret {
        id: vec![4],
        name: "api tokens".to_owned(),
        data: b"sk-live-8f21c0b4d9".to_vec(),
    });
    secrets.push(UserSecret {
        id: vec![5],
        name: "passport scan".to_owned(),
        data: b"\x89PNG\r\n\x1a\n-not-really-a-png".to_vec(),
    });

    let refs: Vec<&ReplicaDevice> = replicas.iter().collect();
    protect(
        owner,
        helpers,
        &refs,
        secrets.clone(),
        "adding api tokens and passport scan",
    )
    .await;

    let version = snapshot_version(&owner.client(), SECRET_ID)
        .await
        .expect("owner holds a snapshot");

    for helper in helpers.iter() {
        assert!(
            share_versions(&helper.peer.client(), SECRET_ID)
                .await
                .contains(&(version as i64)),
            "[{}] every paired helper receives the new version",
            helper.peer.label
        );
    }
    for replica in replicas.iter() {
        assert_eq!(
            snapshot_version(&replica.peer.client(), SECRET_ID).await,
            Some(version),
            "[{}] every replica is carried to the new version",
            replica.peer.label
        );
    }
    assert_tables(
        &owner.client(),
        SECRET_ID,
        "owner",
        "step 8",
        Tables {
            channels: 5,
            replica_members: 4,
            secrets: 12,
            shares: 5 + 5,
            user_secrets: 1,
            ..Default::default()
        },
    )
    .await;
    for (replica, shares) in replicas.iter().zip([20, 15, 10]) {
        assert_replica(replica, "step 8", 4, shares).await;
    }
    assert_helpers(helpers, "step 8").await;
    println!(
        "  step 8: 5 secrets published at v{version} — all 5 helpers and all 3 replicas current  ✓"
    );

    secrets
}

/// Retire one of the user's devices from the group.
///
/// `UnpairReplica` tells every member, drops the evicted device on the owner
/// at once, and publishes the roster without it. The evicted device drops its
/// copy of the secret as soon as it is told, and is sent nothing more; the
/// remaining members drop its row when the roster arrives.
async fn step_9_remove_a_replica(
    owner: &StatelessPeer,
    helpers: &[HelperDevice],
    replicas: &mut Vec<ReplicaDevice>,
) {
    let evicted = replicas.pop().expect("three replicas were admitted");
    assert_eq!(evicted.replica_id, REPLICA_FOUR);

    owner
        .session()
        .start(DeRecFlow::UnpairReplica {
            replica_id: evicted.replica_id,
            memo: Some("retiring an old tablet".to_owned()),
        })
        .await
        .expect("owner.start(UnpairReplica) failed");

    // The removal publishes the roster itself; nothing else is published.
    let mut cast: Vec<&StatelessPeer> = vec![owner, &evicted.peer];
    cast.extend(helpers.iter().map(|h| &h.peer));
    cast.extend(replicas.iter().map(|r| &r.peer));
    pump(&cast).await;

    let expected = vec![REPLICA_OWNER, REPLICA_TWO, REPLICA_THREE];
    assert_eq!(
        replica_ids(&owner.client(), SECRET_ID).await,
        expected,
        "the owner's roster drops the removed device"
    );
    for replica in replicas.iter() {
        assert_eq!(
            replica_ids(&replica.peer.client(), SECRET_ID).await,
            expected,
            "[{}] remaining members drop the removed row",
            replica.peer.label
        );
    }

    // The departing device tears its whole partition down — every table.
    assert_tables(
        &evicted.peer.client(),
        SECRET_ID,
        &evicted.peer.label,
        "step 9 (evicted)",
        Tables::default(),
    )
    .await;
    assert_tables(
        &owner.client(),
        SECRET_ID,
        "owner",
        "step 9",
        Tables {
            channels: 5,
            replica_members: 3,
            secrets: 12,
            shares: 5 + 5,
            user_secrets: 1,
            ..Default::default()
        },
    )
    .await;
    for (replica, shares) in replicas.iter().zip([25, 20]) {
        assert_replica(replica, "step 9", 3, shares).await;
    }
    assert_helpers(helpers, "step 9").await;
    println!(
        "  step 9: replica removed — roster of 3 on every remaining device, \
         evicted device holds nothing  ✓"
    );
}

/// Pair a replica device into the group and carry it to the current version.
///
/// Replica pairing needs the fingerprint confirmed out of band before the
/// member counts as paired, which is what promotes it from `Pending`. Unlike a
/// helper channel — which is usable the moment the handshake completes — a
/// member stays `Pending` until both sides compare fingerprints, so this is
/// also the only place that gate is exercised.
///
/// `mode` selects the contact mode; the three replicas between them cover all
/// three, so no mode is only ever proven on the helper path.
async fn admit_replica(
    owner: &StatelessPeer,
    helpers: &[HelperDevice],
    already_admitted: &[ReplicaDevice],
    replica: &ReplicaDevice,
    transient: ChannelId,
    mode: ContactMode,
) {
    let contact = owner
        .session()
        .create_contact(Some(transient), mode, None)
        .await
        .expect("owner.create_contact failed");
    replica
        .peer
        .session()
        .start(DeRecFlow::Pairing {
            kind: SenderKind::ReplicaDestination,
            contact,
            peer_communication_info: HashMap::new(),
        })
        .await
        .unwrap_or_else(|e| panic!("[{}] start(Pairing) failed: {e}", replica.peer.label));

    let events = pump(&[owner, &replica.peer]).await;
    let channel = events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::PairingCompleted {
                channel_id,
                pairing_channel_id,
                ..
            } if *pairing_channel_id == transient => Some(*channel_id),
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!(
                "[{}] no PairingCompleted for transient {transient:?}",
                replica.peer.label
            )
        });

    // Out-of-band fingerprint comparison — the user checking two screens match.
    let owner_fp = owner
        .session()
        .get_fingerprint(channel)
        .await
        .expect("owner fingerprint");
    let replica_fp = replica
        .peer
        .session()
        .get_fingerprint(channel)
        .await
        .expect("replica fingerprint");
    assert_eq!(
        owner_fp, replica_fp,
        "[{}] both devices must show the same fingerprint",
        replica.peer.label
    );
    owner
        .session()
        .verify_fingerprint(channel, &replica_fp)
        .await
        .expect("owner verify_fingerprint");
    replica
        .peer
        .session()
        .verify_fingerprint(channel, &owner_fp)
        .await
        .expect("replica verify_fingerprint");

    // With both sides confirmed, the owner's application publishes the latest
    // snapshot: that is the sync that carries the new member to the current
    // version. It is a full round: every helper and every member already in
    // the group receives it, not only the newcomer.
    let mut session = owner.session();
    let latest = session
        .user_secret_store
        .load_latest(SECRET_ID)
        .await
        .expect("owner load_latest");
    let (secrets, description) = latest
        .map(|s| (s.secrets, s.description))
        .unwrap_or_default();
    session
        .start(DeRecFlow::ProtectSecret {
            secrets,
            description,
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("the application's publish after confirming failed");
    let mut cast: Vec<&StatelessPeer> = vec![owner, &replica.peer];
    cast.extend(helpers.iter().map(|h| &h.peer));
    cast.extend(already_admitted.iter().map(|r| &r.peer));
    pump(&cast).await;
}

async fn step_1_pair_helpers(owner: &StatelessPeer, helpers: &mut [HelperDevice]) {
    // A real account is not paired one way. Spread the five across every
    // contact mode so the whole lifecycle below — publishing, recovery,
    // rotation, replica admission — runs over a mixed set rather than the
    // easiest one.
    for i in 0..helpers.len() {
        let transient = ChannelId(1000 + i as u64);
        let mode = HELPER_CONTACT_MODES[i];
        let channel = {
            let cast: Vec<&StatelessPeer> = iter::once(owner)
                .chain(helpers.iter().map(|h| &h.peer))
                .collect();
            pair_helper(owner, &helpers[i].peer, transient, &cast, mode).await
        };
        helpers[i].channel = Some(channel);
    }

    // The owner holds one channel row and one key set per helper; helpers hold
    // the mirror image. Nothing has been protected yet, so no shares and no
    // snapshot anywhere.
    assert_tables(
        &owner.client(),
        SECRET_ID,
        "owner",
        "step 1",
        Tables {
            channels: 5,
            secrets: 5,
            ..Default::default()
        },
    )
    .await;
    for helper in helpers.iter() {
        assert_tables(
            &helper.peer.client(),
            SECRET_ID,
            &helper.peer.label,
            "step 1",
            Tables {
                channels: 1,
                secrets: 1,
                ..Default::default()
            },
        )
        .await;
    }
    println!("  step 1: owner paired 5 helpers — 5 channels + 5 key rows, 1 each helper-side  ✓");
}

/// The user secrets this account holds, in the order they were added.
fn seed_secrets() -> Vec<UserSecret> {
    vec![
        UserSecret {
            id: vec![1],
            name: "wallet seed".to_owned(),
            data: b"abandon abandon abandon abandon about".to_vec(),
        },
        UserSecret {
            id: vec![2],
            name: "recovery codes".to_owned(),
            data: b"84920-11razz-77310-90a1b".to_vec(),
        },
        UserSecret {
            id: vec![3],
            name: "ssh key".to_owned(),
            data: b"-----BEGIN OPENSSH PRIVATE KEY-----".to_vec(),
        },
    ]
}

async fn step_2_protect_secrets(
    owner: &StatelessPeer,
    helpers: &[HelperDevice],
) -> Vec<UserSecret> {
    let all = seed_secrets();

    // A real account grows: two secrets first, then a third added later. Each
    // publish is a full version, so the second supersedes the first.
    protect(
        owner,
        helpers,
        &[],
        all[..2].to_vec(),
        "initial two secrets",
    )
    .await;
    assert_eq!(
        snapshot_version(&owner.client(), SECRET_ID).await,
        Some(1),
        "first publish is version 1"
    );

    protect(owner, helpers, &[], all.clone(), "adding the ssh key").await;
    assert_eq!(
        snapshot_version(&owner.client(), SECRET_ID).await,
        Some(2),
        "second publish supersedes at version 2"
    );

    // The owner keeps its own copy of every share it handed out, so its share
    // count is helpers × versions. Helpers keep only their own. A round pins
    // its version to the channel's key epoch on both ends, so every channel
    // now has a `KeyRing` row beside its `SharedKey` row.
    assert_tables(
        &owner.client(),
        SECRET_ID,
        "owner",
        "step 2",
        Tables {
            channels: 5,
            secrets: 10,
            shares: 10,
            user_secrets: 1,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(
        share_versions(&owner.client(), SECRET_ID).await,
        vec![1, 2],
        "owner retains both published versions"
    );

    for helper in helpers.iter() {
        assert_tables(
            &helper.peer.client(),
            SECRET_ID,
            &helper.peer.label,
            "step 2",
            Tables {
                channels: 1,
                secrets: 2,
                shares: 2,
                ..Default::default()
            },
        )
        .await;
        assert_eq!(
            share_versions(&helper.peer.client(), SECRET_ID).await,
            vec![1, 2],
            "{} holds one share per version",
            helper.peer.label
        );
    }
    println!(
        "  step 2: 3 secrets across v1+v2 — each helper holds 2 shares, owner mirrors all 10  ✓"
    );

    all
}

/// The owner's device is gone. A replacement, with the same identity and
/// endpoint but empty storage, re-pairs with each helper on a fresh channel,
/// discovers what they hold, recovers the latest version and commits it.
///
/// The helper-side `link_channel` is the application's job — recognising that
/// a new channel belongs to a returning owner is an out-of-band judgement the
/// protocol deliberately does not make.
async fn step_3_recover_after_device_loss(
    owner: &mut StatelessPeer,
    owner_db: &mut Database,
    helpers: &mut [HelperDevice],
    expected: &[UserSecret],
) {
    let fresh_db = Database::open_isolated().await;
    owner.reinstall(fresh_db.client());
    *owner_db = fresh_db;

    assert_tables(
        &owner.client(),
        SECRET_ID,
        "owner",
        "step 3 (post-wipe)",
        Tables::default(),
    )
    .await;

    let (recovered_version, recovered) = recover_from_helpers(owner, helpers, 2000).await;
    assert_eq!(recovered_version, 2, "the newest published version");
    assert_secrets_round_tripped(&recovered, expected, "step 3");

    let restored = snapshot_version(&owner.client(), SECRET_ID).await;
    assert_eq!(
        restored,
        Some(2),
        "restore() must commit the recovered version as the owner's snapshot"
    );
    assert_eq!(
        recovered.threshold,
        Some(THRESHOLD as u32),
        "the recovered roster carries the threshold it was split with"
    );
    assert_eq!(
        snapshot_threshold(&owner.client(), SECRET_ID).await,
        Some(THRESHOLD as i64),
        "restore() must put the roster's threshold back on the snapshot"
    );

    // Post-recovery the owner is whole again: five re-paired channels, their
    // keys, their key rings rebuilt at the roster's epochs, and the snapshot.
    // Restore writes no tracking shares — recovery cannot attribute a
    // collected share to a helper channel — so the owner holds none until it
    // next publishes. The old channels are gone with the old device.
    assert_tables(
        &owner.client(),
        SECRET_ID,
        "owner",
        "step 3",
        Tables {
            channels: 5,
            secrets: 10,
            shares: 0,
            user_secrets: 1,
            ..Default::default()
        },
    )
    .await;

    // Each helper is back to a single channel. During recovery it briefly held
    // two — the original plus the recovery-mode one, linked so the returning
    // owner could reach shares stored under the first — and restore scrapped
    // the recovery channel, taking its link rows with it.
    //
    // The shares are untouched throughout: recovery reads, it does not
    // re-publish, so both versions from step 2 still sit under the original
    // channel, which is exactly what the link existed to keep reachable.
    for helper in helpers.iter() {
        assert_tables(
            &helper.peer.client(),
            SECRET_ID,
            &helper.peer.label,
            "step 3",
            Tables {
                channels: 1,
                secrets: 2,
                shares: 2,
                ..Default::default()
            },
        )
        .await;
    }
    assert!(
        share_versions(&owner.client(), SECRET_ID).await.is_empty(),
        "restore writes no tracking shares"
    );
    println!(
        "  step 3: owner recovered v{recovered_version} from 5 helpers after a total device loss — \
         all {} secrets byte-identical  ✓",
        expected.len()
    );
}

/// Drive an InlineKeys pair handshake between the owner and a helper.
///
/// `cast` must list every peer currently reachable, not just the two shaking
/// hands: admitting a helper re-publishes the current version to everyone
/// already paired, so those messages need somewhere to land.
///
/// `mode` selects how the contact carries the initiator's keys. `HashedKeys`
/// and `NoKeys` add a `PrePair` round-trip before the pair handshake proper;
/// pumping to quiescence covers that without the caller doing anything
/// differently.
async fn pair_helper(
    owner: &StatelessPeer,
    helper: &StatelessPeer,
    transient: ChannelId,
    cast: &[&StatelessPeer],
    mode: ContactMode,
) -> ChannelId {
    let contact = owner
        .session()
        .create_contact(Some(transient), mode, None)
        .await
        .expect("owner.create_contact failed");

    helper
        .session()
        .start(DeRecFlow::Pairing {
            kind: SenderKind::Helper,
            contact,
            peer_communication_info: HashMap::from([("name".to_owned(), helper.label.clone())]),
        })
        .await
        .unwrap_or_else(|e| panic!("[{}] start(Pairing) failed: {e}", helper.label));

    let events = pump(cast).await;
    let channel = events
        .iter()
        .find_map(|e| match e {
            DeRecEvent::PairingCompleted {
                channel_id,
                pairing_channel_id,
                ..
            } if *pairing_channel_id == transient => Some(*channel_id),
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!(
                "[{}] no PairingCompleted for transient {transient:?}",
                helper.label
            )
        });

    confirm_fingerprint_if_needed(owner, helper, channel, mode, cast).await;

    channel
}

/// Complete the out-of-band leg a [`ContactMode::NoKeys`] pairing requires.
///
/// That mode commits to nothing — no inlined keys, no binding hash — so the
/// handshake alone does not make the channel usable. Both sides hold it
/// `Pending` until the fingerprints, derived from the established shared key,
/// are compared out of band. A real application shows them to the user; this
/// models that step, and asserts the channel really was closed until it ran.
///
/// A no-op for the other two modes, whose contacts bind the keys already.
async fn confirm_fingerprint_if_needed(
    owner: &StatelessPeer,
    helper: &StatelessPeer,
    channel: ChannelId,
    mode: ContactMode,
    cast: &[&StatelessPeer],
) {
    if mode != ContactMode::NoKeys {
        return;
    }

    for (peer, label) in [(owner, "owner"), (helper, helper.label.as_str())] {
        assert_eq!(
            helper_status(peer, channel).await,
            ChannelStatus::Pending,
            "[{label}] a NoKeys channel must not be usable before confirmation"
        );
    }

    let owner_fp = owner
        .session()
        .get_fingerprint(channel)
        .await
        .expect("owner get_fingerprint");
    let helper_fp = helper
        .session()
        .get_fingerprint(channel)
        .await
        .expect("helper get_fingerprint");
    assert_eq!(
        owner_fp, helper_fp,
        "[{}] both sides must derive one fingerprint",
        helper.label
    );

    owner
        .session()
        .verify_fingerprint(channel, &helper_fp)
        .await
        .expect("owner verify_fingerprint");
    helper
        .session()
        .verify_fingerprint(channel, &owner_fp)
        .await
        .expect("helper verify_fingerprint");

    // Confirmation is the moment this channel becomes a publish target, so the
    // owner republishes here rather than at handshake time. That round is on
    // the wire and has to land, exactly like the one an `InlineKeys` admission
    // starts.
    pump(cast).await;

    for (peer, label) in [(owner, "owner"), (helper, helper.label.as_str())] {
        assert_eq!(
            helper_status(peer, channel).await,
            ChannelStatus::Paired,
            "[{label}] a confirmed NoKeys channel must be usable"
        );
    }
}

/// Read a helper channel's status straight from Postgres, through a throwaway
/// session like every other operation here.
async fn helper_status(peer: &StatelessPeer, channel_id: ChannelId) -> ChannelStatus {
    peer.session()
        .channel_store
        .load(SECRET_ID, ChannelQuery::Helper { channel_id })
        .await
        .expect("channel_store.load")
        .expect("channel present")
        .status()
}

/// Publish `secrets` as a new version to every paired helper and replica.
async fn protect(
    owner: &StatelessPeer,
    helpers: &[HelperDevice],
    replicas: &[&ReplicaDevice],
    secrets: Vec<UserSecret>,
    description: &str,
) -> Vec<DeRecEvent> {
    owner
        .session()
        .start(DeRecFlow::ProtectSecret {
            secrets,
            description: Some(description.to_owned()),
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("owner.start(ProtectSecret) failed");

    let mut cast: Vec<&StatelessPeer> = vec![owner];
    cast.extend(helpers.iter().map(|h| &h.peer));
    cast.extend(replicas.iter().map(|r| &r.peer));
    pump(&cast).await
}

/// Re-pair with every helper on a fresh channel, link old to new helper-side,
/// discover, recover the newest version and commit it with `restore`.
///
/// Returns the version recovered and the `Secret` it carried, so callers can
/// check the payload itself round-tripped — the only assertion that actually
/// proves recovery worked rather than merely completed.
async fn recover_from_helpers(
    owner: &StatelessPeer,
    helpers: &mut [HelperDevice],
    transient_base: u64,
) -> (u32, Secret) {
    let mut recovery_channels = Vec::new();

    for (i, helper) in helpers.iter_mut().enumerate() {
        let transient = ChannelId(transient_base + i as u64);
        // Recovery re-pairs on the same mode the helper was originally
        // admitted with, so recovery is exercised across all three too.
        let contact = owner
            .session()
            .create_contact(
                Some(transient),
                HELPER_CONTACT_MODES[i % HELPER_CONTACT_MODES.len()],
                None,
            )
            .await
            .expect("recovery create_contact failed");
        helper
            .peer
            .session()
            .start(DeRecFlow::Pairing {
                kind: SenderKind::Helper,
                contact,
                peer_communication_info: HashMap::from([(
                    "name".to_owned(),
                    "recovering-owner".to_owned(),
                )]),
            })
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "[{}] recovery start(Pairing) failed: {e}",
                    helper.peer.label
                )
            });

        let events = pump(&[owner, &helper.peer]).await;
        let rekeyed = events
            .iter()
            .find_map(|e| match e {
                DeRecEvent::PairingCompleted {
                    channel_id,
                    pairing_channel_id,
                    ..
                } if *pairing_channel_id == transient => Some(*channel_id),
                _ => None,
            })
            .unwrap_or_else(|| {
                panic!(
                    "[{}] no PairingCompleted for recovery transient {transient:?}",
                    helper.peer.label
                )
            });

        // Recovery re-pairs on the original mode, so a `NoKeys` helper needs
        // the same out-of-band confirmation here that admitted it the first
        // time — an unconfirmed channel is not a usable recovery source.
        confirm_fingerprint_if_needed(
            owner,
            &helper.peer,
            rekeyed,
            HELPER_CONTACT_MODES[i % HELPER_CONTACT_MODES.len()],
            &[owner, &helper.peer],
        )
        .await;

        // Application-side judgement: this new channel is the same owner as
        // the old one, so shares stored under the old channel stay reachable.
        let previous = helper.channel.expect("helper was paired before the loss");
        helper
            .peer
            .session()
            .channel_store
            .link_channel(SECRET_ID, previous, rekeyed)
            .await
            .expect("helper link_channel failed");

        // `helper.channel` deliberately keeps pointing at the canonical id:
        // restore reinstates that channel from the roster and discards the
        // recovery-mode one, so it is the id the owner ends up addressing.
        recovery_channels.push(rekeyed);
    }

    let discovered = {
        owner
            .session()
            .start(DeRecFlow::Discovery {
                target: Target::Many(recovery_channels.clone()),
            })
            .await
            .expect("owner.start(Discovery) failed");
        let mut cast: Vec<&StatelessPeer> = vec![owner];
        cast.extend(helpers.iter().map(|h| &h.peer));
        let events = pump(&cast).await;
        events
            .iter()
            .filter_map(|e| match e {
                DeRecEvent::SecretsDiscovered { secrets, .. } => Some(secrets.clone()),
                _ => None,
            })
            .flatten()
            .find(|s| s.secret_id == SECRET_ID)
            .expect("discovery must surface the protected secret")
    };

    let version = discovered
        .versions
        .iter()
        .map(|v| v.version)
        .max()
        .expect("discovered secret must carry at least one version");

    owner
        .session()
        .start(DeRecFlow::RecoverSecret {
            secret_id: SECRET_ID,
            version,
        })
        .await
        .expect("owner.start(RecoverSecret) failed");
    let recovered: Secret = {
        let mut cast: Vec<&StatelessPeer> = vec![owner];
        cast.extend(helpers.iter().map(|h| &h.peer));
        let events = pump(&cast).await;
        events
            .iter()
            .find_map(|e| match e {
                DeRecEvent::SecretRecovered { secret } => Some(secret.clone()),
                _ => None,
            })
            .expect("expected SecretRecovered")
    };

    let restore_events = owner
        .session()
        .restore(&recovered, version, version, &[])
        .await
        .expect("owner.restore() failed");
    let recovery_channels: Vec<ChannelId> = restore_events
        .iter()
        .filter_map(|e| match e {
            DeRecEvent::UnpairStarted { channel_id, .. } => Some(*channel_id),
            _ => None,
        })
        .collect();
    assert_eq!(
        recovery_channels.len(),
        helpers.len(),
        "restore starts one unpair per recovery channel"
    );

    // Restore unpairs the recovery-mode channels like any other unpair: each
    // stays `Unpairing` until its helper answers, so the answers land on
    // channels that still exist and `pump` (which fails on any processing
    // error) ends every one of them.
    {
        let mut cast: Vec<&StatelessPeer> = vec![owner];
        cast.extend(helpers.iter().map(|h| &h.peer));
        let events = pump(&cast).await;
        for channel_id in &recovery_channels {
            assert!(
                events.iter().any(
                    |e| matches!(e, DeRecEvent::Unpaired { channel_id: c, acknowledged: true } if c == channel_id)
                ),
                "the helper's answer must unpair recovery channel {channel_id:?}"
            );
        }
    }

    (version, recovered)
}

/// Check that every secret the user stored came back byte-for-byte.
fn assert_secrets_round_tripped(recovered: &Secret, expected: &[UserSecret], step: &str) {
    assert_eq!(
        recovered.secrets.len(),
        expected.len(),
        "[{step}] recovered {} secrets, expected {}",
        recovered.secrets.len(),
        expected.len()
    );
    for want in expected {
        let got = recovered
            .secrets
            .iter()
            .find(|s| s.id == want.id)
            .unwrap_or_else(|| panic!("[{step}] recovered secret set is missing id {:?}", want.id));
        assert_eq!(got.name, want.name, "[{step}] name for id {:?}", want.id);
        assert_eq!(got.data, want.data, "[{step}] data for id {:?}", want.id);
    }
}

/// Assert every helper at once. Publishing is always a full round reaching all
/// five, and each round keeps the version before it, so from step 5 on every
/// helper holds exactly two versions.
async fn assert_helpers(helpers: &[HelperDevice], step: &str) {
    for helper in helpers.iter() {
        assert_tables(
            &helper.peer.client(),
            SECRET_ID,
            &helper.peer.label,
            step,
            Tables {
                channels: 1,
                secrets: 2,
                shares: 2,
                ..Default::default()
            },
        )
        .await;
    }
}

/// Assert a replica device.
///
/// A member hydrates the **whole** roster, helper channels included — it must
/// be able to publish on its own, which means holding every helper's channel,
/// key and key ring, plus the group channel's: twelve `secrets` rows in all.
/// It also stores the mirrored share map for every version it synced since
/// joining, one row per helper per version, so it can verify those helpers
/// itself.
async fn assert_replica(replica: &ReplicaDevice, step: &str, members: i64, shares: i64) {
    assert_replica_holding(replica, step, members, shares, 12).await;
}

async fn assert_replica_holding(
    replica: &ReplicaDevice,
    step: &str,
    members: i64,
    shares: i64,
    secrets: i64,
) {
    assert_tables(
        &replica.peer.client(),
        SECRET_ID,
        &replica.peer.label,
        step,
        Tables {
            channels: 5,
            replica_members: members,
            secrets,
            shares,
            user_secrets: 1,
            ..Default::default()
        },
    )
    .await;
}

/// The failure the rest of this scenario never produces: a helper that simply
/// stops answering.
///
/// Timeouts are otherwise only evaluated while handling an inbound message, so
/// the silence that should trigger one is also what prevents it being noticed.
/// A stateless service has no background loop either, which leaves the round
/// open forever and the application waiting on a `SharingComplete` that cannot
/// arrive.
///
/// `tick` is what the application's scheduler calls instead. This drives the
/// whole sequence for real: publish, let four of five helpers answer, confirm
/// the round is genuinely stuck, then resolve it from a timer alone.
async fn step_10_a_silent_helper_is_resolved_by_a_scheduled_tick(
    owner: &mut StatelessPeer,
    helpers: &[HelperDevice],
    replicas: &[ReplicaDevice],
    secrets: &[UserSecret],
) {
    // A one-second window, so the scheduled sweep has something to find
    // without the test waiting on a production-length timeout.
    owner.set_timeout(1);

    let silent = helpers.last().expect("helpers are paired");
    let responsive: Vec<&HelperDevice> = helpers.iter().take(helpers.len() - 1).collect();

    owner
        .session()
        .start(DeRecFlow::ProtectSecret {
            secrets: secrets.to_vec(),
            description: Some("published while one helper is offline".to_owned()),
            weights: HashMap::new(),
            threshold: None,
        })
        .await
        .expect("owner.start(ProtectSecret)");

    // Deliver to everyone except the silent helper — its messages are dropped
    // on the floor, exactly as they would be for a device that is off.
    let mut dropped = 0usize;
    for (endpoint, bytes) in owner.drain() {
        if endpoint.uri == silent.peer.uri {
            dropped += 1;
            continue;
        }
        if let Some(helper) = responsive.iter().find(|h| h.peer.uri == endpoint.uri) {
            deliver(&helper.peer, &bytes).await;
        } else if let Some(replica) = replicas.iter().find(|r| r.peer.uri == endpoint.uri) {
            deliver(&replica.peer, &bytes).await;
        } else {
            panic!("no peer for {}", endpoint.uri);
        }
    }
    assert_eq!(dropped, 1, "exactly one helper was taken offline");

    // Carry every answer back, and let the rest of the group settle.
    {
        let mut cast: Vec<&StatelessPeer> = vec![owner];
        cast.extend(responsive.iter().map(|h| &h.peer));
        cast.extend(replicas.iter().map(|r| &r.peer));
        pump(&cast).await;
    }

    // The round cannot finish: one helper is still outstanding and nothing
    // further will ever arrive on its behalf.
    let stranded = snapshot(&owner.client(), SECRET_ID).await;
    assert_eq!(
        stranded.protocol_state, 1,
        "the round must still be in flight with a helper outstanding"
    );

    // Nothing arrives. Only the clock moves.
    sleep(Duration::from_secs(2)).await;

    let events = owner.session().tick().await;

    assert!(
        events.iter().any(|e| matches!(
            e,
            DeRecEvent::ShareRejected { reason, .. } if *reason == ShareRejectReason::TimedOut
        )),
        "the silent helper is failed on the timeout; got {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, DeRecEvent::SharingComplete { .. })),
        "the round must actually close, not merely report a failure; got {events:?}"
    );

    let after = snapshot(&owner.client(), SECRET_ID).await;
    assert_eq!(
        after.protocol_state, 0,
        "a closed round leaves no in-flight row for the next invocation to trip over"
    );
    println!(
        "  step 10: a helper went silent, stranding the round — a scheduled tick failed it \
         and closed the round with no inbound message  ✓"
    );
}
