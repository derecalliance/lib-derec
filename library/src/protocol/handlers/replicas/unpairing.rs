// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The replica side of unpairing — removing a member from the group.
//!
//! An `UnpairRequest` naming a group member is a roster removal, not a helper
//! channel teardown. The owner↔helper side lives in
//! [`handlers::unpairing`](super::super::unpairing), which routes here when
//! the payload names an author.
//!
//! Both directions live here. [`start`] announces a removal — the message the
//! application asks for as [`DeRecFlow::UnpairReplica`](crate::protocol::DeRecFlow)
//! — and [`handle`] is what a peer does with it.
//!
//! The device running the removal drops the member at once and publishes a
//! roster without it; the removed member drops everything as soon as it is
//! told, and receives nothing afterwards. A confirmed member before 0.1
//! instead flags itself and leaves only on a roster that omits it, so it is
//! sent one copy that holds nothing and names no member (see [`start`]); a
//! member still `Pending` never held the vault and is sent the notice alone.
//! Every other member flags the departing member when told, and removes it
//! once a roster arrives that both omits it and post-dates the flag: absence
//! from a roster alone never removes anyone, since a device may hold members a
//! roster has not caught up with yet. [`reconcile`] is that second half,
//! driven from the sharing flow as each new roster lands.
use super::{flagged_unpairing, load_member_keys};
use crate::derec_message::{DeRecMessageBuilder, apply_trace_id, current_timestamp};
use crate::extensions::channel_store::ChannelStoreExt as _;
use crate::primitives::sharing::request::SHARE_ALGORITHM_REPLICA_SECRET;
use crate::primitives::unpairing::request;
use crate::protocol::context::Local;
use crate::protocol::peer_capabilities::PeerCapabilities;
use crate::protocol::stores::{StoreSet, Stores};
use crate::protocol::types::{
    ChannelQuery, ChannelRecord, ChannelStatus, HelperFilter, ReplicaFilter, ReplicaMember,
    ReplicaRole, ReplicaSecretPayload, Secret,
};
use crate::protocol::{
    ChannelKey, DeRecChannelStore, DeRecEvent, DeRecSecretStore, DeRecShareStore, DeRecTransport,
    DeRecUserSecretStore, SecretKind,
};
use crate::types::{ChannelId, ReplicaId};
use crate::{Error, Result};
use derec_proto::{MessageBody, StoreShareRequestMessage, UnpairRequestMessage};
use prost::Message as _;

/// Handle an unpairing message that names a group member.
///
/// Unlike the other flows here, the `replica_id` on an `UnpairRequest` names
/// the member being **removed**, not the member that sent it — a removal is
/// announced to every peer, so the target is the only thing they all agree
/// on. There is no replica reading of `UnpairResponse`: a removal is
/// completed by the roster that omits the member, not by an acknowledgement.
pub(in crate::protocol) async fn handle<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    target: u64,
    inner: MessageBody,
) -> Result<Vec<DeRecEvent>> {
    match inner {
        MessageBody::UnpairRequest(request) => on_request(stores, local, &request, target).await,
        _ => Err(Error::Invariant(
            "replica identity on a message that is not an unpair request",
        )),
    }
}

/// Tell every member that `target` is leaving, and take it out of the group
/// here.
///
/// Another member is dropped at once: its row, and any key only it used, are
/// removed and [`DeRecEvent::ReplicaRemoved`] is reported. When `target` is
/// this device, its own row is flagged instead, which keeps it out of the
/// roster the caller publishes before tearing down. Either way the caller
/// publishes the roster without `target` next; `target` is no longer on any
/// distribution list, so it receives nothing more — except a confirmed
/// member before 0.1 that was told: it leaves only on a roster that
/// omits it, so it is sent, after its notice, a copy that holds nothing
/// (`send_farewell`). A member still `Pending` never held the vault and is
/// sent the notice alone.
#[cfg_attr(feature = "logging", tracing::instrument(skip_all, fields(trace_id = trace_id, local.secret_id)))]
pub(in crate::protocol) async fn start<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    target: u64,
    memo: Option<String>,
    trace_id: u64,
) -> Result<Vec<DeRecEvent>> {
    let secret_id = local.secret_id;
    let own = local.replica_id.ok_or(Error::ReplicaIdNotConfigured)?;
    let target = ReplicaId::try_from(target)?;

    // Unfiltered deliberately: this flow reads the whole roster three ways —
    // the member being removed, the successor that replaces it, and the
    // notification list, which is every member. Narrowing any one of them
    // would cost a second listing to recover the rest.
    let roster = stores
        .channels
        .replicas_matching(secret_id, ReplicaFilter::default())
        .await?;
    let member = roster
        .iter()
        .find(|m| m.replica_id == target)
        .ok_or(Error::InvalidInput("no such member in this replica group"))?
        .clone();

    let successor = if member.role == ReplicaRole::Source {
        roster
            .iter()
            .find(|m| m.replica_id != target && m.status == ChannelStatus::Paired)
            .cloned()
    } else {
        None
    };

    // Every member is told, the departing one included. The remaining members
    // need the flag to satisfy the safety rule when the new roster arrives;
    // without it they would be acting on absence alone.
    let peers: Vec<ReplicaMember> = roster
        .iter()
        .filter(|m| m.replica_id != own)
        .cloned()
        .collect();
    let keys = load_member_keys(stores, local, &peers).await?;
    let memo = memo.unwrap_or_default();
    let mut notified = Vec::new();
    for peer in &peers {
        let key = &keys[&peer.channel_id];
        let request = request::produce(
            peer.channel_id,
            &memo,
            key,
            &[],
            Some(target.get()),
            peer.channel_id,
        )?;
        let envelope = apply_trace_id(&request.envelope, trace_id)?;
        if stores
            .transport
            .send(&peer.transports, envelope)
            .await
            .is_ok()
        {
            notified.push(peer.replica_id);
        }
    }

    // The completing roster reaches only the members that remain, so a member
    // that leaves only on a roster is sent one of its own, after its notice.
    // Only after a notice that went out: a member that was not told has not
    // flagged itself, and would take the copy as an empty version instead.
    // Only a confirmed member was ever handed the vault: one still `Pending`
    // gets the notice alone.
    if target != own
        && member.status != ChannelStatus::Pending
        && notified.contains(&member.replica_id)
        && !PeerCapabilities::from(&member.communication_info).leaves_when_told()
    {
        // Best effort, like the notices: a failed read skips the copy.
        if let Ok(held) = stores.user_secrets.load_latest(secret_id).await {
            let version = held.map_or(0, |held| held.version) + 1;
            let key = &keys[&member.channel_id];
            let _ = send_farewell(stores, local, &member, key, version, trace_id).await;
        }
    }

    let mut records = Vec::new();
    let mut events = Vec::new();
    if target == own {
        records.push(flagged_unpairing(&member));
    } else {
        drop_member(stores, local, &member).await?;
        events.push(DeRecEvent::ReplicaRemoved {
            replica_id: target.get(),
        });
    }

    // Promoted before the roster is built, so the completing publish carries the
    // new source. The departing row and the promoted row are distinct members,
    // so the two records cannot collide.
    if let Some(successor) = successor {
        records.push(ChannelRecord::Replica(ReplicaMember {
            role: ReplicaRole::Source,
            ..successor.clone()
        }));
        events.push(DeRecEvent::ReplicaSourceChanged {
            replica_id: successor.replica_id.get(),
        });
    }
    if !records.is_empty() {
        stores.channels.save_many(secret_id, records).await?;
    }

    #[cfg(feature = "logging")]
    tracing::info!(
        secret_id,
        target = target.get(),
        voluntary = target == own,
        notified = notified.len(),
        "replica removal announced"
    );

    Ok(events)
}

/// Send `member` a copy that names `version` and holds nothing: no helper, no
/// user secret, no share and no roster. Sent only to a confirmed (`Paired`)
/// member before 0.1, after its notice went out. A member flagged as leaving applies
/// it as a newer version, finds itself absent from the empty roster, and
/// tears down, without receiving any secret material it did not already
/// hold.
///
/// Best effort, within these limits:
/// - It relies on arriving after the member's notice. A member that has not
///   flagged itself takes it as an empty version and stays, so a transport
///   that reorders the two has the same effect.
/// - It tears the member down only when the member holds no newer version
///   than this device. A member ahead of this device answers
///   `VERSION_CONFLICT` and stays flagged, as it would without the copy.
/// - The member reports `SelfRemovedFromGroup` with the copy's version,
///   which it never held.
async fn send_farewell<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    member: &ReplicaMember,
    key: &ChannelKey,
    version: u32,
    trace_id: u64,
) -> Result<()> {
    let payload = ReplicaSecretPayload {
        secret: Some(Secret::default()),
        shares: Vec::new(),
        shared_key: Vec::new(),
        version,
        author_replica_id: local.replica_id.map(u64::from),
    };
    let timestamp = current_timestamp();
    let envelope = DeRecMessageBuilder::channel()
        .channel_id(member.channel_id)
        .timestamp(timestamp)
        .message_body(MessageBody::StoreShareRequest(StoreShareRequestMessage {
            share: payload.encode_to_vec(),
            share_algorithm: SHARE_ALGORITHM_REPLICA_SECRET,
            version,
            keep_version: 0,
            version_description: String::new(),
            timestamp: Some(timestamp),
            secret_id: local.secret_id,
            reply_to_transports: Vec::new(),
            replica_id: local.replica_id.map(u64::from),
        }))
        .encrypt(key)?
        .build()?
        .encode_to_vec();
    let envelope = apply_trace_id(&envelope, trace_id)?;
    stores
        .transport
        .send(&member.transports, envelope)
        .await
        .map_err(Error::from)
}

/// What an arriving roster means for members already flagged as leaving.
pub(in crate::protocol) enum RemovalOutcome {
    /// Nothing was flagged, or nothing flagged is yet absent.
    Nothing,
    /// These members completed their departure; their rows were removed.
    Removed(Vec<u64>),
    /// This device completed its own departure. The caller must acknowledge
    /// **before** tearing down: dropping the group key first would leave it
    /// unable to encrypt the acknowledgement, failing the publisher's round
    /// against a member that did exactly the right thing.
    SelfRemoved,
}

/// Apply the second half of the safety rule against a freshly arrived roster.
///
/// A flagged member that is *still present* has not completed anything — a
/// removal can be announced and then superseded by a roster that keeps the
/// member, and that must leave no trace.
pub(in crate::protocol) async fn reconcile<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    roster_ids: &[u64],
) -> Result<RemovalOutcome> {
    let stored = stores
        .channels
        .replicas_matching(
            local.secret_id,
            ReplicaFilter {
                status: vec![ChannelStatus::Unpairing],
                ..Default::default()
            },
        )
        .await?;

    let mut removed = Vec::new();
    let mut self_removed = false;
    for member in stored.iter() {
        if roster_ids.contains(&member.replica_id.get()) {
            continue;
        }
        if Some(member.replica_id.get()) == local.replica_id.map(u64::from) {
            self_removed = true;
            continue;
        }
        if let Some(handover) = member.handover_channel {
            let _ = stores
                .secrets
                .remove_many(
                    local.secret_id,
                    &[
                        (handover, SecretKind::SharedKey),
                        (handover, SecretKind::KeyRing),
                    ],
                )
                .await;
        }
        stores
            .channels
            .remove(
                local.secret_id,
                ChannelQuery::Replica {
                    channel_id: member.channel_id,
                    replica_id: member.replica_id,
                },
            )
            .await?;
        removed.push(member.replica_id.get());
    }

    if self_removed {
        return Ok(RemovalOutcome::SelfRemoved);
    }
    if removed.is_empty() {
        Ok(RemovalOutcome::Nothing)
    } else {
        Ok(RemovalOutcome::Removed(removed))
    }
}

/// Drop this device's entire `secret_id` partition.
///
/// Wider than a remaining member's single-row edit: a departing device keeps
/// nothing. Called only after the acknowledgement has been sent.
pub(in crate::protocol) async fn tear_down<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
) -> Result<()> {
    let secret_id = local.secret_id;
    for helper in stores
        .channels
        .helpers_matching(secret_id, HelperFilter::default())
        .await?
    {
        drop_channel(
            stores,
            local,
            helper.channel_id,
            ChannelQuery::Helper {
                channel_id: helper.channel_id,
            },
        )
        .await?;
    }

    for member in stores
        .channels
        .replicas_matching(secret_id, ReplicaFilter::default())
        .await?
    {
        if let Some(handover) = member.handover_channel {
            let _ = stores
                .secrets
                .remove_many(
                    secret_id,
                    &[
                        (handover, SecretKind::SharedKey),
                        (handover, SecretKind::KeyRing),
                    ],
                )
                .await;
        }
        drop_channel(
            stores,
            local,
            member.channel_id,
            ChannelQuery::Replica {
                channel_id: member.channel_id,
                replica_id: member.replica_id,
            },
        )
        .await?;
    }

    stores.user_secrets.remove(secret_id).await?;
    Ok(())
}

async fn drop_channel<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel_id: ChannelId,
    query: ChannelQuery,
) -> Result<()> {
    let secret_id = local.secret_id;
    // The share and secret rows may or may not exist — a member removed
    // before it ever received a share has neither. Removal is idempotent and
    // their absence is not an error, so only the channel row below is
    // required to succeed; that one is what makes the teardown observable.
    let _ = stores.shares.remove_channel(secret_id, channel_id).await;
    for kind in [
        SecretKind::SharedKey,
        SecretKind::KeyRing,
        SecretKind::PairingSecret,
        SecretKind::PairingContact,
    ] {
        let _ = stores.secrets.remove(secret_id, channel_id, kind).await;
    }
    stores.channels.remove(secret_id, query).await?;
    Ok(())
}

/// Handle an inbound `UnpairRequest` that names a group member.
///
/// A notice naming this device tears it down at once, since nothing more is
/// sent to it. A notice naming another member flags that member's row; the
/// member is dropped when the roster without it arrives.
async fn on_request<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    request: &UnpairRequestMessage,
    target: u64,
) -> Result<Vec<DeRecEvent>> {
    // The request body carries only a `memo` — the human-readable reason the
    // publisher gave for the removal. Nothing on the replica path can surface
    // it: this leg raises no `ActionRequired` (a roster removal is not the
    // application's to confirm), and `ReplicaRemoved`, emitted later by
    // `reconcile`, carries no memo field. The owner↔helper leg does surface
    // it, by handing the whole request to `ChannelRequest::Unpair`.
    let _ = request;
    let target = ReplicaId::try_from(target)?;
    let member = stores
        .channels
        .replicas_matching(
            local.secret_id,
            ReplicaFilter {
                ids: vec![target],
                ..Default::default()
            },
        )
        .await?
        .into_iter()
        // Re-checked against the id we asked for. `replicas_matching` already
        // guarantees this, but the consequence of being wrong here is flagging
        // the wrong member for eviction, so the site states its own invariant.
        .find(|m| m.replica_id == target)
        .ok_or(Error::InvalidInput(
            "unpair names a member that is not in the group",
        ))?;

    // Told to leave: nothing more is sent to this device, so it drops
    // everything now rather than waiting for a roster.
    if Some(target.get()) == local.replica_id.map(u64::from) {
        let version = stores
            .user_secrets
            .load_latest(local.secret_id)
            .await?
            .map_or(0, |held| held.version);
        tear_down(stores, local).await?;

        #[cfg(feature = "logging")]
        tracing::info!(
            version,
            "told to leave the replica group; partition dropped"
        );

        return Ok(vec![DeRecEvent::SelfRemovedFromGroup { version }]);
    }

    stores
        .channels
        .save(local.secret_id, flagged_unpairing(&member))
        .await?;

    // No event yet: nothing has been removed. The row is flagged, and the
    // removal is reported when the completing roster arrives.
    Ok(vec![DeRecEvent::NoOp])
}

/// Remove `member`'s row, and every key that only it used.
///
/// A member admitted here and not yet moved onto the group channel is still
/// on its pairing channel, and a member this device joined through may hold a
/// [`handover_channel`](ReplicaMember::handover_channel); either key is
/// removed once no remaining member is recorded on that channel. The group
/// channel's key stays: the remaining members use it.
async fn drop_member<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    member: &ReplicaMember,
) -> Result<()> {
    let secret_id = local.secret_id;
    stores
        .channels
        .remove(
            secret_id,
            ChannelQuery::Replica {
                channel_id: member.channel_id,
                replica_id: member.replica_id,
            },
        )
        .await?;
    let remaining = stores
        .channels
        .replicas_matching(secret_id, ReplicaFilter::default())
        .await?;
    for channel_id in [Some(member.channel_id), member.handover_channel]
        .into_iter()
        .flatten()
    {
        if !remaining.iter().any(|m| m.channel_id == channel_id) {
            let _ = stores
                .secrets
                .remove_many(
                    secret_id,
                    &[
                        (channel_id, SecretKind::SharedKey),
                        (channel_id, SecretKind::KeyRing),
                    ],
                )
                .await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::derec_message::extract_inner_message;
    use crate::protocol::TransportError;
    use crate::protocol::tests::{InMemChannelStore, InMemSecretStore, StoreRig, run_async};
    use crate::protocol::tests::{
        InMemPersistedStateStore, InMemShareStore, InMemUserSecretStore, LocalFixture,
        NoopTransport, RecordingTransport,
    };
    use crate::protocol::types::{
        HelperChannel, HelperFilter, ReplicaFilter, SecretValue, Share, UserSecret, UserSecrets,
    };
    use crate::protocol::utils::reserved_keys::DEREC_PROTOCOL_VERSION_KEY;
    use crate::protocol::{DeRecFlow, now_secs};
    use crate::protocol::{
        DeRecSecretStore, DeRecShareStore, DeRecUserSecretStore, TransportFuture,
    };
    use crate::types::SharedKey;
    use derec_proto::{DeRecMessage, Protocol, SenderKind, TransportProtocol};
    use std::collections::HashMap;
    use std::future;
    use std::sync::{Arc, Mutex};

    const SECRET_ID: u64 = 0xDE9A27;
    const GROUP: ChannelId = ChannelId(5001);
    const HELPER: ChannelId = ChannelId(7001);

    fn endpoint(uri: &str) -> TransportProtocol {
        TransportProtocol {
            uri: uri.to_owned(),
            protocol: Protocol::Https as i32,
        }
    }

    async fn seed_member(
        channels: &mut InMemChannelStore,
        id: u64,
        role: ReplicaRole,
        status: ChannelStatus,
    ) {
        channels
            .save(
                SECRET_ID,
                ChannelRecord::Replica(ReplicaMember {
                    channel_id: GROUP,
                    replica_id: ReplicaId::new(id).expect("non-zero replica id"),
                    transports: endpoint("https://peer.example").into(),
                    communication_info: HashMap::from([(
                        DEREC_PROTOCOL_VERSION_KEY.to_owned(),
                        "1.0".to_owned(),
                    )]),
                    role,
                    status,
                    created_at: 0,
                    handover_channel: None,
                }),
            )
            .await
            .expect("seed member");
    }

    /// A fixed round token, so a test can assert what reaches the wire.
    const TRACE_ID: u64 = 0x7ACE;

    /// U5 — the omission guard. A member absent from a newer roster but never
    /// told to leave keeps its row. This is the half that stops a publisher
    /// bug from escalating into destroyed state.
    #[test]
    fn absence_alone_removes_nothing() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, 1001);
            let mut rig = StoreRig::new();
            seed_member(
                &mut rig.channels,
                1001,
                ReplicaRole::Source,
                ChannelStatus::Paired,
            )
            .await;
            seed_member(
                &mut rig.channels,
                1002,
                ReplicaRole::Destination,
                ChannelStatus::Paired,
            )
            .await;

            // A roster that simply forgot 1002.
            let outcome = super::reconcile(&mut rig.stores(), &lf.local(), &[1001])
                .await
                .expect("reconcile");

            assert!(matches!(outcome, RemovalOutcome::Nothing));
            assert_eq!(
                rig.channels
                    .replicas(SECRET_ID, ReplicaFilter::default())
                    .await
                    .expect("roster")
                    .len(),
                2,
                "a member never told to leave survives being omitted"
            );
        });
    }

    /// U6 — the other half. A member told to leave, but still present in the
    /// newest roster, has completed nothing: an announced removal can be
    /// superseded, and that must leave no trace.
    #[test]
    fn being_flagged_alone_removes_nothing() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, 1001);
            let mut rig = StoreRig::new();
            seed_member(
                &mut rig.channels,
                1001,
                ReplicaRole::Source,
                ChannelStatus::Paired,
            )
            .await;
            seed_member(
                &mut rig.channels,
                1002,
                ReplicaRole::Destination,
                ChannelStatus::Unpairing,
            )
            .await;

            let outcome = super::reconcile(&mut rig.stores(), &lf.local(), &[1001, 1002])
                .await
                .expect("reconcile");

            assert!(matches!(outcome, RemovalOutcome::Nothing));
            assert_eq!(
                rig.channels
                    .replicas(SECRET_ID, ReplicaFilter::default())
                    .await
                    .expect("roster")
                    .len(),
                2,
                "a flagged member still in the roster keeps its row"
            );
        });
    }

    /// U3 / U10 — both halves hold: the row goes, and the group channel and
    /// every helper channel survive for the members that remain.
    #[test]
    fn both_halves_remove_the_row_and_nothing_else() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, 1001);
            let mut rig = StoreRig::new();
            seed_member(
                &mut rig.channels,
                1001,
                ReplicaRole::Source,
                ChannelStatus::Paired,
            )
            .await;
            seed_member(
                &mut rig.channels,
                1002,
                ReplicaRole::Destination,
                ChannelStatus::Unpairing,
            )
            .await;
            rig.channels
                .save(
                    SECRET_ID,
                    ChannelRecord::Helper(HelperChannel {
                        channel_id: ChannelId(9001),
                        transports: endpoint("https://helper.example").into(),
                        communication_info: HashMap::new(),
                        peer_role: SenderKind::Helper,
                        status: ChannelStatus::Paired,
                        created_at: 0,
                        weight: 1,
                    }),
                )
                .await
                .expect("seed helper");

            let outcome = super::reconcile(&mut rig.stores(), &lf.local(), &[1001])
                .await
                .expect("reconcile");

            assert!(matches!(outcome, RemovalOutcome::Removed(ref ids) if ids == &[1002]));
            let roster = rig
                .channels
                .replicas(SECRET_ID, ReplicaFilter::default())
                .await
                .expect("roster");
            assert_eq!(roster.len(), 1, "only the departing row goes");
            assert_eq!(
                roster[0].channel_id, GROUP,
                "the shared group channel is untouched"
            );
            assert_eq!(
                rig.channels
                    .helpers(SECRET_ID, HelperFilter::default())
                    .await
                    .expect("helpers")
                    .len(),
                1,
                "a remaining member keeps every helper channel"
            );
        });
    }

    /// The departing device reports itself rather than deleting its own row in
    /// place — the caller must acknowledge first, then tear down.
    #[test]
    fn a_departing_device_defers_to_its_caller() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, 1002);
            let mut rig = StoreRig::new();
            seed_member(
                &mut rig.channels,
                1001,
                ReplicaRole::Source,
                ChannelStatus::Paired,
            )
            .await;
            seed_member(
                &mut rig.channels,
                1002,
                ReplicaRole::Destination,
                ChannelStatus::Unpairing,
            )
            .await;

            let outcome = super::reconcile(&mut rig.stores(), &lf.local(), &[1001])
                .await
                .expect("reconcile");

            assert!(
                matches!(outcome, RemovalOutcome::SelfRemoved),
                "the device being removed is reported, not silently torn down"
            );
            assert_eq!(
                rig.channels
                    .replicas(SECRET_ID, ReplicaFilter::default())
                    .await
                    .expect("roster")
                    .len(),
                2,
                "nothing is dropped before the acknowledgement is sent"
            );
        });
    }

    /// U4 / U8 — teardown is the whole partition, not one row.
    #[test]
    fn tear_down_drops_the_whole_partition() {
        run_async(async {
            let lf = LocalFixture::new(SECRET_ID);
            let mut rig = StoreRig::new();

            seed_member(
                &mut rig.channels,
                1001,
                ReplicaRole::Source,
                ChannelStatus::Paired,
            )
            .await;
            seed_member(
                &mut rig.channels,
                1002,
                ReplicaRole::Destination,
                ChannelStatus::Unpairing,
            )
            .await;
            rig.channels
                .save(
                    SECRET_ID,
                    ChannelRecord::Helper(HelperChannel {
                        channel_id: ChannelId(9001),
                        transports: endpoint("https://helper.example").into(),
                        communication_info: HashMap::new(),
                        peer_role: SenderKind::Helper,
                        status: ChannelStatus::Paired,
                        created_at: 0,
                        weight: 1,
                    }),
                )
                .await
                .expect("seed helper");
            rig.secrets
                .save(
                    SECRET_ID,
                    GROUP,
                    SecretValue::SharedKey(crate::types::SharedKey::new([0x33; 32])),
                )
                .await
                .expect("seed key");
            rig.user_secrets
                .save_latest(
                    SECRET_ID,
                    UserSecrets {
                        version: 4,
                        secrets: Vec::new(),
                        description: None,
                        author_replica_id: None,
                        threshold: None,
                    },
                )
                .await
                .expect("seed snapshot");

            super::tear_down(&mut rig.stores(), &lf.local())
                .await
                .expect("tear down");

            assert!(
                rig.channels
                    .replicas(SECRET_ID, ReplicaFilter::default())
                    .await
                    .expect("roster")
                    .is_empty()
            );
            assert!(
                rig.channels
                    .helpers(SECRET_ID, HelperFilter::default())
                    .await
                    .expect("helpers")
                    .is_empty()
            );
            assert!(
                rig.secrets
                    .load(SECRET_ID, GROUP, SecretKind::SharedKey)
                    .await
                    .expect("load")
                    .is_none(),
                "the group key goes with everything else"
            );
            assert!(
                rig.user_secrets
                    .load_latest(SECRET_ID)
                    .await
                    .expect("load")
                    .is_none(),
                "a departing device keeps no copy of the secret"
            );
        });
    }

    async fn seed_group_key(secrets: &mut InMemSecretStore) {
        secrets
            .save(
                SECRET_ID,
                GROUP,
                SecretValue::SharedKey(crate::types::SharedKey::new([7u8; 32])),
            )
            .await
            .expect("seed group key");
    }

    async fn role_of(channels: &InMemChannelStore, id: u64) -> ReplicaRole {
        channels
            .replicas(SECRET_ID, ReplicaFilter::default())
            .await
            .expect("roster")
            .into_iter()
            .find(|m| m.replica_id.get() == id)
            .expect("member present")
            .role
    }

    /// R1 — removing the source promotes a remaining member, and the departing
    /// source is never its own successor.
    #[test]
    fn removing_the_source_promotes_a_remaining_member() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, 1002);
            let mut rig = StoreRig::with_transport(NoopTransport);
            seed_group_key(&mut rig.secrets).await;
            seed_member(
                &mut rig.channels,
                1001,
                ReplicaRole::Source,
                ChannelStatus::Paired,
            )
            .await;
            seed_member(
                &mut rig.channels,
                1002,
                ReplicaRole::Destination,
                ChannelStatus::Paired,
            )
            .await;

            let events = super::start(&mut rig.stores(), &lf.local(), 1001, None, TRACE_ID)
                .await
                .expect("removing the source succeeds once a successor is chosen");

            assert!(
                events.iter().any(|e| matches!(
                    e,
                    DeRecEvent::ReplicaSourceChanged { replica_id } if *replica_id == 1002
                )),
                "the chosen successor is reported to the application"
            );
            assert_eq!(role_of(&rig.channels, 1002).await, ReplicaRole::Source);
            assert!(
                events.iter().any(|e| matches!(
                    e,
                    DeRecEvent::ReplicaRemoved { replica_id } if *replica_id == 1001
                )),
                "the departing source is removed at once"
            );
            assert!(
                rig.channels
                    .replicas(SECRET_ID, ReplicaFilter::default())
                    .await
                    .expect("roster")
                    .iter()
                    .all(|m| m.replica_id.get() != 1001)
            );
        });
    }

    /// Flagging the departing source and promoting its successor are written
    /// in one channel-store call.
    #[test]
    fn the_flag_and_the_promotion_are_saved_in_one_call() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, 1002);
            let mut rig = StoreRig::with_transport(NoopTransport);
            seed_group_key(&mut rig.secrets).await;
            seed_member(
                &mut rig.channels,
                1001,
                ReplicaRole::Source,
                ChannelStatus::Paired,
            )
            .await;
            seed_member(
                &mut rig.channels,
                1002,
                ReplicaRole::Destination,
                ChannelStatus::Paired,
            )
            .await;
            let singles = *rig.channels.save_calls.lock().unwrap();

            super::start(&mut rig.stores(), &lf.local(), 1001, None, TRACE_ID)
                .await
                .expect("removing the source succeeds");

            assert_eq!(*rig.channels.save_calls.lock().unwrap(), singles);
            assert_eq!(*rig.channels.save_many_calls.lock().unwrap(), 1);
            assert_eq!(role_of(&rig.channels, 1002).await, ReplicaRole::Source);
        });
    }

    /// R1 — a member already told to leave cannot be crowned on its way out.
    #[test]
    fn a_departing_member_is_not_eligible_to_succeed() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, 1003);
            let mut rig = StoreRig::with_transport(NoopTransport);
            seed_group_key(&mut rig.secrets).await;
            seed_member(
                &mut rig.channels,
                1001,
                ReplicaRole::Source,
                ChannelStatus::Paired,
            )
            .await;
            seed_member(
                &mut rig.channels,
                1002,
                ReplicaRole::Destination,
                ChannelStatus::Unpairing,
            )
            .await;
            seed_member(
                &mut rig.channels,
                1003,
                ReplicaRole::Destination,
                ChannelStatus::Paired,
            )
            .await;

            super::start(&mut rig.stores(), &lf.local(), 1001, None, TRACE_ID)
                .await
                .expect("start");

            assert_eq!(role_of(&rig.channels, 1003).await, ReplicaRole::Source);
            assert_eq!(role_of(&rig.channels, 1002).await, ReplicaRole::Destination);
        });
    }

    /// R1 — a member whose pairing is unconfirmed is not in the published
    /// roster, so it cannot be the source that roster names.
    #[test]
    fn an_unconfirmed_member_is_not_eligible_to_succeed() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, 1003);
            let mut rig = StoreRig::with_transport(NoopTransport);
            seed_group_key(&mut rig.secrets).await;
            seed_member(
                &mut rig.channels,
                1001,
                ReplicaRole::Source,
                ChannelStatus::Paired,
            )
            .await;
            seed_member(
                &mut rig.channels,
                1002,
                ReplicaRole::Destination,
                ChannelStatus::Pending,
            )
            .await;
            seed_member(
                &mut rig.channels,
                1003,
                ReplicaRole::Destination,
                ChannelStatus::Paired,
            )
            .await;

            super::start(&mut rig.stores(), &lf.local(), 1001, None, TRACE_ID)
                .await
                .expect("start");

            assert_eq!(role_of(&rig.channels, 1003).await, ReplicaRole::Source);
            assert_eq!(role_of(&rig.channels, 1002).await, ReplicaRole::Destination);
        });
    }

    /// R1 — a sole source leaves no successor. The group dissolves with it
    /// rather than the removal failing.
    #[test]
    fn a_sole_source_leaves_no_successor() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, 1001);
            let mut rig = StoreRig::with_transport(NoopTransport);
            seed_group_key(&mut rig.secrets).await;
            seed_member(
                &mut rig.channels,
                1001,
                ReplicaRole::Source,
                ChannelStatus::Paired,
            )
            .await;

            let events = super::start(&mut rig.stores(), &lf.local(), 1001, None, TRACE_ID)
                .await
                .expect("a sole source may still leave");

            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::ReplicaSourceChanged { .. })),
                "no successor exists to report"
            );
        });
    }

    /// R1 — removing a destination changes nobody's role.
    #[test]
    fn removing_a_destination_promotes_nobody() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, 1001);
            let mut rig = StoreRig::with_transport(NoopTransport);
            seed_group_key(&mut rig.secrets).await;
            seed_member(
                &mut rig.channels,
                1001,
                ReplicaRole::Source,
                ChannelStatus::Paired,
            )
            .await;
            seed_member(
                &mut rig.channels,
                1002,
                ReplicaRole::Destination,
                ChannelStatus::Paired,
            )
            .await;

            let events = super::start(&mut rig.stores(), &lf.local(), 1002, None, TRACE_ID)
                .await
                .expect("start");

            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::ReplicaSourceChanged { .. })),
                "the source is unaffected by a destination leaving"
            );
            assert_eq!(role_of(&rig.channels, 1001).await, ReplicaRole::Source);
        });
    }

    type GroupProtocol = crate::protocol::DeRecProtocol<
        InMemChannelStore,
        crate::protocol::tests::InMemShareStore,
        InMemSecretStore,
        crate::protocol::tests::InMemUserSecretStore,
        crate::protocol::tests::InMemPersistedStateStore,
        crate::protocol::tests::RecordingTransport,
    >;

    /// This device (1001, the source) in a group with two destinations.
    async fn group_member(
        snapshot: Option<UserSecrets>,
    ) -> (GroupProtocol, crate::protocol::tests::InMemUserSecretStore) {
        let mut channels = InMemChannelStore::default();
        let mut secrets = InMemSecretStore::default();
        seed_group_key(&mut secrets).await;
        for (id, role) in [
            (1001, ReplicaRole::Source),
            (1002, ReplicaRole::Destination),
            (1003, ReplicaRole::Destination),
        ] {
            seed_member(&mut channels, id, role, ChannelStatus::Paired).await;
        }
        let mut user_secrets = crate::protocol::tests::InMemUserSecretStore::default();
        if let Some(snapshot) = snapshot {
            user_secrets
                .save_latest(SECRET_ID, snapshot)
                .await
                .expect("seed snapshot");
        }
        let protocol = crate::protocol::DeRecProtocolBuilder::new(SECRET_ID)
            .with_channel_store(channels)
            .with_share_store(crate::protocol::tests::InMemShareStore::default())
            .with_secret_store(secrets)
            .with_user_secret_store(user_secrets.clone())
            .with_transport(crate::protocol::tests::RecordingTransport::default())
            .with_state_store(crate::protocol::tests::InMemPersistedStateStore::default())
            .with_own_transports(["https://self.example"])
            .with_replica_id(1001)
            .build()
            .expect("test protocol builds");
        (protocol, user_secrets)
    }

    fn unpair_replica(replica_id: u64) -> DeRecFlow {
        DeRecFlow::UnpairReplica {
            replica_id,
            memo: None,
        }
    }

    /// The flow publishes the roster that omits the member itself, so the
    /// removal completes without the application publishing.
    #[test]
    fn removing_a_member_publishes_the_next_version() {
        run_async(async {
            let (mut protocol, user_secrets) = group_member(Some(UserSecrets {
                version: 1,
                secrets: vec![crate::protocol::types::UserSecret {
                    id: b"id".to_vec(),
                    name: "name".to_owned(),
                    data: b"data".to_vec(),
                }],
                description: None,
                author_replica_id: Some(1001),
                threshold: None,
            }))
            .await;

            protocol
                .start(unpair_replica(1003))
                .await
                .expect("the removal starts");

            let snapshot = user_secrets
                .load_latest(SECRET_ID)
                .await
                .expect("load")
                .expect("snapshot");
            assert_eq!(
                snapshot.version, 2,
                "the removal published the next version"
            );
            assert_eq!(
                snapshot.secrets.len(),
                1,
                "the secrets are republished unchanged"
            );
            assert_eq!(
                protocol.transport.sent_envelopes().len(),
                3,
                "both members are told of the removal, then only the remaining one receives the new version"
            );
        });
    }

    /// With nothing published yet the roster still has to travel, so the
    /// removal publishes an empty payload rather than leaving the member
    /// flagged.
    #[test]
    fn removing_a_member_without_a_snapshot_publishes_the_roster() {
        run_async(async {
            let (mut protocol, user_secrets) = group_member(None).await;

            protocol
                .start(unpair_replica(1003))
                .await
                .expect("the removal starts");

            let snapshot = user_secrets
                .load_latest(SECRET_ID)
                .await
                .expect("load")
                .expect("the roster round saves a snapshot");
            assert_eq!(snapshot.version, 1);
            assert!(snapshot.secrets.is_empty());
        });
    }

    /// A member that has just joined still talks on its pairing channel,
    /// under that channel's key, until it is handed the group channel. Each
    /// notice is sealed under the key of the channel it travels on, whichever
    /// member is leaving, so every remaining member can read its own.
    #[test]
    fn each_notice_is_sealed_under_its_own_channel_key() {
        const PAIRING: ChannelId = ChannelId(5002);
        const GROUP_KEY: SharedKey = SharedKey::new([7u8; 32]);
        const PAIRING_KEY: SharedKey = SharedKey::new([0x22; 32]);

        for leaving in [1002, 1003] {
            run_async(async {
                let lf = LocalFixture::with_replica(SECRET_ID, 1001);
                let mut rig = StoreRig::new();
                seed_group_key(&mut rig.secrets).await;
                rig.secrets
                    .save(SECRET_ID, PAIRING, SecretValue::SharedKey(PAIRING_KEY))
                    .await
                    .expect("seed pairing key");
                seed_member(
                    &mut rig.channels,
                    1001,
                    ReplicaRole::Source,
                    ChannelStatus::Paired,
                )
                .await;
                seed_member(
                    &mut rig.channels,
                    1002,
                    ReplicaRole::Destination,
                    ChannelStatus::Paired,
                )
                .await;
                rig.channels
                    .save(
                        SECRET_ID,
                        ChannelRecord::Replica(ReplicaMember {
                            channel_id: PAIRING,
                            replica_id: ReplicaId::new(1003).expect("non-zero replica id"),
                            transports: endpoint("https://joiner.example").into(),
                            communication_info: HashMap::new(),
                            role: ReplicaRole::Destination,
                            status: ChannelStatus::Paired,
                            created_at: 0,
                            handover_channel: None,
                        }),
                    )
                    .await
                    .expect("seed joiner");

                super::start(&mut rig.stores(), &lf.local(), leaving, None, TRACE_ID)
                    .await
                    .expect("start");

                let mut noticed = Vec::new();
                for bytes in rig.transport.sent_envelopes() {
                    let envelope =
                        DeRecMessage::decode(bytes.as_slice()).expect("envelope decodes");
                    let key = if envelope.channel_id == PAIRING.0 {
                        PAIRING_KEY
                    } else {
                        GROUP_KEY
                    };
                    match extract_inner_message(&envelope.message, &key) {
                        Ok(MessageBody::UnpairRequest(_)) => noticed.push(envelope.channel_id),
                        Ok(_) => {}
                        Err(e) => panic!(
                            "removing {leaving}: the message on channel {} must open under that channel's key: {e}",
                            envelope.channel_id
                        ),
                    }
                }
                noticed.sort_unstable();
                assert_eq!(
                    noticed,
                    vec![GROUP.0, PAIRING.0],
                    "removing {leaving}: both other members are told"
                );
            });
        }
    }

    /// The device running a removal drops the member at once, with the key
    /// only it used; the group key stays for the members that remain.
    #[test]
    fn removing_another_member_drops_its_row_and_its_own_key() {
        const PAIRING: ChannelId = ChannelId(5002);
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, 1001);
            let mut rig = StoreRig::with_transport(NoopTransport);
            seed_group_key(&mut rig.secrets).await;
            rig.secrets
                .save(
                    SECRET_ID,
                    PAIRING,
                    SecretValue::SharedKey(crate::types::SharedKey::new([0x22; 32])),
                )
                .await
                .expect("seed pairing key");
            for id in [1001, 1002] {
                seed_member(
                    &mut rig.channels,
                    id,
                    ReplicaRole::Destination,
                    ChannelStatus::Paired,
                )
                .await;
            }
            rig.channels
                .save(
                    SECRET_ID,
                    ChannelRecord::Replica(ReplicaMember {
                        channel_id: PAIRING,
                        replica_id: ReplicaId::new(1003).expect("non-zero replica id"),
                        transports: endpoint("https://joiner.example").into(),
                        communication_info: HashMap::new(),
                        role: ReplicaRole::Destination,
                        status: ChannelStatus::Paired,
                        created_at: 0,
                        handover_channel: None,
                    }),
                )
                .await
                .expect("seed joiner");

            let events = super::start(&mut rig.stores(), &lf.local(), 1003, None, TRACE_ID)
                .await
                .expect("start");

            assert!(
                events
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::ReplicaRemoved { replica_id: 1003 })),
                "{events:?}"
            );
            let mut ids: Vec<u64> = rig
                .channels
                .replicas(SECRET_ID, ReplicaFilter::default())
                .await
                .expect("roster")
                .iter()
                .map(|m| m.replica_id.get())
                .collect();
            ids.sort_unstable();
            assert_eq!(ids, vec![1001, 1002]);
            assert!(
                rig.secrets
                    .load(SECRET_ID, PAIRING, SecretKind::SharedKey)
                    .await
                    .expect("load")
                    .is_none(),
                "the key only the removed member used is dropped"
            );
            assert!(
                rig.secrets
                    .load(SECRET_ID, GROUP, SecretKind::SharedKey)
                    .await
                    .expect("load")
                    .is_some(),
                "the group key stays"
            );
        });
    }

    /// The removed member drops everything as soon as it is told: nothing
    /// more will be sent to it.
    #[test]
    fn a_member_told_to_leave_drops_everything_at_once() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, 1002);
            let mut rig = StoreRig::new();
            seed_group_key(&mut rig.secrets).await;
            for id in [1001, 1002] {
                seed_member(
                    &mut rig.channels,
                    id,
                    ReplicaRole::Destination,
                    ChannelStatus::Paired,
                )
                .await;
            }
            rig.user_secrets
                .save_latest(
                    SECRET_ID,
                    UserSecrets {
                        version: 4,
                        secrets: Vec::new(),
                        description: None,
                        author_replica_id: None,
                        threshold: None,
                    },
                )
                .await
                .expect("seed snapshot");

            let events = super::handle(
                &mut rig.stores(),
                &lf.local(),
                1002,
                MessageBody::UnpairRequest(UnpairRequestMessage::default()),
            )
            .await
            .expect("handled");

            assert!(
                matches!(
                    events.as_slice(),
                    [DeRecEvent::SelfRemovedFromGroup { version: 4 }]
                ),
                "{events:?}"
            );
            assert!(
                rig.channels
                    .replicas(SECRET_ID, ReplicaFilter::default())
                    .await
                    .expect("roster")
                    .is_empty()
            );
            assert!(
                rig.secrets
                    .load(SECRET_ID, GROUP, SecretKind::SharedKey)
                    .await
                    .expect("load")
                    .is_none()
            );
            assert!(
                rig.user_secrets
                    .load_latest(SECRET_ID)
                    .await
                    .expect("load")
                    .is_none()
            );
        });
    }

    /// Every other member only flags the departing one; the roster without it
    /// completes the removal there.
    #[test]
    fn another_member_told_of_a_removal_only_flags_it() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, 1001);
            let mut rig = StoreRig::new();
            seed_group_key(&mut rig.secrets).await;
            for id in [1001, 1002] {
                seed_member(
                    &mut rig.channels,
                    id,
                    ReplicaRole::Destination,
                    ChannelStatus::Paired,
                )
                .await;
            }

            let events = super::handle(
                &mut rig.stores(),
                &lf.local(),
                1002,
                MessageBody::UnpairRequest(UnpairRequestMessage::default()),
            )
            .await
            .expect("handled");

            assert!(
                matches!(events.as_slice(), [DeRecEvent::NoOp]),
                "{events:?}"
            );
            let departing = rig
                .channels
                .replicas(SECRET_ID, ReplicaFilter::default())
                .await
                .expect("roster")
                .into_iter()
                .find(|m| m.replica_id.get() == 1002)
                .expect("still recorded");
            assert_eq!(departing.status, ChannelStatus::Unpairing);
        });
    }

    const LEAVING: &str = "https://leaving.example";

    /// A group of this device (1001, the source), 1002, and 1003 leaving and
    /// advertising `advertised`, with a vault, a helper and a tracking share
    /// held here.
    async fn group_with_leaving<T: Default + Clone>(
        advertised: Option<&str>,
        transport: T,
    ) -> StoreRig<
        InMemChannelStore,
        InMemShareStore,
        InMemSecretStore,
        InMemUserSecretStore,
        InMemPersistedStateStore,
        T,
    > {
        let mut rig = StoreRig::with_transport(transport);
        seed_group_key(&mut rig.secrets).await;
        seed_member(
            &mut rig.channels,
            1001,
            ReplicaRole::Source,
            ChannelStatus::Paired,
        )
        .await;
        seed_member(
            &mut rig.channels,
            1002,
            ReplicaRole::Destination,
            ChannelStatus::Paired,
        )
        .await;
        rig.channels
            .save(
                SECRET_ID,
                ChannelRecord::Replica(ReplicaMember {
                    channel_id: GROUP,
                    replica_id: ReplicaId::new(1003).expect("non-zero replica id"),
                    transports: endpoint(LEAVING).into(),
                    communication_info: advertised
                        .map(|v| {
                            HashMap::from([(DEREC_PROTOCOL_VERSION_KEY.to_owned(), v.to_owned())])
                        })
                        .unwrap_or_default(),
                    role: ReplicaRole::Destination,
                    status: ChannelStatus::Paired,
                    created_at: 0,
                    handover_channel: None,
                }),
            )
            .await
            .expect("seed leaving member");
        rig.channels
            .save(
                SECRET_ID,
                ChannelRecord::Helper(HelperChannel {
                    channel_id: HELPER,
                    transports: endpoint("https://helper.example").into(),
                    communication_info: HashMap::new(),
                    status: ChannelStatus::Paired,
                    created_at: 0,
                    peer_role: SenderKind::Helper,
                    weight: 1,
                }),
            )
            .await
            .expect("seed helper");
        rig.secrets
            .save(
                SECRET_ID,
                HELPER,
                SecretValue::SharedKey(SharedKey::new([0x33; 32])),
            )
            .await
            .expect("seed helper key");
        rig.shares
            .save(
                SECRET_ID,
                HELPER,
                Share {
                    secret_id: SECRET_ID,
                    version: 4,
                    bytes: b"tracking share".to_vec(),
                    subshares: Some(1),
                    threshold: None,
                },
            )
            .await
            .expect("seed tracking share");
        rig.user_secrets
            .save_latest(
                SECRET_ID,
                UserSecrets {
                    version: 4,
                    secrets: vec![UserSecret {
                        id: b"id".to_vec(),
                        name: "vault".to_owned(),
                        data: b"the secret".to_vec(),
                    }],
                    description: None,
                    author_replica_id: Some(1001),
                    threshold: None,
                },
            )
            .await
            .expect("seed snapshot");
        rig
    }

    /// A member before 0.1 leaves only on a roster that omits it, and the
    /// completing roster no longer reaches it, so after its notice it is sent
    /// a copy of its own that holds nothing: none of the vault, helpers or
    /// shares this device holds. A member from 0.1 on leaves when told and is
    /// sent the notice alone.
    #[test]
    fn a_member_before_0_1_is_sent_an_empty_copy_after_its_notice() {
        const GROUP_KEY: SharedKey = SharedKey::new([7u8; 32]);

        for (advertised, farewell) in [
            (None, true),
            (Some("0.0"), true),
            (Some("0.1"), false),
            (Some("1.0"), false),
        ] {
            run_async(async {
                let lf = LocalFixture::with_replica(SECRET_ID, 1001);
                let mut rig = group_with_leaving(advertised, RecordingTransport::default()).await;

                super::start(&mut rig.stores(), &lf.local(), 1003, None, TRACE_ID)
                    .await
                    .expect("start");

                let to_leaving: Vec<MessageBody> = rig
                    .transport
                    .sent
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|(endpoints, _)| endpoints[0].uri == LEAVING)
                    .map(|(_, bytes)| {
                        let envelope =
                            DeRecMessage::decode(bytes.as_slice()).expect("envelope decodes");
                        assert_eq!(envelope.channel_id, GROUP.0);
                        extract_inner_message(&envelope.message, &GROUP_KEY).expect("opens")
                    })
                    .collect();

                assert!(
                    matches!(to_leaving.first(), Some(MessageBody::UnpairRequest(_))),
                    "{advertised:?}: the notice comes first"
                );
                if !farewell {
                    assert_eq!(to_leaving.len(), 1, "{advertised:?}");
                    return;
                }
                assert_eq!(to_leaving.len(), 2, "{advertised:?}");
                let Some(MessageBody::StoreShareRequest(copy)) = to_leaving.last() else {
                    panic!("{advertised:?}: an empty copy follows the notice");
                };
                assert_eq!(copy.share_algorithm, SHARE_ALGORITHM_REPLICA_SECRET);
                assert_eq!(copy.version, 5, "newer than any version it holds");
                assert_eq!(copy.replica_id, Some(1001));
                assert!(copy.version_description.is_empty());
                let payload =
                    ReplicaSecretPayload::decode(copy.share.as_slice()).expect("payload decodes");
                assert_eq!(
                    payload,
                    ReplicaSecretPayload {
                        secret: Some(Secret::default()),
                        shares: Vec::new(),
                        shared_key: Vec::new(),
                        version: 5,
                        author_replica_id: Some(1001),
                    },
                    "no secret material"
                );
            });
        }
    }

    /// A member that never confirmed its pairing never held the vault, so
    /// removing it sends its address the notice alone, whatever version it
    /// advertised: no copy follows, during the removal or at the next
    /// publication, and no row or key is kept for it.
    #[test]
    fn removing_a_pending_member_sends_it_only_the_notice() {
        const PAIRING: ChannelId = ChannelId(5002);
        const PAIRING_KEY: SharedKey = SharedKey::new([0x22; 32]);
        run_async(async {
            let (mut protocol, _user_secrets) = group_member(Some(UserSecrets {
                version: 4,
                secrets: vec![UserSecret {
                    id: b"id".to_vec(),
                    name: "vault".to_owned(),
                    data: b"the secret".to_vec(),
                }],
                description: None,
                author_replica_id: Some(1001),
                threshold: None,
            }))
            .await;
            protocol
                .channel_store
                .save(
                    SECRET_ID,
                    ChannelRecord::Replica(ReplicaMember {
                        channel_id: PAIRING,
                        replica_id: ReplicaId::new(1003).expect("non-zero replica id"),
                        transports: endpoint(LEAVING).into(),
                        communication_info: HashMap::new(),
                        role: ReplicaRole::Destination,
                        status: ChannelStatus::Pending,
                        created_at: now_secs(),
                        handover_channel: None,
                    }),
                )
                .await
                .expect("seed the pending member");
            protocol
                .secret_store
                .save(SECRET_ID, PAIRING, SecretValue::SharedKey(PAIRING_KEY))
                .await
                .expect("seed its pairing key");

            protocol
                .start(unpair_replica(1003))
                .await
                .expect("the removal starts");
            protocol
                .start(DeRecFlow::ProtectSecret {
                    secrets: Vec::new(),
                    description: None,
                    weights: HashMap::new(),
                    threshold: None,
                })
                .await
                .expect("the next publication");

            let to_leaving: Vec<MessageBody> = protocol
                .transport
                .sent
                .lock()
                .unwrap()
                .iter()
                .filter(|(endpoints, _)| endpoints.iter().any(|e| e.uri == LEAVING))
                .map(|(_, bytes)| {
                    let envelope =
                        DeRecMessage::decode(bytes.as_slice()).expect("envelope decodes");
                    assert_eq!(envelope.channel_id, PAIRING.0);
                    extract_inner_message(&envelope.message, &PAIRING_KEY).expect("opens")
                })
                .collect();
            assert!(
                matches!(to_leaving.as_slice(), [MessageBody::UnpairRequest(_)]),
                "only the notice reaches the pending member: {to_leaving:?}"
            );
            assert!(
                !protocol
                    .channel_store
                    .replicas(SECRET_ID, ReplicaFilter::default())
                    .await
                    .expect("roster")
                    .iter()
                    .any(|m| m.replica_id.get() == 1003),
                "no row is kept for it"
            );
            assert!(
                protocol
                    .secret_store
                    .load(SECRET_ID, PAIRING, SecretKind::SharedKey)
                    .await
                    .expect("load")
                    .is_none(),
                "no key is kept for it"
            );
        });
    }

    /// Transport double that records every attempt and fails the ones to
    /// `refused`, standing in for a member that cannot be reached.
    #[derive(Default, Clone)]
    struct UnreachableAt {
        attempts: Arc<Mutex<Vec<String>>>,
    }

    impl DeRecTransport for UnreachableAt {
        fn send(&self, endpoints: &[TransportProtocol], _: Vec<u8>) -> TransportFuture<'_> {
            let uri = endpoints[0].uri.clone();
            self.attempts.lock().unwrap().push(uri.clone());
            Box::pin(future::ready(if uri == LEAVING {
                Err(TransportError::SendFailed)
            } else {
                Ok(())
            }))
        }
    }

    /// A member before 0.1 whose notice did not go out has not flagged
    /// itself, so it is sent no empty copy: it would take it as an empty
    /// version and stay.
    #[test]
    fn a_member_not_told_is_sent_no_empty_copy() {
        run_async(async {
            let lf = LocalFixture::with_replica(SECRET_ID, 1001);
            let transport = UnreachableAt::default();
            let mut rig = group_with_leaving(None, transport.clone()).await;

            super::start(&mut rig.stores(), &lf.local(), 1003, None, TRACE_ID)
                .await
                .expect("start");

            let attempts = transport.attempts.lock().unwrap().clone();
            assert_eq!(
                attempts
                    .iter()
                    .filter(|uri| uri.as_str() == LEAVING)
                    .count(),
                1,
                "only the notice is attempted: {attempts:?}"
            );
        });
    }
}
