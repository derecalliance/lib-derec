// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The replica side of sharing.
//!
//! `StoreShare` serves both relationships. Against a helper it carries one
//! share of a secret; against another group member it carries the whole
//! secret and the whole roster. The owner↔helper side lives in
//! [`handlers::sharing`](super::super::sharing), which routes here when the
//! payload names an author.
use super::unpairing::{self, RemovalOutcome};
use crate::derec_message::{DeRecMessageBuilder, apply_trace_id};
use crate::extensions::advertised_endpoints::reply_to_owned;
use crate::extensions::channel_store::{ChannelStoreExt as _, filter_reply_to};
use crate::extensions::secret_store::SecretStoreExt as _;
use crate::primitives::sharing::response::validate_committed_share;
use crate::protocol::context::{Exchange, Local};
use crate::protocol::handlers::peer_version::with_higher_version;
use crate::protocol::handlers::sharing::{next_version, subshare_count};
use crate::protocol::keychain::KeyRingChain;
use crate::protocol::obligation::{Obligation, attempted, deliver, refused, reported};
use crate::protocol::peer_capabilities::roster_communication_info;
use crate::protocol::stores::{StoreSet, Stores};
use crate::protocol::types::{
    ChannelQuery, ChannelShare, ReplicaFilter, ReplicaMember, ReplicaRole, ReplicaSecretPayload,
    Share, Transports, UserSecret,
};
use crate::protocol::{
    ChannelKey, DeRecChannelStore, DeRecEvent, DeRecSecretStore, DeRecShareStore,
    DeRecUserSecretStore, SecretKind,
};
use crate::types::ReplicaId;
use crate::utils::now_secs;
use crate::{
    Error, Result,
    derec_message::current_timestamp,
    protocol::types::Secret,
    types::{ChannelId, SharedKey},
};
use derec_proto::{
    CommittedDeRecShare, DeRecResult, MessageBody, SenderKind, StatusEnum,
    StoreShareRequestMessage, StoreShareResponseMessage,
};
use prost::Message;
use std::cmp::Ordering;
use std::collections::HashMap;

/// Complete the admission handover of `author` when a message from it
/// arrives on this device's group channel.
///
/// A member this device admitted stays recorded on the ephemeral channel of
/// that pairing until it holds the group key (see the sharing handler's
/// admission handover). A message from it on `channel_id` that decrypted
/// under the group channel's key proves it does: it is moved onto the group
/// channel, and the ephemeral key is dropped.
///
/// Applies only when this device's own member row is on `channel_id`, so
/// `channel_id` is the group channel, and only to a member this device has
/// confirmed. Returns whether a member was moved; `false` leaves the caller
/// to refuse the message as it would any member named on a channel it is not
/// recorded on.
pub(in crate::protocol) async fn complete_handover<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel_id: ChannelId,
    author: u64,
) -> Result<bool> {
    use crate::protocol::types::{ChannelRecord, ChannelStatus};

    let (Some(own_id), Ok(author)) = (local.replica_id, ReplicaId::try_from(author)) else {
        return Ok(false);
    };
    let secret_id = local.secret_id;
    let member = |replica_id| ChannelQuery::Replica {
        channel_id,
        replica_id,
    };
    let own_on_channel = stores
        .channels
        .load(secret_id, member(own_id))
        .await?
        .and_then(|record| record.as_replica().cloned())
        .is_some_and(|own| own.channel_id == channel_id);
    if !own_on_channel {
        return Ok(false);
    }
    let Some(joiner) = stores
        .channels
        .load(secret_id, member(author))
        .await?
        .and_then(|record| record.as_replica().cloned())
        .filter(|m| m.channel_id != channel_id && m.status == ChannelStatus::Paired)
    else {
        return Ok(false);
    };

    let ephemeral = joiner.channel_id;
    stores
        .channels
        .save(
            secret_id,
            ChannelRecord::Replica(ReplicaMember {
                channel_id,
                handover_channel: None,
                ..joiner
            }),
        )
        .await?;
    let _ = stores
        .secrets
        .remove_many(
            secret_id,
            &[
                (ephemeral, SecretKind::SharedKey),
                (ephemeral, SecretKind::KeyRing),
            ],
        )
        .await;

    #[cfg(feature = "logging")]
    tracing::info!(
        ephemeral_channel_id = ephemeral.0,
        group_channel_id = channel_id.0,
        replica_id = author.get(),
        "admitted member moved onto the group channel"
    );
    Ok(true)
}

/// Drop the channel `member` handed the group over on, once it has moved on.
///
/// The member that admitted this device keeps sending on the pairing channel
/// until it learns this device holds the group key (see
/// [`ReplicaMember::handover_channel`]). A message from it on any other
/// channel, which can only be the group channel, shows it has: the pairing
/// key is removed and the field cleared. Nothing to do for a member with no
/// handover channel, or for one reached on that channel.
pub(in crate::protocol) async fn release_handover<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    member: &ReplicaMember,
    channel_id: ChannelId,
) -> Result<()> {
    use crate::protocol::types::ChannelRecord;

    let Some(handover) = member.handover_channel.filter(|&h| h != channel_id) else {
        return Ok(());
    };
    let secret_id = local.secret_id;
    stores
        .channels
        .save(
            secret_id,
            ChannelRecord::Replica(ReplicaMember {
                handover_channel: None,
                ..member.clone()
            }),
        )
        .await?;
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

    #[cfg(feature = "logging")]
    tracing::info!(
        handover_channel_id = handover.0,
        group_channel_id = channel_id.0,
        replica_id = member.replica_id.get(),
        "admitting member reached this device on the group channel; handover channel dropped"
    );
    Ok(())
}

/// How an incoming copy of the secret relates to the one this device holds.
pub(in crate::protocol) enum Arrival {
    /// Newer than what is held, or nothing is held: hydrate it.
    Apply { is_install: bool },
    /// The held version, re-sent: nothing to write.
    Resend,
    /// The held version with different contents: two members published the
    /// same version.
    Conflict { held_author_replica_id: Option<u64> },
    /// Older than what is held.
    Stale,
}

/// Classify an incoming copy against this device's snapshot.
///
/// A version is identified by who published it, not by its bytes: the same
/// author re-sending a version may carry a roster that has since changed.
/// A held version with no recorded author — one restored from recovery, or
/// published before the device had a replica id — is identified by its user
/// secrets instead: the same secrets are a re-send, different ones a
/// conflict.
pub(in crate::protocol) async fn arrival<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    version: u32,
    incoming_author_replica_id: Option<u64>,
    incoming_secrets: &[UserSecret],
) -> Result<Arrival> {
    let Some(held) = stores.user_secrets.load_latest(local.secret_id).await? else {
        return Ok(Arrival::Apply { is_install: true });
    };
    Ok(match version.cmp(&held.version) {
        Ordering::Greater => Arrival::Apply { is_install: false },
        Ordering::Less => Arrival::Stale,
        Ordering::Equal
            if match held.author_replica_id {
                Some(author) => Some(author) == incoming_author_replica_id,
                None => held.secrets == incoming_secrets,
            } =>
        {
            Arrival::Resend
        }
        Ordering::Equal => Arrival::Conflict {
            held_author_replica_id: held.author_replica_id,
        },
    })
}

/// Handle a store-share message a group member authored.
///
/// Every member of the group answers on the one group channel, so the author
/// in the payload — not the channel's counterparty — is what says which
/// member the message concerns. Resolving it is this module's job rather than
/// the dispatcher's.
pub(in crate::protocol) async fn handle<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    exchange: &Exchange<'_>,
    author: u64,
    inner: MessageBody,
) -> Result<Vec<DeRecEvent>> {
    let member = stores
        .channels
        .load_replica_member(local.secret_id, exchange.channel_id, author)
        .await?;
    match inner {
        MessageBody::StoreShareRequest(request) => {
            if let Some(obligation) = exchange.obligation {
                obligation.answer_at(&member.transports);
            }
            on_request(
                stores,
                local,
                &member,
                request,
                exchange.key,
                exchange.trace_id,
                exchange.obligation,
            )
            .await
        }
        MessageBody::StoreShareResponse(response) => {
            on_response(exchange.channel_id, &member, &response)
        }
        _ => Err(Error::Invariant(
            "replica identity on a message that is not a store-share exchange",
        )),
    }
}

/// Why this device refuses a group member's copy of the secret: the status
/// and memo the publisher is answered with.
#[derive(Debug, Clone, Copy)]
pub(in crate::protocol) struct PayloadFault {
    /// `FORMAT_ERROR` for a payload that does not decode or is not
    /// self-consistent, `VERIFICATION_FAILED` for a share map entry that does
    /// not verify against its commitment.
    pub(in crate::protocol) status: StatusEnum,
    /// Human-readable reason sent to the publisher.
    pub(in crate::protocol) memo: &'static str,
}

impl PayloadFault {
    pub(in crate::protocol) const fn format(memo: &'static str) -> Self {
        Self {
            status: StatusEnum::FormatError,
            memo,
        }
    }
}

/// A copy at `u32::MAX`, the last version there is. A device that held it
/// could never publish again, so it is refused before anything is written,
/// on a push and on a catch-up alike.
pub(in crate::protocol) const LAST_VERSION: PayloadFault =
    PayloadFault::format("a copy at u32::MAX leaves no version to publish after it");

/// A copy of the secret checked in full and ready for [`hydrate`].
///
/// Holding one is the proof that every write hydration makes will be of a
/// well-formed value, so a payload is either applied whole or not at all.
pub(in crate::protocol) struct Checked<'a> {
    secret: &'a Secret,
    shares: &'a [ChannelShare],
    /// One per entry of `secret.helpers`, in order.
    helpers: Vec<CheckedHelper>,
    group: Option<CheckedGroup>,
}

/// A roster helper's key, at its epoch, and its endpoints.
struct CheckedHelper {
    key: ChannelKey,
    transports: Transports,
}

struct CheckedGroup {
    channel_id: ChannelId,
    key: ChannelKey,
    /// One per entry of the roster's members, in order.
    members: Vec<CheckedMember>,
}

struct CheckedMember {
    replica_id: ReplicaId,
    role: ReplicaRole,
    transports: Transports,
}

/// Check every part of an inbound copy of the secret that hydration writes.
///
/// - A recorded threshold is at least `2`.
/// - Each helper's `shared_key` and the group's are 32 bytes.
/// - Each helper and each member names at least one endpoint: a channel
///   with none looks paired and cannot be reached. Only the first endpoint
///   of each transport protocol is kept, as a device serves one per
///   protocol. The endpoints are otherwise taken as written, the transport
///   policy included: a copy comes from another device of the same user.
/// - Each member carries a non-reserved id and a known role.
/// - A copy without a roster (no group, or one with no member) carries no
///   helper, user secret or share: the only such copy is the farewell sent
///   to a departing member, and anything else in it could not be stored
///   whole.
/// - Each share map entry names a Helper the roster lists — the roster is
///   authoritative, and a share filed against a Helper this device has no
///   channel or key for is unreachable and unverifiable — and is a
///   committed share that passes the rule set a Helper applies before
///   storing one
///   ([`validate_committed_share`]).
///   A tracking share that does not verify would make every later
///   verification of that Helper fail.
pub(in crate::protocol) fn check<'a>(
    secret: &'a Secret,
    shares: &'a [ChannelShare],
) -> std::result::Result<Checked<'a>, PayloadFault> {
    if secret.threshold.is_some_and(|t| t < 2) {
        return Err(PayloadFault::format("roster threshold must be at least 2"));
    }

    let helpers = secret
        .helpers
        .iter()
        .map(|helper| {
            let key: SharedKey =
                helper.shared_key.as_slice().try_into().map_err(|_| {
                    PayloadFault::format("roster helper shared_key must be 32 bytes")
                })?;
            let transports = Transports::new(helper.transports.clone())
                .map_err(|_| PayloadFault::format("roster helper names no endpoint"))?;
            Ok(CheckedHelper {
                key: ChannelKey::new(helper.key_epoch, key),
                transports,
            })
        })
        .collect::<std::result::Result<Vec<CheckedHelper>, PayloadFault>>()?;

    for share in shares {
        if !secret
            .helpers
            .iter()
            .any(|h| h.channel_id == share.channel_id)
        {
            return Err(PayloadFault::format(
                "share map names a channel absent from the roster's helpers",
            ));
        }
        validate_committed_share(&share.committed_share).map_err(|fault| PayloadFault {
            status: fault.status,
            memo: fault.memo,
        })?;
    }

    let group = match secret.replicas.as_ref().filter(|g| !g.members.is_empty()) {
        None => None,
        Some(group) => {
            let key: SharedKey =
                group.shared_key.as_slice().try_into().map_err(|_| {
                    PayloadFault::format("roster group shared_key must be 32 bytes")
                })?;
            let members = group
                .members
                .iter()
                .map(|member| {
                    let id = ReplicaId::try_from(member.replica_id).map_err(|_| {
                        PayloadFault::format("roster member carries the reserved replica_id 0")
                    })?;
                    let role = ReplicaRole::from_i32(member.role).ok_or(PayloadFault::format(
                        "roster member carries an unknown role",
                    ))?;
                    let transports = Transports::new(member.transports.clone())
                        .map_err(|_| PayloadFault::format("roster member names no endpoint"))?;
                    Ok(CheckedMember {
                        replica_id: id,
                        role,
                        transports,
                    })
                })
                .collect::<std::result::Result<Vec<_>, PayloadFault>>()?;
            Some(CheckedGroup {
                channel_id: ChannelId(group.channel_id),
                key: ChannelKey::new(group.key_epoch, key),
                members,
            })
        }
    };

    // Every member's copy names the group it belongs to. The one copy that
    // names none is the farewell sent to a departing member, and it holds
    // nothing; one that names no group yet carries data would be stored in
    // part, since the snapshot is written only with a roster.
    if group.is_none()
        && !(secret.helpers.is_empty() && secret.secrets.is_empty() && shares.is_empty())
    {
        return Err(PayloadFault::format(
            "a copy without a roster must carry no helper, secret or share",
        ));
    }

    Ok(Checked {
        secret,
        shares,
        helpers,
        group,
    })
}

/// Write an inbound roster into this device's stores.
///
/// The payload is self-contained by construction, so hydration is a straight
/// decomposition: helper channels and their keys, the per-helper share map,
/// every group member against the one group channel, the group key, and the
/// user-secret snapshot. After it, a destination holds the same state as the
/// source and can publish.
///
/// Each key is written at the epoch the roster records for it, with `version`
/// pinned to that epoch, so this device continues each channel's key chain
/// where the source left it.
///
/// The roster's threshold
/// ([`Secret::threshold`](crate::protocol::types::Secret::threshold)) is
/// written to the snapshot and to every mirrored share, so this device's
/// next publish splits at the same `t`, and verifying a mirrored version
/// reports the `t` it was split with.
///
/// It takes a [`Checked`] payload, so nothing it writes can be refused
/// partway: the only failures left are the stores' own.
///
/// Materialising the helper channels grants no capability the payload had not
/// already granted — it ships each helper's `shared_key`, which is what
/// authenticating as the source toward that helper requires.
///
/// # Why the share map is stored
///
/// `shares` becomes this device's owner-side tracking shares, at the same
/// `(channel_id, version)` keys the source wrote them under. That is what
/// makes verification possible here: a `VerifyShare` proof is
/// `SHA-384(share ‖ nonce)` over the exact bytes the Helper holds, and
/// [`verification`](super::super::verification) reads those bytes back from
/// the share store when a response arrives. A destination that hydrated the
/// roster but not the map can challenge its Helpers and receive their
/// answers, yet has nothing to check them against — it holds a secret it can
/// read and recover from but cannot verify.
///
/// An empty map is not a defect. A round below `threshold` runs no split, so
/// the source distributed no share and tracked none either; a catch-up served
/// by a member that never held the map carries none. In both cases the
/// versions simply stay unverifiable on both sides, consistently.
///
/// # Proof retention
///
/// A destination keeps every proof it receives: hydration adds the map's
/// proofs and never deletes one, so freeing that storage is the application's
/// concern. The map is what the source sent, not what the Helpers kept. The
/// source later drops its proofs for a Helper that refuses or fails a round,
/// and for versions a confirmed `keepVersion` had the Helper remove; a
/// destination sees neither answer. Verifying such a version here therefore
/// challenges the Helper, which answers `ShareVerifyRejected`
/// (`UNKNOWN_SHARE_VERSION`), where the source reports
/// [`VerifyFailureReason::NoProof`](crate::protocol::VerifyFailureReason::NoProof)
/// without asking. The application may delete such rows; verifying a version
/// whose rows are gone reports
/// [`VerifySharesFailed`](crate::protocol::DeRecEvent::VerifySharesFailed)
/// with `NoProof`.
///
/// # Handover channel
///
/// A copy that arrived on a channel other than the roster's group channel is
/// an admission handover: `sender`, the member it arrived from, is recorded
/// with that channel as its
/// [`handover_channel`](ReplicaMember::handover_channel), and the key there
/// is kept. Every other member keeps the handover channel it already had, so
/// a later copy does not erase one still in use.
///
/// Returns the group channel and its key when the payload carried a roster,
/// so the caller can acknowledge there.
pub(in crate::protocol) async fn hydrate<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    (arrived_on, sender): (ChannelId, ReplicaId),
    version: u32,
    checked: &Checked<'_>,
    description: String,
    author_replica_id: Option<u64>,
) -> Result<Option<(ChannelId, SharedKey)>> {
    let secret_id = local.secret_id;
    let secret = checked.secret;
    use crate::protocol::types::{
        ChannelRecord, ChannelStatus, HelperChannel, HelperFilter, UserSecrets,
    };

    let group = checked.group.as_ref().zip(secret.replicas.as_ref());
    let mut records = Vec::new();
    let mut rings = Vec::new();
    let stored_helpers: HashMap<ChannelId, HelperChannel> = stores
        .channels
        .helpers_matching(secret_id, HelperFilter::default())
        .await?
        .into_iter()
        .map(|h| (h.channel_id, h))
        .collect();
    for (helper, checked_helper) in secret.helpers.iter().zip(&checked.helpers) {
        let channel_id = ChannelId(helper.channel_id);
        let mut communication_info = roster_communication_info(&helper.communication_info);
        if let Some(row) = stored_helpers.get(&channel_id) {
            communication_info = with_higher_version(communication_info, &row.communication_info);
        }
        records.push(ChannelRecord::Helper(HelperChannel {
            channel_id,
            transports: checked_helper.transports.clone(),
            communication_info,
            peer_role: SenderKind::Helper,
            status: ChannelStatus::Paired,
            created_at: now_secs(),
            weight: helper.effective_weight(),
        }));
        rings.push((
            channel_id,
            seated_ring(stores, secret_id, channel_id, &checked_helper.key, version).await?,
        ));
    }
    if let Some((group, roster)) = group {
        let stored_members: HashMap<ReplicaId, ReplicaMember> = stores
            .channels
            .replicas_matching(secret_id, ReplicaFilter::default())
            .await?
            .into_iter()
            .map(|m| (m.replica_id, m))
            .collect();
        for (member, checked_member) in roster.members.iter().zip(&group.members) {
            let replica_id = &checked_member.replica_id;
            let role = &checked_member.role;
            let handover_channel = if arrived_on != group.channel_id && *replica_id == sender {
                Some(arrived_on)
            } else {
                stored_members
                    .get(replica_id)
                    .and_then(|m| m.handover_channel)
            };
            let mut communication_info = roster_communication_info(&member.communication_info);
            if let Some(row) = stored_members.get(replica_id) {
                communication_info =
                    with_higher_version(communication_info, &row.communication_info);
            }
            records.push(ChannelRecord::Replica(ReplicaMember {
                channel_id: group.channel_id,
                replica_id: *replica_id,
                transports: checked_member.transports.clone(),
                communication_info,
                // The roster is authoritative, including for this device's
                // own row: a joiner's provisional role from pairing is
                // corrected here.
                role: *role,
                status: ChannelStatus::Paired,
                created_at: now_secs(),
                handover_channel,
            }));
        }
        rings.push((
            group.channel_id,
            seated_ring(stores, secret_id, group.channel_id, &group.key, version).await?,
        ));
    }
    stores.secrets.save_key_rings(secret_id, &rings).await?;
    if !records.is_empty() {
        stores.channels.save_many(secret_id, records).await?;
    }

    // Owner-side tracking shares, keyed exactly as the source keyed them so
    // the two devices agree on what each Helper was given. `secret_id` is the
    // local partition, not the sender's: the wire id names the secret, the
    // partition names the store this device reads back from.
    let tracking: Vec<(ChannelId, Share)> = checked
        .shares
        .iter()
        .map(|share| {
            (
                ChannelId(share.channel_id),
                Share {
                    secret_id,
                    version,
                    bytes: share.committed_share.clone(),
                    subshares: CommittedDeRecShare::decode(share.committed_share.as_slice())
                        .ok()
                        .as_ref()
                        .and_then(subshare_count),
                    threshold: secret.threshold,
                },
            )
        })
        .collect();
    if !tracking.is_empty() {
        stores.shares.save_many(secret_id, tracking).await?;
    }

    // Only the farewell to a departing member names no group, and `check`
    // let it through only because it holds nothing: there is no snapshot to
    // store.
    let Some((group, _)) = group else {
        return Ok(None);
    };

    // Members present in this roster are up to date. Anything flagged as
    // leaving and now absent has completed its departure — reconciled by the
    // caller, which must acknowledge before tearing itself down.
    stores
        .user_secrets
        .save_latest(
            secret_id,
            UserSecrets {
                version,
                secrets: secret.secrets.clone(),
                description: Some(description).filter(|d| !d.is_empty()),
                author_replica_id,
                threshold: secret.threshold,
            },
        )
        .await?;

    Ok(Some((group.channel_id, group.key.key().clone())))
}

/// The ring that makes `key` the newest key of `channel_id`, with `version`
/// pinned to its epoch and no other pin: this device holds only the copy it
/// applies. A ring already past that epoch keeps its newer key and holds
/// `key` as the pinned older one.
async fn seated_ring<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    secret_id: u64,
    channel_id: ChannelId,
    key: &ChannelKey,
    version: u32,
) -> Result<crate::protocol::KeyRing> {
    Ok(
        match stores.secrets.key_ring(secret_id, channel_id).await? {
            Some(held) if held.epoch() > key.epoch() => {
                held.retain_pins(|_| false).pinned(version, key)
            }
            _ => crate::protocol::KeyRing::restored(key, version),
        },
    )
}

/// Inbound `StoreShareRequest` on a **replica** channel. The payload
/// is the full secret — the sender used `share_algorithm =
/// REPLICA_SECRET`. We decode the typed
/// [`crate::protocol::types::ReplicaSecretPayload`] from `request.share`,
/// auto-ack with `StoreShareResponse(Ok)`, and surface a
/// [`DeRecEvent::ReplicaSecretReceived`] carrying the decoded
/// [`crate::protocol::types::Secret`] + [`Vec<crate::protocol::types::ChannelShare>`]
/// for the application's secret-install logic.
///
/// # Refusal
///
/// A payload that does not decode, disagrees with the request, or fails
/// [`check`] is answered with the fault's status on the channel it arrived on
/// and reported as [`DeRecEvent::ReplicaSecretRefused`]. Nothing is written.
///
/// # Proof retention
///
/// An applied copy adds the proofs of its share map and deletes none, so this
/// device keeps every proof it has received (see [`hydrate`]).
///
/// # Key pins
///
/// A copy arriving on the group channel pins its version there, under the
/// epoch it arrived with, before it is applied. Once applied it is the only
/// copy this device holds, so the pins of every other version are dropped,
/// with the keys only they named.
///
/// # Group-key handover
///
/// If the payload carries a non-empty `shared_key` (32 bytes), the
/// sender is asking us to adopt the replica-group key for this
/// `secret_id`. Hydration saves it as the group channel's key and moves
/// every member onto the group channel, and every answer travels there
/// under the group key. The pairing channel the request arrived on is kept
/// as the sender's
/// [`handover_channel`](crate::protocol::types::ReplicaMember::handover_channel):
/// the sender keeps sending there until it receives this device's answer on
/// the group channel, so a copy re-sent after a lost answer is still read and
/// answered. The pairing key is dropped when the sender first reaches this
/// device on the group channel.
///
/// The embedded `shared_key` is delivered inside an already-decrypted
/// authenticated envelope (the pair-handshake key authenticated the
/// outer message), so the receiver does not need an additional binding
/// check.
async fn on_request<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel: &ReplicaMember,
    request: StoreShareRequestMessage,
    key: &ChannelKey,
    inbound_trace_id: u64,
    obligation: Option<&Obligation>,
) -> Result<Vec<DeRecEvent>> {
    // The author is whoever wrote this message, which is not necessarily
    // the channel's counterparty: a member admitted by a third party
    // receives updates from every other member over the same channel.
    // The payload is authoritative; the channel record is the fallback
    // for writers that predate the field.
    let from_replica_id = request.replica_id.unwrap_or(channel.replica_id.get());
    // Two ids, deliberately distinct. `secret_id` names the secret **on the
    // wire** — the sender's — and is echoed back in the acknowledgement and in
    // the events this returns. Every *store* access uses `local.secret_id`,
    // the partition this instance owns and the one `hydrate` writes to. A
    // destination is not required to have been configured with the sender's
    // id, so reading a store under the wire id finds nothing this device ever
    // wrote.
    let secret_id = request.secret_id;
    let partition = local.secret_id;
    let version = request.version;

    // A copy this device will not apply is answered whatever
    // `auto_respond_on_failure` says: the request was authenticated and the
    // refusal is a protocol outcome, so a publisher left without it would
    // only learn of it by timing out. It goes to `reply`, which starts as the
    // channel the request arrived on and moves to the group channel once the
    // payload shows an admission handover.
    let handover_key;
    let mut reply = (channel.channel_id, key);
    macro_rules! refuse {
        ($fault:expr) => {{
            let fault: PayloadFault = $fault;
            let sent = answer(
                stores,
                local,
                channel,
                &request,
                reply,
                fault.status,
                fault.memo,
                inbound_trace_id,
                obligation,
            )
            .await;
            return refused(
                obligation,
                DeRecEvent::ReplicaSecretRefused {
                    channel_id: channel.channel_id,
                    from_replica_id,
                    secret_id,
                    version,
                    status: fault.status as i32,
                    memo: fault.memo.to_owned(),
                },
                fault.status,
                fault.memo,
                sent,
            );
        }};
    }

    let Ok(composite) = ReplicaSecretPayload::decode(request.share.as_slice()) else {
        refuse!(PayloadFault::format(
            "replica secret payload is not a valid ReplicaSecretPayload"
        ));
    };
    let Some(secret) = composite.secret else {
        refuse!(PayloadFault::format(
            "replica secret payload missing `secret` field"
        ));
    };
    let shares = composite.shares;

    // An admission handover carries the group key, and every answer to it
    // goes to the group channel under that key: the admitter holds the key it
    // sent, and an answer there is what tells it this device holds the
    // handover. A handover whose key is not 32 bytes or whose roster names no
    // group leaves no such channel, and neither does one that does not
    // decode: those are answered where the request arrived. The answer goes
    // out at the group channel's epoch, which the roster records with its key.
    if let (Ok(group_key), Some(group)) = (
        <SharedKey>::try_from(composite.shared_key.as_slice()),
        secret.replicas.as_ref(),
    ) {
        handover_key = ChannelKey::new(group.key_epoch, group_key);
        reply = (ChannelId(group.channel_id), &handover_key);
        if let Some(obligation) = obligation {
            obligation.encrypt_for(reply.0, reply.1.clone());
        }
    }

    // On a push the two carriers of the version are the same round and the
    // sender writes both. Disagreement means the payload and the envelope
    // describe different versions, and there is no way to tell which one the
    // share map belongs to — so it is refused rather than guessed. (A sender
    // predating the payload field sends 0, which is not a disagreement.)
    if composite.version != 0 && composite.version != version {
        refuse!(PayloadFault::format(
            "replica payload's version disagrees with the request's version"
        ));
    }
    if next_version(version).is_none() {
        refuse!(LAST_VERSION);
    }

    // The roster is the single source of truth for the group key. The
    // payload's own `shared_key` predates that and is now only a
    // cross-check: two disagreeing copies of a key is a defect worth
    // catching at the boundary rather than a value to choose between.
    if !composite.shared_key.is_empty() {
        let roster_key = secret.replicas.as_ref().map(|g| g.shared_key.as_slice());
        if roster_key != Some(composite.shared_key.as_slice()) {
            refuse!(PayloadFault::format(
                "replica payload's shared_key disagrees with the roster's group key"
            ));
        }
    }

    // Checked whole before anything below writes, so a copy is applied in
    // full or not at all.
    let checked = match check(&secret, &shares) {
        Ok(checked) => checked,
        Err(fault) => refuse!(fault),
    };

    // On a push the sender is the publisher, so it stands in for a writer
    // that does not name the author in the payload.
    let author_replica_id = composite.author_replica_id.or(Some(from_replica_id));

    // Decided before hydration writes the snapshot that would erase the
    // distinction between install, update and conflict.
    let is_install =
        match arrival(stores, local, version, author_replica_id, &secret.secrets).await? {
            Arrival::Apply { is_install } => is_install,
            Arrival::Resend => {
                let sent = answer(
                    stores,
                    local,
                    channel,
                    &request,
                    reply,
                    StatusEnum::Ok,
                    "",
                    inbound_trace_id,
                    obligation,
                )
                .await;
                return reported(obligation, vec![DeRecEvent::NoOp], sent);
            }
            Arrival::Conflict {
                held_author_replica_id,
            } => {
                let sent = answer(
                    stores,
                    local,
                    channel,
                    &request,
                    reply,
                    StatusEnum::VersionConflict,
                    "a different copy of this version is already held",
                    inbound_trace_id,
                    obligation,
                )
                .await;
                return refused(
                    obligation,
                    DeRecEvent::ReplicaVersionConflict {
                        channel_id: channel.channel_id,
                        from_replica_id,
                        secret_id,
                        version,
                        held_author_replica_id,
                        incoming_author_replica_id: author_replica_id,
                        secret,
                    },
                    StatusEnum::VersionConflict,
                    "a different copy of this version is already held",
                    sent,
                );
            }
            Arrival::Stale => {
                let sent = answer(
                    stores,
                    local,
                    channel,
                    &request,
                    reply,
                    StatusEnum::VersionConflict,
                    "a newer version is already held",
                    inbound_trace_id,
                    obligation,
                )
                .await;
                return refused(
                    obligation,
                    DeRecEvent::NoOp,
                    StatusEnum::VersionConflict,
                    "a newer version is already held",
                    sent,
                );
            }
        };

    // Read before hydration overwrites it: a roster that removes the previous
    // source promotes another member, and this device may be the one promoted.
    let was_source = match local.replica_id {
        Some(id) => stores
            .channels
            .load(
                partition,
                ChannelQuery::Replica {
                    channel_id: channel.channel_id,
                    replica_id: id,
                },
            )
            .await?
            .and_then(|r| r.as_replica().cloned())
            .is_some_and(|m| m.role == ReplicaRole::Source),
        None => false,
    };

    // A copy arriving on the group channel pins its version there before it
    // is applied; once applied it is the only copy held, so the pins of every
    // other version then go. A copy on an admission channel pins nothing: that
    // channel only carries the handover, and its key is dropped once the
    // admitter reaches this device on the group channel.
    let on_group = secret
        .replicas
        .as_ref()
        .is_some_and(|group| group.channel_id == channel.channel_id.0);
    if on_group {
        stores
            .secrets
            .repin(partition, channel.channel_id, |ring| {
                ring.pinned(version, key)
            })
            .await?;
    }

    let hydrated = hydrate(
        stores,
        local,
        (channel.channel_id, channel.replica_id),
        version,
        &checked,
        request.version_description.clone(),
        author_replica_id,
    )
    .await?;

    if on_group {
        stores
            .secrets
            .repin(partition, channel.channel_id, |ring| {
                ring.retain_pins(|v| v == version)
            })
            .await?;
    }

    // Every member answers on the group channel under the group key. Before
    // the first sync a joiner has neither, so it answers where the request
    // arrived.
    let (ack_channel, ack_key) = match hydrated {
        Some((channel_id, _)) => (
            channel_id,
            stores.secrets.current_key(partition, channel_id).await?,
        ),
        None => (channel.channel_id, key.clone()),
    };
    if let Some(obligation) = obligation {
        obligation.encrypt_for(ack_channel, ack_key.clone());
    }

    // Second half of the removal safety rule: a member flagged as leaving and
    // now absent from the roster has completed its departure.
    let roster_ids: Vec<u64> = secret
        .replicas
        .as_ref()
        .map(|g| g.members.iter().map(|m| m.replica_id).collect())
        .unwrap_or_default();
    let removal = unpairing::reconcile(stores, local, &roster_ids).await?;

    let promotion = promotion_event(local, was_source, &secret);

    let sent = answer(
        stores,
        local,
        channel,
        &request,
        (ack_channel, &ack_key),
        StatusEnum::Ok,
        "",
        inbound_trace_id,
        obligation,
    )
    .await;
    if sent.is_err() && !attempted(obligation) {
        return sent.map(|()| Vec::new());
    }

    // From here the copy is hydrated and the acknowledgement attempted, so
    // what follows completes the committed state; a failure in it is
    // reported after that state's events, never answered a second time.

    #[cfg(feature = "logging")]
    tracing::info!(
        channel_id = channel.channel_id.0,
        from_replica_id,
        secret_id,
        version,
        is_install,
        helpers_in_secret = secret.helpers.len(),
        members_in_secret = secret.replicas.as_ref().map_or(0, |g| g.members.len()),
        secrets_in_secret = secret.secrets.len(),
        shares_count = shares.len(),
        "replica secret hydrated; ack sent"
    );

    let installed = if is_install {
        DeRecEvent::ReplicaSecretInstalled {
            channel_id: channel.channel_id,
            from_replica_id,
            author_replica_id,
            secret_id,
            version,
            secret,
            shares,
        }
    } else {
        DeRecEvent::ReplicaSecretReceived {
            channel_id: channel.channel_id,
            from_replica_id,
            author_replica_id,
            secret_id,
            version,
            secret,
            shares,
        }
    };

    // Teardown happens strictly after the acknowledgement above: dropping the
    // group key first would leave this device unable to encrypt its reply, so
    // the publisher's round would record a failure against a member that had
    // behaved correctly.
    match removal {
        RemovalOutcome::SelfRemoved => {
            let torn_down = unpairing::tear_down(stores, local).await;

            #[cfg(feature = "logging")]
            tracing::info!(
                secret_id,
                version,
                "left the replica group; partition dropped"
            );

            reported(
                obligation,
                vec![DeRecEvent::SelfRemovedFromGroup { version }],
                sent.and(torn_down),
            )
        }
        RemovalOutcome::Removed(ids) => {
            let mut events: Vec<DeRecEvent> = ids
                .into_iter()
                .map(|replica_id| DeRecEvent::ReplicaRemoved { replica_id })
                .collect();
            events.extend(promotion);
            events.push(installed);
            reported(obligation, events, sent)
        }
        RemovalOutcome::Nothing => {
            let mut events: Vec<DeRecEvent> = promotion.into_iter().collect();
            events.push(installed);
            reported(obligation, events, sent)
        }
    }
}

/// Answer a member's sync on `(channel, key)` with `status`.
///
/// Every member answers on the same group channel, so the response names
/// which member answered.
#[allow(clippy::too_many_arguments)]
async fn answer<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel: &ReplicaMember,
    request: &StoreShareRequestMessage,
    (ack_channel, ack_key): (ChannelId, &ChannelKey),
    status: StatusEnum,
    memo: &str,
    inbound_trace_id: u64,
    obligation: Option<&Obligation>,
) -> Result<()> {
    let timestamp = current_timestamp();
    let response = StoreShareResponseMessage {
        result: Some(DeRecResult {
            status: status as i32,
            memo: memo.to_owned(),
        }),
        version: request.version,
        timestamp: Some(timestamp),
        secret_id: request.secret_id,
        replica_id: local.replica_id.map(u64::from),
    };
    let envelope_bytes = DeRecMessageBuilder::channel()
        .channel_id(ack_channel)
        .timestamp(timestamp)
        .message_body(MessageBody::StoreShareResponse(response))
        .encrypt(ack_key)?
        .build()?
        .encode_to_vec();
    let envelope = apply_trace_id(&envelope_bytes, inbound_trace_id)?;
    // A reply-to is filtered through the transport policy before it stands
    // in for the member's recorded endpoint, the same rule every other
    // peer-supplied endpoint is held to; an offer with nothing left after
    // that is treated as no reply-to at all.
    let reply_to = filter_reply_to(local.policy, &reply_to_owned(request));
    let endpoint = if reply_to.is_empty() {
        channel.transports.to_vec()
    } else {
        reply_to
    };
    deliver(
        obligation,
        stores.transport,
        &endpoint,
        envelope,
        status,
        memo,
    )
    .await
}

/// Inbound `StoreShareResponse` on a **replica** channel — the source's
/// follow-up to a secret sync. Surface the peer's ack as
/// [`DeRecEvent::ReplicaSecretAcked`] so the app can decide whether to
/// retry / rebroadcast / report.
/// Surface a Destination's acknowledgement of a secret sync.
///
/// A `StoreShareResponse` missing its `result` is itself a protocol
/// violation, so a distinct out-of-range sentinel is reported rather
/// than `StatusEnum::Ok`, which would mislead the application into
/// believing the sync succeeded.
fn on_response(
    arrived_on: ChannelId,
    channel: &ReplicaMember,
    response: &StoreShareResponseMessage,
) -> Result<Vec<DeRecEvent>> {
    // Every member answers on the same channel, so the responder names
    // itself in the payload. Fall back to the channel's counterparty for
    // responders that predate the field.
    let from_replica_id = response.replica_id.unwrap_or(channel.replica_id.get());
    let (status, memo) = response
        .result
        .as_ref()
        .map(|r| (r.status, r.memo.clone()))
        .unwrap_or((-1, "response missing `result` field".to_owned()));

    // Acceptance and refusal are different events, mirroring the helper leg's
    // ShareConfirmed / ShareRejected split: the round accumulator moves a
    // member to `synced` on one and to `behind` on the other, and a
    // VERSION_CONFLICT here fails the round.
    if status == StatusEnum::Ok as i32 {
        Ok(vec![DeRecEvent::ReplicaSecretAcked {
            channel_id: arrived_on,
            from_replica_id,
            secret_id: response.secret_id,
            version: response.version,
            status,
            memo,
        }])
    } else {
        Ok(vec![DeRecEvent::ReplicaSyncRejected {
            replica_id: from_replica_id,
            secret_id: response.secret_id,
            version: response.version,
            status,
            memo,
        }])
    }
}

/// Report this device being promoted to the group's source by an arriving
/// roster, which happens when the previous source is removed.
///
/// Only the transition is reported: a device that was already the source and
/// still is has nothing to learn from a roster restating it. `was_source` must
/// be read before hydration, which overwrites the stored role.
fn promotion_event(local: &Local<'_>, was_source: bool, secret: &Secret) -> Option<DeRecEvent> {
    if was_source {
        return None;
    }
    let id = local.replica_id?;
    let now_source = secret.replicas.as_ref().is_some_and(|g| {
        g.members
            .iter()
            .any(|m| m.replica_id == id.get() && m.role == ReplicaRole::Source as i32)
    });
    now_source.then_some(DeRecEvent::ReplicaSourceChanged {
        replica_id: id.get(),
    })
}

#[cfg(test)]
mod tests {
    use crate::extensions::derec_result::DeRecResultExt as _;
    use crate::primitives::sharing::request;
    use crate::protocol::DeRecChannelStore;
    use crate::protocol::DeRecEvent;
    use crate::protocol::handlers::sharing::build_secret;
    use crate::protocol::keychain::KeyRingChain;
    use crate::protocol::tests::{InMemChannelStore, LocalFixture, StoreRig, run_async};
    use crate::protocol::types::{
        ChannelQuery, ChannelRecord, ChannelStatus, HelperChannel, HelperInfo, ReplicaFilter,
        ReplicaInfo, ReplicaMember, ReplicaRole, ReplicaSecretPayload, Replicas, Secret,
    };
    use crate::protocol::utils::reserved_keys::DEREC_PROTOCOL_VERSION_KEY;
    use crate::protocol_version;
    use crate::protocol_version::CURRENT;
    use crate::transport;
    use crate::types::{ChannelId, ReplicaId};
    use derec_proto::{
        DeRecResult, Protocol, SenderKind, StatusEnum, StoreShareRequestMessage,
        StoreShareResponseMessage, TransportProtocol,
    };
    use prost::Message;
    use std::collections::HashMap;

    /// A sender that is no member of any roster these tests hydrate.
    const NO_SENDER: ReplicaId = ReplicaId::new(0xDEAD).unwrap();

    const SECRET_ID: u64 = 0xB0B;
    const GROUP_CHANNEL: ChannelId = ChannelId(9001);

    fn endpoint(uri: &str) -> TransportProtocol {
        TransportProtocol {
            uri: uri.to_owned(),
            protocol: Protocol::Https as i32,
        }
    }

    async fn seed_member(
        channels: &mut InMemChannelStore,
        replica_id: u64,
        role: ReplicaRole,
        uri: &str,
    ) {
        channels
            .save(
                SECRET_ID,
                ChannelRecord::Replica(ReplicaMember {
                    channel_id: GROUP_CHANNEL,
                    replica_id: ReplicaId::new(replica_id).expect("non-zero replica id"),
                    transports: endpoint(uri).into(),
                    communication_info: current_version_info(),
                    role,
                    status: ChannelStatus::Paired,
                    created_at: 0,
                    handover_channel: None,
                }),
            )
            .await
            .expect("seed member");
    }

    /// What a peer speaking this device's version has stored, so an inbound
    /// message raises nothing.
    fn current_version_info() -> HashMap<String, String> {
        HashMap::from([(DEREC_PROTOCOL_VERSION_KEY.to_owned(), CURRENT.to_string())])
    }

    /// A Destination hydrating a roster uses each stored endpoint verbatim.
    ///
    /// The roster carries the protocol discriminant alongside the URI, so
    /// nothing is inferred here. That is the point: a roster that stored only
    /// a URI forced the discriminant to be reconstructed on every hydration,
    /// and the historical reconstruction hardcoded `Https` — producing
    /// `{grpcs://…, Https}` and silently unaddressing every gRPC peer.
    #[test]
    fn hydrate_uses_each_stored_endpoint_verbatim() {
        run_async(async {
            let lf = LocalFixture::new(SECRET_ID);
            use crate::protocol::DeRecChannelStore;
            use crate::protocol::types::{HelperInfo, ReplicaInfo, Replicas};

            const SECRET_ID: u64 = 0xD3_57;

            let secret = Secret {
                helpers: vec![
                    HelperInfo {
                        channel_id: 11,
                        transports: vec![TransportProtocol {
                            uri: "grpcs://helper.example:443".to_owned(),
                            protocol: Protocol::Grpc as i32,
                        }],
                        shared_key: vec![0xAA; 32],
                        communication_info: HashMap::new(),
                        weight: 1,
                        key_epoch: 0,
                    },
                    HelperInfo {
                        channel_id: 12,
                        transports: vec![TransportProtocol {
                            uri: "https://helper-b.example".to_owned(),
                            protocol: Protocol::Https as i32,
                        }],
                        shared_key: vec![0xAB; 32],
                        communication_info: HashMap::new(),
                        weight: 1,
                        key_epoch: 0,
                    },
                ],
                secrets: Vec::new(),
                replicas: Some(Replicas {
                    channel_id: 21,
                    members: vec![ReplicaInfo {
                        replica_id: 0xCAFE,
                        transports: vec![TransportProtocol {
                            uri: "grpcs://replica.example:443".to_owned(),
                            protocol: Protocol::Grpc as i32,
                        }],
                        role: ReplicaRole::Destination as i32,
                        communication_info: HashMap::new(),
                    }],
                    shared_key: vec![0xCC; 32],
                    key_epoch: 0,
                }),
                threshold: None,
            };

            let mut rig = StoreRig::new();

            super::hydrate(
                &mut rig.stores(),
                &lf.local(),
                (ChannelId(0), NO_SENDER),
                4,
                &super::check(&secret, &[]).expect("a well-formed roster"),
                String::new(),
                None,
            )
            .await
            .expect("a grpc roster must hydrate");

            let expected = [(11_u64, Protocol::Grpc), (12, Protocol::Https)];
            for (channel_id, protocol) in expected {
                let record = rig
                    .channels
                    .load(
                        SECRET_ID,
                        ChannelQuery::Helper {
                            channel_id: ChannelId(channel_id),
                        },
                    )
                    .await
                    .unwrap()
                    .expect("helper channel must be persisted");
                let ChannelRecord::Helper(record) = record else {
                    panic!("a helper query must never return a replica record");
                };
                assert_eq!(
                    record.transports[0].protocol, protocol as i32,
                    "helper {channel_id} must carry the protocol its URI scheme names"
                );
                for endpoint in &record.transports {
                    transport::TransportProtocol::try_from(endpoint)
                        .expect("every rehydrated endpoint must be self-consistent");
                }
            }

            let member = rig
                .channels
                .load(
                    SECRET_ID,
                    ChannelQuery::Replica {
                        channel_id: ChannelId(21),
                        replica_id: ReplicaId::new(0xCAFE).expect("non-zero replica id"),
                    },
                )
                .await
                .unwrap()
                .expect("group member must be persisted");
            let ChannelRecord::Replica(member) = member else {
                panic!("a replica query must never return a helper record");
            };
            assert_eq!(member.transports[0].protocol, Protocol::Grpc as i32);
        });
    }

    /// A copy comes from another device of the same user, so its endpoints
    /// are taken as written, the transport policy included; only the first
    /// endpoint of each protocol is kept, as a device serves one per
    /// protocol.
    #[test]
    fn a_copy_keeps_the_first_endpoint_of_each_protocol() {
        use crate::protocol::types::{HelperInfo, ReplicaInfo, Replicas};

        let plaintext = TransportProtocol {
            uri: "http://helper.example".to_owned(),
            protocol: Protocol::Https as i32,
        };
        let grpc = TransportProtocol {
            uri: "grpcs://helper.example:443".to_owned(),
            protocol: Protocol::Grpc as i32,
        };
        let mut listed = vec![plaintext.clone(), grpc.clone()];
        listed.extend((0..100).map(|i| TransportProtocol {
            uri: format!("https://10.0.0.{i}/"),
            protocol: Protocol::Https as i32,
        }));
        let secret = Secret {
            helpers: vec![HelperInfo {
                channel_id: 11,
                transports: listed.clone(),
                shared_key: vec![0xAA; 32],
                communication_info: HashMap::new(),
                weight: 1,
                key_epoch: 0,
            }],
            secrets: Vec::new(),
            replicas: Some(Replicas {
                channel_id: 21,
                members: vec![ReplicaInfo {
                    replica_id: 0xCAFE,
                    transports: listed,
                    role: ReplicaRole::Destination as i32,
                    communication_info: HashMap::new(),
                }],
                shared_key: vec![0xCC; 32],
                key_epoch: 0,
            }),
            threshold: None,
        };

        let checked = super::check(&secret, &[]).expect("the copy is accepted");

        let kept = vec![plaintext, grpc];
        assert_eq!(checked.helpers[0].transports.to_vec(), kept);
        let group = checked.group.expect("the group is kept");
        assert_eq!(group.members[0].transports.to_vec(), kept);
    }

    /// Hydrating a roster writes every channel record, helpers and members
    /// alike, in one channel-store call, and every key ring, the group's
    /// included, in one secret-store call.
    #[test]
    fn hydrate_writes_channels_and_key_rings_in_one_call_per_store() {
        run_async(async {
            use crate::extensions::secret_store::SecretStoreExt as _;
            use crate::protocol::types::{HelperInfo, ReplicaInfo, Replicas};
            let lf = LocalFixture::new(SECRET_ID);
            let helper = |channel_id: u64| HelperInfo {
                channel_id,
                transports: vec![endpoint("https://helper.example")],
                shared_key: vec![channel_id as u8; 32],
                communication_info: HashMap::new(),
                weight: 1,
                key_epoch: 0,
            };
            let secret = Secret {
                helpers: vec![helper(11), helper(12)],
                secrets: Vec::new(),
                replicas: Some(Replicas {
                    channel_id: 21,
                    members: vec![ReplicaInfo {
                        replica_id: 0xCAFE,
                        transports: vec![endpoint("https://replica.example")],
                        role: ReplicaRole::Destination as i32,
                        communication_info: HashMap::new(),
                    }],
                    shared_key: vec![0xCC; 32],
                    key_epoch: 0,
                }),
                threshold: None,
            };
            let mut rig = StoreRig::new();

            super::hydrate(
                &mut rig.stores(),
                &lf.local(),
                (ChannelId(0), NO_SENDER),
                4,
                &super::check(&secret, &[]).expect("a well-formed roster"),
                String::new(),
                None,
            )
            .await
            .expect("hydrates");

            assert_eq!(*rig.channels.save_calls.lock().unwrap(), 0);
            assert_eq!(*rig.channels.save_many_calls.lock().unwrap(), 1);
            assert_eq!(*rig.secrets.save_calls.lock().unwrap(), 0);
            assert_eq!(*rig.secrets.save_many_calls.lock().unwrap(), 1);
            assert_eq!(rig.channels.helper_rows.lock().unwrap().len(), 2);
            assert_eq!(rig.channels.member_rows.lock().unwrap().len(), 1);
            for channel_id in [11, 12, 21] {
                assert!(
                    rig.secrets
                        .key_ring(SECRET_ID, ChannelId(channel_id))
                        .await
                        .expect("read")
                        .is_some(),
                    "ring of {channel_id}"
                );
            }
        });
    }

    /// Hydration writes each Helper's roster weight into its channel, so a
    /// successor's publish gives it the same number of subshares. The
    /// protobuf default `0` comes from a sender that predates the field and
    /// reads as `1`.
    #[test]
    fn hydrate_writes_each_roster_weight_into_the_helper_channel() {
        run_async(async {
            use crate::protocol::types::{HelperInfo, ReplicaInfo, Replicas};
            let lf = LocalFixture::new(SECRET_ID);
            let helper = |channel_id, weight| HelperInfo {
                channel_id,
                transports: vec![endpoint("https://helper.example")],
                shared_key: vec![channel_id as u8; 32],
                communication_info: HashMap::new(),
                weight,
                key_epoch: 0,
            };
            let secret = Secret {
                helpers: vec![helper(11, 2), helper(12, 0)],
                secrets: Vec::new(),
                replicas: Some(Replicas {
                    channel_id: 21,
                    members: vec![ReplicaInfo {
                        replica_id: 0xCAFE,
                        transports: vec![endpoint("https://replica.example")],
                        role: ReplicaRole::Destination as i32,
                        communication_info: HashMap::new(),
                    }],
                    shared_key: vec![0xCC; 32],
                    key_epoch: 0,
                }),
                threshold: None,
            };
            let mut rig = StoreRig::new();

            super::hydrate(
                &mut rig.stores(),
                &lf.local(),
                (ChannelId(0), NO_SENDER),
                4,
                &super::check(&secret, &[]).expect("a well-formed roster"),
                String::new(),
                None,
            )
            .await
            .expect("hydrates");

            for (channel_id, expected) in [(11_u64, 2_u32), (12, 1)] {
                let record = rig
                    .channels
                    .load(
                        SECRET_ID,
                        ChannelQuery::Helper {
                            channel_id: ChannelId(channel_id),
                        },
                    )
                    .await
                    .unwrap()
                    .and_then(|r| r.as_helper().cloned())
                    .expect("helper channel persisted");
                assert_eq!(record.weight, expected, "helper {channel_id}");
            }
        });
    }

    /// A roster row older than the version already stored for the same peer
    /// does not lower it; a newer one raises it.
    #[test]
    fn hydrate_keeps_the_higher_stored_protocol_version() {
        run_async(async {
            const MEMBER: u64 = 0xCAFE;
            let lf = LocalFixture::new(SECRET_ID);
            let versioned = |version: &str| {
                HashMap::from([(DEREC_PROTOCOL_VERSION_KEY.to_owned(), version.to_owned())])
            };
            let mut rig = StoreRig::new();
            seed_member(
                &mut rig.channels,
                MEMBER,
                ReplicaRole::Destination,
                "https://replica.example",
            )
            .await;
            rig.channels
                .member_rows
                .lock()
                .unwrap()
                .get_mut(&(SECRET_ID, MEMBER))
                .unwrap()
                .communication_info = versioned("1.0");
            rig.channels
                .save(
                    SECRET_ID,
                    ChannelRecord::Helper(HelperChannel {
                        channel_id: ChannelId(11),
                        transports: endpoint("https://helper.example").into(),
                        communication_info: versioned("0.1"),
                        peer_role: SenderKind::Helper,
                        status: ChannelStatus::Paired,
                        created_at: 0,
                        weight: 1,
                    }),
                )
                .await
                .expect("seed helper");
            let secret = Secret {
                helpers: vec![HelperInfo {
                    channel_id: 11,
                    transports: vec![endpoint("https://helper.example")],
                    shared_key: vec![11; 32],
                    communication_info: versioned("1.0"),
                    weight: 1,
                    key_epoch: 0,
                }],
                secrets: Vec::new(),
                replicas: Some(Replicas {
                    channel_id: GROUP_CHANNEL.0,
                    members: vec![ReplicaInfo {
                        replica_id: MEMBER,
                        transports: vec![endpoint("https://replica.example")],
                        role: ReplicaRole::Destination as i32,
                        communication_info: versioned("0.1"),
                    }],
                    shared_key: vec![0xCC; 32],
                    key_epoch: 0,
                }),
                threshold: None,
            };

            super::hydrate(
                &mut rig.stores(),
                &lf.local(),
                (ChannelId(0), NO_SENDER),
                4,
                &super::check(&secret, &[]).expect("a well-formed roster"),
                String::new(),
                None,
            )
            .await
            .expect("hydrates");

            let member = rig.channels.member_rows.lock().unwrap()[&(SECRET_ID, MEMBER)].clone();
            assert_eq!(
                member.communication_info[DEREC_PROTOCOL_VERSION_KEY], "1.0",
                "the roster says 0.1, the stored row 1.0"
            );
            let helper = rig.channels.helper_rows.lock().unwrap()[&(SECRET_ID, 11)].clone();
            assert_eq!(
                helper.communication_info[DEREC_PROTOCOL_VERSION_KEY], "1.0",
                "the roster says 1.0, the stored row 0.1"
            );
        });
    }

    /// The tracking shares a Destination mirrors carry the subshare count of
    /// each share, as the Source's own copies do.
    #[test]
    fn hydrate_records_the_subshare_count_of_each_mirrored_share() {
        run_async(async {
            use crate::protocol::types::{ChannelShare, HelperInfo, ReplicaInfo, Replicas};
            use prost::Message as _;
            let lf = LocalFixture::new(SECRET_ID);
            let helper = |channel_id, weight| HelperInfo {
                channel_id,
                transports: vec![endpoint("https://helper.example")],
                shared_key: vec![channel_id as u8; 32],
                communication_info: HashMap::new(),
                weight,
                key_epoch: 0,
            };
            // The roster weights deliberately differ from the split weights
            // below: if `hydrate` read the subshare count off
            // `HelperInfo.weight` instead of the mirrored share's own bytes,
            // this would record 1 for both channels instead of 2 and 1.
            let secret = Secret {
                helpers: vec![helper(11, 1), helper(12, 1)],
                secrets: Vec::new(),
                replicas: Some(Replicas {
                    channel_id: 21,
                    members: vec![ReplicaInfo {
                        replica_id: 0xCAFE,
                        transports: vec![endpoint("https://replica.example")],
                        role: ReplicaRole::Destination as i32,
                        communication_info: HashMap::new(),
                    }],
                    shared_key: vec![0xCC; 32],
                    key_epoch: 0,
                }),
                threshold: None,
            };
            let split = request::split(
                &[(ChannelId(11), 2), (ChannelId(12), 1)],
                SECRET_ID,
                4,
                b"mirrored secret",
                3,
            )
            .expect("weighted split");
            let shares: Vec<ChannelShare> = split
                .shares
                .iter()
                .map(|(channel_id, committed)| ChannelShare {
                    channel_id: channel_id.0,
                    committed_share: committed.encode_to_vec(),
                })
                .collect();
            let mut rig = StoreRig::new();

            super::hydrate(
                &mut rig.stores(),
                &lf.local(),
                (ChannelId(0), NO_SENDER),
                4,
                &super::check(&secret, &shares).expect("a well-formed roster"),
                String::new(),
                None,
            )
            .await
            .expect("hydrates");

            for (channel_id, expected) in [(11_u64, 2_u32), (12, 1)] {
                let stored = rig
                    .shares
                    .data
                    .lock()
                    .unwrap()
                    .get(&(SECRET_ID, channel_id, 4))
                    .cloned()
                    .expect("mirrored tracking share");
                assert_eq!(stored.subshares, Some(expected), "helper {channel_id}");
            }
        });
    }

    /// Author attribution must come from the payload, not from whoever
    /// established the channel. Once a member admitted by a third party
    /// receives updates from every other member over one group channel,
    /// `channel.replica_id` names the admitter — not the writer — so
    /// reading it would misattribute every forwarded update.
    #[test]
    fn replica_ack_attributes_the_responder_from_the_payload() {
        run_async(async {
            const SECRET_ID: u64 = 0xA11CE;
            const CHANNEL_PEER: u64 = 1002;
            const ACTUAL_RESPONDER: u64 = 1003;

            let channel = ReplicaMember {
                channel_id: ChannelId(5001),
                // The member row the response arrived against is Alice-2 …
                replica_id: ReplicaId::new(CHANNEL_PEER).expect("non-zero replica id"),
                transports: TransportProtocol {
                    uri: "https://alice-2.example".to_owned(),
                    protocol: Protocol::Https as i32,
                }
                .into(),
                communication_info: HashMap::new(),
                status: ChannelStatus::Paired,
                created_at: 0,
                handover_channel: None,
                role: ReplicaRole::Destination,
            };

            let response = StoreShareResponseMessage {
                result: Some(DeRecResult::ok()),
                secret_id: SECRET_ID,
                version: 3,
                timestamp: None,
                // … but Alice-3 is the one answering.
                replica_id: Some(ACTUAL_RESPONDER),
            };

            let events = super::on_response(channel.channel_id, &channel, &response)
                .expect("ack is handled");

            match events.as_slice() {
                [
                    DeRecEvent::ReplicaSecretAcked {
                        from_replica_id, ..
                    },
                ] => assert_eq!(
                    *from_replica_id, ACTUAL_RESPONDER,
                    "the responder names itself; the channel's counterparty is not the author"
                ),
                other => panic!("expected a single ReplicaSecretAcked, got {other:?}"),
            }
        });
    }

    /// A second roster on a device that already holds the secret reports
    /// `ReplicaSecretReceived`, not `ReplicaSecretInstalled`.
    ///
    /// The distinction is the application's cue to run its first-install logic
    /// exactly once. It is decided by whether a user-secret snapshot exists,
    /// so it only holds if the answer is read from the partition the snapshot
    /// was written to.
    ///
    /// The destination here runs under a **different `secret_id` than the
    /// sender**, which is the arrangement that broke this: a destination is
    /// not required to have been configured with the owner's id, and reading
    /// the store under the wire id found nothing this device ever wrote, so
    /// every round reported a first install.
    #[test]
    fn a_second_roster_reports_received_not_installed() {
        run_async(async {
            use crate::protocol::types::{ReplicaInfo, Replicas};

            const OWNER: u64 = 1001;
            const SELF_ID: u64 = 1002;
            /// The sender's `secret_id`, deliberately not this device's.
            const WIRE_SECRET_ID: u64 = 0xC0FFEE;

            let lf = LocalFixture::with_replica(SECRET_ID, SELF_ID);
            let mut rig = StoreRig::new();
            seed_member(
                &mut rig.channels,
                OWNER,
                ReplicaRole::Source,
                "https://owner",
            )
            .await;
            seed_member(
                &mut rig.channels,
                SELF_ID,
                ReplicaRole::Destination,
                "https://self",
            )
            .await;

            let channel = rig
                .channels
                .load(
                    SECRET_ID,
                    ChannelQuery::Replica {
                        channel_id: GROUP_CHANNEL,
                        replica_id: ReplicaId::new(OWNER).expect("non-zero replica id"),
                    },
                )
                .await
                .expect("load")
                .and_then(|r| r.as_replica().cloned())
                .expect("seeded member");

            let roster = || Secret {
                helpers: Vec::new(),
                secrets: Vec::new(),
                replicas: Some(Replicas {
                    channel_id: GROUP_CHANNEL.0,
                    members: vec![
                        ReplicaInfo {
                            replica_id: OWNER,
                            transports: vec![endpoint("https://owner")],
                            role: ReplicaRole::Source as i32,
                            communication_info: HashMap::new(),
                        },
                        ReplicaInfo {
                            replica_id: SELF_ID,
                            transports: vec![endpoint("https://self")],
                            role: ReplicaRole::Destination as i32,
                            communication_info: HashMap::new(),
                        },
                    ],
                    shared_key: vec![0x42; 32],
                    key_epoch: 0,
                }),
                threshold: None,
            };

            let request = |version: u32| {
                let payload = ReplicaSecretPayload {
                    secret: Some(roster()),
                    shares: Vec::new(),
                    shared_key: Vec::new(),
                    version,
                    author_replica_id: None,
                };
                StoreShareRequestMessage {
                    secret_id: WIRE_SECRET_ID,
                    share: Message::encode_to_vec(&payload),
                    version,
                    version_description: String::new(),
                    share_algorithm: 0,
                    keep_version: 0,
                    replica_id: Some(OWNER),
                    reply_to_transports: Vec::new(),
                    timestamp: None,
                }
            };

            let first = super::on_request(
                &mut rig.stores(),
                &lf.local(),
                &channel,
                request(1),
                &crate::protocol::ChannelKey::new(
                    0,
                    (crate::types::SharedKey::new([0x11; 32])).clone(),
                ),
                7,
                None,
            )
            .await
            .expect("first roster");
            assert!(
                first
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::ReplicaSecretInstalled { .. })),
                "the first roster installs; got {first:?}"
            );

            let second = super::on_request(
                &mut rig.stores(),
                &lf.local(),
                &channel,
                request(2),
                &crate::protocol::ChannelKey::new(
                    0,
                    (crate::types::SharedKey::new([0x11; 32])).clone(),
                ),
                8,
                None,
            )
            .await
            .expect("second roster");
            assert!(
                second
                    .iter()
                    .any(|e| matches!(e, DeRecEvent::ReplicaSecretReceived { .. })),
                "a device that already holds the secret receives rather than installs; got {second:?}"
            );

            // The events still echo the sender's id, which is what names the
            // secret on the wire — only store access moved to the local one.
            let echoed = second.iter().find_map(|e| match e {
                DeRecEvent::ReplicaSecretReceived { secret_id, .. } => Some(*secret_id),
                _ => None,
            });
            assert_eq!(
                echoed,
                Some(WIRE_SECRET_ID),
                "the event echoes the inbound secret_id, not the local partition"
            );
        });
    }

    /// Replica A holds a version written by B; C writes the same version.
    mod author_tests {
        use super::super::on_request;
        use super::*;
        use crate::derec_message::extract_inner_message;
        use crate::extensions::channel_store::ChannelStoreExt as _;
        use crate::protocol::DeRecEvent;
        use crate::protocol::DeRecUserSecretStore;
        use crate::protocol::handlers::sharing::{build_catch_up_payload, hydrate_catch_up};
        use crate::protocol::types::{
            ReplicaInfo, ReplicaSecretPayload, Replicas, Secret, UserSecret,
        };
        use derec_proto::{DeRecMessage, MessageBody, StatusEnum, StoreShareRequestMessage};
        use std::collections::HashMap;

        const B: u64 = 1001;
        const A: u64 = 1002;
        const C: u64 = 1003;
        const GROUP_KEY: crate::types::SharedKey = crate::types::SharedKey::new([0x42; 32]);

        fn state(label: &str) -> Secret {
            let member = |replica_id, role: ReplicaRole| ReplicaInfo {
                replica_id,
                transports: vec![endpoint(&format!("https://m{replica_id}"))],
                role: role as i32,
                communication_info: HashMap::new(),
            };
            Secret {
                helpers: Vec::new(),
                secrets: vec![UserSecret {
                    id: vec![1],
                    name: label.to_owned(),
                    data: label.as_bytes().to_vec(),
                }],
                replicas: Some(Replicas {
                    channel_id: GROUP_CHANNEL.0,
                    members: vec![
                        member(B, ReplicaRole::Source),
                        member(A, ReplicaRole::Destination),
                        member(C, ReplicaRole::Destination),
                    ],
                    shared_key: GROUP_KEY.as_bytes().to_vec(),
                    key_epoch: 0,
                }),
                threshold: None,
            }
        }

        fn payload(version: u32, author: Option<u64>, label: &str) -> ReplicaSecretPayload {
            ReplicaSecretPayload {
                secret: Some(state(label)),
                shares: Vec::new(),
                shared_key: Vec::new(),
                version,
                author_replica_id: author,
            }
        }

        fn push(sender: u64, payload: &ReplicaSecretPayload) -> StoreShareRequestMessage {
            StoreShareRequestMessage {
                secret_id: SECRET_ID,
                share: payload.encode_to_vec(),
                version: payload.version,
                version_description: String::new(),
                share_algorithm: 0,
                keep_version: 0,
                replica_id: Some(sender),
                reply_to_transports: Vec::new(),
                timestamp: None,
            }
        }

        async fn rig_holding_b_v2() -> (LocalFixture, StoreRig) {
            let lf = LocalFixture::with_replica(SECRET_ID, A);
            let mut rig = StoreRig::new();
            for (id, role) in [
                (B, ReplicaRole::Source),
                (A, ReplicaRole::Destination),
                (C, ReplicaRole::Destination),
            ] {
                seed_member(&mut rig.channels, id, role, &format!("https://m{id}")).await;
            }
            let events = deliver(&mut rig, &lf, B, push(B, &payload(2, Some(B), "b"))).await;
            assert!(
                matches!(
                    events.as_slice(),
                    [DeRecEvent::ReplicaSecretInstalled { .. }]
                ),
                "{events:?}"
            );
            (lf, rig)
        }

        async fn deliver(
            rig: &mut StoreRig,
            lf: &LocalFixture,
            sender: u64,
            request: StoreShareRequestMessage,
        ) -> Vec<DeRecEvent> {
            let channel = rig
                .channels
                .load_replica_member(SECRET_ID, GROUP_CHANNEL, sender)
                .await
                .expect("seeded member");
            on_request(
                &mut rig.stores(),
                &lf.local(),
                &channel,
                request,
                &crate::protocol::ChannelKey::new(0, (GROUP_KEY).clone()),
                0,
                None,
            )
            .await
            .expect("a sync is handled")
        }

        fn last_answer(rig: &StoreRig) -> (i32, u32) {
            let envelope = rig
                .transport
                .sent_envelopes()
                .pop()
                .expect("an answer was sent");
            let msg = DeRecMessage::decode(envelope.as_slice()).expect("envelope decodes");
            match extract_inner_message(&msg.message, &GROUP_KEY).expect("answer decrypts") {
                MessageBody::StoreShareResponse(r) => (r.result.expect("result").status, r.version),
                other => panic!("expected a StoreShareResponse, got {other:?}"),
            }
        }

        async fn held(rig: &StoreRig) -> (u32, Option<u64>, String) {
            let snapshot = rig
                .user_secrets
                .load_latest(SECRET_ID)
                .await
                .expect("load")
                .expect("a snapshot is held");
            (
                snapshot.version,
                snapshot.author_replica_id,
                snapshot.secrets[0].name.clone(),
            )
        }

        #[test]
        fn a_rival_copy_of_the_held_version_is_a_conflict_and_writes_nothing() {
            run_async(async {
                let (lf, mut rig) = rig_holding_b_v2().await;

                let events = deliver(&mut rig, &lf, C, push(C, &payload(2, Some(C), "c"))).await;

                match events.as_slice() {
                    [
                        DeRecEvent::ReplicaVersionConflict {
                            from_replica_id,
                            version,
                            held_author_replica_id,
                            incoming_author_replica_id,
                            secret,
                            ..
                        },
                    ] => {
                        assert_eq!(*from_replica_id, C);
                        assert_eq!(*version, 2);
                        assert_eq!(*held_author_replica_id, Some(B));
                        assert_eq!(*incoming_author_replica_id, Some(C));
                        assert_eq!(secret.secrets[0].name, "c", "the incoming state");
                    }
                    other => panic!("expected one ReplicaVersionConflict, got {other:?}"),
                }
                assert_eq!(
                    last_answer(&rig),
                    (StatusEnum::VersionConflict as i32, 2),
                    "the publisher is told its copy was refused"
                );
                assert_eq!(held(&rig).await, (2, Some(B), "b".to_owned()));
            });
        }

        #[test]
        fn the_same_author_resending_its_version_is_acknowledged_without_rewriting() {
            run_async(async {
                let (lf, mut rig) = rig_holding_b_v2().await;

                let events =
                    deliver(&mut rig, &lf, B, push(B, &payload(2, Some(B), "b-again"))).await;

                assert!(
                    matches!(events.as_slice(), [DeRecEvent::NoOp]),
                    "{events:?}"
                );
                assert_eq!(last_answer(&rig), (StatusEnum::Ok as i32, 2));
                assert_eq!(held(&rig).await, (2, Some(B), "b".to_owned()));
            });
        }

        /// A device holding `v2` with no recorded author, as after a restore,
        /// installed through a catch-up whose payload names no author.
        async fn rig_holding_authorless_v2() -> (LocalFixture, StoreRig) {
            let lf = LocalFixture::with_replica(SECRET_ID, A);
            let mut rig = StoreRig::new();
            for (id, role) in [
                (B, ReplicaRole::Source),
                (A, ReplicaRole::Destination),
                (C, ReplicaRole::Destination),
            ] {
                seed_member(&mut rig.channels, id, role, &format!("https://m{id}")).await;
            }
            let events = catch_up(&mut rig, &lf, &payload(2, None, "b")).await;
            assert!(
                matches!(
                    events.as_slice(),
                    [DeRecEvent::ReplicaSecretInstalled { .. }]
                ),
                "{events:?}"
            );
            assert_eq!(held(&rig).await, (2, None, "b".to_owned()));
            (lf, rig)
        }

        async fn catch_up(
            rig: &mut StoreRig,
            lf: &LocalFixture,
            payload: &ReplicaSecretPayload,
        ) -> Vec<DeRecEvent> {
            hydrate_catch_up(
                &mut rig.stores(),
                &lf.local(),
                GROUP_CHANNEL,
                B,
                SECRET_ID,
                payload.version,
                &payload.encode_to_vec(),
            )
            .await
            .expect("a catch-up is handled")
        }

        /// A held version with no recorded author is identified by its user
        /// secrets: the same secrets pushed again are a re-send.
        #[test]
        fn the_same_secrets_resent_over_an_authorless_version_are_acknowledged() {
            run_async(async {
                let (lf, mut rig) = rig_holding_authorless_v2().await;

                let events = deliver(&mut rig, &lf, B, push(B, &payload(2, Some(B), "b"))).await;

                assert!(
                    matches!(events.as_slice(), [DeRecEvent::NoOp]),
                    "{events:?}"
                );
                assert_eq!(last_answer(&rig), (StatusEnum::Ok as i32, 2));
                assert_eq!(held(&rig).await, (2, None, "b".to_owned()));
            });
        }

        /// The same authorless catch-up answered twice is one version, not two.
        #[test]
        fn a_repeated_authorless_catch_up_is_not_a_conflict() {
            run_async(async {
                let (lf, mut rig) = rig_holding_authorless_v2().await;

                let events = catch_up(&mut rig, &lf, &payload(2, None, "b")).await;

                assert!(
                    matches!(events.as_slice(), [DeRecEvent::NoOp]),
                    "{events:?}"
                );
                assert_eq!(held(&rig).await, (2, None, "b".to_owned()));
            });
        }

        /// Different secrets at an authorless held version are still a rival
        /// copy, reported and not written.
        #[test]
        fn different_secrets_over_an_authorless_version_are_a_conflict() {
            run_async(async {
                let (lf, mut rig) = rig_holding_authorless_v2().await;

                let events = deliver(&mut rig, &lf, C, push(C, &payload(2, Some(C), "c"))).await;

                match events.as_slice() {
                    [
                        DeRecEvent::ReplicaVersionConflict {
                            held_author_replica_id,
                            incoming_author_replica_id,
                            ..
                        },
                    ] => {
                        assert_eq!(*held_author_replica_id, None);
                        assert_eq!(*incoming_author_replica_id, Some(C));
                    }
                    other => panic!("expected one ReplicaVersionConflict, got {other:?}"),
                }
                assert_eq!(last_answer(&rig), (StatusEnum::VersionConflict as i32, 2));
                assert_eq!(held(&rig).await, (2, None, "b".to_owned()));
            });
        }

        #[test]
        fn an_older_version_is_refused_and_writes_nothing() {
            run_async(async {
                let (lf, mut rig) = rig_holding_b_v2().await;

                let events = deliver(&mut rig, &lf, C, push(C, &payload(1, Some(C), "old"))).await;

                assert!(
                    matches!(events.as_slice(), [DeRecEvent::NoOp]),
                    "{events:?}"
                );
                assert_eq!(last_answer(&rig), (StatusEnum::VersionConflict as i32, 1));
                assert_eq!(held(&rig).await, (2, Some(B), "b".to_owned()));
            });
        }

        /// A copy at `u32::MAX` would leave this device unable to publish
        /// again, so it is refused and the held snapshot stays.
        #[test]
        fn a_push_at_the_last_version_is_refused_and_writes_nothing() {
            run_async(async {
                let (lf, mut rig) = rig_holding_b_v2().await;

                let events = deliver(
                    &mut rig,
                    &lf,
                    C,
                    push(C, &payload(u32::MAX, Some(C), "max")),
                )
                .await;

                assert!(
                    matches!(
                        events.as_slice(),
                        [DeRecEvent::ReplicaSecretRefused { version: u32::MAX, status, memo, .. }]
                            if *status == StatusEnum::FormatError as i32
                                && memo == super::super::LAST_VERSION.memo
                    ),
                    "{events:?}"
                );
                assert_eq!(
                    last_answer(&rig),
                    (StatusEnum::FormatError as i32, u32::MAX)
                );
                assert_eq!(held(&rig).await, (2, Some(B), "b".to_owned()));
            });
        }

        #[test]
        fn a_newer_version_is_applied_and_its_author_stored() {
            run_async(async {
                let (lf, mut rig) = rig_holding_b_v2().await;

                let events = deliver(&mut rig, &lf, C, push(C, &payload(3, Some(C), "c3"))).await;

                assert!(
                    matches!(
                        events.as_slice(),
                        [DeRecEvent::ReplicaSecretReceived {
                            from_replica_id: C,
                            author_replica_id: Some(C),
                            version: 3,
                            ..
                        }]
                    ),
                    "{events:?}"
                );
                assert_eq!(held(&rig).await, (3, Some(C), "c3".to_owned()));
            });
        }

        #[test]
        fn a_push_that_does_not_name_its_author_is_attributed_to_its_sender() {
            run_async(async {
                let (lf, mut rig) = rig_holding_b_v2().await;

                let events = deliver(&mut rig, &lf, C, push(C, &payload(3, None, "c3"))).await;

                assert!(
                    matches!(
                        events.as_slice(),
                        [DeRecEvent::ReplicaSecretReceived {
                            author_replica_id: Some(C),
                            ..
                        }]
                    ),
                    "{events:?}"
                );
                assert_eq!(held(&rig).await.1, Some(C));
            });
        }

        /// A catch-up is answered by whichever member is asked, so the
        /// responder is not the author. The payload is what names it.
        #[test]
        fn a_pulled_copy_keeps_its_original_author() {
            run_async(async {
                let (lf, mut rig) = rig_holding_b_v2().await;

                let events = hydrate_catch_up(
                    &mut rig.stores(),
                    &lf.local(),
                    GROUP_CHANNEL,
                    C,
                    SECRET_ID,
                    3,
                    &payload(3, Some(B), "b3").encode_to_vec(),
                )
                .await
                .expect("catch-up hydrates");

                assert!(
                    matches!(
                        events.as_slice(),
                        [DeRecEvent::ReplicaSecretReceived {
                            from_replica_id: C,
                            author_replica_id: Some(B),
                            ..
                        }]
                    ),
                    "{events:?}"
                );
                assert_eq!(held(&rig).await, (3, Some(B), "b3".to_owned()));
            });
        }

        #[test]
        fn a_pulled_rival_copy_is_a_conflict_and_writes_nothing() {
            run_async(async {
                let (lf, mut rig) = rig_holding_b_v2().await;

                let events = hydrate_catch_up(
                    &mut rig.stores(),
                    &lf.local(),
                    GROUP_CHANNEL,
                    B,
                    SECRET_ID,
                    2,
                    &payload(2, Some(C), "c").encode_to_vec(),
                )
                .await
                .expect("catch-up is handled");

                assert!(
                    matches!(
                        events.as_slice(),
                        [DeRecEvent::ReplicaVersionConflict {
                            held_author_replica_id: Some(B),
                            incoming_author_replica_id: Some(C),
                            ..
                        }]
                    ),
                    "{events:?}"
                );
                assert_eq!(held(&rig).await, (2, Some(B), "b".to_owned()));
            });
        }

        /// A member serving a catch-up names the author it stored, not
        /// itself, so the asker records who actually wrote the version.
        #[test]
        fn a_catch_up_answer_names_the_stored_author() {
            run_async(async {
                let (lf, mut rig) = rig_holding_b_v2().await;

                let payload = build_catch_up_payload(&mut rig.stores(), &lf.local())
                    .await
                    .expect("payload builds")
                    .expect("a snapshot is held");

                assert_eq!(payload.version, 2);
                assert_eq!(payload.author_replica_id, Some(B));
            });
        }
    }

    /// A Destination that receives the per-helper share map must keep it as
    /// owner-side tracking shares, or it can never verify what those helpers
    /// hold: `on_response` in the verification handler reads the committed
    /// share for `(channel_id, version)` and has nothing to hash against.
    #[test]
    fn a_received_share_map_is_stored_for_verification() {
        run_async(async {
            use crate::protocol::DeRecShareStore as _;
            use crate::protocol::types::{ChannelShare, HelperInfo, ReplicaInfo, Replicas};

            const OWNER: u64 = 1001;
            const SELF_ID: u64 = 1002;
            const HELPER_CHANNEL: u64 = 77;
            const VERSION: u32 = 3;

            let split = request::split(
                &[
                    (ChannelId(HELPER_CHANNEL), 1),
                    (ChannelId(HELPER_CHANNEL + 1), 1),
                ],
                SECRET_ID,
                VERSION,
                b"the secret",
                2,
            )
            .expect("split secret");
            let committed = Message::encode_to_vec(
                split
                    .shares
                    .get(&ChannelId(HELPER_CHANNEL))
                    .expect("share for helper"),
            );
            let other_committed = Message::encode_to_vec(
                split
                    .shares
                    .get(&ChannelId(HELPER_CHANNEL + 1))
                    .expect("share for the other helper"),
            );

            let lf = LocalFixture::with_replica(SECRET_ID, SELF_ID);
            let mut rig = StoreRig::new();
            seed_member(
                &mut rig.channels,
                OWNER,
                ReplicaRole::Source,
                "https://owner",
            )
            .await;
            seed_member(
                &mut rig.channels,
                SELF_ID,
                ReplicaRole::Destination,
                "https://self",
            )
            .await;

            let channel = rig
                .channels
                .load(
                    SECRET_ID,
                    ChannelQuery::Replica {
                        channel_id: GROUP_CHANNEL,
                        replica_id: ReplicaId::new(OWNER).expect("non-zero replica id"),
                    },
                )
                .await
                .expect("load")
                .and_then(|r| r.as_replica().cloned())
                .expect("seeded member");

            let payload = ReplicaSecretPayload {
                secret: Some(Secret {
                    helpers: vec![
                        HelperInfo {
                            channel_id: HELPER_CHANNEL,
                            transports: vec![endpoint("https://helper")],
                            shared_key: vec![0xAA; 32],
                            communication_info: HashMap::new(),
                            weight: 1,
                            key_epoch: 0,
                        },
                        HelperInfo {
                            channel_id: HELPER_CHANNEL + 1,
                            transports: vec![endpoint("https://other-helper")],
                            shared_key: vec![0xBB; 32],
                            communication_info: HashMap::new(),
                            weight: 1,
                            key_epoch: 0,
                        },
                    ],
                    secrets: Vec::new(),
                    replicas: Some(Replicas {
                        channel_id: GROUP_CHANNEL.0,
                        members: vec![
                            ReplicaInfo {
                                replica_id: OWNER,
                                transports: vec![endpoint("https://owner")],
                                role: ReplicaRole::Source as i32,
                                communication_info: HashMap::new(),
                            },
                            ReplicaInfo {
                                replica_id: SELF_ID,
                                transports: vec![endpoint("https://self")],
                                role: ReplicaRole::Destination as i32,
                                communication_info: HashMap::new(),
                            },
                        ],
                        shared_key: vec![0x42; 32],
                        key_epoch: 0,
                    }),
                    threshold: None,
                }),
                shares: vec![
                    ChannelShare {
                        channel_id: HELPER_CHANNEL,
                        committed_share: committed.clone(),
                    },
                    ChannelShare {
                        channel_id: HELPER_CHANNEL + 1,
                        committed_share: other_committed.clone(),
                    },
                ],
                shared_key: Vec::new(),
                version: VERSION,
                author_replica_id: None,
            };

            let request = StoreShareRequestMessage {
                secret_id: SECRET_ID,
                share: Message::encode_to_vec(&payload),
                version: VERSION,
                version_description: String::new(),
                share_algorithm: 0,
                keep_version: 0,
                replica_id: Some(OWNER),
                reply_to_transports: Vec::new(),
                timestamp: None,
            };

            super::on_request(
                &mut rig.stores(),
                &lf.local(),
                &channel,
                request,
                &crate::protocol::ChannelKey::new(
                    0,
                    (crate::types::SharedKey::new([0x11; 32])).clone(),
                ),
                7,
                None,
            )
            .await
            .expect("the sync must be accepted");

            let stored = rig
                .shares
                .load(SECRET_ID, ChannelId(HELPER_CHANNEL), &[VERSION])
                .await
                .expect("share store must answer");

            assert_eq!(
                stored.len(),
                1,
                "the mirrored share map must land in the share store, or verification \
                 of this helper has nothing to check against"
            );
            assert_eq!(
                stored[0].bytes, committed,
                "the tracked bytes must be the same CommittedDeRecShare the helper \
                 received, since that is what the helper hashes"
            );
            let other = rig
                .shares
                .load(SECRET_ID, ChannelId(HELPER_CHANNEL + 1), &[VERSION])
                .await
                .expect("share store must answer");
            assert_eq!(other.len(), 1);
            assert_eq!(other[0].bytes, other_committed);
            assert_eq!(
                (
                    *rig.shares.save_calls.lock().unwrap(),
                    *rig.shares.save_many_calls.lock().unwrap()
                ),
                (0, 1),
                "every tracking share is written in one call"
            );
        });
    }

    /// A share naming a channel the roster does not list is refused.
    ///
    /// Storing it would file a tracking share against a Helper this device has
    /// no channel or key for — unreachable, unverifiable, and indistinguishable
    /// afterwards from a Helper that simply went quiet. The roster is
    /// authoritative, so the disagreement belongs to the payload.
    #[test]
    fn a_share_map_naming_an_unknown_channel_is_refused() {
        run_async(async {
            use crate::protocol::types::{ChannelShare, HelperInfo, ReplicaInfo, Replicas};

            const OWNER: u64 = 1001;
            const SELF_ID: u64 = 1002;

            let lf = LocalFixture::with_replica(SECRET_ID, SELF_ID);
            let mut rig = StoreRig::new();
            seed_member(
                &mut rig.channels,
                OWNER,
                ReplicaRole::Source,
                "https://owner",
            )
            .await;
            let channel = rig
                .channels
                .load(
                    SECRET_ID,
                    ChannelQuery::Replica {
                        channel_id: GROUP_CHANNEL,
                        replica_id: ReplicaId::new(OWNER).expect("non-zero replica id"),
                    },
                )
                .await
                .expect("load")
                .and_then(|r| r.as_replica().cloned())
                .expect("seeded member");

            let payload = ReplicaSecretPayload {
                secret: Some(Secret {
                    helpers: vec![HelperInfo {
                        channel_id: 77,
                        transports: vec![endpoint("https://helper")],
                        shared_key: vec![0xAA; 32],
                        communication_info: HashMap::new(),
                        weight: 1,
                        key_epoch: 0,
                    }],
                    secrets: Vec::new(),
                    replicas: Some(Replicas {
                        channel_id: GROUP_CHANNEL.0,
                        members: vec![ReplicaInfo {
                            replica_id: OWNER,
                            transports: vec![endpoint("https://owner")],
                            role: ReplicaRole::Source as i32,
                            communication_info: HashMap::new(),
                        }],
                        shared_key: vec![0x42; 32],
                        key_epoch: 0,
                    }),
                    threshold: None,
                }),
                // 78 is in nobody's roster.
                shares: vec![ChannelShare {
                    channel_id: 78,
                    committed_share: vec![0x01],
                }],
                shared_key: Vec::new(),
                version: 1,
                author_replica_id: None,
            };

            let events = super::on_request(
                &mut rig.stores(),
                &lf.local(),
                &channel,
                StoreShareRequestMessage {
                    secret_id: SECRET_ID,
                    share: Message::encode_to_vec(&payload),
                    version: 1,
                    version_description: String::new(),
                    share_algorithm: 0,
                    keep_version: 0,
                    replica_id: Some(OWNER),
                    reply_to_transports: Vec::new(),
                    timestamp: None,
                },
                &crate::protocol::ChannelKey::new(
                    0,
                    (crate::types::SharedKey::new([0x11; 32])).clone(),
                ),
                7,
                None,
            )
            .await
            .expect("a refusal is an outcome, not an error");
            assert!(
                matches!(
                    events.as_slice(),
                    [DeRecEvent::ReplicaSecretRefused { status, memo, .. }]
                        if *status == StatusEnum::FormatError as i32
                            && memo.contains("absent from the roster")
                ),
                "got {events:?}"
            );
            assert!(
                rig.channels.helper_rows.lock().unwrap().is_empty(),
                "the roster's helpers are not written either"
            );
        });
    }

    /// Send this device a roster whose helper and member carry the given
    /// endpoints, and return what it reports.
    async fn receive_roster(
        rig: &mut StoreRig,
        helper_transports: Vec<TransportProtocol>,
        member_transports: Vec<TransportProtocol>,
    ) -> Vec<DeRecEvent> {
        use crate::protocol::types::{HelperInfo, ReplicaInfo, Replicas};

        const OWNER: u64 = 1001;
        const SELF_ID: u64 = 1002;

        let lf = LocalFixture::with_replica(SECRET_ID, SELF_ID);
        seed_member(
            &mut rig.channels,
            OWNER,
            ReplicaRole::Source,
            "https://owner",
        )
        .await;
        let channel = rig
            .channels
            .load(
                SECRET_ID,
                ChannelQuery::Replica {
                    channel_id: GROUP_CHANNEL,
                    replica_id: ReplicaId::new(OWNER).expect("non-zero replica id"),
                },
            )
            .await
            .expect("load")
            .and_then(|r| r.as_replica().cloned())
            .expect("seeded member");

        let payload = ReplicaSecretPayload {
            secret: Some(Secret {
                helpers: vec![HelperInfo {
                    channel_id: 77,
                    transports: helper_transports,
                    shared_key: vec![0xAA; 32],
                    communication_info: HashMap::new(),
                    weight: 1,
                    key_epoch: 0,
                }],
                secrets: Vec::new(),
                replicas: Some(Replicas {
                    channel_id: GROUP_CHANNEL.0,
                    members: vec![ReplicaInfo {
                        replica_id: OWNER,
                        transports: member_transports,
                        role: ReplicaRole::Source as i32,
                        communication_info: HashMap::new(),
                    }],
                    shared_key: vec![0x42; 32],
                    key_epoch: 0,
                }),
                threshold: None,
            }),
            shares: Vec::new(),
            shared_key: Vec::new(),
            version: 1,
            author_replica_id: None,
        };

        super::on_request(
            &mut rig.stores(),
            &lf.local(),
            &channel,
            StoreShareRequestMessage {
                secret_id: SECRET_ID,
                share: Message::encode_to_vec(&payload),
                version: 1,
                version_description: String::new(),
                share_algorithm: 0,
                keep_version: 0,
                replica_id: Some(OWNER),
                reply_to_transports: Vec::new(),
                timestamp: None,
            },
            &crate::protocol::ChannelKey::new(0, crate::types::SharedKey::new([0x11; 32])),
            7,
            None,
        )
        .await
        .expect("a refusal is an outcome, not an error")
    }

    /// A roster helper with no endpoint is refused: its channel would look
    /// paired and be unreachable, and the record could not be read back.
    #[test]
    fn a_roster_helper_with_no_endpoint_is_refused() {
        run_async(async {
            let mut rig = StoreRig::new();

            let events =
                receive_roster(&mut rig, Vec::new(), vec![endpoint("https://owner")]).await;

            assert!(
                matches!(
                    events.as_slice(),
                    [DeRecEvent::ReplicaSecretRefused { status, .. }]
                        if *status == StatusEnum::FormatError as i32
                ),
                "got {events:?}"
            );
            assert!(rig.channels.helper_rows.lock().unwrap().is_empty());
        });
    }

    /// A roster member with no endpoint is refused, for the same reason.
    #[test]
    fn a_roster_member_with_no_endpoint_is_refused() {
        run_async(async {
            let mut rig = StoreRig::new();

            let events =
                receive_roster(&mut rig, vec![endpoint("https://helper")], Vec::new()).await;

            assert!(
                matches!(
                    events.as_slice(),
                    [DeRecEvent::ReplicaSecretRefused { status, .. }]
                        if *status == StatusEnum::FormatError as i32
                ),
                "got {events:?}"
            );
            assert!(rig.channels.helper_rows.lock().unwrap().is_empty());
        });
    }

    /// A payload whose own version contradicts the request's is refused.
    ///
    /// On a push the sender writes both, so a disagreement leaves no way to
    /// say which version the share map belongs to. Filing it under either
    /// guess would key a Helper's share to a version it may never have held.
    #[test]
    fn a_payload_version_disagreeing_with_the_request_is_refused() {
        run_async(async {
            use crate::protocol::types::{ReplicaInfo, Replicas};

            const OWNER: u64 = 1001;
            const SELF_ID: u64 = 1002;

            let lf = LocalFixture::with_replica(SECRET_ID, SELF_ID);
            let mut rig = StoreRig::new();
            seed_member(
                &mut rig.channels,
                OWNER,
                ReplicaRole::Source,
                "https://owner",
            )
            .await;
            let channel = rig
                .channels
                .load(
                    SECRET_ID,
                    ChannelQuery::Replica {
                        channel_id: GROUP_CHANNEL,
                        replica_id: ReplicaId::new(OWNER).expect("non-zero replica id"),
                    },
                )
                .await
                .expect("load")
                .and_then(|r| r.as_replica().cloned())
                .expect("seeded member");

            let payload = ReplicaSecretPayload {
                secret: Some(Secret {
                    helpers: Vec::new(),
                    secrets: Vec::new(),
                    replicas: Some(Replicas {
                        channel_id: GROUP_CHANNEL.0,
                        members: vec![ReplicaInfo {
                            replica_id: OWNER,
                            transports: vec![endpoint("https://owner")],
                            role: ReplicaRole::Source as i32,
                            communication_info: HashMap::new(),
                        }],
                        shared_key: vec![0x42; 32],
                        key_epoch: 0,
                    }),
                    threshold: None,
                }),
                shares: Vec::new(),
                shared_key: Vec::new(),
                // The envelope says 5.
                version: 4,
                author_replica_id: None,
            };

            let events = super::on_request(
                &mut rig.stores(),
                &lf.local(),
                &channel,
                StoreShareRequestMessage {
                    secret_id: SECRET_ID,
                    share: Message::encode_to_vec(&payload),
                    version: 5,
                    version_description: String::new(),
                    share_algorithm: 0,
                    keep_version: 0,
                    replica_id: Some(OWNER),
                    reply_to_transports: Vec::new(),
                    timestamp: None,
                },
                &crate::protocol::ChannelKey::new(
                    0,
                    (crate::types::SharedKey::new([0x11; 32])).clone(),
                ),
                7,
                None,
            )
            .await
            .expect("a refusal is an outcome, not an error");
            assert!(
                matches!(
                    events.as_slice(),
                    [DeRecEvent::ReplicaSecretRefused { status, memo, .. }]
                        if *status == StatusEnum::FormatError as i32
                            && memo.contains("version disagrees")
                ),
                "got {events:?}"
            );
        });
    }

    /// A destination refusing a group member's copy of the secret.
    ///
    /// Driven through `process()` so the refusal is checked against both
    /// settings of `auto_respond_on_failure`: the answer must not depend on
    /// it, and the batch's events must not be lost to an error.
    mod refused_payload_tests {
        use super::super::on_response;
        use super::*;
        use crate::derec_message::{DeRecMessageBuilder, current_timestamp, extract_inner_message};
        use crate::primitives::sharing::request;
        use crate::protocol::DeRecSecretStore as _;
        use crate::protocol::builder::DeRecProtocolBuilder;
        use crate::protocol::tests::{
            InMemSecretStore, InMemShareStore, InMemStateStore, InMemUserSecretStore,
            RecordingTransport,
        };
        use crate::protocol::types::{
            ChannelShare, HelperInfo, ReplicaInfo, ReplicaSecretPayload, Replicas, Secret,
        };
        use crate::protocol::{DeRecEvent, DeRecFlow, DeRecProtocol, SecretKind, SecretValue};
        use derec_proto::{
            CommittedDeRecShare, DeRecMessage, MessageBody, StatusEnum, StoreShareResponseMessage,
        };
        use std::collections::HashMap;

        const SOURCE: u64 = 1001;
        const SELF_ID: u64 = 1002;
        const GROUP_KEY: crate::types::SharedKey = crate::types::SharedKey::new([0x42; 32]);
        const HELPER_CHANNEL: u64 = 77;
        const VERSION: u32 = 1;

        type Destination = DeRecProtocol<
            InMemChannelStore,
            InMemShareStore,
            InMemSecretStore,
            InMemUserSecretStore,
            InMemStateStore,
            RecordingTransport,
        >;

        struct Rig {
            protocol: Destination,
            channels: InMemChannelStore,
            shares: InMemShareStore,
            secrets: InMemSecretStore,
            user_secrets: InMemUserSecretStore,
            transport: RecordingTransport,
        }

        async fn destination(auto_respond: bool) -> Rig {
            let mut channels = InMemChannelStore::default();
            let mut secrets = InMemSecretStore::default();
            seed_member(&mut channels, SOURCE, ReplicaRole::Source, "https://source").await;
            seed_member(
                &mut channels,
                SELF_ID,
                ReplicaRole::Destination,
                "https://self",
            )
            .await;
            secrets
                .save(SECRET_ID, GROUP_CHANNEL, SecretValue::SharedKey(GROUP_KEY))
                .await
                .expect("seed group key");
            let shares = InMemShareStore::default();
            let user_secrets = InMemUserSecretStore::default();
            let transport = RecordingTransport::default();
            let protocol = DeRecProtocolBuilder::new(SECRET_ID)
                .with_channel_store(channels.clone())
                .with_share_store(shares.clone())
                .with_secret_store(secrets.clone())
                .with_user_secret_store(user_secrets.clone())
                .with_transport(transport.clone())
                .with_state_store(InMemStateStore)
                .with_own_transports(["https://self"])
                .with_threshold(2)
                .with_replica_id(SELF_ID)
                .with_auto_respond_on_failure(auto_respond)
                .build()
                .expect("test protocol builds");
            Rig {
                protocol,
                channels,
                shares,
                secrets,
                user_secrets,
                transport,
            }
        }

        fn roster(helper_channels: &[u64]) -> Secret {
            let member = |replica_id, role: ReplicaRole, uri: &str| ReplicaInfo {
                replica_id,
                transports: vec![endpoint(uri)],
                role: role as i32,
                communication_info: HashMap::new(),
            };
            Secret {
                helpers: helper_channels
                    .iter()
                    .map(|&channel_id| HelperInfo {
                        channel_id,
                        transports: vec![endpoint("https://helper")],
                        shared_key: vec![0xAA; 32],
                        communication_info: HashMap::new(),
                        weight: 1,
                        key_epoch: 0,
                    })
                    .collect(),
                secrets: Vec::new(),
                replicas: Some(Replicas {
                    channel_id: GROUP_CHANNEL.0,
                    members: vec![
                        member(SOURCE, ReplicaRole::Source, "https://source"),
                        member(SELF_ID, ReplicaRole::Destination, "https://self"),
                    ],
                    shared_key: GROUP_KEY.as_bytes().to_vec(),
                    key_epoch: 0,
                }),
                threshold: None,
            }
        }

        /// The committed share a Helper on [`HELPER_CHANNEL`] was given.
        fn committed_share() -> CommittedDeRecShare {
            let split = request::split(
                &[
                    (ChannelId(HELPER_CHANNEL), 1),
                    (ChannelId(HELPER_CHANNEL + 1), 1),
                ],
                SECRET_ID,
                VERSION,
                b"the secret",
                2,
            )
            .expect("split secret");
            split
                .shares
                .get(&ChannelId(HELPER_CHANNEL))
                .expect("share for helper")
                .clone()
        }

        fn payload(helper_channels: &[u64], shares: Vec<ChannelShare>) -> Vec<u8> {
            ReplicaSecretPayload {
                secret: Some(roster(helper_channels)),
                shares,
                shared_key: Vec::new(),
                version: VERSION,
                author_replica_id: Some(SOURCE),
            }
            .encode_to_vec()
        }

        fn push(share: Vec<u8>) -> Vec<u8> {
            let timestamp = current_timestamp();
            DeRecMessageBuilder::channel()
                .channel_id(GROUP_CHANNEL)
                .timestamp(timestamp)
                .message_body(MessageBody::StoreShareRequest(
                    derec_proto::StoreShareRequestMessage {
                        secret_id: SECRET_ID,
                        share,
                        version: VERSION,
                        replica_id: Some(SOURCE),
                        timestamp: Some(timestamp),
                        ..Default::default()
                    },
                ))
                .encrypt(&crate::types::ChannelKey::new(0, GROUP_KEY.clone()))
                .expect("encrypt")
                .build()
                .expect("build")
                .encode_to_vec()
        }

        /// Bytes that are not a `ReplicaSecretPayload`.
        fn undecodable() -> Vec<u8> {
            b"not a payload".to_vec()
        }

        /// A share map naming a Helper the roster does not list.
        fn unknown_channel() -> Vec<u8> {
            payload(
                &[HELPER_CHANNEL],
                vec![ChannelShare {
                    channel_id: HELPER_CHANNEL + 1,
                    committed_share: committed_share().encode_to_vec(),
                }],
            )
        }

        /// A committed share whose Merkle path does not lead to its
        /// commitment.
        fn unverifiable_share() -> Vec<u8> {
            let mut share = committed_share();
            share.merkle_path[0].hash[0] ^= 0xFF;
            payload(
                &[HELPER_CHANNEL],
                vec![ChannelShare {
                    channel_id: HELPER_CHANNEL,
                    committed_share: share.encode_to_vec(),
                }],
            )
        }

        /// The one answer sent, decrypted.
        fn answer(rig: &Rig) -> StoreShareResponseMessage {
            let sent = rig.transport.sent_envelopes();
            assert_eq!(sent.len(), 1, "exactly one answer is sent to the publisher");
            let msg = DeRecMessage::decode(sent[0].as_slice()).expect("envelope decodes");
            match extract_inner_message(&msg.message, &GROUP_KEY).expect("answer decrypts") {
                MessageBody::StoreShareResponse(r) => r,
                other => panic!("expected a StoreShareResponse, got {other:?}"),
            }
        }

        async fn assert_refused(share: Vec<u8>, expected: StatusEnum) {
            for auto_respond in [true, false] {
                let mut rig = destination(auto_respond).await;
                let secrets_before = rig.secrets.data.lock().unwrap().len();

                let events = rig
                    .protocol
                    .process(&push(share.clone()))
                    .await
                    .expect("a refused copy is an outcome, not an error");

                let memo = match events.as_slice() {
                    [
                        DeRecEvent::ReplicaSecretRefused {
                            channel_id,
                            from_replica_id,
                            secret_id,
                            version,
                            status,
                            memo,
                        },
                    ] => {
                        assert_eq!(*channel_id, GROUP_CHANNEL);
                        assert_eq!(*from_replica_id, SOURCE);
                        assert_eq!(*secret_id, SECRET_ID);
                        assert_eq!(*version, VERSION);
                        assert_eq!(*status, expected as i32, "auto_respond={auto_respond}");
                        assert!(!memo.is_empty());
                        memo.clone()
                    }
                    other => panic!(
                        "expected one ReplicaSecretRefused (auto_respond={auto_respond}), \
                         got {other:?}"
                    ),
                };

                let response = answer(&rig);
                let result = response.result.clone().expect("result");
                assert_eq!(
                    result.status, expected as i32,
                    "auto_respond={auto_respond}"
                );
                assert_eq!(result.memo, memo, "the publisher is told the same reason");
                assert_eq!(response.version, VERSION);

                assert!(
                    rig.channels.helper_rows.lock().unwrap().is_empty(),
                    "no helper channel is written"
                );
                assert_eq!(
                    rig.channels.member_rows.lock().unwrap().len(),
                    2,
                    "no member is written"
                );
                assert_eq!(
                    rig.secrets.data.lock().unwrap().len(),
                    secrets_before,
                    "no key is written"
                );
                assert!(
                    rig.shares.data.lock().unwrap().is_empty(),
                    "no tracking share is written"
                );
                assert!(
                    rig.user_secrets.data.lock().unwrap().is_empty(),
                    "no snapshot is written"
                );

                // The publisher reads the answer as a refusal of its sync.
                let responder = ReplicaMember {
                    channel_id: GROUP_CHANNEL,
                    replica_id: ReplicaId::new(SELF_ID).expect("non-zero replica id"),
                    transports: endpoint("https://self").into(),
                    communication_info: HashMap::new(),
                    role: ReplicaRole::Destination,
                    status: ChannelStatus::Paired,
                    created_at: 0,
                    handover_channel: None,
                };
                let seen = on_response(GROUP_CHANNEL, &responder, &response)
                    .expect("the answer is handled");
                assert!(
                    matches!(
                        seen.as_slice(),
                        [DeRecEvent::ReplicaSyncRejected { replica_id: SELF_ID, version: VERSION, status, .. }]
                            if *status == expected as i32
                    ),
                    "got {seen:?}"
                );
            }
        }

        #[test]
        fn an_undecodable_payload_is_refused_as_a_format_error() {
            run_async(assert_refused(undecodable(), StatusEnum::FormatError));
        }

        #[test]
        fn a_share_map_naming_an_unlisted_helper_is_refused_before_anything_is_written() {
            run_async(assert_refused(unknown_channel(), StatusEnum::FormatError));
        }

        #[test]
        fn a_share_that_does_not_verify_is_refused_before_anything_is_written() {
            run_async(assert_refused(
                unverifiable_share(),
                StatusEnum::VerificationFailed,
            ));
        }

        /// A roster whose threshold is below 2 is malformed.
        #[test]
        fn a_roster_threshold_below_two_is_refused_as_a_format_error() {
            let mut secret = roster(&[HELPER_CHANNEL]);
            secret.threshold = Some(1);
            let share = ReplicaSecretPayload {
                secret: Some(secret),
                shares: Vec::new(),
                shared_key: Vec::new(),
                version: VERSION,
                author_replica_id: Some(SOURCE),
            }
            .encode_to_vec();
            run_async(assert_refused(share, StatusEnum::FormatError));
        }

        /// A copy without a roster carrying helpers and their share map is
        /// refused before anything is written: the snapshot is stored only
        /// with a roster, so the rest would be applied without it.
        #[test]
        fn a_copy_with_helpers_and_no_roster_is_refused_before_anything_is_written() {
            let mut secret = roster(&[HELPER_CHANNEL, HELPER_CHANNEL + 1]);
            secret.replicas = None;
            let share = ReplicaSecretPayload {
                secret: Some(secret),
                shares: vec![ChannelShare {
                    channel_id: HELPER_CHANNEL,
                    committed_share: committed_share().encode_to_vec(),
                }],
                shared_key: Vec::new(),
                version: VERSION,
                author_replica_id: Some(SOURCE),
            }
            .encode_to_vec();
            run_async(assert_refused(share, StatusEnum::FormatError));
        }

        /// A roster that lists no member is no roster.
        #[test]
        fn a_copy_with_helpers_and_an_empty_roster_is_refused() {
            let mut secret = roster(&[HELPER_CHANNEL]);
            if let Some(group) = secret.replicas.as_mut() {
                group.members.clear();
            }
            let share = ReplicaSecretPayload {
                secret: Some(secret),
                shares: Vec::new(),
                shared_key: Vec::new(),
                version: VERSION,
                author_replica_id: Some(SOURCE),
            }
            .encode_to_vec();
            run_async(assert_refused(share, StatusEnum::FormatError));
        }

        /// User secrets without a roster are refused too: acknowledging them
        /// would report a version that was never stored.
        #[test]
        fn a_copy_with_secrets_and_no_roster_is_refused() {
            use crate::protocol::types::UserSecret;
            let share = ReplicaSecretPayload {
                secret: Some(Secret {
                    helpers: Vec::new(),
                    secrets: vec![UserSecret {
                        id: vec![1],
                        name: "vault".to_owned(),
                        data: b"vault".to_vec(),
                    }],
                    replicas: None,
                    threshold: None,
                }),
                shares: Vec::new(),
                shared_key: Vec::new(),
                version: VERSION,
                author_replica_id: Some(SOURCE),
            }
            .encode_to_vec();
            run_async(assert_refused(share, StatusEnum::FormatError));
        }

        /// The farewell to a departing member names no roster and holds
        /// nothing, and it is still accepted.
        #[test]
        fn an_empty_copy_without_a_roster_passes_the_check() {
            let secret = Secret::default();
            let checked = super::super::check(&secret, &[]).expect("the farewell is accepted");
            assert!(checked.group.is_none());
            assert!(checked.helpers.is_empty());
        }

        /// Hydration stores the roster's threshold on the snapshot and on each
        /// mirrored share, and this device's next publish splits at it rather
        /// than at its builder's 2.
        #[test]
        fn a_hydrated_threshold_is_stored_and_the_next_publish_uses_it() {
            run_async(async {
                let mut rig = destination(false).await;
                let helpers = [HELPER_CHANNEL, HELPER_CHANNEL + 1, HELPER_CHANNEL + 2];
                let mut secret = roster(&helpers);
                secret.threshold = Some(3);
                let share = ReplicaSecretPayload {
                    secret: Some(secret),
                    shares: vec![ChannelShare {
                        channel_id: HELPER_CHANNEL,
                        committed_share: committed_share().encode_to_vec(),
                    }],
                    shared_key: Vec::new(),
                    version: VERSION,
                    author_replica_id: Some(SOURCE),
                }
                .encode_to_vec();

                rig.protocol.process(&push(share)).await.expect("hydrates");

                use crate::protocol::DeRecUserSecretStore as _;
                let snapshot = rig
                    .user_secrets
                    .load_latest(SECRET_ID)
                    .await
                    .unwrap()
                    .expect("snapshot hydrated");
                assert_eq!(snapshot.threshold, Some(3));
                let mirrored = rig
                    .shares
                    .data
                    .lock()
                    .unwrap()
                    .get(&(SECRET_ID, HELPER_CHANNEL, VERSION))
                    .cloned()
                    .expect("mirrored tracking share");
                assert_eq!(mirrored.threshold, Some(3));

                rig.protocol
                    .start(DeRecFlow::ProtectSecret {
                        secrets: Vec::new(),
                        description: None,
                        weights: HashMap::new(),
                        threshold: None,
                    })
                    .await
                    .expect("the hydrated device publishes");
                for channel in helpers {
                    let row = rig
                        .shares
                        .data
                        .lock()
                        .unwrap()
                        .get(&(SECRET_ID, channel, VERSION + 1))
                        .cloned()
                        .expect("tracking share of the next version");
                    assert_eq!(row.threshold, Some(3), "helper {channel}");
                }
            });
        }

        const ADMITTER: u64 = SOURCE;
        const EPHEMERAL: ChannelId = ChannelId(4242);
        const EPHEMERAL_KEY: crate::types::SharedKey = crate::types::SharedKey::new([0x11; 32]);

        /// A joiner still on the ephemeral channel of its pairing with the
        /// admitter, holding only that channel's key.
        async fn joiner() -> Rig {
            let channels = InMemChannelStore::default();
            let mut secrets = InMemSecretStore::default();
            for (replica_id, role, uri) in [
                (ADMITTER, ReplicaRole::Source, "https://source"),
                (SELF_ID, ReplicaRole::Destination, "https://self"),
            ] {
                channels
                    .clone()
                    .save(
                        SECRET_ID,
                        ChannelRecord::Replica(ReplicaMember {
                            channel_id: EPHEMERAL,
                            replica_id: ReplicaId::new(replica_id).expect("non-zero replica id"),
                            transports: endpoint(uri).into(),
                            communication_info: current_version_info(),
                            role,
                            status: ChannelStatus::Paired,
                            created_at: 0,
                            handover_channel: None,
                        }),
                    )
                    .await
                    .expect("seed member");
            }
            secrets
                .save(SECRET_ID, EPHEMERAL, SecretValue::SharedKey(EPHEMERAL_KEY))
                .await
                .expect("seed ephemeral key");
            rig_with(channels, secrets, SELF_ID)
        }

        /// The admitter after sending the handover: the joiner is recorded on
        /// the group channel and only the group key is held.
        async fn admitter() -> Rig {
            let mut channels = InMemChannelStore::default();
            let mut secrets = InMemSecretStore::default();
            seed_member(
                &mut channels,
                ADMITTER,
                ReplicaRole::Source,
                "https://source",
            )
            .await;
            seed_member(
                &mut channels,
                SELF_ID,
                ReplicaRole::Destination,
                "https://self",
            )
            .await;
            secrets
                .save(SECRET_ID, GROUP_CHANNEL, SecretValue::SharedKey(GROUP_KEY))
                .await
                .expect("seed group key");
            rig_with(channels, secrets, ADMITTER)
        }

        fn rig_with(
            channels: InMemChannelStore,
            secrets: InMemSecretStore,
            replica_id: u64,
        ) -> Rig {
            let shares = InMemShareStore::default();
            let user_secrets = InMemUserSecretStore::default();
            let transport = RecordingTransport::default();
            let protocol = DeRecProtocolBuilder::new(SECRET_ID)
                .with_channel_store(channels.clone())
                .with_share_store(shares.clone())
                .with_secret_store(secrets.clone())
                .with_user_secret_store(user_secrets.clone())
                .with_transport(transport.clone())
                .with_state_store(InMemStateStore)
                .with_own_transports(["https://self"])
                .with_threshold(2)
                .with_replica_id(replica_id)
                .build()
                .expect("test protocol builds");
            Rig {
                protocol,
                channels,
                shares,
                secrets,
                user_secrets,
                transport,
            }
        }

        /// A message from a peer whose stored version is older is reported
        /// ahead of what the message itself produced, and raises only its
        /// author: the installed copy rewrites every row from the roster, then
        /// the author's row is raised to the version it spoke.
        #[test]
        fn a_peer_seen_at_a_higher_version_is_reported_first() {
            run_async(async {
                let mut rig = destination(true).await;
                for id in [SOURCE, SELF_ID] {
                    rig.channels
                        .member_rows
                        .lock()
                        .unwrap()
                        .get_mut(&(SECRET_ID, id))
                        .unwrap()
                        .communication_info = HashMap::new();
                }
                let committed = committed_share().encode_to_vec();
                let share = payload(
                    &[HELPER_CHANNEL],
                    vec![ChannelShare {
                        channel_id: HELPER_CHANNEL,
                        committed_share: committed,
                    }],
                );

                let events = rig.protocol.process(&push(share)).await.expect("hydrates");

                assert!(
                    matches!(
                        events.as_slice(),
                        [
                            DeRecEvent::PeerVersionChanged {
                                channel_id: GROUP_CHANNEL,
                                replica_id: Some(SOURCE),
                                from,
                                to,
                            },
                            DeRecEvent::ReplicaSecretInstalled { .. },
                        ] if *from == protocol_version::ZERO && *to == CURRENT
                    ),
                    "{events:?}"
                );
                let members = rig.channels.member_rows.lock().unwrap();
                let stored = |id: u64| {
                    members[&(SECRET_ID, id)].communication_info[DEREC_PROTOCOL_VERSION_KEY].clone()
                };
                assert_eq!(stored(SOURCE), CURRENT.to_string());
                assert_eq!(stored(SELF_ID), protocol_version::ZERO.to_string());
            });
        }

        /// A joiner refusing its admission handover answers where the
        /// admitter can still read it: on the group channel, under the group
        /// key the handover carried.
        #[test]
        fn a_refused_handover_is_answered_on_the_group_channel() {
            run_async(async {
                let mut joiner = joiner().await;
                let mut share = committed_share();
                share.merkle_path[0].hash[0] ^= 0xFF;
                let handover = ReplicaSecretPayload {
                    secret: Some(roster(&[HELPER_CHANNEL])),
                    shares: vec![ChannelShare {
                        channel_id: HELPER_CHANNEL,
                        committed_share: share.encode_to_vec(),
                    }],
                    shared_key: GROUP_KEY.as_bytes().to_vec(),
                    version: VERSION,
                    author_replica_id: Some(ADMITTER),
                };
                let timestamp = current_timestamp();
                let request = DeRecMessageBuilder::channel()
                    .channel_id(EPHEMERAL)
                    .timestamp(timestamp)
                    .message_body(MessageBody::StoreShareRequest(
                        derec_proto::StoreShareRequestMessage {
                            secret_id: SECRET_ID,
                            share: handover.encode_to_vec(),
                            version: VERSION,
                            replica_id: Some(ADMITTER),
                            timestamp: Some(timestamp),
                            ..Default::default()
                        },
                    ))
                    .encrypt(&crate::types::ChannelKey::new(0, EPHEMERAL_KEY.clone()))
                    .expect("encrypt")
                    .build()
                    .expect("build")
                    .encode_to_vec();
                let secrets_before = joiner.secrets.data.lock().unwrap().len();

                let events = joiner
                    .protocol
                    .process(&request)
                    .await
                    .expect("a refused handover is an outcome, not an error");

                assert!(
                    matches!(
                        events.as_slice(),
                        [DeRecEvent::ReplicaSecretRefused { channel_id: EPHEMERAL, status, .. }]
                            if *status == StatusEnum::VerificationFailed as i32
                    ),
                    "{events:?}"
                );
                assert!(joiner.channels.helper_rows.lock().unwrap().is_empty());
                assert_eq!(joiner.channels.member_rows.lock().unwrap().len(), 2);
                assert_eq!(joiner.secrets.data.lock().unwrap().len(), secrets_before);
                assert!(joiner.shares.data.lock().unwrap().is_empty());
                assert!(joiner.user_secrets.data.lock().unwrap().is_empty());

                let sent = joiner.transport.sent_envelopes();
                assert_eq!(sent.len(), 1, "the refusal is sent");

                let mut admitter = admitter().await;
                let seen = admitter
                    .protocol
                    .process(&sent[0])
                    .await
                    .expect("the admitter reads the refusal");
                assert!(
                    matches!(
                        seen.as_slice(),
                        [DeRecEvent::ReplicaSyncRejected { replica_id: SELF_ID, version: VERSION, status, memo, .. }]
                            if *status == StatusEnum::VerificationFailed as i32
                                && memo == "CommittedDeRecShare Merkle proof verification failed"
                    ),
                    "{seen:?}"
                );
            });
        }

        const OTHER: u64 = 1003;

        /// The group the admitter hands over: itself, this device, and one
        /// more member already on the group channel.
        fn group_roster() -> Secret {
            let mut secret = roster(&[]);
            if let Some(group) = secret.replicas.as_mut() {
                group.members.push(ReplicaInfo {
                    replica_id: OTHER,
                    transports: vec![endpoint("https://other")],
                    role: ReplicaRole::Destination as i32,
                    communication_info: HashMap::new(),
                });
            }
            secret
        }

        /// A copy of `version` from `sender`, sealed for `channel` under
        /// `key`. A copy on any channel but the group channel carries the
        /// group key, as an admitter's does until it moves the joiner.
        fn copy(
            channel: ChannelId,
            key: &crate::types::SharedKey,
            sender: u64,
            version: u32,
        ) -> Vec<u8> {
            let payload = ReplicaSecretPayload {
                secret: Some(group_roster()),
                shares: Vec::new(),
                shared_key: if channel == GROUP_CHANNEL {
                    Vec::new()
                } else {
                    GROUP_KEY.as_bytes().to_vec()
                },
                version,
                author_replica_id: Some(sender),
            };
            let timestamp = current_timestamp();
            DeRecMessageBuilder::channel()
                .channel_id(channel)
                .timestamp(timestamp)
                .message_body(MessageBody::StoreShareRequest(StoreShareRequestMessage {
                    secret_id: SECRET_ID,
                    share: payload.encode_to_vec(),
                    version,
                    replica_id: Some(sender),
                    timestamp: Some(timestamp),
                    ..Default::default()
                }))
                .encrypt(&crate::types::ChannelKey::new(0, key.clone()))
                .expect("encrypt")
                .build()
                .expect("build")
                .encode_to_vec()
        }

        fn member(rig: &Rig, replica_id: u64) -> ReplicaMember {
            rig.channels
                .member_rows
                .lock()
                .unwrap()
                .get(&(SECRET_ID, replica_id))
                .cloned()
                .expect("member row")
        }

        fn holds_pairing_key(rig: &Rig) -> bool {
            rig.secrets.data.lock().unwrap().contains_key(&(
                SECRET_ID,
                EPHEMERAL.0,
                SecretKind::SharedKey as u8,
            ))
        }

        fn last_sent_channel(rig: &Rig) -> ChannelId {
            let sent = rig.transport.sent_envelopes();
            let last = sent.last().expect("something was sent");
            ChannelId(
                DeRecMessage::decode(last.as_slice())
                    .expect("envelope")
                    .channel_id,
            )
        }

        /// A joiner that installed the handover from the admitter.
        async fn handed_over() -> Rig {
            let mut joiner = joiner().await;
            joiner
                .protocol
                .process(&copy(EPHEMERAL, &EPHEMERAL_KEY, ADMITTER, VERSION))
                .await
                .expect("the handover installs");
            joiner
        }

        #[test]
        fn a_handover_records_the_pairing_channel_on_the_admitters_row() {
            run_async(async {
                let joiner = handed_over().await;

                for id in [ADMITTER, SELF_ID, OTHER] {
                    assert_eq!(member(&joiner, id).channel_id, GROUP_CHANNEL, "member {id}");
                }
                assert_eq!(member(&joiner, ADMITTER).handover_channel, Some(EPHEMERAL));
                assert_eq!(member(&joiner, SELF_ID).handover_channel, None);
                assert_eq!(member(&joiner, OTHER).handover_channel, None);
                assert!(holds_pairing_key(&joiner));
                assert_eq!(last_sent_channel(&joiner), GROUP_CHANNEL, "the ack");
            });
        }

        /// The admitter's acknowledgement was lost, so it sends its copy on
        /// the pairing channel again: still read, and answered on the group
        /// channel, where the answer completes the move on the admitter.
        #[test]
        fn a_copy_resent_on_the_pairing_channel_is_answered_on_the_group_channel() {
            run_async(async {
                let mut joiner = handed_over().await;

                let events = joiner
                    .protocol
                    .process(&copy(EPHEMERAL, &EPHEMERAL_KEY, ADMITTER, VERSION))
                    .await
                    .expect("the resent copy is read");

                assert!(
                    matches!(events.as_slice(), [DeRecEvent::NoOp]),
                    "{events:?}"
                );
                assert_eq!(joiner.transport.sent_envelopes().len(), 2);
                assert_eq!(last_sent_channel(&joiner), GROUP_CHANNEL);
                assert!(holds_pairing_key(&joiner));
            });
        }

        #[test]
        fn a_newer_copy_on_the_pairing_channel_is_installed() {
            run_async(async {
                let mut joiner = handed_over().await;

                let events = joiner
                    .protocol
                    .process(&copy(EPHEMERAL, &EPHEMERAL_KEY, ADMITTER, VERSION + 1))
                    .await
                    .expect("the newer copy is read");

                assert!(
                    matches!(
                        events.as_slice(),
                        [DeRecEvent::ReplicaSecretReceived { version, .. }] if *version == VERSION + 1
                    ),
                    "{events:?}"
                );
                assert_eq!(last_sent_channel(&joiner), GROUP_CHANNEL);
                assert_eq!(member(&joiner, ADMITTER).handover_channel, Some(EPHEMERAL));
                assert!(holds_pairing_key(&joiner));
            });
        }

        /// The admitter reaching this device on the group channel shows it
        /// moved this device there: the pairing channel is dropped.
        #[test]
        fn the_admitters_first_message_on_the_group_channel_drops_the_pairing_key() {
            run_async(async {
                let mut joiner = handed_over().await;

                joiner
                    .protocol
                    .process(&copy(GROUP_CHANNEL, &GROUP_KEY, ADMITTER, VERSION + 1))
                    .await
                    .expect("the copy on the group channel is read");

                assert_eq!(member(&joiner, ADMITTER).channel_id, GROUP_CHANNEL);
                assert_eq!(member(&joiner, ADMITTER).handover_channel, None);
                assert!(!holds_pairing_key(&joiner));
                assert!(
                    joiner
                        .protocol
                        .process(&copy(EPHEMERAL, &EPHEMERAL_KEY, ADMITTER, VERSION + 2))
                        .await
                        .is_err(),
                    "nothing is read on the dropped channel"
                );
            });
        }

        /// Another member reaching this device on the group channel says
        /// nothing about the admitter, which may still be sending on the
        /// pairing channel.
        #[test]
        fn another_members_message_on_the_group_channel_keeps_the_pairing_key() {
            run_async(async {
                let mut joiner = handed_over().await;

                joiner
                    .protocol
                    .process(&copy(GROUP_CHANNEL, &GROUP_KEY, OTHER, VERSION + 1))
                    .await
                    .expect("the other member's copy is read");

                assert_eq!(member(&joiner, ADMITTER).handover_channel, Some(EPHEMERAL));
                assert!(holds_pairing_key(&joiner));
                joiner
                    .protocol
                    .process(&copy(EPHEMERAL, &EPHEMERAL_KEY, ADMITTER, VERSION + 2))
                    .await
                    .expect("the admitter's copy on the pairing channel is still read");
            });
        }

        /// Only the admitter is read on the pairing channel.
        #[test]
        fn another_member_named_on_the_pairing_channel_is_refused() {
            run_async(async {
                let mut joiner = handed_over().await;

                let events = joiner
                    .protocol
                    .process(&copy(EPHEMERAL, &EPHEMERAL_KEY, OTHER, VERSION + 1))
                    .await
                    .expect("a refusal is an outcome");

                assert!(
                    matches!(
                        events.as_slice(),
                        [DeRecEvent::RequestFailed { message, .. }]
                            if message.contains("names a member that is not in the group")
                    ),
                    "{events:?}"
                );
                assert_eq!(
                    joiner.user_secrets.data.lock().unwrap()[&SECRET_ID].version,
                    VERSION
                );
            });
        }

        /// This device sends to every member on the group channel, the
        /// admitter included, whatever the admitter has yet to learn.
        #[test]
        fn the_joiner_publishes_to_the_admitter_on_the_group_channel() {
            run_async(async {
                let mut joiner = handed_over().await;

                joiner
                    .protocol
                    .start(DeRecFlow::ProtectSecret {
                        secrets: Vec::new(),
                        description: None,
                        weights: HashMap::new(),
                        threshold: None,
                    })
                    .await
                    .expect("the joiner publishes");

                let sent = joiner.transport.sent_envelopes();
                let uris = joiner.transport.sent_uris();
                let to_admitter = uris
                    .iter()
                    .rposition(|uri| uri == "https://source")
                    .expect("a copy for the admitter");
                let envelope =
                    DeRecMessage::decode(sent[to_admitter].as_slice()).expect("envelope");
                assert_eq!(ChannelId(envelope.channel_id), GROUP_CHANNEL);
                assert!(extract_inner_message(&envelope.message, &GROUP_KEY).is_ok());
            });
        }

        /// A joiner refusing the handover of a group whose key has moved on
        /// answers under the epoch the roster records with the group key, the
        /// one the admitter holds it at.
        #[test]
        fn a_refused_handover_is_answered_under_the_group_epoch() {
            run_async(async {
                const GROUP_EPOCH: u32 = 3;
                let mut joiner = joiner().await;
                let mut share = committed_share();
                share.merkle_path[0].hash[0] ^= 0xFF;
                let mut secret = roster(&[HELPER_CHANNEL]);
                secret.replicas.as_mut().expect("a group").key_epoch = GROUP_EPOCH;
                let handover = ReplicaSecretPayload {
                    secret: Some(secret),
                    shares: vec![ChannelShare {
                        channel_id: HELPER_CHANNEL,
                        committed_share: share.encode_to_vec(),
                    }],
                    shared_key: GROUP_KEY.as_bytes().to_vec(),
                    version: VERSION,
                    author_replica_id: Some(ADMITTER),
                };
                let timestamp = crate::derec_message::current_timestamp();
                let request = DeRecMessageBuilder::channel()
                    .channel_id(EPHEMERAL)
                    .timestamp(timestamp)
                    .message_body(MessageBody::StoreShareRequest(
                        derec_proto::StoreShareRequestMessage {
                            secret_id: SECRET_ID,
                            share: handover.encode_to_vec(),
                            version: VERSION,
                            replica_id: Some(ADMITTER),
                            timestamp: Some(timestamp),
                            ..Default::default()
                        },
                    ))
                    .encrypt(&crate::types::ChannelKey::new(0, EPHEMERAL_KEY.clone()))
                    .expect("encrypt")
                    .build()
                    .expect("build")
                    .encode_to_vec();

                joiner
                    .protocol
                    .process(&request)
                    .await
                    .expect("a refused handover is an outcome, not an error");
                let sent = joiner.transport.sent_envelopes();
                assert_eq!(sent.len(), 1, "the refusal is sent");
                let refusal = derec_proto::DeRecMessage::decode(sent[0].as_slice())
                    .expect("an envelope decodes");
                assert_eq!(refusal.sequence, GROUP_EPOCH);

                let mut admitter = admitter().await;
                let group_key = crate::protocol::ChannelKey::new(GROUP_EPOCH, GROUP_KEY);
                admitter
                    .secrets
                    .save(
                        SECRET_ID,
                        GROUP_CHANNEL,
                        SecretValue::KeyRing(crate::protocol::KeyRing::restored(
                            &group_key, VERSION,
                        )),
                    )
                    .await
                    .expect("seed the admitter's ring");
                let seen = admitter
                    .protocol
                    .process(&sent[0])
                    .await
                    .expect("the admitter reads the refusal");
                assert!(
                    matches!(
                        seen.as_slice(),
                        [DeRecEvent::ReplicaSyncRejected {
                            replica_id: SELF_ID,
                            version: VERSION,
                            ..
                        }]
                    ),
                    "{seen:?}"
                );
            });
        }

        /// A copy served by a catch-up that does not verify is reported and
        /// not written. Nothing is answered: the copy is itself an answer.
        #[test]
        fn a_refused_catch_up_copy_is_reported_and_writes_nothing() {
            run_async(async {
                let mut rig = destination(false).await;
                let secrets_before = rig.secrets.data.lock().unwrap().len();
                let timestamp = current_timestamp();
                let response = DeRecMessageBuilder::channel()
                    .channel_id(GROUP_CHANNEL)
                    .timestamp(timestamp)
                    .message_body(MessageBody::GetShareResponse(
                        derec_proto::GetShareResponseMessage {
                            result: Some(derec_proto::DeRecResult {
                                status: StatusEnum::Ok as i32,
                                memo: String::new(),
                            }),
                            committed_de_rec_share: unverifiable_share(),
                            share_algorithm:
                                crate::primitives::sharing::request::SHARE_ALGORITHM_REPLICA_SECRET,
                            timestamp: Some(timestamp),
                            secret_id: SECRET_ID,
                            version: VERSION,
                            replica_id: Some(SOURCE),
                        },
                    ))
                    .encrypt(&crate::types::ChannelKey::new(0, GROUP_KEY.clone()))
                    .expect("encrypt")
                    .build()
                    .expect("build")
                    .encode_to_vec();

                let events = rig
                    .protocol
                    .process(&response)
                    .await
                    .expect("a refused copy is an outcome, not an error");

                assert!(
                    matches!(
                        events.as_slice(),
                        [DeRecEvent::ReplicaSecretRefused {
                            channel_id: GROUP_CHANNEL,
                            from_replica_id: SOURCE,
                            secret_id: SECRET_ID,
                            version: VERSION,
                            status,
                            memo,
                        }] if *status == StatusEnum::VerificationFailed as i32
                            && memo == "CommittedDeRecShare Merkle proof verification failed"
                    ),
                    "{events:?}"
                );
                assert!(
                    rig.transport.sent_envelopes().is_empty(),
                    "nothing is answered"
                );
                assert!(rig.channels.helper_rows.lock().unwrap().is_empty());
                assert_eq!(rig.channels.member_rows.lock().unwrap().len(), 2);
                assert_eq!(rig.secrets.data.lock().unwrap().len(), secrets_before);
                assert!(rig.shares.data.lock().unwrap().is_empty());
                assert!(rig.user_secrets.data.lock().unwrap().is_empty());
            });
        }

        /// A catch-up copy at `u32::MAX` is refused like a push at it, before
        /// anything is written.
        #[test]
        fn a_catch_up_copy_at_the_last_version_is_refused_and_writes_nothing() {
            run_async(async {
                let mut rig = destination(false).await;
                let secrets_before = rig.secrets.data.lock().unwrap().len();
                let share = ReplicaSecretPayload {
                    secret: Some(roster(&[HELPER_CHANNEL])),
                    shares: vec![ChannelShare {
                        channel_id: HELPER_CHANNEL,
                        committed_share: committed_share().encode_to_vec(),
                    }],
                    shared_key: Vec::new(),
                    version: u32::MAX,
                    author_replica_id: Some(SOURCE),
                }
                .encode_to_vec();
                let timestamp = current_timestamp();
                let response = DeRecMessageBuilder::channel()
                    .channel_id(GROUP_CHANNEL)
                    .timestamp(timestamp)
                    .message_body(MessageBody::GetShareResponse(
                        derec_proto::GetShareResponseMessage {
                            result: Some(derec_proto::DeRecResult {
                                status: StatusEnum::Ok as i32,
                                memo: String::new(),
                            }),
                            committed_de_rec_share: share,
                            share_algorithm:
                                crate::primitives::sharing::request::SHARE_ALGORITHM_REPLICA_SECRET,
                            timestamp: Some(timestamp),
                            secret_id: SECRET_ID,
                            version: u32::MAX,
                            replica_id: Some(SOURCE),
                        },
                    ))
                    .encrypt(&crate::types::ChannelKey::new(0, GROUP_KEY.clone()))
                    .expect("encrypt")
                    .build()
                    .expect("build")
                    .encode_to_vec();

                let events = rig
                    .protocol
                    .process(&response)
                    .await
                    .expect("a refused copy is an outcome, not an error");

                assert!(
                    matches!(
                        events.as_slice(),
                        [DeRecEvent::ReplicaSecretRefused {
                            from_replica_id: SOURCE,
                            version: u32::MAX,
                            status,
                            memo,
                            ..
                        }] if *status == StatusEnum::FormatError as i32
                            && memo == super::super::LAST_VERSION.memo
                    ),
                    "{events:?}"
                );
                assert!(rig.transport.sent_envelopes().is_empty());
                assert!(rig.channels.helper_rows.lock().unwrap().is_empty());
                assert_eq!(rig.secrets.data.lock().unwrap().len(), secrets_before);
                assert!(rig.shares.data.lock().unwrap().is_empty());
                assert!(rig.user_secrets.data.lock().unwrap().is_empty());
            });
        }

        #[test]
        fn a_valid_payload_hydrates_in_full() {
            run_async(async {
                let mut rig = destination(false).await;
                let committed = committed_share().encode_to_vec();
                let share = payload(
                    &[HELPER_CHANNEL],
                    vec![ChannelShare {
                        channel_id: HELPER_CHANNEL,
                        committed_share: committed.clone(),
                    }],
                );

                let events = rig.protocol.process(&push(share)).await.expect("hydrates");

                assert!(
                    matches!(
                        events.as_slice(),
                        [DeRecEvent::ReplicaSecretInstalled { .. }]
                    ),
                    "{events:?}"
                );
                assert_eq!(
                    answer(&rig).result.expect("result").status,
                    StatusEnum::Ok as i32
                );
                assert_eq!(rig.channels.helper_rows.lock().unwrap().len(), 1);
                let stored: Vec<Vec<u8>> = rig
                    .shares
                    .data
                    .lock()
                    .unwrap()
                    .values()
                    .map(|s| s.bytes.clone())
                    .collect();
                assert_eq!(stored, vec![committed]);
                assert_eq!(rig.user_secrets.data.lock().unwrap().len(), 1);
            });
        }
    }

    /// Build a roster in which `source_id` holds the source role.
    async fn roster_with_source(source_id: u64) -> Secret {
        let mut rig = StoreRig::new();
        for id in [1001u64, 1002] {
            let role = if id == source_id {
                ReplicaRole::Source
            } else {
                ReplicaRole::Destination
            };
            seed_member(&mut rig.channels, id, role, "https://peer").await;
        }
        let roster = rig
            .channels
            .replicas(SECRET_ID, ReplicaFilter::default())
            .await
            .expect("roster");
        build_secret(
            &[],
            &roster,
            Vec::new(),
            Some(GROUP_CHANNEL),
            Some(&crate::protocol::ChannelKey::new(
                0,
                crate::types::SharedKey::new([0x42; 32]),
            )),
            None,
        )
        .expect("build secret")
    }

    /// R1 — the successor learns of its promotion from the roster that carries
    /// it, without deriving anything locally.
    #[test]
    fn a_roster_that_promotes_this_device_reports_it() {
        run_async(async {
            let lf = LocalFixture::with_replica(0, 1002);
            let secret = roster_with_source(1002).await;

            let event = super::promotion_event(&lf.local(), false, &secret);

            assert!(
                matches!(
                    event,
                    Some(DeRecEvent::ReplicaSourceChanged { replica_id })
                        if replica_id == 1002
                ),
                "got {event:?}"
            );
        });
    }

    /// R1 — a roster restating an unchanged source is not a promotion.
    #[test]
    fn an_unchanged_source_is_not_reported_again() {
        run_async(async {
            let lf = LocalFixture::with_replica(0, 1002);
            let secret = roster_with_source(1002).await;

            assert!(
                super::promotion_event(&lf.local(), true, &secret).is_none(),
                "only the transition is an event"
            );
        });
    }

    /// R1 — a member the roster leaves as a destination is unaffected. It
    /// learns the new source from the roster like any other field.
    #[test]
    fn a_destination_is_not_promoted() {
        run_async(async {
            let lf = LocalFixture::with_replica(0, 1002);
            let secret = roster_with_source(1001).await;

            assert!(super::promotion_event(&lf.local(), false, &secret).is_none());
        });
    }
}
