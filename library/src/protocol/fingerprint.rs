// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The out-of-band confirmation gate.
//!
//! A pairing that cannot authenticate itself cryptographically completes as
//! [`ChannelStatus::Pending`](super::types::ChannelStatus) and carries no
//! secrets until a human compares fingerprints on both devices. Deriving that
//! string and acting on the comparison are the two halves here.

use super::DeRecProtocol;
use super::context::local;
use super::stores::borrow_stores;
use super::traits::{
    DeRecChannelStore, DeRecSecretStore, DeRecShareStore, DeRecStateStore, DeRecTransport,
    DeRecUserSecretStore,
};
use crate::extensions::channel_store::ChannelStoreExt as _;
use crate::extensions::secret_store::SecretStoreExt as _;
#[cfg(target_arch = "wasm32")]
use crate::interop::wasm::now_secs;
use crate::primitives::pairing::{self, PairingError};
use crate::protocol::handlers::pairing::claim_own_member;
use crate::protocol::types::{
    ChannelQuery, ChannelRecord, ChannelStatus, ExpiredChannelCleanup, ReplicaFilter, Target,
};
use crate::transport::TransportPolicy;
#[cfg(not(target_arch = "wasm32"))]
use crate::utils::now_secs;
use crate::{Error, Result, types::ChannelId};

impl<
    Ch: DeRecChannelStore,
    Sh: DeRecShareStore,
    Ss: DeRecSecretStore,
    Us: DeRecUserSecretStore,
    T: DeRecTransport,
    St: DeRecStateStore,
> DeRecProtocol<Ch, Sh, Ss, Us, St, T>
{
    /// Compute the fingerprint for a paired channel.
    ///
    /// Returns a formatted string like `"1234-5678-9012-3456"` derived from
    /// the channel's shared key via SHA-256. Both parties will derive the same
    /// fingerprint for the same shared key, enabling visual out-of-band
    /// verification.
    ///
    /// The fingerprint describes the key pairing established, which is the
    /// channel's key while the channel is `Pending`. Once a channel rotates
    /// its key, the value this returns differs from the one the peer was
    /// shown at pairing; the comparison is meaningful only before that.
    ///
    /// Returns an error if the channel has no shared key (not yet paired).
    #[cfg_attr(feature = "logging", tracing::instrument(skip_all, fields(channel_id = channel_id.0)))]
    pub async fn get_fingerprint(&self, channel_id: ChannelId) -> Result<String> {
        let shared_key = self
            .secret_store
            .paired_key(self.secret_id, channel_id)
            .await?;

        Ok(pairing::fingerprint(&shared_key))
    }

    /// Verify that a fingerprint matches the one derived from a channel's shared key.
    ///
    /// The fingerprint describes the pairing key and is meaningful while the
    /// channel is `Pending`; after a rotation it no longer matches the value
    /// shown at pairing.
    ///
    /// If the fingerprint matches, the channel status is updated from `Pending`
    /// to `Paired`, enabling it to process protocol messages. Returns an error
    /// if the channel has no shared key.
    ///
    /// A mismatch fails with [`Error::FingerprintMismatch`]: the two sides
    /// hold different keys, which is what a man-in-the-middle on the pairing
    /// produces. The comparison is authoritative, so a `Pending` pairing is
    /// revoked — its records, its channel key and its pairing material are
    /// deleted, and pairing again is the only way forward. A channel already
    /// `Paired` is left as it is; removing it is an unpair.
    ///
    /// A `Pending` pairing older than the expired-channel window
    /// ([`Timeouts::expired_channels`](crate::protocol::types::Timeouts::expired_channels))
    /// is not confirmed, even when no sweep has run yet: it fails with
    /// [`PairingError::Expired`] and is cleared as the sweep would clear it.
    /// With cleanup disabled the application owns the deadline. An expired
    /// pairing reports `Expired` before any fingerprint comparison, so a
    /// mismatched value on one is not reported as a mismatch.
    ///
    /// This is the confirmation step for both gated cases: every replica
    /// pairing, and every [`derec_proto::ContactMode::NoKeys`] pairing —
    /// helper channels included, since that mode binds nothing to the contact
    /// and a man-in-the-middle on its plaintext `PrePair` leg would leave the
    /// two sides holding different shared keys, and so different fingerprints.
    /// Compare the two values out of band before calling this.
    ///
    /// On a replica destination, confirming is also the decision to adopt
    /// the group's vault: once the channel is `Paired`, the source's publish
    /// is installed into this device's stores as it arrives, with no further
    /// prompt. Ask the user whether to adopt before calling this; to decline,
    /// never confirm: the channel stays `Pending`, is never used, and is
    /// removed with its key by expired-channel cleanup.
    ///
    /// A match promotes every row on the channel, not just the peer that was
    /// confirmed: on a group channel that is every member, so the whole group
    /// becomes usable at once and the roster stays reconstructible from the
    /// stores. Confirming a replica pairing also writes this device's own
    /// member row on the channel when it holds no `Paired` one yet: the first
    /// confirmed replica pairing fixes the group's channel, and a device
    /// already in a group keeps its own.
    ///
    /// Confirming a replica destination publishes nothing: releasing the vault
    /// and the group key is the application's decision. Once the owner knows
    /// the joiner has confirmed too, the application calls
    /// `start(`[`DeRecFlow::ProtectSecret`](crate::protocol::DeRecFlow::ProtectSecret)`)`
    /// — with no secrets when there is nothing to share yet, since the
    /// payload carries the roster and the group key. Publishing before the
    /// joiner confirmed is not fatal: the joiner ignores that copy, and after
    /// confirming it catches up with
    /// [`DeRecFlow::ReplicaDiscovery`](crate::protocol::DeRecFlow::ReplicaDiscovery).
    ///
    /// A helper promotion starts discovery on the channel when
    /// [`with_discovery_after_pairing`](crate::protocol::DeRecProtocolBuilder::with_discovery_after_pairing)
    /// is on. With
    /// [`with_sharing_after_pairing`](crate::protocol::DeRecProtocolBuilder::with_sharing_after_pairing)
    /// on (the default), the current snapshot is published to the newly
    /// usable helper, because it was not an eligible target while `Pending`
    /// and the pairing-time hook therefore skipped it. That is the only push
    /// it gets — nothing else republishes before the next explicit
    /// [`DeRecFlow::ProtectSecret`](crate::protocol::DeRecFlow::ProtectSecret). A device holding no snapshot
    /// sends a promoted helper nothing, since an empty payload is inert to
    /// it, unless a replica destination is paired, which needs the roster.
    /// The publish runs only when it reaches someone: a promotion that leaves
    /// the Helpers below the threshold, with no replica member to sync,
    /// publishes nothing and consumes no version.
    /// That publish reuses every Helper's stored
    /// weight, and a newly promoted Helper is at `1`. A stored weight that is
    /// invalid under the round's threshold fails it with
    /// [`SharingError::InvalidWeight`](crate::primitives::sharing::SharingError::InvalidWeight)
    /// before anything is sent, and this returns that error. The promotion
    /// has already been saved and stands, so calling `verify_fingerprint`
    /// again returns `Ok(())` and publishes nothing: the promoted peer
    /// receives nothing until
    /// `start(`[`DeRecFlow::ProtectSecret`](crate::protocol::DeRecFlow::ProtectSecret)`)`
    /// runs with valid weights.
    #[cfg_attr(feature = "logging", tracing::instrument(skip_all, fields(channel_id = channel_id.0)))]
    pub async fn verify_fingerprint(
        &mut self,
        channel_id: ChannelId,
        fingerprint: &str,
    ) -> Result<()> {
        let local = self.get_fingerprint(channel_id).await?;
        self.refuse_expired_pending_pairing(channel_id).await?;
        if local != fingerprint {
            self.revoke_pending_pairing(channel_id).await?;
            return Err(Error::FingerprintMismatch { channel_id });
        }

        let mut confirmed = Vec::new();
        let mut transitioned_helper = false;
        if let Some(record) = self
            .channel_store
            .load(self.secret_id, ChannelQuery::Helper { channel_id })
            .await?
            && let Some(helper) = record.as_helper()
            && helper.status == ChannelStatus::Pending
        {
            let mut helper = helper.clone();
            helper.status = ChannelStatus::Paired;
            confirmed.push(ChannelRecord::Helper(helper));
            transitioned_helper = true;
        }

        let mut confirmed_peer_role = None;
        let members = self
            .channel_store
            .replicas_on_channel(
                self.secret_id,
                channel_id,
                ReplicaFilter {
                    status: vec![ChannelStatus::Pending],
                    ..Default::default()
                },
            )
            .await?;
        for mut member in members {
            if Some(member.replica_id.0) != self.replica_id {
                confirmed_peer_role = Some(member.role);
            }
            member.status = ChannelStatus::Paired;
            confirmed.push(ChannelRecord::Replica(member));
        }
        if !confirmed.is_empty() {
            self.channel_store
                .save_many(self.secret_id, confirmed)
                .await?;
        }

        // The first confirmed replica pairing fixes the group's channel.
        if let Some(peer_role) = confirmed_peer_role {
            claim_own_member(
                &mut borrow_stores!(self),
                &local!(self),
                channel_id,
                peer_role.counterparty(),
            )
            .await?;
        }

        if transitioned_helper && self.discovery_after_pairing {
            self.start_auto_discovery(Target::Single(channel_id))
                .await?;
        }

        if transitioned_helper && self.sharing_after_pairing {
            let snapshot = self.user_secret_store.load_latest(self.secret_id).await?;
            let payload = match snapshot {
                Some(s) => Some((s.secrets, s.description, s.threshold)),
                None if self.has_paired_replica_destination().await? => {
                    Some((Vec::new(), None, None))
                }
                None => None,
            };
            if let Some((secrets, description, threshold)) = payload
                && self.auto_round_reaches_anyone(threshold).await?
            {
                self.start_auto_protect_secret(secrets, description).await?;
            }
        }

        Ok(())
    }

    /// Fail when a `Pending` pairing on `channel_id` has outlived the
    /// expired-channel window, and clear it the way the sweep would.
    ///
    /// The window is [`Timeouts::expired_channels`](crate::protocol::types::Timeouts::expired_channels);
    /// with cleanup disabled the application owns the deadline and nothing
    /// is refused here. The sweep normally runs on `process` and `tick`, so
    /// without this a confirmation between the deadline and the next sweep
    /// would bring an expired pairing to `Paired`.
    async fn refuse_expired_pending_pairing(&mut self, channel_id: ChannelId) -> Result<()> {
        let ExpiredChannelCleanup::Enabled { timeout_in_secs } = self.timeouts.expired_channels
        else {
            return Ok(());
        };
        let now = now_secs();
        let outlived = |created_at: u64| now.saturating_sub(created_at) > timeout_in_secs;

        let helper_expired = self
            .channel_store
            .load_helper(self.secret_id, channel_id)
            .await?
            .is_some_and(|h| h.status == ChannelStatus::Pending && outlived(h.created_at));
        let member_expired = self
            .channel_store
            .replicas_on_channel(
                self.secret_id,
                channel_id,
                ReplicaFilter {
                    status: vec![ChannelStatus::Pending],
                    exclude: self.exclude_self(),
                    ..Default::default()
                },
            )
            .await?
            .iter()
            .any(|m| outlived(m.created_at));
        if !(helper_expired || member_expired) {
            return Ok(());
        }

        self.remove_expired_channels(timeout_in_secs).await?;
        Err(PairingError::Expired(
            "the pending pairing outlived its window before its fingerprint was confirmed",
        )
        .into())
    }

    /// Delete the unconfirmed pairing on `channel_id`: its `Pending` helper
    /// record or peer rows, then, once nothing else is recorded there, this
    /// device's own `Pending` row, the channel key and the pairing material.
    /// `Paired` records are left in place.
    async fn revoke_pending_pairing(&mut self, channel_id: ChannelId) -> Result<()> {
        if self
            .channel_store
            .load_helper(self.secret_id, channel_id)
            .await?
            .is_some_and(|helper| helper.status == ChannelStatus::Pending)
        {
            self.channel_store
                .remove(self.secret_id, ChannelQuery::Helper { channel_id })
                .await?;
        }

        let peers = self
            .channel_store
            .replicas_on_channel(
                self.secret_id,
                channel_id,
                ReplicaFilter {
                    status: vec![ChannelStatus::Pending],
                    exclude: self.exclude_self(),
                    ..Default::default()
                },
            )
            .await?;
        for peer in peers {
            self.channel_store
                .remove(
                    self.secret_id,
                    ChannelQuery::Replica {
                        channel_id,
                        replica_id: peer.replica_id,
                    },
                )
                .await?;
        }

        self.release_if_unused(channel_id).await?;
        Ok(())
    }

    /// The scheme policy this protocol applies to every transport endpoint
    /// that reaches it. Built from
    /// [`DeRecProtocolBuilder::with_unsafe_connection`](crate::protocol::DeRecProtocolBuilder::with_unsafe_connection); see
    /// [`TransportPolicy`](crate::transport::TransportPolicy).
    pub(crate) fn transport_policy(&self) -> TransportPolicy {
        TransportPolicy::new(self.unsafe_connection)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::protocol::builder::DeRecProtocolBuilder;
    use crate::protocol::tests::{
        InMemChannelStore, InMemSecretStore, InMemShareStore, InMemStateStore,
        InMemUserSecretStore, NoopTransport, run_async,
    };
    use crate::protocol::types::UserSecrets;
    use crate::protocol::types::{
        ChannelRecord, ChannelStatus, HelperChannel, SecretKind, SecretValue,
    };
    use crate::types::ReplicaId;
    use crate::utils::now_secs;
    use derec_proto::Protocol;
    use derec_proto::SenderKind;
    use derec_proto::TransportProtocol;
    use std::collections::HashMap;

    const SECRET_ID: u64 = 0xF1;
    const CHANNEL: ChannelId = ChannelId(77);

    fn endpoint() -> TransportProtocol {
        TransportProtocol {
            uri: "https://helper.example.com".to_owned(),
            protocol: Protocol::Https as i32,
        }
    }

    /// A helper channel mid-gate: pairing completed, fingerprint not yet
    /// compared. This is the state a `NoKeys` helper pairing now lands in.
    async fn seed_pending_helper(
        channels: &mut InMemChannelStore,
        secrets: &mut InMemSecretStore,
        status: ChannelStatus,
    ) {
        channels
            .save(
                SECRET_ID,
                ChannelRecord::Helper(HelperChannel {
                    channel_id: CHANNEL,
                    transports: vec![endpoint()],
                    communication_info: HashMap::new(),
                    status,
                    created_at: now_secs(),
                    peer_role: SenderKind::Helper,
                    weight: 1,
                }),
            )
            .await
            .expect("seed helper channel");
        secrets
            .save(
                SECRET_ID,
                CHANNEL,
                SecretValue::SharedKey(crate::types::SharedKey::new([7u8; 32])),
            )
            .await
            .expect("seed shared key");
    }

    fn build(
        channels: InMemChannelStore,
        secrets: InMemSecretStore,
    ) -> DeRecProtocol<
        InMemChannelStore,
        InMemShareStore,
        InMemSecretStore,
        InMemUserSecretStore,
        InMemStateStore,
        NoopTransport,
    > {
        DeRecProtocolBuilder::new(SECRET_ID)
            .with_channel_store(channels)
            .with_share_store(InMemShareStore::default())
            .with_secret_store(secrets)
            .with_user_secret_store(InMemUserSecretStore::default())
            .with_transport(NoopTransport)
            .with_state_store(InMemStateStore)
            .with_own_transports(["https://owner.example.com"])
            .with_threshold(2)
            .build()
            .expect("test protocol builds")
    }

    async fn status_of(channels: &mut InMemChannelStore) -> ChannelStatus {
        channels
            .load(
                SECRET_ID,
                ChannelQuery::Helper {
                    channel_id: CHANNEL,
                },
            )
            .await
            .expect("load helper")
            .expect("helper row present")
            .status()
    }

    /// The gate opens. Without this the `Pending` status a `NoKeys` helper
    /// pairing lands in would be terminal — `verify_fingerprint` only ever
    /// walked `replicas()`, so the channel could never become usable.
    #[test]
    fn a_matching_fingerprint_promotes_a_pending_helper() {
        run_async(async {
            let channels = InMemChannelStore::default();
            let secrets = InMemSecretStore::default();
            let (mut seeded_ch, mut seeded_se) = (channels.clone(), secrets.clone());
            seed_pending_helper(&mut seeded_ch, &mut seeded_se, ChannelStatus::Pending).await;

            let mut protocol = build(channels.clone(), secrets.clone());
            let fingerprint = protocol
                .get_fingerprint(CHANNEL)
                .await
                .expect("fingerprint derives from the shared key");

            protocol
                .verify_fingerprint(CHANNEL, &fingerprint)
                .await
                .expect("a matching fingerprint must verify");

            let mut check = channels.clone();
            assert_eq!(
                status_of(&mut check).await,
                ChannelStatus::Paired,
                "a verified helper channel must become usable"
            );
        });
    }

    fn has_key(secrets: &InMemSecretStore, channel_id: ChannelId) -> bool {
        secrets.data.lock().unwrap().contains_key(&(
            SECRET_ID,
            channel_id.0,
            SecretKind::SharedKey as u8,
        ))
    }

    /// A mismatch is the man-in-the-middle case the gate exists for: the
    /// pairing is revoked, so no record and no key of it remain.
    #[test]
    fn a_wrong_fingerprint_revokes_the_pending_helper() {
        run_async(async {
            let channels = InMemChannelStore::default();
            let secrets = InMemSecretStore::default();
            let (mut seeded_ch, mut seeded_se) = (channels.clone(), secrets.clone());
            seed_pending_helper(&mut seeded_ch, &mut seeded_se, ChannelStatus::Pending).await;

            let mut protocol = build(channels.clone(), secrets.clone());
            let err = protocol
                .verify_fingerprint(CHANNEL, "not-the-fingerprint")
                .await
                .expect_err("a mismatched fingerprint must not verify");

            assert!(
                matches!(err, Error::FingerprintMismatch { channel_id } if channel_id == CHANNEL),
                "{err:?}"
            );
            assert!(channels.helper_rows.lock().unwrap().is_empty());
            assert!(!has_key(&secrets, CHANNEL));
        });
    }

    /// A matching fingerprint confirms every `Pending` member on the channel
    /// in one channel-store call.
    #[test]
    fn a_matching_fingerprint_confirms_the_members_in_one_call() {
        run_async(async {
            use crate::protocol::types::{ReplicaMember, ReplicaRole};
            const OWN: u64 = 9;
            let channels = InMemChannelStore::default();
            let secrets = InMemSecretStore::default();
            let mut seeded = channels.clone();
            for (id, role) in [(7, ReplicaRole::Source), (OWN, ReplicaRole::Destination)] {
                seeded
                    .save(
                        SECRET_ID,
                        ChannelRecord::Replica(ReplicaMember {
                            channel_id: CHANNEL,
                            replica_id: ReplicaId(id),
                            transports: vec![endpoint()],
                            communication_info: HashMap::new(),
                            role,
                            status: ChannelStatus::Pending,
                            created_at: now_secs(),
                            handover_channel: None,
                        }),
                    )
                    .await
                    .expect("seed member");
            }
            secrets
                .clone()
                .save(
                    SECRET_ID,
                    CHANNEL,
                    SecretValue::SharedKey(crate::types::SharedKey::new([7u8; 32])),
                )
                .await
                .expect("seed shared key");
            let singles = *channels.save_calls.lock().unwrap();

            let mut protocol = build(channels.clone(), secrets.clone());
            protocol.replica_id = Some(OWN);
            let fingerprint = protocol
                .get_fingerprint(CHANNEL)
                .await
                .expect("fingerprint");
            protocol
                .verify_fingerprint(CHANNEL, &fingerprint)
                .await
                .expect("a matching fingerprint must verify");

            assert_eq!(*channels.save_calls.lock().unwrap(), singles);
            assert_eq!(*channels.save_many_calls.lock().unwrap(), 1);
            assert!(
                channels
                    .member_rows
                    .lock()
                    .unwrap()
                    .values()
                    .all(|m| m.status == ChannelStatus::Paired)
            );
        });
    }

    /// A replica pairing is revoked the same way: the peer's row, this
    /// device's own `Pending` row, and the key they shared.
    #[test]
    fn a_wrong_fingerprint_revokes_a_pending_replica_pairing() {
        run_async(async {
            use crate::protocol::types::{ReplicaMember, ReplicaRole};
            const OWN: u64 = 9;
            let channels = InMemChannelStore::default();
            let secrets = InMemSecretStore::default();
            let mut seeded = channels.clone();
            for (id, role) in [(7, ReplicaRole::Source), (OWN, ReplicaRole::Destination)] {
                seeded
                    .save(
                        SECRET_ID,
                        ChannelRecord::Replica(ReplicaMember {
                            channel_id: CHANNEL,
                            replica_id: ReplicaId(id),
                            transports: vec![endpoint()],
                            communication_info: HashMap::new(),
                            role,
                            status: ChannelStatus::Pending,
                            created_at: now_secs(),
                            handover_channel: None,
                        }),
                    )
                    .await
                    .expect("seed member");
            }
            secrets
                .clone()
                .save(
                    SECRET_ID,
                    CHANNEL,
                    SecretValue::SharedKey(crate::types::SharedKey::new([7u8; 32])),
                )
                .await
                .expect("seed shared key");

            let mut protocol = build(channels.clone(), secrets.clone());
            protocol.replica_id = Some(OWN);
            let err = protocol
                .verify_fingerprint(CHANNEL, "not-the-fingerprint")
                .await
                .expect_err("a mismatched fingerprint must not verify");

            assert!(matches!(err, Error::FingerprintMismatch { .. }), "{err:?}");
            assert!(channels.member_rows.lock().unwrap().is_empty());
            assert!(!has_key(&secrets, CHANNEL));
        });
    }

    /// A working channel is not torn down by a comparison: removing a paired
    /// peer is an unpair, which tells the peer.
    #[test]
    fn a_wrong_fingerprint_leaves_a_paired_channel_in_place() {
        run_async(async {
            let channels = InMemChannelStore::default();
            let secrets = InMemSecretStore::default();
            let (mut seeded_ch, mut seeded_se) = (channels.clone(), secrets.clone());
            seed_pending_helper(&mut seeded_ch, &mut seeded_se, ChannelStatus::Paired).await;

            let mut protocol = build(channels.clone(), secrets.clone());
            let err = protocol
                .verify_fingerprint(CHANNEL, "not-the-fingerprint")
                .await
                .expect_err("a mismatched fingerprint must not verify");

            assert!(matches!(err, Error::FingerprintMismatch { .. }), "{err:?}");
            let mut check = channels.clone();
            assert_eq!(status_of(&mut check).await, ChannelStatus::Paired);
            assert!(has_key(&secrets, CHANNEL));
        });
    }

    /// An already-`Paired` helper — the `InlineKeys` / `HashedKeys` case — is
    /// untouched, so re-confirming a channel is harmless and the promotion
    /// branch cannot re-fire the publish hook.
    #[test]
    fn verifying_an_already_paired_helper_changes_nothing() {
        run_async(async {
            let channels = InMemChannelStore::default();
            let secrets = InMemSecretStore::default();
            let (mut seeded_ch, mut seeded_se) = (channels.clone(), secrets.clone());
            seed_pending_helper(&mut seeded_ch, &mut seeded_se, ChannelStatus::Paired).await;

            let mut protocol = build(channels.clone(), secrets.clone());
            let fingerprint = protocol
                .get_fingerprint(CHANNEL)
                .await
                .expect("fingerprint");
            protocol
                .verify_fingerprint(CHANNEL, &fingerprint)
                .await
                .expect("verify_fingerprint");

            let mut check = channels.clone();
            assert_eq!(status_of(&mut check).await, ChannelStatus::Paired);
        });
    }

    /// Confirming a replica destination releases nothing: the application
    /// publishes once the owner knows the joiner confirmed too.
    #[test]
    fn confirming_a_replica_destination_publishes_nothing() {
        run_async(async {
            use crate::protocol::tests::RecordingTransport;
            use crate::protocol::types::{ReplicaMember, ReplicaRole};
            const OWN: u64 = 9;
            const JOINER: u64 = 7;
            let mut channels = InMemChannelStore::default();
            let mut secrets = InMemSecretStore::default();
            channels
                .save(
                    SECRET_ID,
                    ChannelRecord::Replica(ReplicaMember {
                        channel_id: CHANNEL,
                        replica_id: ReplicaId(JOINER),
                        transports: vec![endpoint()],
                        communication_info: HashMap::new(),
                        role: ReplicaRole::Destination,
                        status: ChannelStatus::Pending,
                        created_at: now_secs(),
                        handover_channel: None,
                    }),
                )
                .await
                .expect("seed joiner");
            secrets
                .save(
                    SECRET_ID,
                    CHANNEL,
                    SecretValue::SharedKey(crate::types::SharedKey::new([7u8; 32])),
                )
                .await
                .expect("seed shared key");
            let mut user_secrets = InMemUserSecretStore::default();
            user_secrets
                .save_latest(
                    SECRET_ID,
                    UserSecrets {
                        version: 4,
                        secrets: Vec::new(),
                        description: None,
                        author_replica_id: Some(OWN),
                        threshold: None,
                    },
                )
                .await
                .expect("seed snapshot");
            let transport = RecordingTransport::default();
            let mut protocol = DeRecProtocolBuilder::new(SECRET_ID)
                .with_channel_store(channels.clone())
                .with_share_store(InMemShareStore::default())
                .with_secret_store(secrets)
                .with_user_secret_store(user_secrets.clone())
                .with_transport(transport.clone())
                .with_state_store(InMemStateStore)
                .with_own_transports(["https://owner.example.com"])
                .with_threshold(2)
                .with_replica_id(OWN)
                .build()
                .expect("test protocol builds");

            let fingerprint = protocol
                .get_fingerprint(CHANNEL)
                .await
                .expect("fingerprint");
            protocol
                .verify_fingerprint(CHANNEL, &fingerprint)
                .await
                .expect("verify_fingerprint");

            let joiner = channels
                .load(
                    SECRET_ID,
                    ChannelQuery::Replica {
                        channel_id: CHANNEL,
                        replica_id: ReplicaId(JOINER),
                    },
                )
                .await
                .expect("load joiner")
                .expect("joiner row present");
            assert_eq!(joiner.status(), ChannelStatus::Paired);
            assert!(transport.sent_envelopes().is_empty(), "nothing is sent");
            assert_eq!(
                user_secrets
                    .load_latest(SECRET_ID)
                    .await
                    .expect("load snapshot")
                    .map(|s| s.version),
                Some(4),
                "no version is consumed"
            );
        });
    }

    /// The publish a confirmation triggers is an ordinary sharing round, so
    /// the application's `keepVersion` governs it like any other.
    #[test]
    fn the_confirmation_publish_sends_the_app_keep_version() {
        run_async(async {
            use crate::protocol::tests::RecordingTransport;
            const OTHER: ChannelId = ChannelId(78);
            let mut channels = InMemChannelStore::default();
            let mut secrets = InMemSecretStore::default();
            seed_pending_helper(&mut channels, &mut secrets, ChannelStatus::Pending).await;
            channels
                .save(
                    SECRET_ID,
                    ChannelRecord::Helper(HelperChannel {
                        channel_id: OTHER,
                        transports: vec![endpoint()],
                        communication_info: HashMap::new(),
                        status: ChannelStatus::Paired,
                        created_at: now_secs(),
                        peer_role: SenderKind::Helper,
                        weight: 1,
                    }),
                )
                .await
                .expect("seed paired helper");
            secrets
                .save(
                    SECRET_ID,
                    OTHER,
                    SecretValue::SharedKey(crate::types::SharedKey::new([7u8; 32])),
                )
                .await
                .expect("seed shared key");
            let mut user_secrets = InMemUserSecretStore::default();
            user_secrets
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
            let shares = InMemShareStore::default();
            *shares.keep.lock().unwrap() = Some(2);
            let transport = RecordingTransport::default();

            let mut protocol = DeRecProtocolBuilder::new(SECRET_ID)
                .with_channel_store(channels)
                .with_share_store(shares.clone())
                .with_secret_store(secrets)
                .with_user_secret_store(user_secrets)
                .with_transport(transport.clone())
                .with_state_store(InMemStateStore)
                .with_own_transports(["https://owner.example.com"])
                .with_threshold(2)
                .build()
                .expect("test protocol builds");
            let fingerprint = protocol
                .get_fingerprint(CHANNEL)
                .await
                .expect("fingerprint");
            protocol
                .verify_fingerprint(CHANNEL, &fingerprint)
                .await
                .expect("verify_fingerprint");

            assert_eq!(
                *shares.keep_version_calls.lock().unwrap(),
                vec![(SECRET_ID, 5)]
            );
            let keep_versions: Vec<u32> = transport
                .sent_envelopes()
                .iter()
                .map(|envelope| {
                    crate::primitives::sharing::request::extract(
                        envelope,
                        &crate::types::SharedKey::new([7u8; 32]),
                    )
                    .expect("extract store-share request")
                    .request
                    .keep_version
                })
                .collect();
            assert_eq!(keep_versions, vec![2, 2]);
        });
    }
}
