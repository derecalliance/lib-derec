// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use super::super::{ChannelKey, ChannelRequest, DeRecEvent, KeyRing, MissingPolicy, PendingAction};
use super::replicas::discovery as replica;
use crate::derec_message::apply_trace_id;
use crate::extensions::advertised_endpoints::reply_to_owned;
use crate::extensions::channel_store::{ChannelStoreExt as _, send_channel_message};
use crate::extensions::message_body::{MessageBodyExt as _, Route};
use crate::extensions::secret_store::SecretStoreExt as _;
use crate::protocol::keychain::KeyRingChain;
use crate::protocol::types::Share;
use crate::protocol::{DeRecChannelStore, DeRecShareStore, DeRecTransport};
use crate::{
    Error, Result,
    derec_message::current_timestamp,
    primitives::discovery::{
        request,
        response::{self, SecretVersionEntry, VersionEntry},
    },
    protocol::{
        context::{Exchange, Local, Round},
        obligation::deliver,
        stores::{StoreSet, Stores},
        types::Target,
    },
    types::ChannelId,
};
use derec_proto::{
    DeRecResult, GetSecretIdsVersionsRequestMessage, GetSecretIdsVersionsResponseMessage,
    MessageBody, SenderKind, StatusEnum, StoreShareRequestMessage,
};
use prost::Message;
use std::collections::{BTreeMap, HashMap};

#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(trace_id = exchange.trace_id, channel_id = exchange.channel_id.0))
)]
pub(in crate::protocol) async fn handle<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    exchange: &Exchange<'_>,
    inner: MessageBody,
) -> Result<Vec<DeRecEvent>> {
    let channel_id = exchange.channel_id;
    match (inner.route(), inner) {
        (Route::Replica(author), inner) => {
            replica::handle(stores, local, exchange, author, inner).await
        }
        (_, inner) => {
            let expected = match &inner {
                MessageBody::GetSecretIdsVersionsRequest(_) => SenderKind::Owner,
                _ => SenderKind::Helper,
            };
            stores
                .channels
                .require_role(local.secret_id, &[channel_id], expected)
                .await?;

            match inner {
                MessageBody::GetSecretIdsVersionsRequest(request) => on_request(exchange, request),
                MessageBody::GetSecretIdsVersionsResponse(response) => {
                    on_response(exchange, &response)
                }
                _ => Err(Error::Invariant(
                    "unexpected MessageBody variant in discovery handler",
                )),
            }
        }
    }
}

/// Dispatch a discovery request to each targeted channel.
///
/// The target is narrowed to the paired channels this `secret_id` holds; an
/// id naming an unknown or `Pending` channel is dropped.
///
/// Dispatch failure is isolated per channel and surfaced as
/// `DiscoveryFailed` rather than short-circuiting the fan-out, so one
/// unreachable helper cannot suppress the rest.
#[cfg_attr(feature = "logging", tracing::instrument(skip_all, fields(trace_id = round.trace_id)))]
pub(in crate::protocol) async fn start<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    target: Target,
    round: &Round<'_>,
) -> Result<Vec<DeRecEvent>> {
    let channel_ids = stores
        .channels
        .resolve_target(local.secret_id, target)
        .await?;

    let keys = stores
        .secrets
        .key_rings_many(local.secret_id, &channel_ids, MissingPolicy::Fail)
        .await?;

    let events = dispatch_all(stores, local, keys, round).await;

    #[cfg(feature = "logging")]
    tracing::info!("discovery requests dispatched");

    Ok(events)
}

/// Answer a peer's discovery request with the catalog of secrets held
/// for it across every linked channel.
///
/// Entries are grouped by `secret_id`, then keyed by `version`. A channel
/// holds exactly one share per `(secret_id, version)` — a second write
/// carrying different content is refused with `VERSION_CONFLICT` rather
/// than stored alongside — so a version identifies a share unambiguously
/// and needs no writer to disambiguate it. Across the linked set the same
/// holds only by assumption: links are expected to be one-to-one (see
/// [`DeRecChannelStore::link_channel`]),
/// and a `(secret_id, version)` found on more than one linked channel is
/// reported once, naming the lowest of those channels.
///
/// Each version names the channel its share is stored on. A recovering
/// owner reads it to learn which of its old channels a recovery channel
/// replaces.
#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(trace_id = exchange.trace_id, channel_id = exchange.channel_id.0))
)]
pub(in crate::protocol) async fn accept<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    exchange: &Exchange<'_>,
    request: &GetSecretIdsVersionsRequestMessage,
) -> Result<Vec<DeRecEvent>> {
    let channel_id = exchange.channel_id;
    let secret_id = local.secret_id;

    let linked_ids = stores
        .channels
        .linked_channels(secret_id, channel_id)
        .await?;
    // One channel at a time, so each share keeps the channel it is stored on.
    let mut all_shares = Vec::new();
    for &linked_id in &linked_ids {
        let shares = stores.shares.load_all(secret_id, &[linked_id]).await?;
        all_shares.extend(shares.into_iter().map(|share| (linked_id, share)));
    }

    let secret_list = catalog(all_shares);

    let resp = response::produce(channel_id, &secret_list, exchange.key)?;

    let envelope = apply_trace_id(&resp.envelope, exchange.trace_id)?;
    let endpoint = stores
        .channels
        .resolve_response_endpoints(
            secret_id,
            channel_id,
            local.policy,
            &reply_to_owned(request),
        )
        .await?;
    deliver(
        exchange.obligation,
        stores.transport,
        &endpoint,
        envelope,
        StatusEnum::Ok,
        "",
    )
    .await?;

    #[cfg(feature = "logging")]
    tracing::info!("discovery response sent");

    Ok(vec![DeRecEvent::NoOp])
}

#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(trace_id = exchange.trace_id, channel_id = exchange.channel_id.0))
)]
pub(in crate::protocol) async fn reject<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    exchange: &Exchange<'_>,
    request: &GetSecretIdsVersionsRequestMessage,
    status: StatusEnum,
    memo: &str,
) -> Result<()> {
    send_channel_message(
        stores.channels,
        stores.transport,
        local.secret_id,
        exchange.channel_id,
        failure_response(local, request, status, memo),
        exchange.key,
        exchange.trace_id,
        local.policy,
        &reply_to_owned(request),
        exchange.obligation,
        status,
        memo,
    )
    .await
}

/// The `GetSecretIdsVersionsResponse` that answers `request` with a non-`Ok`
/// `status` and no catalog.
pub(in crate::protocol) fn failure_response(
    local: &Local<'_>,
    request: &GetSecretIdsVersionsRequestMessage,
    status: StatusEnum,
    memo: &str,
) -> MessageBody {
    MessageBody::GetSecretIdsVersionsResponse(GetSecretIdsVersionsResponseMessage {
        result: Some(DeRecResult {
            status: status as i32,
            memo: memo.to_owned(),
        }),
        secret_list: Vec::new(),
        timestamp: Some(current_timestamp()),
        // Answer on the path the request arrived on: a member asking gets a
        // member's answer, a helper exchange stays helper-bound.
        replica_id: local
            .replica_id
            .filter(|_| request.replica_id.is_some())
            .map(u64::from),
    })
}

#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(trace_id = exchange.trace_id, channel_id = exchange.channel_id.0))
)]
fn on_request(
    exchange: &Exchange<'_>,
    request: GetSecretIdsVersionsRequestMessage,
) -> Result<Vec<DeRecEvent>> {
    Ok(vec![DeRecEvent::ActionRequired {
        channel_id: exchange.channel_id,
        action: PendingAction::request(
            exchange.channel_id,
            exchange.trace_id,
            ChannelRequest::Discovery(request),
        )
        .sealed_with(exchange.key),
    }])
}

#[cfg_attr(
    feature = "logging",
    tracing::instrument(skip_all, fields(trace_id = exchange.trace_id, channel_id = exchange.channel_id.0))
)]
fn on_response(
    exchange: &Exchange<'_>,
    response: &GetSecretIdsVersionsResponseMessage,
) -> Result<Vec<DeRecEvent>> {
    let result = response::process(response)?;

    #[cfg(feature = "logging")]
    tracing::info!(
        secrets_count = result.secret_list.len(),
        "secrets discovered"
    );

    Ok(vec![DeRecEvent::SecretsDiscovered {
        channel_id: exchange.channel_id,
        secrets: result.secret_list,
    }])
}

/// Send a request to every resolved channel, reporting each outcome.
///
/// Group a helper's stored shares into the per-secret version catalog a
/// discovery response reports.
///
/// One entry per secret, each listing every version held. Versions are
/// collected through a `BTreeMap` so the response is ordered and reproducible
/// rather than following store iteration order.
///
/// A version's description is read from the request that stored it. A share
/// whose bytes do not decode contributes an empty description rather than
/// failing the catalog: the version is still held, and refusing to report it
/// would hide state the peer needs to see. Within a channel the first
/// description wins, so a re-store under the same version does not rewrite
/// what was already reported. Across linked channels the version names the
/// lowest channel, with that channel's description.
fn catalog(all_shares: Vec<(ChannelId, Share)>) -> Vec<SecretVersionEntry> {
    let mut secret_map: HashMap<u64, BTreeMap<u32, (ChannelId, String)>> = HashMap::new();

    for (channel_id, share) in all_shares {
        let description = StoreShareRequestMessage::decode(share.bytes.as_slice())
            .map(|msg| msg.version_description)
            .unwrap_or_default();
        let versions = secret_map.entry(share.secret_id).or_default();
        match versions.get(&share.version) {
            Some((held, _)) if *held <= channel_id => {}
            _ => {
                versions.insert(share.version, (channel_id, description));
            }
        }
    }

    secret_map
        .into_iter()
        .map(|(secret_id, versions)| SecretVersionEntry {
            secret_id,
            versions: versions
                .into_iter()
                .map(|(version, (channel_id, description))| VersionEntry {
                    version,
                    description,
                    channel_id,
                })
                .collect(),
        })
        .collect()
}

/// One event per target, in the order the targets were resolved. A failure is
/// isolated to its own target: it becomes a `DiscoveryFailed` and the fan-out
/// continues, so one unreachable helper cannot suppress the rest.
async fn dispatch_all<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    keys: Vec<(ChannelId, Option<KeyRing>)>,
    round: &Round<'_>,
) -> Vec<DeRecEvent> {
    let mut events = Vec::with_capacity(keys.len());
    for (channel_id, ring) in keys {
        let Some(ring) = ring else {
            events.push(DeRecEvent::DiscoveryFailed {
                channel_id,
                error: super::NO_USABLE_KEY.to_owned(),
            });
            continue;
        };
        match dispatch_one(stores, local, channel_id, &ring.current(), round).await {
            Ok(()) => {
                events.push(DeRecEvent::DiscoveryStarted {
                    channel_id,
                    trace_id: round.trace_id,
                });
                #[cfg(feature = "logging")]
                tracing::debug!(channel_id = channel_id.0, "discovery request sent");
            }
            Err(e) => {
                events.push(DeRecEvent::DiscoveryFailed {
                    channel_id,
                    error: e.to_string(),
                });
                #[cfg(feature = "logging")]
                tracing::warn!(
                    channel_id = channel_id.0,
                    error = %e,
                    "discovery request dispatch failed"
                );
            }
        }
    }
    events
}

async fn dispatch_one<S: StoreSet>(
    stores: &mut Stores<'_, S>,
    local: &Local<'_>,
    channel_id: ChannelId,
    key: &ChannelKey,
    round: &Round<'_>,
) -> Result<()> {
    let endpoint = stores
        .channels
        .peer_endpoints(local.secret_id, channel_id)
        .await?;
    let msg = request::produce(channel_id, key, round.reply_to)?;
    let envelope = apply_trace_id(&msg.envelope, round.trace_id)?;
    stores.transport.send(&endpoint, envelope).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::types::Share;
    use crate::types::SharedKey;
    use derec_proto::get_secret_ids_versions_response_message::{
        VersionList, version_list::VersionEntry as ProtoVersionEntry,
    };

    fn share(secret_id: u64, version: u32, description: &str) -> Share {
        Share {
            secret_id,
            version,
            bytes: StoreShareRequestMessage {
                version_description: description.to_owned(),
                ..Default::default()
            }
            .encode_to_vec(),
            subshares: None,
            threshold: None,
        }
    }

    /// Versions are reported in order regardless of the order the store
    /// returned them, so a peer diffing two catalogs sees a stable list.
    #[test]
    fn versions_are_reported_in_order() {
        let catalog = catalog(vec![
            (ChannelId(10), share(1, 3, "third")),
            (ChannelId(10), share(1, 1, "first")),
            (ChannelId(10), share(1, 2, "second")),
        ]);

        let versions: Vec<u32> = catalog[0].versions.iter().map(|v| v.version).collect();
        assert_eq!(versions, vec![1, 2, 3]);
    }

    /// One entry per secret, each carrying only its own versions.
    #[test]
    fn each_secret_gets_its_own_entry() {
        let mut catalog = catalog(vec![
            (ChannelId(10), share(1, 1, "")),
            (ChannelId(10), share(2, 7, "")),
            (ChannelId(10), share(1, 2, "")),
        ]);
        catalog.sort_by_key(|e| e.secret_id);

        assert_eq!(catalog.len(), 2);
        assert_eq!(catalog[0].secret_id, 1);
        assert_eq!(catalog[0].versions.len(), 2);
        assert_eq!(catalog[1].secret_id, 2);
        assert_eq!(catalog[1].versions.len(), 1);
    }

    /// A share whose bytes do not decode is still held, so it is still
    /// reported — with an empty description rather than not at all. Dropping
    /// it would hide a version the peer needs to know about.
    #[test]
    fn an_undecodable_share_is_still_catalogued() {
        let catalog = catalog(vec![(
            ChannelId(10),
            Share {
                secret_id: 1,
                version: 4,
                bytes: vec![0xFF, 0xFF, 0xFF],
                subshares: None,
                threshold: None,
            },
        )]);

        assert_eq!(catalog[0].versions[0].version, 4);
        assert_eq!(catalog[0].versions[0].description, "");
    }

    /// A re-store under a version already present keeps the first
    /// description, so the catalog does not flip between reports.
    #[test]
    fn the_first_description_for_a_version_wins() {
        let catalog = catalog(vec![
            (ChannelId(10), share(1, 1, "original")),
            (ChannelId(10), share(1, 1, "later")),
        ]);

        assert_eq!(catalog[0].versions.len(), 1);
        assert_eq!(catalog[0].versions[0].description, "original");
    }

    /// Each version names the channel its share is stored on, which across a
    /// linked set may be an older channel than the one the request arrived
    /// on. That is how a recovering owner maps a recovery channel to the
    /// roster channel it replaces.
    #[test]
    fn each_version_names_the_channel_that_stores_it() {
        let catalog = catalog(vec![
            (ChannelId(10), share(1, 3, "")),
            (ChannelId(20), share(1, 4, "")),
        ]);

        let channels: Vec<(u32, ChannelId)> = catalog[0]
            .versions
            .iter()
            .map(|v| (v.version, v.channel_id))
            .collect();
        assert_eq!(channels, vec![(3, ChannelId(10)), (4, ChannelId(20))]);
    }

    /// A version stored on several linked channels is reported once, naming
    /// the lowest channel id, whatever order the store returned them in.
    #[test]
    fn a_version_on_two_linked_channels_names_the_lowest_channel() {
        let catalog = catalog(vec![
            (ChannelId(20), share(1, 3, "")),
            (ChannelId(10), share(1, 3, "")),
        ]);

        assert_eq!(catalog[0].versions.len(), 1);
        assert_eq!(catalog[0].versions[0].channel_id, ChannelId(10));
    }

    /// A helper before 1.0 reports `0` as the channel of every version, since
    /// it has no such field. The owner is told the entry as it arrived, so it
    /// can see the helper cannot be mapped.
    #[test]
    fn a_discovery_entry_without_channel_is_reported_as_channel_zero() {
        let key = ChannelKey::new(0, SharedKey::new([5u8; 32]));
        let exchange = Exchange {
            channel_id: ChannelId(20),
            key: &key,
            trace_id: 0,
            obligation: None,
        };
        let response = GetSecretIdsVersionsResponseMessage {
            result: Some(DeRecResult {
                status: StatusEnum::Ok as i32,
                memo: String::new(),
            }),
            secret_list: vec![VersionList {
                secret_id: 1,
                versions: vec![ProtoVersionEntry {
                    version: 2,
                    version_description: String::new(),
                    channel_id: 0,
                }],
            }],
            timestamp: None,
            replica_id: None,
        };

        let events = on_response(&exchange, &response).expect("response is accepted");

        match events.as_slice() {
            [
                DeRecEvent::SecretsDiscovered {
                    channel_id,
                    secrets,
                },
            ] => {
                assert_eq!(*channel_id, ChannelId(20));
                assert_eq!(secrets[0].versions[0].channel_id, ChannelId(0));
            }
            other => panic!("expected SecretsDiscovered, got {other:?}"),
        }
    }
}
