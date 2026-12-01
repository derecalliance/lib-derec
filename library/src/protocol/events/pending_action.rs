// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use std::collections::HashMap;
use std::fmt;
use std::fmt::Debug;
use std::fmt::Formatter;

#[cfg(doc)]
use super::DeRecEvent;
use super::seal;
use crate::extensions::communication_info::CommunicationInfoExt as _;
use crate::protocol::ChannelKey;
use crate::protocol::peer_capabilities::announced_info;
use crate::types::ChannelId;
use derec_proto::{
    GetSecretIdsVersionsRequestMessage, GetShareRequestMessage, PairRequestMessage,
    PrePairRequestMessage, SenderKind, StoreShareRequestMessage, TransportProtocol,
    UnpairRequestMessage, UpdateChannelInfoRequestMessage, VerifyShareRequestMessage,
};

/// Lightweight discriminant of [`PendingAction`].
///
/// Carries no payload — useful for the
/// [`DeRecEvent::AutoAccepted`] event (so listeners can route on
/// "what flow just got auto-accepted" without holding the action's
/// inner request/key material) and for the
/// [`AutoAcceptPolicy::allows`] dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PendingActionKind {
    Pairing,
    PrePair,
    StoreShare,
    VerifyShare,
    Discovery,
    GetShare,
    Unpair,
    UpdateChannelInfo,
    /// A [`Action::RespondToFailure`]: a request that failed and still
    /// owes its sender a response. [`AutoAcceptPolicy`] never allows it.
    Failed,
}

/// Per-flow opt-in for auto-accepting incoming requests.
///
/// Default = every field `false` (no flow auto-accepted; `process()`
/// emits [`DeRecEvent::ActionRequired`] like today). When a field is
/// `true`, `process()` invokes the equivalent of
/// [`crate::protocol::DeRecProtocol::accept`] internally and emits
/// [`DeRecEvent::AutoAccepted`] **in place of**
/// [`DeRecEvent::ActionRequired`], followed by the same flow events
/// the caller would have seen from a manual `accept`.
///
/// Wire the policy through
/// [`crate::protocol::DeRecProtocolBuilder::with_auto_accept`].
///
/// # Per-flow notes
///
/// - [`Self::pairing`] covers both standard and replica pairing.
///   Standard pairing transitions the channel to `Paired` immediately;
///   auto-accepting it skips any UI confirmation of "User X wants to
///   pair." Replica pairing leaves the channel in `Pending` until both
///   sides run `verify_fingerprint()`, so auto-accept here is benign
///   (channel is inert until the out-of-band fingerprint match).
/// - [`Self::pre_pair`] gates the plaintext `PrePair` leg of HashedKeys
///   pairing. The MITM defence is on the *scanner* side
///   (binding-hash check) and is unaffected by this flag, but enabling
///   it turns the initiator into a request-amplification oracle: any
///   party that knows the contact's `nonce` + `channel_id` can elicit
///   a key-publish response. Prefer to keep this off unless you
///   control both ends of the transport (LAN, integration tests).
/// - [`Self::store_share`] is the helper's admission-control point for
///   inbound shares *beyond* what the library already checks: this
///   device's own configured `minShareSize`/`maxShareSize` from
///   [`derec_proto::ParameterRange`] is enforced against every inbound
///   share's actual length regardless of this flag, before
///   [`DeRecEvent::ActionRequired`] is ever considered — an out-of-range
///   share is refused with `SIZE_LIMIT_EXCEEDED` either way, and this flag
///   has no say in it. While this flag is `false`, the
///   [`DeRecEvent::ActionRequired`] carrying [`ChannelRequest::StoreShare`]
///   hands the application the decoded
///   [`derec_proto::StoreShareRequestMessage`], which is where a *tighter
///   or per-user* size limit, storage quota, or any other app-specific
///   decline belongs — see [`crate::protocol::DeRecProtocol::reject`] for a worked
///   example. Setting it `true` removes that opportunity: every
///   in-range share from every paired Owner is stored unconditionally,
///   unless the share store refuses it. Keep it `false` in any
///   deployment with per-user storage limits tighter than this device's
///   own configured range.
/// - [`Self::unpair`] is destructive — accepting deletes the local
///   channel record and any shares/secrets associated with it. The
///   [`DeRecEvent::Unpaired`] event still fires (after the deletion),
///   so observability is preserved, but the user has no chance to
///   intervene before the data is gone. Apps that want a "are you
///   sure?" gate should keep this off.
/// - [`Self::update_channel_info`] silently overwrites the stored
///   channel record with the peer's new transport / communication
///   info, and outbound traffic on the channel re-routes to whatever
///   endpoint the update announced. Holding the channel key is not
///   proof that the peer sent it: both ends encrypt under one key and
///   the envelope does not say which end sent it, so an update this
///   device sent, delivered back to it, decrypts like one from the peer.
///   An older update delivered again, or held back and delivered after
///   a newer one, decrypts too. Catching both is the application's
///   replay detection (see the security note on
///   [`process`](crate::protocol::DeRecProtocol::process)), and rejecting a
///   contact update older than the last one accepted on the channel
///   needs the application to see each update, which this flag
///   removes. Keep it `false` unless the transport rules both out. It
///   also removes the owner's chance to refuse the repeated contact
///   changes that let a helper read the vault through its compressed
///   length; see the [`secret`](crate::protocol::types::secret) module.
///
/// All other fields wrap routine request/response flows and have no
/// caveats beyond "the caller decided not to gate them." Note that this
/// applies to gating alone: auto-accept never relaxes an invariant the
/// protocol enforces itself, only the application's opportunity to
/// refuse.
///
/// No field covers [`Action::RespondToFailure`]. A failed request can
/// only be rejected, so [`Self::allows`] is `false` for it under every
/// policy, [`Self::all`] included.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AutoAcceptPolicy {
    pub pairing: bool,
    pub pre_pair: bool,
    pub store_share: bool,
    pub verify_share: bool,
    pub discovery: bool,
    pub get_share: bool,
    pub unpair: bool,
    pub update_channel_info: bool,
}

impl AutoAcceptPolicy {
    /// Enable auto-accept for every flow. Equivalent to setting every
    /// field to `true` — read the field-level docs on
    /// [`AutoAcceptPolicy`] before using this in production; several
    /// flows are state-changing or expose a request-amplification
    /// surface.
    pub fn all() -> Self {
        Self {
            pairing: true,
            pre_pair: true,
            store_share: true,
            verify_share: true,
            discovery: true,
            get_share: true,
            unpair: true,
            update_channel_info: true,
        }
    }

    /// `true` when the policy opts in to auto-accepting the given action.
    /// Used by [`crate::protocol::DeRecProtocol::process`] at the auto-accept
    /// intercept site.
    pub fn allows(&self, action: &PendingAction) -> bool {
        match action.kind() {
            PendingActionKind::Pairing => self.pairing,
            PendingActionKind::PrePair => self.pre_pair,
            PendingActionKind::StoreShare => self.store_share,
            PendingActionKind::VerifyShare => self.verify_share,
            PendingActionKind::Discovery => self.discovery,
            PendingActionKind::GetShare => self.get_share,
            PendingActionKind::Unpair => self.unpair,
            PendingActionKind::UpdateChannelInfo => self.update_channel_info,
            PendingActionKind::Failed => false,
        }
    }
}

/// An opaque action token emitted inside [`DeRecEvent::ActionRequired`] events.
///
/// When `process()` receives an incoming protocol request, it returns an
/// `ActionRequired` event carrying a `PendingAction`. The application must
/// pass this token to [`crate::protocol::DeRecProtocol::accept`] or
/// [`crate::protocol::DeRecProtocol::reject`] to complete the flow.
///
/// It holds what every action shares — the channel the request arrived on and
/// the trace id of the exchange — and the [`Action`] itself. Only the library
/// creates one, and its parts are read through accessors: an action is
/// resolved exactly as `process` raised it.
///
/// Every action answered under a channel key is sealed: an HMAC over the
/// action under a key derived from that channel's shared key. `accept` and
/// `reject` refuse an action whose seal does not verify, so one that was
/// altered, built by hand or moved to another channel is never acted on.
/// The pairing actions carry no seal: their request is one anyone holding the
/// contact can send anyway.
///
/// A sealed action also carries the epoch of the channel key its request
/// arrived under, and the seal covers it. `accept` and `reject` answer under
/// that epoch's key, whatever epoch the channel has moved to since. When that
/// key can no longer be obtained, because nothing pins its epoch any more and
/// no held key below it derives it, the action is too late: `accept` and
/// `reject` refuse it and nothing is sent.
///
/// The application owns the action from the moment `process` returns it until
/// it passes it to `accept` or `reject`. The seal catches an action that was
/// changed; it does not stop one being resolved twice, so resolving each
/// action once, and holding it where it cannot be lost, stays the
/// application's responsibility.
///
/// `Debug` shows only the [`PendingActionKind`] discriminant plus
/// `channel_id`, keeping any peer-supplied request contents out of log
/// lines. No action carries key material: `accept` and `reject` load the
/// channel's key ring, and the pairing secret, from the secret store (the
/// single source of truth) when they run. The token can therefore be
/// persisted or shipped across a language boundary without exposing a key.
/// It still carries the peer's request, so it is not public data.
///
/// `Clone` lets an application keep a copy of an action it passes to
/// [`crate::protocol::DeRecProtocol::accept`], so it can still hand that copy to
/// [`crate::protocol::DeRecProtocol::reject`] if a
/// [`DeRecEvent::RequestFailed`] follows.
///
/// The library never expires an unresolved action on a clock: a token stays
/// valid until the application resolves it, however long that takes, unless
/// its epoch's key can no longer be obtained, which makes it too late.
#[derive(Clone)]
pub struct PendingAction {
    channel_id: ChannelId,
    trace_id: u64,
    /// The epoch of the channel key the action is answered under: the key
    /// its request arrived under. 0 for [`Action::Pairing`] and
    /// [`Action::PrePair`], which no channel key answers.
    epoch: u32,
    /// Present on every action answered under a channel key: `None` only for
    /// [`Action::Pairing`] and [`Action::PrePair`], whose request anyone
    /// holding the contact can send anyway.
    seal: Option<seal::Seal>,
    action: Action,
}

/// What a [`PendingAction`] asks the application to decide.
#[derive(Clone)]
pub enum Action {
    /// The peer sent a `PairRequest` for a contact this device created.
    Pairing {
        request: PairRequestMessage,
        kind: SenderKind,
        /// The peer's free-form `CommunicationInfo` entries. The reserved
        /// `derec.*` entries are not included; once the pairing is
        /// accepted they are on the stored channel record.
        peer_communication_info: HashMap<String, String>,
    },
    /// The peer scanned a `HashedKeys`-mode `ContactMessage` and is asking
    /// for the real pairing public keys via a plaintext `PrePairRequest`.
    ///
    /// Accepting fetches `PairingSecret` from the secret store and replies
    /// with the actual `mlkemEncapsulationKey` / `eciesPublicKey`; the
    /// scanner then validates the published keys against the contact's
    /// `contactBindingHash` and proceeds to a normal `PairRequest` flow.
    /// Rejecting sends back a non-Ok `PrePairResponse` and keeps no state.
    ///
    /// Carries no `pairing_secret` — the handler loads it from the secret
    /// store at `accept` time (single source of truth) and the action stays
    /// small enough to round-trip cheaply across the WASM boundary.
    PrePair(PrePairRequestMessage),
    /// A request that arrived on a paired channel. `accept` and `reject`
    /// answer it under the channel's shared key.
    Request(ChannelRequest),
    /// A request that arrived on an authenticated channel failed, and the
    /// response it is owed has not been sent. Carried by
    /// [`DeRecEvent::RequestFailed`].
    ///
    /// The only resolution is [`crate::protocol::DeRecProtocol::reject`], which sends
    /// exactly one response with the given status and memo.
    /// [`crate::protocol::DeRecProtocol::accept`] returns
    /// [`crate::Error::InvalidInput`]: there is no success to send for a
    /// request that already failed.
    ///
    /// Carries no shared key. The key is loaded from the channel named by
    /// `reply` when the response is sent.
    ///
    /// No token is issued when `reject` could never answer it, and
    /// [`DeRecEvent::RequestFailed`] then carries `action: None`:
    ///
    /// - no reply target can exist: a request on a replica group channel that
    ///   names no member and carries no `reply_to`;
    /// - the channel whose key would encrypt the response has no key stored.
    ///   A replica copy that hands this device the group key and fails before
    ///   the copy is applied is the case: the admitter dropped the key of the
    ///   channel it arrived on, so the response is owed on the group channel,
    ///   whose key this device has not stored yet. The admitter learns of the
    ///   failure by timing out. With `auto_respond_on_failure` on, the
    ///   library answers it with the group key it holds in memory;
    /// - that channel's key cannot be read. The token is sealed under it, so
    ///   without it the token could be neither sealed nor answered.
    ///
    /// The library is stateless and cannot tell a token it already answered
    /// from a fresh one: rejecting the same token twice sends two responses.
    /// Resolving each token once is the application's part.
    RespondToFailure {
        /// Where the response goes.
        reply: ReplyTarget,
        /// The request being answered, which decides the response type.
        request: FailedRequest,
    },
}

/// A request that arrived on a paired channel and waits for the
/// application's decision.
#[derive(Clone)]
pub enum ChannelRequest {
    StoreShare(StoreShareRequestMessage),
    VerifyShare(VerifyShareRequestMessage),
    /// The peer is asking us to enumerate which `(secret_id, version)`
    /// tuples we currently hold for them on this channel (see
    /// [`crate::primitives::discovery`]). Accepting replies with the
    /// catalog so the asker can correlate it with their own view —
    /// commonly the precursor an owner uses to drive `Recovery`, but
    /// useful any time the owner wants to know what a given helper
    /// still has. Rejecting sends back a non-`Ok` response and
    /// discloses no catalog content.
    Discovery(GetSecretIdsVersionsRequestMessage),
    GetShare(GetShareRequestMessage),
    /// The peer has asked us to drop our state for this channel
    /// (see [`crate::primitives::unpairing`]). Accepting deletes the local
    /// channel/share/secret state and sends back an `Ok` response; rejecting
    /// sends a non-`Ok` response and keeps the state.
    Unpair(UnpairRequestMessage),
    /// The peer has announced an update to their communication info and/or
    /// transport endpoints.
    ///
    /// Calling [`crate::protocol::DeRecProtocol::accept`] on this action does the
    /// state mutation **for you**: the orchestrator writes the new fields
    /// onto the stored [`crate::protocol::types::HelperChannel`] and sends back
    /// an `Ok` response. When the update carries endpoints, the response is
    /// routed to the **new** endpoints, so subsequent outbound traffic on this
    /// channel already targets the new addresses.
    /// Applications do not need to call any setter themselves on the
    /// receiving side — receiving-side endpoint changeover is handled
    /// inside `accept`. The local-node endpoint setters
    /// [`crate::protocol::DeRecProtocol::set_communication_info`] and
    /// [`crate::protocol::DeRecProtocol::set_own_transports`] exist for
    /// the **initiating** side only, where the announcement comes from.
    ///
    /// Calling [`crate::protocol::DeRecProtocol::reject`] sends a non-`Ok`
    /// response and leaves the stored channel state unchanged.
    UpdateChannelInfo(UpdateChannelInfoRequestMessage),
}

/// Where the response to an [`Action::RespondToFailure`] is sent.
///
/// The key is not part of the target: it is loaded from `channel_id` when
/// the response is sent.
#[derive(Clone, Debug, PartialEq)]
pub struct ReplyTarget {
    /// The channel whose shared key encrypts the response.
    pub channel_id: ChannelId,
    /// The endpoints the response is delivered to.
    pub endpoints: Vec<TransportProtocol>,
}

/// The request an [`Action::RespondToFailure`] answers.
///
/// One variant per request type that is owed a response, each holding the
/// decoded request so the response can be built for it. Helper-bound and
/// replica-bound requests share a variant: the request message is the same,
/// and only the reply target differs.
///
/// `Debug` shows only the variant name, keeping peer-supplied request
/// contents out of log lines.
#[derive(Clone, PartialEq)]
pub enum FailedRequest {
    /// Answered with a `StoreShareResponse`.
    StoreShare(StoreShareRequestMessage),
    /// Answered with a `VerifyShareResponse`.
    VerifyShare(VerifyShareRequestMessage),
    /// Answered with a `GetSecretIdsVersionsResponse`.
    GetSecretIdsVersions(GetSecretIdsVersionsRequestMessage),
    /// Answered with a `GetShareResponse`.
    GetShare(GetShareRequestMessage),
    /// Answered with an `UnpairResponse`.
    Unpair(UnpairRequestMessage),
    /// Answered with an `UpdateChannelInfoResponse`.
    UpdateChannelInfo(UpdateChannelInfoRequestMessage),
    /// The message decrypted under the channel key but its body could not be
    /// decoded, or it was a request type not expected under a channel key.
    /// Answered with an `ErrorResponseMessage`.
    Undecodable,
}

impl From<ChannelRequest> for FailedRequest {
    fn from(request: ChannelRequest) -> Self {
        match request {
            ChannelRequest::StoreShare(r) => FailedRequest::StoreShare(r),
            ChannelRequest::VerifyShare(r) => FailedRequest::VerifyShare(r),
            ChannelRequest::Discovery(r) => FailedRequest::GetSecretIdsVersions(r),
            ChannelRequest::GetShare(r) => FailedRequest::GetShare(r),
            ChannelRequest::Unpair(r) => FailedRequest::Unpair(r),
            ChannelRequest::UpdateChannelInfo(r) => FailedRequest::UpdateChannelInfo(r),
        }
    }
}

impl Debug for FailedRequest {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FailedRequest::StoreShare(_) => "StoreShare",
            FailedRequest::VerifyShare(_) => "VerifyShare",
            FailedRequest::GetSecretIdsVersions(_) => "GetSecretIdsVersions",
            FailedRequest::GetShare(_) => "GetShare",
            FailedRequest::Unpair(_) => "Unpair",
            FailedRequest::UpdateChannelInfo(_) => "UpdateChannelInfo",
            FailedRequest::Undecodable => "Undecodable",
        })
    }
}

impl Debug for PendingAction {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingAction")
            .field("kind", &self.kind())
            .field("channel_id", &self.channel_id.0)
            .finish()
    }
}

impl PendingAction {
    /// A [`ChannelRequest`] that arrived on `channel_id`, to be sealed with
    /// [`UnsealedAction::sealed_with`] under the channel key it arrived
    /// under.
    pub(crate) fn request(
        channel_id: ChannelId,
        trace_id: u64,
        request: ChannelRequest,
    ) -> UnsealedAction {
        UnsealedAction {
            channel_id,
            trace_id,
            action: Sealable::Request(request),
        }
    }

    /// A failed request that arrived on `channel_id` and is answered on
    /// `reply`, to be sealed with [`UnsealedAction::sealed_with`] under the
    /// reply channel's key it is answered under.
    pub(crate) fn failure(
        channel_id: ChannelId,
        trace_id: u64,
        reply: ReplyTarget,
        request: FailedRequest,
    ) -> UnsealedAction {
        UnsealedAction {
            channel_id,
            trace_id,
            action: Sealable::Failure { reply, request },
        }
    }

    /// A `PairRequest` for a contact this device created.
    pub(crate) fn pairing(
        channel_id: ChannelId,
        trace_id: u64,
        request: PairRequestMessage,
        kind: SenderKind,
        peer_communication_info: HashMap<String, String>,
    ) -> Self {
        Self {
            channel_id,
            trace_id,
            epoch: 0,
            seal: None,
            action: Action::Pairing {
                request,
                kind,
                peer_communication_info,
            },
        }
    }

    /// A `PrePairRequest` for a contact this device created.
    pub(crate) fn pre_pair(
        channel_id: ChannelId,
        trace_id: u64,
        request: PrePairRequestMessage,
    ) -> Self {
        Self {
            channel_id,
            trace_id,
            epoch: 0,
            seal: None,
            action: Action::PrePair(request),
        }
    }

    /// An action read back from a token, with the epoch and seal the token
    /// carried.
    #[cfg(any(feature = "ffi", target_arch = "wasm32"))]
    pub(crate) fn from_parts(
        channel_id: ChannelId,
        trace_id: u64,
        epoch: u32,
        seal: Option<seal::Seal>,
        action: Action,
    ) -> Self {
        Self {
            channel_id,
            trace_id,
            epoch,
            seal,
            action,
        }
    }

    /// The seal this action carries, if it is one answered under a key.
    #[cfg(any(feature = "ffi", target_arch = "wasm32"))]
    pub(crate) fn seal(&self) -> Option<&seal::Seal> {
        self.seal.as_ref()
    }

    /// The channel whose shared key verifies this action's seal: the channel
    /// a request arrived on, or the reply channel of a failed request.
    /// `None` for the pairing actions, which carry no seal.
    pub(crate) fn sealing_channel(&self) -> Option<ChannelId> {
        match &self.action {
            Action::Request(_) => Some(self.channel_id),
            Action::RespondToFailure { reply, .. } => Some(reply.channel_id),
            Action::Pairing { .. } | Action::PrePair(_) => None,
        }
    }

    /// The epoch of the channel key this action is answered under: the key
    /// its request arrived under. 0 for the pairing actions.
    pub(crate) fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Whether this action is the one `process` raised and sealed under
    /// `key`, the key of its [`sealing_channel`](Self::sealing_channel) at
    /// its [`epoch`](Self::epoch). `false` for a key of another epoch, and
    /// for an action with no seal where one is required.
    pub(crate) fn seal_verifies(&self, key: &ChannelKey) -> bool {
        let sealed = match &self.action {
            Action::Request(request) => seal::Sealed::Request(request),
            Action::RespondToFailure { reply, request } => seal::Sealed::Failure { reply, request },
            Action::Pairing { .. } | Action::PrePair(_) => return true,
        };
        key.epoch() == self.epoch
            && self
                .seal
                .as_ref()
                .is_some_and(|seal| seal.verifies(key, self.channel_id, self.trace_id, sealed))
    }

    /// The channel the request arrived on.
    pub fn channel_id(&self) -> ChannelId {
        self.channel_id
    }

    /// The token of the exchange that raised this action.
    ///
    /// Every action carries one: an action only exists because a request
    /// arrived, and the response the application's decision produces echoes
    /// the same token; see `DeRecMessage.traceId`.
    pub fn trace_id(&self) -> u64 {
        self.trace_id
    }

    /// What the application is asked to decide.
    pub fn action(&self) -> &Action {
        &self.action
    }

    /// The communication info an accepted `UpdateChannelInfo` stores for the
    /// peer: its free-form entries and the `derec.min_protocol_version`,
    /// `derec.deprecated_below` and `derec.key_rotation` it states readably,
    /// normalised. The peer's version, its replica id, any other reserved key
    /// and any unreadable value are left out, as none is stored. This is not
    /// the raw request.
    ///
    /// `None` for any other action, and for an update that carries no
    /// communication info (an empty map, by contrast, yields an empty one).
    pub fn updated_communication_info(&self) -> Option<HashMap<String, String>> {
        match &self.action {
            Action::Request(ChannelRequest::UpdateChannelInfo(request)) => request
                .communication_info
                .as_ref()
                .map(|info| announced_info(&info.to_map())),
            _ => None,
        }
    }

    /// The channel, trace id and action, by value.
    pub(crate) fn into_parts(self) -> (ChannelId, u64, Action) {
        (self.channel_id, self.trace_id, self.action)
    }

    /// Return this action's discriminant — used by
    /// [`AutoAcceptPolicy::allows`] and by the [`DeRecEvent::AutoAccepted`]
    /// event so callers can route on flow kind without inspecting the
    /// inner payload.
    pub fn kind(&self) -> PendingActionKind {
        match &self.action {
            Action::Pairing { .. } => PendingActionKind::Pairing,
            Action::PrePair(_) => PendingActionKind::PrePair,
            Action::Request(request) => request.kind(),
            Action::RespondToFailure { .. } => PendingActionKind::Failed,
        }
    }
}

impl ChannelRequest {
    /// This request's discriminant.
    pub fn kind(&self) -> PendingActionKind {
        match self {
            ChannelRequest::StoreShare(_) => PendingActionKind::StoreShare,
            ChannelRequest::VerifyShare(_) => PendingActionKind::VerifyShare,
            ChannelRequest::Discovery(_) => PendingActionKind::Discovery,
            ChannelRequest::GetShare(_) => PendingActionKind::GetShare,
            ChannelRequest::Unpair(_) => PendingActionKind::Unpair,
            ChannelRequest::UpdateChannelInfo(_) => PendingActionKind::UpdateChannelInfo,
        }
    }
}

/// A request or failed request that becomes a [`PendingAction`] only once
/// sealed. It is not an action: it cannot be resolved or serialized, so an
/// unsealed one never leaves the library.
pub(crate) struct UnsealedAction {
    channel_id: ChannelId,
    trace_id: u64,
    action: Sealable,
}

/// The actions answered under a channel key, the only ones built unsealed.
enum Sealable {
    Request(ChannelRequest),
    Failure {
        reply: ReplyTarget,
        request: FailedRequest,
    },
}

impl UnsealedAction {
    /// Seal the action under `key`, the key of the channel that answers it
    /// at the epoch it is answered under, and hand it out. The action keeps
    /// `key.epoch`; the key itself is used to compute the seal and is not
    /// kept.
    pub(crate) fn sealed_with(self, key: &ChannelKey) -> PendingAction {
        let (sealed, action) = match self.action {
            Sealable::Request(request) => (
                seal::Seal::new(
                    key,
                    self.channel_id,
                    self.trace_id,
                    seal::Sealed::Request(&request),
                ),
                Action::Request(request),
            ),
            Sealable::Failure { reply, request } => (
                seal::Seal::new(
                    key,
                    self.channel_id,
                    self.trace_id,
                    seal::Sealed::Failure {
                        reply: &reply,
                        request: &request,
                    },
                ),
                Action::RespondToFailure { reply, request },
            ),
        };
        PendingAction {
            channel_id: self.channel_id,
            trace_id: self.trace_id,
            epoch: key.epoch(),
            seal: Some(sealed),
            action,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SharedKey;
    use derec_proto::{
        CommunicationInfo, GetSecretIdsVersionsRequestMessage, GetShareRequestMessage,
        PrePairRequestMessage, StoreShareRequestMessage, UnpairRequestMessage,
        UpdateChannelInfoRequestMessage, VerifyShareRequestMessage,
    };

    fn channel_request(request: ChannelRequest) -> PendingAction {
        PendingAction::request(ChannelId(1), 0, request)
            .sealed_with(&ChannelKey::new(0, SharedKey::new([0; 32])))
    }

    fn store_share_action() -> PendingAction {
        channel_request(ChannelRequest::StoreShare(
            StoreShareRequestMessage::default(),
        ))
    }

    fn verify_share_action() -> PendingAction {
        channel_request(ChannelRequest::VerifyShare(
            VerifyShareRequestMessage::default(),
        ))
    }

    fn discovery_action() -> PendingAction {
        channel_request(ChannelRequest::Discovery(
            GetSecretIdsVersionsRequestMessage::default(),
        ))
    }

    fn get_share_action() -> PendingAction {
        channel_request(ChannelRequest::GetShare(GetShareRequestMessage::default()))
    }

    fn unpair_action() -> PendingAction {
        channel_request(ChannelRequest::Unpair(UnpairRequestMessage::default()))
    }

    fn update_channel_info_action() -> PendingAction {
        channel_request(ChannelRequest::UpdateChannelInfo(
            UpdateChannelInfoRequestMessage::default(),
        ))
    }

    fn pre_pair_action() -> PendingAction {
        PendingAction::pre_pair(ChannelId(1), 0, PrePairRequestMessage::default())
    }

    fn respond_to_failure_action() -> PendingAction {
        PendingAction::failure(
            ChannelId(1),
            5,
            ReplyTarget {
                channel_id: ChannelId(1),
                endpoints: Vec::new(),
            },
            FailedRequest::StoreShare(StoreShareRequestMessage {
                share: vec![0xAB; 4],
                ..Default::default()
            }),
        )
        .sealed_with(&ChannelKey::new(0, SharedKey::new([0; 32])))
    }

    #[test]
    fn pending_action_kind_round_trips_each_variant() {
        assert_eq!(store_share_action().kind(), PendingActionKind::StoreShare);
        assert_eq!(verify_share_action().kind(), PendingActionKind::VerifyShare);
        assert_eq!(discovery_action().kind(), PendingActionKind::Discovery);
        assert_eq!(get_share_action().kind(), PendingActionKind::GetShare);
        assert_eq!(unpair_action().kind(), PendingActionKind::Unpair);
        assert_eq!(
            update_channel_info_action().kind(),
            PendingActionKind::UpdateChannelInfo
        );
        assert_eq!(pre_pair_action().kind(), PendingActionKind::PrePair);
        assert_eq!(
            respond_to_failure_action().kind(),
            PendingActionKind::Failed
        );
    }

    /// The communication info an accepted update stores: free-form entries and
    /// the readable, normalised min, deprecated and rotation values. The peer's
    /// version, its replica id and unreadable values are left out. Any other
    /// action has none.
    #[test]
    fn updated_communication_info_is_what_an_accept_stores() {
        let raw = HashMap::from([
            ("name".to_owned(), "Renamed".to_owned()),
            ("derec.protocol_version".to_owned(), "1.0".to_owned()),
            ("derec.replica_id".to_owned(), "00ff".to_owned()),
            ("derec.min_protocol_version".to_owned(), "0.01".to_owned()),
            ("derec.deprecated_below".to_owned(), "garbage".to_owned()),
            ("derec.key_rotation".to_owned(), "enabled".to_owned()),
        ]);
        let action = channel_request(ChannelRequest::UpdateChannelInfo(
            UpdateChannelInfoRequestMessage {
                communication_info: Some(CommunicationInfo::from_map(&raw)),
                ..Default::default()
            },
        ));
        assert_eq!(
            action.updated_communication_info(),
            Some(HashMap::from([
                ("name".to_owned(), "Renamed".to_owned()),
                ("derec.min_protocol_version".to_owned(), "0.1".to_owned()),
                ("derec.key_rotation".to_owned(), "enabled".to_owned()),
            ]))
        );
        assert_eq!(
            update_channel_info_action().updated_communication_info(),
            None
        );
        assert_eq!(store_share_action().updated_communication_info(), None);
        assert_eq!(pre_pair_action().updated_communication_info(), None);
    }

    /// A failed request is only ever rejected, so no policy, however
    /// permissive, routes it to `accept`.
    #[test]
    fn auto_accept_never_allows_a_failed_request() {
        assert!(!AutoAcceptPolicy::all().allows(&respond_to_failure_action()));
        assert!(!AutoAcceptPolicy::default().allows(&respond_to_failure_action()));
    }

    /// A copy kept before `accept` is the same token, so it can still be
    /// passed to `reject`.
    #[test]
    fn a_cloned_action_keeps_its_trace_id_and_kind() {
        let action = respond_to_failure_action();
        let copy = action.clone();
        assert_eq!(copy.kind(), action.kind());
        assert_eq!(copy.trace_id(), 5);
    }

    /// The token's `Debug` output names the kind and channel, never the
    /// peer-supplied request.
    #[test]
    fn debug_keeps_failed_request_contents_out_of_logs() {
        let rendered = format!("{:?}", respond_to_failure_action());
        assert!(rendered.contains("Failed"), "{rendered}");
        assert!(!rendered.contains("171"), "{rendered}");
        assert_eq!(
            format!(
                "{:?}",
                FailedRequest::StoreShare(StoreShareRequestMessage {
                    share: vec![0xAB; 4],
                    ..Default::default()
                })
            ),
            "StoreShare"
        );
    }

    #[test]
    fn auto_accept_policy_default_is_all_false() {
        let p = AutoAcceptPolicy::default();
        assert!(!p.pairing);
        assert!(!p.pre_pair);
        assert!(!p.store_share);
        assert!(!p.verify_share);
        assert!(!p.discovery);
        assert!(!p.get_share);
        assert!(!p.unpair);
        assert!(!p.update_channel_info);
    }

    #[test]
    fn auto_accept_policy_all_is_all_true() {
        let p = AutoAcceptPolicy::all();
        assert!(p.pairing);
        assert!(p.pre_pair);
        assert!(p.store_share);
        assert!(p.verify_share);
        assert!(p.discovery);
        assert!(p.get_share);
        assert!(p.unpair);
        assert!(p.update_channel_info);
    }

    #[test]
    fn auto_accept_policy_allows_dispatches_per_flow() {
        let only_store = AutoAcceptPolicy {
            store_share: true,
            ..Default::default()
        };
        assert!(only_store.allows(&store_share_action()));
        assert!(!only_store.allows(&verify_share_action()));
        assert!(!only_store.allows(&discovery_action()));
        assert!(!only_store.allows(&get_share_action()));
        assert!(!only_store.allows(&unpair_action()));
        assert!(!only_store.allows(&update_channel_info_action()));
        assert!(!only_store.allows(&pre_pair_action()));

        let none = AutoAcceptPolicy::default();
        assert!(!none.allows(&store_share_action()));

        let all = AutoAcceptPolicy::all();
        assert!(all.allows(&store_share_action()));
        assert!(all.allows(&verify_share_action()));
        assert!(all.allows(&discovery_action()));
        assert!(all.allows(&get_share_action()));
        assert!(all.allows(&unpair_action()));
        assert!(all.allows(&update_channel_info_action()));
        assert!(all.allows(&pre_pair_action()));
    }
}
