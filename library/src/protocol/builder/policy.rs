// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use std::time::Duration;

use super::DeRecProtocolBuilder;
use crate::protocol::AutoAcceptPolicy;
#[cfg(doc)]
use crate::protocol::DeRecProtocol;
use crate::protocol::ExpiredChannelCleanup;
use crate::protocol::UnpairAck;
use crate::protocol::types::Timeouts;
use crate::protocol_version::ProtocolVersion;

impl<ChannelStore, ShareStore, SecretStore, UserSecretStore, StateStore, Transport>
    DeRecProtocolBuilder<
        ChannelStore,
        ShareStore,
        SecretStore,
        UserSecretStore,
        StateStore,
        Transport,
    >
{
    /// Configure how long the protocol waits on each thing that can keep it
    /// waiting.
    ///
    /// One call sets all four; anything left unspecified keeps its default:
    ///
    /// ```no_run
    /// # use derec_library::protocol::types::Timeouts;
    /// # use std::time::Duration;
    /// # let builder = derec_library::protocol::DeRecProtocolBuilder::new(1);
    /// builder.with_timeouts(Timeouts {
    ///     sharing_round: Duration::from_secs(30),
    ///     ..Default::default()
    /// })
    /// # ;
    /// ```
    ///
    /// These used to be a single knob, which forced a bad trade: shortening
    /// the sharing round to make a stalled publish surface sooner also
    /// narrowed the replay window every inbound message is judged against.
    /// [`Timeouts::inbound_message`](crate::protocol::types::Timeouts::inbound_message)
    /// is a security boundary and the other
    /// three are liveness budgets; they are configured separately because
    /// they answer different questions. See
    /// [`Timeouts`] for what each one
    /// governs and how to choose it.
    ///
    /// Every value is clamped to at least one second — this is the single
    /// normalization point, so the clamp applies however the value was
    /// constructed.
    pub fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
        let secs = |d: Duration| d.as_secs().max(1);
        self.timeouts = Timeouts {
            inbound_message: Duration::from_secs(secs(timeouts.inbound_message)),
            sharing_round: Duration::from_secs(secs(timeouts.sharing_round)),
            unpair_ack: Duration::from_secs(secs(timeouts.unpair_ack)),
            get_share_response: Duration::from_secs(secs(timeouts.get_share_response)),
            pairing: Duration::from_secs(secs(timeouts.pairing)),
            expired_channels: match timeouts.expired_channels {
                ExpiredChannelCleanup::Enabled { timeout_in_secs } => {
                    ExpiredChannelCleanup::Enabled {
                        timeout_in_secs: timeout_in_secs.max(1),
                    }
                }
                ExpiredChannelCleanup::Disabled => ExpiredChannelCleanup::Disabled,
            },
        };
        self
    }

    /// Whether the library answers a failed inbound request itself.
    ///
    /// Every request that arrives on an authenticated channel is owed exactly
    /// one response. When handling it fails, [`DeRecProtocol::process`] (or
    /// [`DeRecProtocol::accept`], for an action the application accepted)
    /// still returns `Ok`, and the failure is reported as
    /// [`DeRecEvent::RequestFailed`](crate::protocol::DeRecEvent::RequestFailed)
    /// alongside the call's other events.
    ///
    /// - `true`: the library sends the request's own response type with a
    ///   non-`Ok` status and reports `responded: true`. A failure with a
    ///   protocol meaning keeps its status and memo (`REJECTED` for a role
    ///   mismatch, `UNSUPPORTED_TRANSPORT_PROTOCOL` when no endpoint is
    ///   usable); anything else is `FAIL` with a generic memo, so no local
    ///   error text reaches the peer.
    /// - `false`: nothing is sent. The event carries `responded: false` and a
    ///   [`Action::RespondToFailure`](crate::protocol::Action::RespondToFailure)
    ///   token; pass it to [`DeRecProtocol::reject`] with the status and memo
    ///   to send. The library never expires the token, so a request the
    ///   application never answers leaves its sender to time out.
    ///
    /// When the library cannot tell where to answer before any send, it hands
    /// over the token even with this `true`. A request on a replica group
    /// channel that names no member and carries no `reply_to` has no reply
    /// target at all: it is reported with `action: None` and never answered.
    ///
    /// The protocol's own refusals (a share that fails validation, a replica
    /// copy that does not check, a `PairRequest` outside the parameter range
    /// or announcing a taken replica id) are answered in both modes, and so
    /// is a response that was already handed to the transport: a later
    /// failure is reported with `responded: true` and never answered twice.
    ///
    /// A message that decrypts under the channel key but whose body cannot
    /// be decoded, or that carries a pairing request a paired channel cannot
    /// carry, is a request too. It is answered with an `ErrorResponseMessage`
    /// carrying `FORMAT_ERROR` and the memo `message body could not be
    /// decoded`, and reported with
    /// [`PendingActionKind::Failed`](crate::protocol::PendingActionKind::Failed).
    /// A received `ErrorResponseMessage` is reported as
    /// [`DeRecEvent::ErrorResponseReceived`](crate::protocol::DeRecEvent::ErrorResponseReceived)
    /// and never answered.
    ///
    /// A message that fails to decrypt is never answered: it carries no proof
    /// of who sent it, and replying would make this device a decryption
    /// oracle. Neither are expired messages (older than the
    /// `inbound_message` window, which is the library's replay bound),
    /// response messages, the pairing handshake, or a replica-group removal
    /// notice.
    ///
    /// Default: `false`.
    pub fn with_auto_respond_on_failure(mut self, enabled: bool) -> Self {
        self.auto_respond_on_failure = enabled;
        self
    }

    /// The oldest protocol version whose messages this device still accepts.
    ///
    /// A message whose envelope names an older version is reported as
    /// [`DeRecEvent::MessageIgnored`](crate::protocol::DeRecEvent::MessageIgnored)
    /// with [`IgnoreReason::ProtocolVersionTooOld`](crate::protocol::IgnoreReason::ProtocolVersionTooOld):
    /// nothing is decrypted, stored or answered, as for a timestamp mismatch.
    /// Pairing messages are included, so a device on an older version can no
    /// longer pair either.
    ///
    /// Raise it once every peer runs a release at least this version.
    ///
    /// Default: 0.0, accepting every version.
    pub fn with_min_protocol_version(mut self, version: ProtocolVersion) -> Self {
        self.min_protocol_version = version;
        self
    }

    /// Whether the unpair initiator waits for the peer's acknowledgement
    /// before dropping local state.
    ///
    /// - [`UnpairAck::Required`]: keep state until the peer responds with `Ok`,
    ///   or until the timeout configured via [`Self::with_timeouts`] elapses.
    /// - [`UnpairAck::NotRequired`]: drop state immediately after sending the
    ///   request; any later response is silently ignored.
    ///
    /// Default: [`UnpairAck::Required`].
    pub fn with_unpair_ack(mut self, ack: UnpairAck) -> Self {
        self.unpair_ack = ack;
        self
    }

    /// Per-flow opt-in for auto-accepting inbound requests.
    ///
    /// When a flow's field on the policy is `true`,
    /// [`DeRecProtocol::process`] internally runs the equivalent of
    /// [`DeRecProtocol::accept`] for that flow and emits
    /// [`crate::protocol::DeRecEvent::AutoAccepted`] in place of
    /// [`crate::protocol::DeRecEvent::ActionRequired`] (followed in
    /// the same event vec by the flow's completion events).
    ///
    /// Default: [`crate::protocol::AutoAcceptPolicy::default()`] —
    /// every field `false`, behaviour identical to today's
    /// `ActionRequired` flow. See the field-level docs on
    /// [`crate::protocol::AutoAcceptPolicy`] for the per-flow trade-offs.
    pub fn with_auto_accept(mut self, policy: AutoAcceptPolicy) -> Self {
        self.auto_accept = policy;
        self
    }
}
