// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! How long the protocol waits, and what it does with channels that
//! waited too long.

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// How long the protocol waits on each thing it can be kept waiting by.
///
/// These were one knob until it became clear they answer different questions.
/// [`inbound_message`](Self::inbound_message) is a **security** boundary — it
/// bounds how stale a message may be and still be accepted, so it has to
/// tolerate transport latency and clock skew. The other three are **liveness**
/// budgets: how long to keep hoping a peer will answer before giving up on it.
/// A value that suits one is wrong for the others, and collapsing them meant
/// tightening the replay window every time someone wanted rounds to settle
/// faster.
///
/// Unspecified fields keep their default:
///
/// ```
/// use derec_library::protocol::types::Timeouts;
/// use std::time::Duration;
///
/// let timeouts = Timeouts {
///     sharing_round: Duration::from_secs(30),
///     ..Default::default()
/// };
/// assert_eq!(timeouts.sharing_round, Duration::from_secs(30));
/// assert_eq!(timeouts.inbound_message, Duration::from_secs(300));
/// ```
///
/// # Granularity
///
/// **One second is the smallest effective unit.** Wire timestamps
/// (protobuf `Timestamp.seconds`) carry whole seconds only, so ages can be
/// measured no finer. Sub-second precision is truncated and any value below
/// one second is clamped to one, so an accidental [`Duration::ZERO`] cannot
/// silently disable a timeout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// Staleness boundary for **inbound envelopes**: any message whose
    /// timestamp is older than this is discarded on receipt, whatever the
    /// flow. This is the replay-defence window.
    ///
    /// Lower is not safer in any simple sense. The protocol is
    /// transport-agnostic — a store-and-forward transport, a phone that was
    /// offline, or a peer whose clock is a minute out all produce legitimately
    /// old messages, and this value is what decides whether they are refused.
    ///
    /// Default: **300 seconds**.
    pub inbound_message: Duration,
    /// How long a publishing round waits for a peer that has not answered.
    /// On expiry the silent helpers are failed, the silent members are
    /// reported behind, and the round closes.
    ///
    /// This is what bounds how long
    /// [`DeRecEvent::SharingComplete`](crate::protocol::events::DeRecEvent::SharingComplete)
    /// can be delayed by one unreachable peer, so it is the one to shorten if
    /// a stalled round should surface quickly.
    ///
    /// Default: **60 seconds**.
    pub sharing_round: Duration,
    /// How long to wait for a peer to acknowledge an unpair before dropping
    /// the local channel state anyway. Expiry only discards local state; the
    /// unpair itself was already sent.
    ///
    /// Default: **60 seconds**.
    pub unpair_ack: Duration,
    /// How long a recovery waits for a Helper to answer its `GetShareRequest`.
    ///
    /// A recovery decides only once every Helper it asked has answered or
    /// this has elapsed since the requests went out, so a secret is never
    /// chosen while an answer that could contradict it is still due. On
    /// expiry the silent Helpers are reported failed and the recovery settles
    /// on the shares it holds. The budget is a **human** one when Helpers
    /// approve share requests by hand.
    ///
    /// The same budget bounds a replica version check
    /// ([`DeRecFlow::ReplicaDiscovery`](crate::protocol::DeRecFlow::ReplicaDiscovery)):
    /// once it elapses, the check concludes on the versions already reported.
    ///
    /// Default: **300 seconds**.
    pub get_share_response: Duration,
    /// How long a pairing stays possible: how old a contact may be when it is
    /// scanned or answered, and how old a pairing request may be when it is
    /// accepted.
    ///
    /// Both sides enforce it. The scanner refuses to start with a contact
    /// older than this. The creator ignores a request on such a contact, and
    /// neither prompts for nor accepts a request older than this, so a
    /// request accepted after its scanner gave up cannot leave a channel only
    /// one side holds. Nothing is sent on expiry: pairing involves both
    /// parties, and the remedy is to scan or share a fresh contact.
    ///
    /// Only the creator judges an inbound message by this lifetime. A scanner
    /// waiting for the creator's answer keeps its material past it, and a
    /// `PrePairRequest` reaching it, which only a creator is ever sent, is
    /// refused as a message on an unknown channel.
    ///
    /// This bounds how late the creator accepts; it cannot make the two sides
    /// agree. A scanner keeps its side of a pairing in flight for its own
    /// [`expired_channels`](Self::expired_channels), unless its application
    /// drops it sooner, so an answer that reaches it after it gave up leaves
    /// a channel only the creator holds. An `expired_channels` longer than
    /// this plus the time an answer takes to arrive makes that rarer; the
    /// application confirms each new pairing with its peer to catch it.
    ///
    /// The request's age is measured against the creator's clock and the
    /// contact's age against the scanner's, so two devices whose clocks
    /// differ by more than this cannot pair. The budget is also a **human**
    /// one: the contact must be scanned, and a manual accept given, within
    /// it.
    ///
    /// Default: **30 seconds**.
    pub pairing: Duration,
    /// When to remove a channel still awaiting out-of-band fingerprint
    /// confirmation — every replica pairing, and every
    /// [`derec_proto::ContactMode::NoKeys`] pairing.
    ///
    /// Unlike the others this can be [`ExpiredChannelCleanup::Disabled`],
    /// leaving the sweep to the application. The budget is a **human** one:
    /// someone comparing a fingerprint out of band, possibly over the phone.
    /// Shortening it below a minute or so will strand real pairings.
    ///
    /// The same sweep removes a scanner's side of a pairing still waiting for
    /// the creator's answer, and reports nothing when it does. An answer that
    /// arrives afterwards fails as a message on an unknown channel, while the
    /// creator records the pairing; see [`pairing`](Self::pairing).
    ///
    /// Default: `Enabled { timeout_in_secs: 300 }`.
    pub expired_channels: ExpiredChannelCleanup,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            inbound_message: Duration::from_secs(300),
            sharing_round: Duration::from_secs(60),
            unpair_ack: Duration::from_secs(60),
            get_share_response: Duration::from_secs(300),
            pairing: Duration::from_secs(30),
            expired_channels: ExpiredChannelCleanup::default(),
        }
    }
}

/// Policy governing automatic removal of expired `Pending` channels.
///
/// [`crate::protocol::DeRecProtocol::process`] consults this on every
/// call. It does not affect
/// [`crate::protocol::DeRecProtocol::remove_expired_channels`], which
/// always sweeps at the threshold it is given — that is what makes
/// [`Self::Disabled`] mean "the application drives cleanup itself"
/// rather than "cleanup never happens".
///
/// Configured via
/// [`crate::protocol::types::Timeouts::expired_channels`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum ExpiredChannelCleanup {
    /// No automatic sweep during `process()`. The application drives
    /// cleanup itself via
    /// [`crate::protocol::DeRecProtocol::remove_expired_channels`].
    Disabled,
    /// `process()` removes `Pending` channels older than this.
    Enabled { timeout_in_secs: u64 },
}

impl Default for ExpiredChannelCleanup {
    fn default() -> Self {
        Self::Enabled {
            timeout_in_secs: 300,
        }
    }
}

impl ExpiredChannelCleanup {
    /// Enable automatic cleanup with the given timeout.
    ///
    /// Performs no validation. A zero is clamped to one second by
    /// [`crate::protocol::types::Timeouts::expired_channels`],
    /// the single normalization point.
    pub fn from_secs(secs: u64) -> Self {
        Self::Enabled {
            timeout_in_secs: secs,
        }
    }

    /// Build a policy from the flat `(enabled, timeout_in_secs)` pair the
    /// FFI and WASM layers carry. When `enabled` is `false` the timeout is
    /// ignored and the result is [`Self::Disabled`].
    ///
    /// This is the marshalling seam for the SDKs: they forward both values
    /// verbatim and this function decides what they mean, so the rule is
    /// written and tested once rather than in every binding.
    pub fn new(enabled: bool, timeout_in_secs: u64) -> Self {
        if enabled {
            Self::Enabled { timeout_in_secs }
        } else {
            Self::Disabled
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Constructors do not validate — normalization is the builder's job,
    /// so a zero survives construction intact.
    #[test]
    fn from_secs_does_not_clamp() {
        assert_eq!(
            ExpiredChannelCleanup::from_secs(0),
            ExpiredChannelCleanup::Enabled { timeout_in_secs: 0 }
        );
    }

    #[test]
    fn from_secs_preserves_value() {
        assert_eq!(
            ExpiredChannelCleanup::from_secs(900),
            ExpiredChannelCleanup::Enabled {
                timeout_in_secs: 900
            }
        );
    }

    /// The marshalling seam: a disabled policy discards its timeout here,
    /// in Rust, so no SDK has to make that decision.
    #[test]
    fn new_disabled_discards_timeout() {
        assert_eq!(
            ExpiredChannelCleanup::new(false, 900),
            ExpiredChannelCleanup::Disabled
        );
    }

    #[test]
    fn new_enabled_keeps_timeout() {
        assert_eq!(
            ExpiredChannelCleanup::new(true, 900),
            ExpiredChannelCleanup::Enabled {
                timeout_in_secs: 900
            }
        );
    }

    #[test]
    fn default_matches_historical_behaviour() {
        assert_eq!(
            ExpiredChannelCleanup::default(),
            ExpiredChannelCleanup::Enabled {
                timeout_in_secs: 300
            }
        );
    }
}
