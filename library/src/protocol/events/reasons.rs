// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

#[cfg(doc)]
use super::DeRecEvent;

/// Why [`DeRecEvent::MessageIgnored`] dropped an inbound message.
///
/// Every case leaves every store untouched and sends nothing back, so the
/// sender learns nothing from the drop and a retry is always safe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IgnoreReason {
    /// The channel's fingerprint has not been confirmed on this device yet:
    /// a `Pending` helper channel, or a `Pending` replica member on the
    /// channel the message arrived on. The comparison is the only defence
    /// against a man-in-the-middle, so nothing a peer sends is acted on
    /// before it. Once [`crate::protocol::DeRecProtocol::verify_fingerprint`] succeeds
    /// the channel accepts traffic, but a dropped message is not replayed.
    ///
    /// Admitting a replica leaves `Pending` members only on that pairing's
    /// own channel, so traffic on an established group channel is never
    /// held back by a pairing in progress.
    PendingVerification,
    /// The message is older than the configured inbound timeout
    /// ([`crate::protocol::types::Timeouts::inbound_message`]), or it is a
    /// pairing request whose contact or own timestamp is older than the
    /// pairing lifetime ([`crate::protocol::types::Timeouts::pairing`]), or
    /// missing, when it reaches the contact's creator. An expired pairing
    /// request is not answered.
    Expired,
    /// The envelope's timestamp and the encrypted inner message's timestamp
    /// differ, or either or both are absent. A sender stamps both with the
    /// one time the message was sent, so a mismatch means the envelope was
    /// altered or built by a non-conforming peer. Every body, including
    /// `ErrorResponse`, carries the field and obeys the same rule. Checked
    /// after decryption and before dispatch.
    TimestampMismatch,
    /// A `VerifyShareResponse` whose `(nonce, secret_id, version)` does not
    /// match the challenge outstanding on its channel: an answer to an
    /// earlier challenge that a newer one has replaced. The outstanding
    /// challenge is kept, so its own answer still completes it.
    StaleResponse,
    /// A `StoreShareRequest` for a version older than the newest one this
    /// Helper stores on the channel, and not stored itself: a delayed or
    /// repeated delivery of a request a newer one has replaced. Storing it
    /// would bring back a version the Owner already dropped, so it is not
    /// stored, not raised as [`DeRecEvent::ActionRequired`], and not
    /// answered.
    Superseded,
    /// The envelope names a protocol version older than the minimum this
    /// device accepts
    /// ([`with_min_protocol_version`](crate::protocol::DeRecProtocolBuilder::with_min_protocol_version)).
    /// Checked before anything else, so nothing is decrypted, stored or
    /// answered.
    ProtocolVersionTooOld,
    /// The envelope's protocol version and the copy inside the encrypted
    /// payload differ: the envelope was altered, or built by a non-conforming
    /// peer. A payload from a release that writes no version reads as 0.0,
    /// the version such a release puts on its envelope. Checked after
    /// decryption and before dispatch, like
    /// [`TimestampMismatch`](Self::TimestampMismatch).
    ProtocolVersionMismatch,
    /// The envelope's `sequence` names an epoch whose key this device cannot
    /// obtain: more than 512 ahead of the newest key it holds, or with no
    /// held key below it within 512. Nothing is decrypted and no state
    /// changes, so a forged `sequence` costs only this drop.
    KeyUnavailable,
}

/// Why [`DeRecEvent::VerifySharesFailed`] reached no verdict for a channel.
///
/// Every case is a condition on this device, not an answer from the helper:
/// a helper's answer always ends as [`DeRecEvent::ShareVerified`],
/// [`DeRecEvent::ShareVerifyInvalid`] or [`DeRecEvent::ShareVerifyRejected`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VerifyFailureReason {
    /// The secret store holds no usable key for the channel: it answered the
    /// channel's shared key or key ring with a value of another kind. No
    /// challenge can be encrypted to the helper, and nothing is sent.
    NoSharedKey,
    /// This device holds no proof of the share for the channel at the
    /// challenged version, so no answer could be checked. Reported when the
    /// round starts, in which case nothing is sent, or when the answer
    /// arrives after the proof was removed.
    ///
    /// The publishing device removes a proof when the Helper failed to store
    /// that version, or when the Helper confirmed a later version whose
    /// `keepVersion` was another version, since the Helper has then removed
    /// it too.
    NoProof,
    /// A local store or transport failure while preparing or sending the
    /// challenge; `error` names the cause.
    DispatchFailed,
}

/// Why [`DeRecEvent::ShareRejected`] reports a Helper that did not store a
/// share.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShareRejectReason {
    /// The Helper answered with a non-`Ok` status; `status` and `memo` are
    /// its answer.
    Refused,
    /// The Helper did not answer within
    /// [`Timeouts::sharing_round`](crate::protocol::types::Timeouts::sharing_round).
    TimedOut,
}

/// Why [`DeRecEvent::ReplicaSyncFailed`] reports a member that did not
/// receive a sync.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReplicaSyncFailureReason {
    /// Nothing could be sent to the member; `error` names the transport or
    /// encoding failure.
    DispatchFailed,
    /// The member did not acknowledge within
    /// [`Timeouts::sharing_round`](crate::protocol::types::Timeouts::sharing_round).
    TimedOut,
}
