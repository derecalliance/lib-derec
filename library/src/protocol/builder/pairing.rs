// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use std::collections::HashMap;

use super::DeRecProtocolBuilder;
use derec_proto::ParameterRange;
use derec_types::traits::DeRecCommunicationInfoValidator;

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
    /// Key-value pairs included in `CommunicationInfo` within pairing request
    /// and response messages (e.g. `"name"`, `"email"`, `"phone"`).
    ///
    /// Default: empty.
    pub fn with_communication_info(mut self, info: HashMap<String, String>) -> Self {
        self.communication_info = info;
        self
    }

    /// Check, and trim, the communication info every peer sends, before it is
    /// stored or offered to the application.
    ///
    /// A peer's entries are its own word and the protocol sets no limit on
    /// them; an owner puts every helper's entries in each share it sends. See
    /// [`DeRecCommunicationInfoValidator`] for when it is called and what its
    /// answer does.
    ///
    /// Default: none — every peer's entries are stored as received.
    pub fn with_communication_info_validator(
        mut self,
        validator: impl DeRecCommunicationInfoValidator + 'static,
    ) -> Self {
        self.communication_info_validator = Some(Box::new(validator));
        self
    }

    /// Configure this node's local **replica identity**.
    ///
    /// Required to participate in any replica-mode pairing — when set, the
    /// orchestrator auto-injects the id (decimal-encoded) under the reserved key
    /// `derec.replica_id` in outbound `PairRequest` / `PairResponse`
    /// envelopes whose `sender_kind` is `ReplicaSource` or
    /// `ReplicaDestination`, and accepts inbound replica pairings that
    /// advertise the peer's id under the same key.
    ///
    /// Apps that do not use replica flows simply do not call this setter.
    /// With no replica id configured, the orchestrator rejects every
    /// replica-mode entry point with
    /// [`Error::ReplicaIdNotConfigured`](crate::Error::ReplicaIdNotConfigured);
    /// `Owner` and `Helper` pairings are unaffected.
    ///
    /// The id must be **stable across restarts** — persist it on the device
    /// once and pass the same value on every protocol init. `0` is reserved
    /// as the wire's absent-value sentinel: `build()` refuses it with
    /// [`Error::InvalidInput`](crate::Error::InvalidInput). Use
    /// [`crate::generate_replica_id`] to mint a fresh one with the OS CSPRNG.
    ///
    /// Default: unset (replica flows disabled).
    pub fn with_replica_id(mut self, id: u64) -> Self {
        self.replica_id = Some(id);
        self
    }

    /// Declare the local node's acceptable [`ParameterRange`]
    /// for pair negotiation.
    ///
    /// Embedded in outbound `PairRequest` / `PairResponse` envelopes and
    /// checked against the peer's range on inbound ones: if any field's
    /// range fails to intersect (e.g. local `minShareSize` exceeds a non-zero
    /// peer `maxShareSize`), or the peer's range is malformed, the pairing is
    /// refused. A responder sends a `PairResponse` carrying
    /// `INCOMPATIBLE_PARAMETER_RANGE` and reports
    /// [`DeRecEvent::PairingRefused`](crate::protocol::DeRecEvent::PairingRefused);
    /// an initiator checking the responder's range fails with
    /// [`Error::Pairing(PairingError::IncompatibleParameterRange { .. })`](crate::Error::Pairing),
    /// and one receiving the refusal fails with its non-`Ok` status.
    ///
    /// A field value of `0` means "no bound", on both sides: `min == 0` is no
    /// minimum and `max == 0` is no maximum, so a `max` of `0` overlaps any
    /// `min`. Each field's `min` and `max` must be `>= 0`, and when
    /// `max != 0`, `min <= max`. A local range breaking either rule is
    /// rejected by [`build`](DeRecProtocolBuilder::build) with
    /// [`Error::InvalidInput`](crate::Error::InvalidInput) naming the field.
    ///
    /// Default: unset — the local side advertises no constraints and
    /// accepts any peer range.
    ///
    /// # Enforcement
    ///
    /// Negotiating a range is not the same as enforcing it; what happens
    /// after pairing differs by field:
    ///
    /// - `minShareSize`/`maxShareSize`: enforced by the library itself, on
    ///   helper channels only. Every inbound `StoreShareRequest` has its
    ///   `share` length checked against this device's own range before
    ///   `ActionRequired` is raised or auto-accept runs; an out-of-range
    ///   share is refused with `SIZE_LIMIT_EXCEEDED` and never reaches the
    ///   application.
    /// - `minTimeBetweenShareUpdates`/`maxTimeBetweenShareUpdates` and
    ///   `minTimeBetweenVerifications`/`maxTimeBetweenVerifications`: only
    ///   negotiated here. Enforcing them is the application's
    ///   responsibility, through its [`DeRecShareStore`](crate::protocol::DeRecShareStore)
    ///   — returning
    ///   [`ShareStoreError::Refused`](crate::protocol::error::ShareStoreError::Refused)
    ///   from [`DeRecShareStore::save`](crate::protocol::DeRecShareStore::save) or
    ///   [`DeRecShareStore::record_verification`](crate::protocol::DeRecShareStore::record_verification)
    ///   turns the application's refusal into the matching status for the
    ///   owner. The library never stores timestamps itself.
    /// - the unresponsive deletion/deactivation timeout fields: negotiated
    ///   only; the library enforces nothing from them.
    pub fn with_parameter_range(mut self, range: ParameterRange) -> Self {
        self.parameter_range = Some(range);
        self
    }
}
