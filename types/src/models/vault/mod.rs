// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The recoverable secret's data model, and the snapshot of it a user secret
//! store holds.
//!
//! These are the fields only. The recoverable encoding placed in
//! `DeRecSecret.secret_data` belongs to the crate that implements the
//! protocol; the protobuf derive here is the form the same data takes inside
//! the replica-sync message.
//!
//! # Debug redaction
//!
//! Three fields here are the material the protocol exists to protect:
//! [`UserSecret::data`], [`HelperInfo::shared_key`] and
//! [`Replicas::shared_key`]. `prost::Message` requires `Debug` as a supertrait
//! and its derive would print all three verbatim, so one `tracing::debug!(?x)`
//! or `{:?}` in an error path would put plaintext secrets and symmetric keys
//! into a log.
//!
//! The hand-written key-bearing types elsewhere in this crate avoid that by
//! deriving no `Debug` at all ([`SecretValue`](super::SecretValue),
//! [`PairingKeyMaterial`](super::PairingKeyMaterial)). These cannot — `prost::Message` demands it — so they
//! use `#[prost(skip_debug)]` and the manual impls at the end of this file,
//! which report a length in place of the bytes. Structural fields stay
//! visible, so the output is still worth reading.
//!
//! [`Secret`] needs no impl of its own: the derived one delegates to these.

use core::fmt;

#[cfg(test)]
mod tests;

/// Per-helper metadata stored inside the secret for recovery.
///
/// Each entry records the pairing state of a Helper so that recovery can
/// re-establish communication channels without external configuration.
/// In the recoverable JSON encoding (the format of `DeRecSecret.secret_data`), `shared_key` serializes as
/// base64 and `channel_id` as a decimal string.
#[derive(Clone, PartialEq, ::prost::Message)]
#[prost(skip_debug)]
pub struct HelperInfo {
    /// Unique channel identifier assigned during pairing.
    #[prost(uint64, tag = "1")]
    pub channel_id: u64,
    /// Every endpoint the Helper can be reached on, in the order it
    /// advertised them.
    ///
    /// Carries the protocol discriminant per entry rather than a bare URI:
    /// a roster that stored only a string forced recovery to *reconstruct*
    /// the discriminant from the scheme, which silently rewrote every
    /// non-HTTPS peer. A fresh tag rather than reusing 2, so the v2 field
    /// number stays retired — v2 payloads are lifted into this shape on
    /// decode.
    #[prost(message, repeated, tag = "6")]
    pub transports: ::prost::alloc::vec::Vec<derec_proto::TransportProtocol>,
    /// Symmetric key negotiated during pairing (32 bytes).
    #[prost(bytes = "vec", tag = "4")]
    pub shared_key: ::prost::alloc::vec::Vec<u8>,
    /// App-level identity metadata for this helper. Free-form key/value
    /// pairs — the protocol treats it as opaque, never inspects keys or
    /// values, and copies it verbatim from [`HelperChannel::communication_info`](super::HelperChannel::communication_info)
    /// at protect-time. A recovering owner who decodes the secret can use
    /// this to recognise each helper (e.g. by a `"name"` key the app set
    /// on pairing).
    ///
    /// **Wire stability**: the now-removed `name: String` was previously at
    /// tag 3. Using tag 5 lets prost silently drop the old `name` field
    /// when decoding legacy encoded secrets (empty `communication_info`), and lets
    /// older codebases silently drop this new field when decoding newly
    /// encoded secrets. Degraded but not broken in either direction.
    #[prost(map = "string, string", tag = "5")]
    pub communication_info:
        ::std::collections::HashMap<::prost::alloc::string::String, ::prost::alloc::string::String>,
    /// The number of Shamir subshares this Helper received in the round that
    /// wrote this roster, copied from
    /// [`HelperChannel::weight`](super::HelperChannel::weight). Restore and replica
    /// hydration write it back into the channel record, so the next publish
    /// on the recovering or receiving device gives the Helper the same count.
    ///
    /// In the recoverable JSON encoding it is `weight`, omitted when `1`; an
    /// absent key decodes as `1` and a `0` is malformed. In the protobuf form
    /// carried by the replica-sync message, `0` means the writer predates this
    /// field and is read as `1`.
    #[prost(uint32, tag = "7")]
    pub weight: u32,
    /// The epoch of [`HelperInfo::shared_key`] on this Helper's channel: the
    /// key the round that wrote this roster sent its share under. Restore and
    /// replica hydration rebuild the channel's key ring at this epoch, with
    /// the roster's version pinned to it.
    ///
    /// In the recoverable JSON encoding it is `key_epoch`, omitted when `0`;
    /// an absent key decodes as `0`, the epoch of the key pairing
    /// established.
    #[prost(uint32, tag = "8")]
    pub key_epoch: u32,
}

impl HelperInfo {
    /// The weight this entry stands for: [`HelperInfo::weight`], with the
    /// protobuf default `0` of a writer that predates the field read as `1`.
    pub fn effective_weight(&self) -> u32 {
        self.weight.max(1)
    }
}

/// A single user-facing secret within the [`Secret`].
///
/// The Owner can store multiple logical secrets (credentials, keys, notes)
/// inside a single [`Secret`]. Each `UserSecret` is independently
/// identifiable so the application can present, add, or remove individual
/// entries while the protocol treats the entire [`Secret`] as one opaque blob.
/// In the recoverable JSON encoding (the format of `DeRecSecret.secret_data`), `id` and `data` serialize as
/// base64.
#[derive(Clone, PartialEq, ::prost::Message)]
#[prost(skip_debug)]
pub struct UserSecret {
    /// Application-defined identifier.
    #[prost(bytes = "vec", tag = "1")]
    pub id: ::prost::alloc::vec::Vec<u8>,
    /// Human-readable label.
    #[prost(string, tag = "2")]
    pub name: ::prost::alloc::string::String,
    /// Raw secret bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub data: ::prost::alloc::vec::Vec<u8>,
}

/// One member of the replica group, as carried inside the [`Secret`].
///
/// Mirrors [`ReplicaMember`](super::ReplicaMember) minus the group-level
/// fields: `channel_id` and the group key live on [`Replicas`], because every
/// member shares them. In the recoverable JSON encoding (the format of
/// `DeRecSecret.secret_data`) `replica_id` serializes as a decimal
/// string and `role` as its variant name.
///
/// The roster is **absolute**: `role` is what this member is within the group,
/// not what it is relative to whoever is reading. A device that has only paired
/// and not yet hydrated may hold a provisional role for its admitter; the
/// roster overwrites it. See [`ReplicaRole`](super::ReplicaRole).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct ReplicaInfo {
    /// The member's `replica_id` — its global stable identity, and the key it
    /// is stored under.
    #[prost(uint64, tag = "1")]
    pub replica_id: u64,
    /// Every endpoint the member can be reached on, in the order it
    /// advertised them. See [`HelperInfo::transports`] for why the
    /// discriminant travels per entry.
    #[prost(message, repeated, tag = "6")]
    pub transports: ::prost::alloc::vec::Vec<derec_proto::TransportProtocol>,
    /// The member's [`ReplicaRole`](super::ReplicaRole) discriminant.
    /// Exactly one member of a group carries `Source`.
    #[prost(int32, tag = "3")]
    pub role: i32,
    /// App-level identity metadata for this member. Same opacity contract
    /// as [`HelperInfo::communication_info`].
    #[prost(map = "string, string", tag = "4")]
    pub communication_info:
        ::std::collections::HashMap<::prost::alloc::string::String, ::prost::alloc::string::String>,
}

/// The protocol's `secret` — serialized into `DeRecSecret.secret_data`.
///
/// This struct is the recoverable secret. Its wire form placed into
/// the `secret_data` bytes field of the canonical `DeRecSecret` protobuf
/// message is gzip-compressed JSON, not protobuf; the crate implementing the
/// protocol defines the normative field-level encoding and the mandatory
/// JSON → gzip pipeline.
/// (The struct also derives `prost::Message` because the same data model
/// is nested, unchanged and still protobuf-encoded, inside
/// `ReplicaSecretPayload` for replica synchronization.)
/// Matches the DeRec specification's `secret` term (distinct from a
/// `UserSecret` entry, which is one application-defined item *inside*
/// this struct).
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct Secret {
    /// Snapshot of all paired Helpers at the time of distribution.
    #[prost(message, repeated, tag = "1")]
    pub helpers: ::prost::alloc::vec::Vec<HelperInfo>,
    /// The user-facing secrets the Owner wishes to protect.
    #[prost(message, repeated, tag = "2")]
    pub secrets: ::prost::alloc::vec::Vec<UserSecret>,
    /// Replica composite: the destination peers, the per-helper share
    /// map, and the group key. `None` when this `secret_id` has no
    /// replica setup. See [`Replicas`] for field semantics.
    #[prost(message, optional, tag = "3")]
    pub replicas: ::core::option::Option<Replicas>,
    /// The threshold `t` this version was split with: the number of distinct
    /// subshares that reconstruct it.
    ///
    /// Restore and replica hydration write it into the
    /// [`UserSecrets`] snapshot, so the
    /// next publish on the recovering or receiving device splits at the same
    /// `t`. `None` on a roster written before the threshold was recorded; the
    /// device's builder threshold then applies.
    ///
    /// In the recoverable JSON encoding it is `threshold`, omitted when
    /// `None`; a value below `2` is malformed.
    #[prost(uint32, optional, tag = "4")]
    pub threshold: ::core::option::Option<u32>,
}

/// The replica group carried inside [`Secret`] — the full member roster plus
/// the two things every member shares: one `channel_id` and one group key.
///
/// The roster includes the **source and the reader itself**. A group whose
/// members cannot name themselves is not reconstructible from the payload, so
/// omitting any member — including the writer — is a defect, not an
/// optimization.
///
/// The per-helper share map is *not* part of this composite: VSS
/// shares are derived from the encoded `Secret` (the format of
/// `DeRecSecret.secret_data`) and so
/// cannot be embedded inside the `Secret` itself. The wire-level share map
/// rides on `ReplicaSecretPayload` alongside the encoded `Secret`
/// instead.
///
/// `shared_key` must be 32 bytes when [`Self::members`] is
/// non-empty. The protocol enforces this invariant on the producer
/// side during sharing round construction and on the consumer side in
/// `DeRecProtocol::restore`.
#[derive(Clone, PartialEq, ::prost::Message)]
#[prost(skip_debug)]
pub struct Replicas {
    /// Every member of the group, including the source and the writer.
    #[prost(message, repeated, tag = "1")]
    pub members: ::prost::alloc::vec::Vec<ReplicaInfo>,
    /// 32-byte replica group key.
    #[prost(bytes = "vec", tag = "2")]
    pub shared_key: ::prost::alloc::vec::Vec<u8>,
    /// The one channel every member is addressed on.
    #[prost(uint64, tag = "3")]
    pub channel_id: u64,
    /// The epoch of [`Replicas::shared_key`] on the group channel, read the
    /// same way as [`HelperInfo::key_epoch`].
    #[prost(uint32, tag = "4")]
    pub key_epoch: u32,
}

/// Stands in for a byte field that must not be printed.
///
/// The length is kept because it is the part worth debugging — a key that is
/// not 32 bytes, or a secret that is unexpectedly empty, is exactly the sort
/// of thing someone reaches for `{:?}` to find.
struct Redacted<'a>(&'a [u8]);

impl fmt::Debug for Redacted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<redacted, {} bytes>", self.0.len())
    }
}

impl fmt::Debug for UserSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserSecret")
            .field("id", &Redacted(&self.id))
            .field("name", &self.name)
            .field("data", &Redacted(&self.data))
            .finish()
    }
}

impl fmt::Debug for HelperInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HelperInfo")
            .field("channel_id", &self.channel_id)
            .field("transports", &self.transports)
            .field("shared_key", &Redacted(&self.shared_key))
            .field("communication_info", &self.communication_info)
            .field("weight", &self.weight)
            .field("key_epoch", &self.key_epoch)
            .finish()
    }
}

impl fmt::Debug for Replicas {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Replicas")
            .field("members", &self.members)
            .field("shared_key", &Redacted(&self.shared_key))
            .field("channel_id", &self.channel_id)
            .field("key_epoch", &self.key_epoch)
            .finish()
    }
}

/// Snapshot of the user-facing secret contents persisted by
/// [`DeRecUserSecretStore`](crate::traits::DeRecUserSecretStore) for one `secret_id`.
///
/// Written every time the application calls
/// `start(FlowKind::ProtectSecret)`; read by the publishes the library
/// starts on its own: after a pairing (unless sharing after pairing is off
/// for a Helper), after an unpair, and after a replica removal.
#[derive(Clone, Debug, PartialEq)]
pub struct UserSecrets {
    /// Secret version this snapshot represents. Monotonically increasing
    /// per `secret_id` — the protocol bumps it on every publish.
    pub version: u32,
    /// User-facing secret entries. Same wire shape as
    /// [`Secret::secrets`].
    pub secrets: Vec<UserSecret>,
    /// Optional human-readable label for this version, forwarded to
    /// helpers in `StoreShareRequest.description`.
    pub description: Option<String>,
    /// The replica-group member that published this version.
    ///
    /// Set on every publish, whatever changed — the secrets or only the
    /// roster — and carried to every other member with the version, so each
    /// one knows who wrote what it holds. A replica compares it with the
    /// author of an incoming copy at the same version: the same author is a
    /// re-send, a different one is a conflict.
    ///
    /// `None` when the version was not published by a group member: an owner
    /// with no replica identity, or a snapshot rebuilt by recovery.
    pub author_replica_id: Option<u64>,
    /// The threshold `t` the next publish splits at, unless
    /// `DeRecFlow::ProtectSecret`
    /// passes its own `threshold`.
    ///
    /// Every publish writes the `t` it used. `restore`
    /// and replica hydration write the roster's
    /// [`Secret::threshold`], so a
    /// recovered or receiving device keeps splitting at the `t` the secret
    /// was shared under.
    ///
    /// `None` on a snapshot written before the threshold was recorded, or
    /// restored from a roster that carries none. The builder's
    /// `with_threshold`
    /// then applies.
    pub threshold: Option<u32>,
}
