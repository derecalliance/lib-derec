// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The communication-info validator interface and the future it returns.

use crate::models::ChannelId;
use derec_proto::SenderKind;
use std::collections::HashMap;
use std::result;
use std::{future::Future, pin::Pin};

/// Type-erased future returned by [`DeRecCommunicationInfoValidator::validate`].
/// See [`SecretStoreFuture`](super::SecretStoreFuture) for the `Send` rules.
#[cfg(target_arch = "wasm32")]
pub type CommunicationInfoFuture<'a> = Pin<
    Box<
        dyn Future<Output = result::Result<HashMap<String, String>, CommunicationInfoRejected>>
            + 'a,
    >,
>;
/// Type-erased future returned by [`DeRecCommunicationInfoValidator::validate`].
/// See [`SecretStoreFuture`](super::SecretStoreFuture) for the `Send` rules.
#[cfg(not(target_arch = "wasm32"))]
pub type CommunicationInfoFuture<'a> = Pin<
    Box<
        dyn Future<Output = result::Result<HashMap<String, String>, CommunicationInfoRejected>>
            + Send
            + 'a,
    >,
>;

/// Fails to compile if `CommunicationInfoFuture` loses `Send` on a native
/// target. See the assertion beside
/// [`SecretStoreFuture`](super::SecretStoreFuture) for why the bound is keyed
/// on `target_arch`.
#[cfg(not(target_arch = "wasm32"))]
const _: () = {
    const fn require_send<T: Send>() {}
    require_send::<CommunicationInfoFuture<'static>>();
};

/// Which message carried a peer's communication info.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CommunicationInfoOrigin {
    /// A `PairRequest` for a contact this device created: the peer scanned
    /// it.
    PairRequest,
    /// A `PairResponse` to a contact this device scanned.
    PairResponse,
    /// An `UpdateChannelInfo` request on a paired channel.
    UpdateChannelInfo,
}

/// A peer's communication info, as handed to a
/// [`DeRecCommunicationInfoValidator`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedCommunicationInfo {
    /// The channel it arrived on: the pairing channel for
    /// [`CommunicationInfoOrigin::PairRequest`] and
    /// [`CommunicationInfoOrigin::PairResponse`], the paired channel for
    /// [`CommunicationInfoOrigin::UpdateChannelInfo`].
    pub channel_id: ChannelId,
    /// The role the peer pairs or is paired as.
    pub peer_kind: SenderKind,
    /// Which message carried it.
    pub origin: CommunicationInfoOrigin,
    /// The peer's free-form entries. The reserved `derec.*` entries are not
    /// included: the library reads and stores those itself.
    pub entries: HashMap<String, String>,
}

/// A [`DeRecCommunicationInfoValidator`] refusing a peer's communication info.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("communication info rejected: {reason}")]
pub struct CommunicationInfoRejected {
    /// Why. It is sent to the peer as the memo of the refusal, so it should
    /// say what the peer can change, and nothing the peer should not learn.
    pub reason: String,
}

impl CommunicationInfoRejected {
    /// A refusal for `reason`.
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

/// Checks, and may trim, the communication info a peer sends.
///
/// A peer's communication info is free-form: the protocol sets no limit on
/// how many entries it holds or how long they are, and what it holds is the
/// peer's word. An owner stores each helper's entries and puts them in every
/// share it sends, so a helper can make every share as large as its entries.
/// A validator is how an application holds them to its own rules.
///
/// It is optional. Without one, every peer's entries are stored as received.
///
/// # When it is called
///
/// Whenever a peer's communication info arrives, before it is stored or
/// offered to the application:
///
/// - a `PairRequest` for a contact this device created, when it arrives and
///   again when the pairing is accepted;
/// - a `PairResponse` to a contact this device scanned, before the peer is
///   stored;
/// - an `UpdateChannelInfo` that carries communication info, when it arrives
///   and again when it is accepted.
///
/// The second call on accept is what the stored record follows, so an
/// application that changes its rules between the two is held to the newer
/// ones. A validator should therefore give the same answer for the same
/// input.
///
/// # What it returns
///
/// The entries to keep: those received, or fewer, or shortened ones. What it
/// returns is what the application is shown and what is stored. A reserved
/// `derec.*` key in what it returns is dropped.
///
/// An `Err` refuses the peer, which is answered with status `REJECTED` and
/// the reason as memo whatever the `auto_respond_on_failure` setting: the
/// validator's answer is already the application's decision. The refusal is
/// reported with the error code `communication_info_rejected`:
///
/// - a `PairRequest`: as a `PairingRefused` event; no record of the peer is
///   kept;
/// - a `PairResponse`: as the `Error::CommunicationInfoRejected` the
///   `process` call fails with; the pairing is abandoned and the peer asked
///   to drop its side;
/// - an `UpdateChannelInfo`: as a `RequestFailed` event that has already
///   responded, or as the error of `accept`; the stored record is left as it
///   was.
///
/// # Executor independence
///
/// Same as [`DeRecSecretStore`](super::DeRecSecretStore); `validate`
/// returns [`CommunicationInfoFuture`].
pub trait DeRecCommunicationInfoValidator: sealed::MaybeSendSync {
    /// Judge `received`: the entries to keep, or a refusal.
    fn validate(&self, received: ReceivedCommunicationInfo) -> CommunicationInfoFuture<'_>;
}

mod sealed {
    /// `Send + Sync` on every native target, nothing on `wasm32`, for the
    /// same reason as the futures' `Send` bound: a native protocol instance
    /// that holds a validator must stay `Send`.
    #[cfg(not(target_arch = "wasm32"))]
    pub trait MaybeSendSync: Send + Sync {}
    #[cfg(not(target_arch = "wasm32"))]
    impl<T: Send + Sync + ?Sized> MaybeSendSync for T {}

    /// `Send + Sync` on every native target, nothing on `wasm32`.
    #[cfg(target_arch = "wasm32")]
    pub trait MaybeSendSync {}
    #[cfg(target_arch = "wasm32")]
    impl<T: ?Sized> MaybeSendSync for T {}
}
