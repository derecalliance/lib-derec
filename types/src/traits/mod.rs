// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The interfaces an application implements to give the protocol storage
//! and a way to reach its peers, and the futures they return.
//!
//! Every trait is implemented for `Box<T>` and `&mut T`, and
//! [`DeRecTransport`] for `Arc<T>` too, so a protocol can hold type-erased or
//! shared backends.

mod channel_store;
mod communication_info_validator;
mod secret_store;
mod share_store;
mod state_store;
mod stores;
mod transport;
mod user_secret_store;

#[cfg(test)]
mod test_support;

pub use channel_store::{ChannelStoreFuture, DeRecChannelStore};
pub use communication_info_validator::{
    CommunicationInfoFuture, CommunicationInfoOrigin, CommunicationInfoRejected,
    DeRecCommunicationInfoValidator, ReceivedCommunicationInfo,
};
pub use secret_store::{DeRecSecretStore, SecretStoreFuture};
pub use share_store::{DeRecShareStore, ShareStoreFuture};
pub use state_store::{DeRecStateStore, StateStoreFuture};
pub use stores::{DeRecStores, IntoDeRecStores};
pub use transport::{DeRecTransport, TransportFuture};
pub use user_secret_store::DeRecUserSecretStore;
