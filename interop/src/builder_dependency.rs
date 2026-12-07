// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The error every binding reports for a protocol built without one of its
//! stores or its transport.
//!
//! The Rust builder cannot be built without them, so the case exists only
//! where a binding takes them at run time. Each binding forwards what it was
//! given and reports this one error, so a missing store reads the same in
//! every SDK.

use derec_library::Error;

/// A store or transport [`derec_library::protocol::DeRecProtocolBuilder::build`]
/// requires.
#[derive(Clone, Copy, Debug)]
pub(crate) enum BuilderDependency {
    ChannelStore,
    ShareStore,
    SecretStore,
    UserSecretStore,
    StateStore,
    Transport,
}

impl BuilderDependency {
    /// The error for building without this dependency: invalid input
    /// naming it.
    pub(crate) fn missing(self) -> Error {
        Error::InvalidInput(match self {
            Self::ChannelStore => "a channel store is required",
            Self::ShareStore => "a share store is required",
            Self::SecretStore => "a secret store is required",
            Self::UserSecretStore => "a user secret store is required",
            Self::StateStore => "a state store is required",
            Self::Transport => "a transport is required",
        })
    }
}
