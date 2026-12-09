// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The five stores a protocol instance requires, bundled.

use super::{
    DeRecChannelStore, DeRecSecretStore, DeRecShareStore, DeRecStateStore, DeRecUserSecretStore,
};

/// The five stores a protocol instance requires, bundled for the builder's
/// `with_stores`.
///
/// Each field matches the store its corresponding `with_*_store` setter
/// takes: `channels` is `with_channel_store`, `shares` is `with_share_store`,
/// `secrets` is `with_secret_store`, `user_secrets` is
/// `with_user_secret_store`, and `state` is `with_state_store`.
pub struct DeRecStores<Cs, Sh, Ss, Us, St> {
    pub channels: Cs,
    pub shares: Sh,
    pub secrets: Ss,
    pub user_secrets: Us,
    pub state: St,
}

/// Something that supplies all five stores at once, so a single storage
/// backend can be handed to the builder's `with_stores` as one value.
///
/// [`DeRecStores`] implements it as the identity. A storage backend that
/// owns every store implements it to split itself into its parts.
pub trait IntoDeRecStores {
    /// The [`DeRecChannelStore`] this value supplies.
    type Channels: DeRecChannelStore;
    /// The [`DeRecShareStore`] this value supplies.
    type Shares: DeRecShareStore;
    /// The [`DeRecSecretStore`] this value supplies.
    type Secrets: DeRecSecretStore;
    /// The [`DeRecUserSecretStore`] this value supplies.
    type UserSecrets: DeRecUserSecretStore;
    /// The [`DeRecStateStore`] this value supplies.
    type State: DeRecStateStore;

    /// Split this value into the five stores.
    #[allow(clippy::type_complexity)]
    fn into_stores(
        self,
    ) -> DeRecStores<Self::Channels, Self::Shares, Self::Secrets, Self::UserSecrets, Self::State>;
}

impl<Cs, Sh, Ss, Us, St> IntoDeRecStores for DeRecStores<Cs, Sh, Ss, Us, St>
where
    Cs: DeRecChannelStore,
    Sh: DeRecShareStore,
    Ss: DeRecSecretStore,
    Us: DeRecUserSecretStore,
    St: DeRecStateStore,
{
    type Channels = Cs;
    type Shares = Sh;
    type Secrets = Ss;
    type UserSecrets = Us;
    type State = St;

    fn into_stores(self) -> DeRecStores<Cs, Sh, Ss, Us, St> {
        self
    }
}

#[cfg(test)]
mod tests;
