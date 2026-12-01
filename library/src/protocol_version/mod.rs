// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The DeRec protocol version this SDK speaks and accepts.
//!
//! [`ProtocolVersion`] is defined in [`derec_types::models`] and re-exported
//! here; the policy — which version this SDK writes ([`CURRENT`],
//! [`current`]) and which peers it accepts ([`MIN_SUPPORTED`], [`accepts`],
//! [`DEPRECATED_BELOW`]) — is defined in this crate.

mod policy;

pub use derec_types::models::{ParseProtocolVersionError, ProtocolVersion};
pub use policy::{
    CURRENT, DEPRECATED_BELOW, MIN_SUPPORTED, accepts, current, deprecated_below, min_supported,
};
pub(crate) use policy::{ZERO, at_least_min_supported};
