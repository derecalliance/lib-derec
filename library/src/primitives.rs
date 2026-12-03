// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Stateless producers and readers for each flow's messages.
//!
//! These live in the [`derec_primitives`] crate and are re-exported here; see
//! its documentation for channel keys and epochs and for how each flow's
//! `produce` and `extract` pair up. [`DeRecProtocol`](crate::protocol::DeRecProtocol)
//! drives them for an application that wants the protocol run for it.

pub use derec_primitives::error::{Error, Result};
pub use derec_primitives::{discovery, pairing, recovery, sharing, unpairing, verification};
