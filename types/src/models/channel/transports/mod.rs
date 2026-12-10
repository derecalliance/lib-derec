// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The endpoints of a channel peer: never empty.

use derec_proto::TransportProtocol;
use std::fmt;
use std::ops::Deref;

/// Every endpoint a channel peer advertised, in the order it offered them.
///
/// A recorded channel always has at least one endpoint: a peer with none
/// looks paired and cannot be reached. The list can only be built through
/// [`Transports::new`] (or from a single endpoint), so a channel record with
/// no endpoint cannot be written in the first place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transports(Vec<TransportProtocol>);

/// A channel's endpoint list was empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmptyTransports;

impl fmt::Display for EmptyTransports {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a channel needs at least one transport endpoint")
    }
}

impl std::error::Error for EmptyTransports {}

impl Transports {
    /// The endpoints in `endpoints`, in their order.
    ///
    /// # Errors
    ///
    /// [`EmptyTransports`] when `endpoints` is empty.
    pub fn new(endpoints: Vec<TransportProtocol>) -> Result<Self, EmptyTransports> {
        if endpoints.is_empty() {
            return Err(EmptyTransports);
        }
        Ok(Self(endpoints))
    }

    pub fn as_slice(&self) -> &[TransportProtocol] {
        &self.0
    }

    pub fn into_vec(self) -> Vec<TransportProtocol> {
        self.0
    }
}

impl TryFrom<Vec<TransportProtocol>> for Transports {
    type Error = EmptyTransports;

    fn try_from(endpoints: Vec<TransportProtocol>) -> Result<Self, Self::Error> {
        Self::new(endpoints)
    }
}

impl From<TransportProtocol> for Transports {
    fn from(endpoint: TransportProtocol) -> Self {
        Self(vec![endpoint])
    }
}

impl Deref for Transports {
    type Target = [TransportProtocol];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<'a> IntoIterator for &'a Transports {
    type Item = &'a TransportProtocol;
    type IntoIter = std::slice::Iter<'a, TransportProtocol>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

#[cfg(test)]
mod tests;
