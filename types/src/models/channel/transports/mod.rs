// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The endpoints of a channel peer: never empty.

use derec_proto::TransportProtocol;
use std::fmt;
use std::ops::Deref;

/// The endpoints of a channel peer: never empty, at most one per transport
/// protocol, in the order they were given.
///
/// # At most one endpoint per protocol
///
/// A device serves one endpoint per protocol, so a list naming a protocol
/// twice is not more reach: the entries contradict each other. Every
/// constructor keeps the **first** endpoint of each protocol and drops the
/// later ones, silently. Order is otherwise preserved, so a list holding
/// one endpoint per protocol is kept exactly as given.
///
/// This holds wherever a list enters the library: a peer's pairing message,
/// a request's `replyToTransports`, a replica copy, a vault passed to
/// `restore`, and a channel record read back from the store. No caller can
/// build an untrimmed list.
///
/// A dropped endpoint is never used. If the kept one is not the one that
/// peer actually answers on, messages to it are never answered and its
/// flows end in timeouts, with nothing in the library saying why. The
/// application holds every list it hands the library, and can read every
/// stored record back, so it can see which endpoint was kept: when a peer
/// keeps timing out, compare the endpoints stored for it with the ones it
/// was given.
///
/// # Never empty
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
    /// The first endpoint of each protocol in `endpoints`, in their order.
    ///
    /// A later endpoint for a protocol already listed is dropped; see
    /// [At most one endpoint per protocol](Self#at-most-one-endpoint-per-protocol).
    ///
    /// # Errors
    ///
    /// [`EmptyTransports`] when `endpoints` is empty.
    pub fn new(endpoints: Vec<TransportProtocol>) -> Result<Self, EmptyTransports> {
        if endpoints.is_empty() {
            return Err(EmptyTransports);
        }
        let mut seen: Vec<i32> = Vec::with_capacity(endpoints.len());
        let kept = endpoints
            .into_iter()
            .filter(|endpoint| {
                if seen.contains(&endpoint.protocol) {
                    return false;
                }
                seen.push(endpoint.protocol);
                true
            })
            .collect();
        Ok(Self(kept))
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
