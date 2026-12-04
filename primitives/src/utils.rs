// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Randomness and the envelope binding checks every flow shares.
//!
//! Each `extract` runs [`verify_timestamps`] and [`verify_protocol_version`]
//! against the envelope it opened; a caller that opens envelopes itself runs
//! them the same way.

use crate::error::Error;
use rand::Rng as _;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use zeroize::Zeroizing;

/// The operating system's random number generator, drawn from directly.
///
/// Every nonce, seed and random id the DeRec crates produce comes from here.
/// Nothing is buffered in the process, so a forked child never repeats its
/// parent's output.
///
/// # Panics
///
/// When the operating system cannot provide randomness.
pub(crate) fn os_rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

/// A uniformly random `u64`, drawn directly from the operating system's
/// random number generator.
///
/// The protocol draws its nonces and random ids this way: a pairing or
/// verification nonce, an envelope's `trace_id`.
///
/// # Panics
///
/// When the operating system cannot provide randomness.
pub fn random_u64() -> u64 {
    os_rng().next_u64()
}

/// `N` random bytes from [`os_rng`], zeroized when dropped.
///
/// Used for key-generation seeds: the pairing keys and the secret-sharing
/// randomness.
///
/// # Panics
///
/// When the operating system cannot provide randomness.
pub(crate) fn generate_seed<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut entropy = Zeroizing::new([0u8; N]);
    os_rng().fill_bytes(&mut *entropy);
    entropy
}

/// Binding check between an outer DeRec envelope timestamp and the
/// inner request/response timestamp.
///
/// # Security
///
/// Both timestamps MUST be present **and** equal. A naive
/// `Option<T> == Option<T>` comparison would accept `(None, None)`
/// as a match (because `Option::PartialEq` returns `true` for
/// `None == None`), which lets a peer strip both timestamp fields
/// and silently bypass this binding. Proto3 makes every message
/// field optional on the wire, so this is reachable for any
/// remote peer.
///
/// Treat absence as a failure here. The remaining anti-replay
/// concerns (freshness window, per-channel monotonic nonce log) are
/// the application/protocol layer's responsibility — see the
/// per-primitive `# Security: no freshness or replay protection`
/// notes on each `extract` function for the full discussion.
///
/// # Errors
///
/// [`Error::Invariant`] when either timestamp is absent or the two differ.
pub fn verify_timestamps(
    envelope_timestamp: Option<prost_types::Timestamp>,
    timestamp: Option<prost_types::Timestamp>,
) -> Result<(), Error> {
    match (envelope_timestamp, timestamp) {
        (Some(envelope_ts), Some(inner_ts)) if envelope_ts == inner_ts => Ok(()),
        (None, None) => {
            #[cfg(feature = "logging")]
            tracing::warn!(
                "timestamp invariant violated: both envelope and inner timestamp absent"
            );

            Err(Error::Invariant(
                "Envelope and request/response timestamps are both absent; absence cannot be used to satisfy the binding check",
            ))
        }
        _ => {
            #[cfg(feature = "logging")]
            tracing::warn!("timestamp invariant violated");

            Err(Error::Invariant(
                "Envelope timestamp does not match request/response timestamp",
            ))
        }
    }
}

/// Check that a payload's copy of the protocol version equals its
/// envelope's.
///
/// The envelope's version is cleartext; the copy travels in the encrypted,
/// authenticated payload. Equality is what makes the envelope's version
/// impossible to change undetected. A payload from a release that writes no
/// version reads as 0.0, the version such a release puts on its envelope.
///
/// # Errors
///
/// [`Error::Invariant`] when `payload_version` differs from the envelope's
/// `(protocol_version_major, protocol_version_minor)`.
pub fn verify_protocol_version(
    envelope: &derec_proto::DeRecMessage,
    payload_version: (u32, u32),
) -> Result<(), Error> {
    if (
        envelope.protocol_version_major,
        envelope.protocol_version_minor,
    ) == payload_version
    {
        return Ok(());
    }

    #[cfg(feature = "logging")]
    tracing::warn!("protocol version invariant violated");

    Err(Error::Invariant(
        "Envelope protocol version does not match the request/response protocol version",
    ))
}

#[cfg(test)]
pub(crate) fn make_shared_key(byte: u8) -> derec_types::models::SharedKey {
    derec_types::models::SharedKey::new([byte; 32])
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost_types::Timestamp;

    fn ts(seconds: i64) -> Timestamp {
        Timestamp { seconds, nanos: 0 }
    }

    #[test]
    fn accepts_matching_some_timestamps() {
        assert!(verify_timestamps(Some(ts(1_700_000_000)), Some(ts(1_700_000_000))).is_ok());
    }

    #[test]
    fn rejects_mismatched_some_timestamps() {
        let res = verify_timestamps(Some(ts(1_700_000_000)), Some(ts(1_700_000_001)));
        match res {
            Err(Error::Invariant(msg)) => {
                assert!(msg.contains("does not match"), "msg: {msg}")
            }
            other => panic!("expected Invariant mismatch, got {other:?}"),
        }
    }

    #[test]
    fn rejects_both_none() {
        let res = verify_timestamps(None, None);
        match res {
            Err(Error::Invariant(msg)) => {
                assert!(
                    msg.contains("absent"),
                    "expected absence-specific message, got: {msg}"
                )
            }
            other => panic!("expected Invariant for (None, None), got {other:?}"),
        }
    }

    #[test]
    fn rejects_envelope_none() {
        let res = verify_timestamps(None, Some(ts(1_700_000_000)));
        assert!(matches!(res, Err(Error::Invariant(_))));
    }

    #[test]
    fn rejects_inner_none() {
        let res = verify_timestamps(Some(ts(1_700_000_000)), None);
        assert!(matches!(res, Err(Error::Invariant(_))));
    }
}
