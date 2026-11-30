// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Reserved keys the orchestrator owns inside `CommunicationInfo`.
//!
//! `CommunicationInfo` is otherwise an opaque app-defined string map — the
//! protocol never inspects keys or values *except* for entries under the
//! `derec.*` namespace, which are reserved for the library. Apps SHOULD NOT
//! use this namespace; if they do, the library silently overwrites/strips
//! those entries at the protocol boundary.

use crate::{Error, Result};
use std::collections::HashMap;

/// Reserved key carrying the sender's decimal-encoded `replica_id` on
/// replica-mode `PairRequest` / `PairResponse` envelopes.
///
/// Auto-injected by the orchestrator on outbound replica pairings and
/// auto-extracted on inbound (populating `Channel.replica_id`). Validated
/// per-pairing-kind: replica pairings MUST carry it; non-replica pairings
/// MUST NOT (see
/// [`crate::primitives::pairing::PairingError::MissingReplicaId`] /
/// [`crate::primitives::pairing::PairingError::UnexpectedReplicaId`]).
pub const DEREC_REPLICA_ID_KEY: &str = "derec.replica_id";

/// Encode a `replica_id` for transmission inside `CommunicationInfo`.
///
/// Decimal string, matching the convention used by `channel_id` and
/// `secret_id` across the SDK boundary so callers never have to track
/// which id type uses which encoding.
pub fn encode_replica_id(id: u64) -> String {
    id.to_string()
}

/// Decode a decimal-encoded `replica_id` extracted from
/// `CommunicationInfo`. Whitespace is **not** tolerated; trim at the
/// call site if needed.
pub fn decode_replica_id(s: &str) -> Result<u64> {
    s.parse::<u64>().map_err(|_| {
        Error::InvalidInput("CommunicationInfo `derec.replica_id` is not valid decimal u64")
    })
}

/// Reserved key carrying the lowest protocol version the sender accepts,
/// as `"<major>.<minor>"`.
pub const DEREC_MIN_PROTOCOL_VERSION_KEY: &str = "derec.min_protocol_version";

/// Reserved key carrying the protocol version the sender speaks, as
/// `"<major>.<minor>"`.
pub const DEREC_PROTOCOL_VERSION_KEY: &str = "derec.protocol_version";

/// Reserved key carrying the version below which the sender deprecates its
/// peers, as `"<major>.<minor>"`.
pub const DEREC_DEPRECATED_BELOW_KEY: &str = "derec.deprecated_below";

/// Reserved key carrying the sender's key-rotation stance:
/// `"enabled"` or `"disabled"`. An absent key means rotation is unsupported.
pub const DEREC_KEY_ROTATION_KEY: &str = "derec.key_rotation";

/// Whether `key` lies in the reserved `derec.` namespace.
pub fn is_reserved_key(key: &str) -> bool {
    key.starts_with("derec.")
}

/// The free-form entries of `map`: every reserved `derec.` key removed.
pub fn strip_reserved(map: &HashMap<String, String>) -> HashMap<String, String> {
    map.iter()
        .filter(|(k, _)| !is_reserved_key(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_replica_id_is_decimal() {
        assert_eq!(encode_replica_id(51966), "51966");
        assert_eq!(encode_replica_id(0), "0");
        assert_eq!(encode_replica_id(u64::MAX), "18446744073709551615");
    }

    #[test]
    fn decode_replica_id_round_trips_decimal() {
        for id in [0_u64, 1, 42, 51966, u64::MAX] {
            assert_eq!(decode_replica_id(&encode_replica_id(id)).unwrap(), id);
        }
    }

    #[test]
    fn decode_replica_id_rejects_invalid_input() {
        // Out of u64 range.
        assert!(decode_replica_id("18446744073709551616").is_err());
        // Hex form is rejected — the boundary is decimal-only.
        assert!(decode_replica_id("cafe").is_err());
        assert!(decode_replica_id("0xcafe").is_err());
        // Non-digit characters.
        assert!(decode_replica_id("g").is_err());
        assert!(decode_replica_id("-1").is_err());
        // Whitespace explicitly not tolerated per the docs.
        assert!(decode_replica_id(" 42").is_err());
        assert!(decode_replica_id("42 ").is_err());
        // Empty string.
        assert!(decode_replica_id("").is_err());
    }

    #[test]
    fn strip_reserved_drops_every_derec_key() {
        let map = HashMap::from([
            ("name".to_owned(), "x".to_owned()),
            (DEREC_REPLICA_ID_KEY.to_owned(), "1".to_owned()),
            (DEREC_MIN_PROTOCOL_VERSION_KEY.to_owned(), "0.0".to_owned()),
            (DEREC_PROTOCOL_VERSION_KEY.to_owned(), "1.0".to_owned()),
            (DEREC_DEPRECATED_BELOW_KEY.to_owned(), "0.0".to_owned()),
            (DEREC_KEY_ROTATION_KEY.to_owned(), "enabled".to_owned()),
            ("derec.future".to_owned(), "z".to_owned()),
        ]);
        assert_eq!(
            strip_reserved(&map),
            HashMap::from([("name".to_owned(), "x".to_owned())])
        );
    }
}
