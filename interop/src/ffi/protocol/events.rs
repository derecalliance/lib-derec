// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! JSON encoder for [`DeRecEvent`] streams emitted by the orchestrator
//! across the FFI boundary. The wire shape lives in
//! [`crate::events_wire`] and is shared with the WASM bridge
//! — every event is a JSON object with a `"type"` discriminator and the
//! variant payload as sibling fields.

use crate::events_wire as wire;
use derec_library::protocol::DeRecEvent;

/// Encode an event stream to a UTF-8 JSON array (`[ {...}, {...}, ... ]`)
/// ready to ship over the FFI boundary as a `DeRecBuffer`. Events whose
/// inner [`derec_library::protocol::PendingAction`] fails to serialize are
/// emitted as `NoOp` so the array length still matches the input.
pub fn encode_events(events: Vec<DeRecEvent>) -> Vec<u8> {
    let mapped: Vec<wire::Event> = events
        .into_iter()
        .map(|e| wire::Event::from_event(e).unwrap_or(wire::Event::NoOp))
        .collect();
    serde_json::to_vec(&mapped).expect("DeRecEvent JSON encoding is infallible")
}

#[cfg(test)]
mod tests {
    use super::*;
    use derec_library::protocol_version::ProtocolVersion;
    use derec_library::types::ChannelId;

    /// A peer's version change reaches the host as a `PeerVersionChanged`
    /// object with the versions as `"major.minor"` strings.
    #[test]
    fn peer_version_changed_is_encoded_with_string_versions() {
        let bytes = encode_events(vec![DeRecEvent::PeerVersionChanged {
            channel_id: ChannelId(1057),
            replica_id: Some(1058),
            from: ProtocolVersion { major: 0, minor: 1 },
            to: ProtocolVersion { major: 1, minor: 0 },
        }]);
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("a JSON array");
        assert_eq!(
            json,
            serde_json::json!([{
                "type": "PeerVersionChanged",
                "channel_id": "1057",
                "replica_id": "1058",
                "from": "0.1",
                "to": "1.0",
            }])
        );
    }
}
