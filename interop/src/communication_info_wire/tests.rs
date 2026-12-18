// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use super::*;
use derec_library::types::ChannelId;
use derec_proto::SenderKind;

#[test]
fn the_received_shape_names_every_field() {
    let wire = ReceivedWire::from(ReceivedCommunicationInfo {
        channel_id: ChannelId(u64::MAX),
        peer_kind: SenderKind::Helper,
        origin: CommunicationInfoOrigin::UpdateChannelInfo,
        entries: HashMap::from([("name".to_owned(), "Bob".to_owned())]),
    });
    assert_eq!(
        serde_json::to_value(&wire).unwrap(),
        serde_json::json!({
            "channel_id": u64::MAX.to_string(),
            "peer_kind": SenderKind::Helper as i32,
            "origin": "update_channel_info",
            "entries": { "name": "Bob" },
        })
    );
}

fn verdict(json: serde_json::Value) -> Result<HashMap<String, String>, CommunicationInfoRejected> {
    serde_json::from_value::<VerdictWire>(json)
        .map_err(|_| CommunicationInfoRejected::new(VALIDATOR_FAILED))
        .and_then(VerdictWire::into_verdict)
}

#[test]
fn entries_are_kept_and_a_reason_refuses() {
    assert_eq!(
        verdict(serde_json::json!({ "entries": { "name": "Bob" } })),
        Ok(HashMap::from([("name".to_owned(), "Bob".to_owned())]))
    );
    assert_eq!(
        verdict(serde_json::json!({ "rejected": "name too long" })),
        Err(CommunicationInfoRejected::new("name too long"))
    );
}

#[test]
fn an_answer_with_both_neither_or_more_is_a_failed_validation() {
    for json in [
        serde_json::json!({}),
        serde_json::json!({ "entries": {}, "rejected": "x" }),
        serde_json::json!({ "entries": {}, "keep": true }),
        serde_json::json!({ "entries": { "name": 1 } }),
    ] {
        assert_eq!(
            verdict(json.clone()),
            Err(CommunicationInfoRejected::new(VALIDATOR_FAILED)),
            "{json}"
        );
    }
}
