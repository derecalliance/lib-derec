//! The stored shape of a channel record, which applications persist and the
//! library owns.
//!
//! These assert against **JSON text**, not against a round trip. A round trip
//! only proves this build agrees with itself; it says nothing about the record
//! an older build wrote, which is the compatibility that actually matters here
//! and the one that had no coverage when `transport` became `transports`.

use super::*;
use crate::models::ChannelRecord;
use derec_proto::Protocol;

fn endpoint(uri: &str) -> TransportProtocol {
    TransportProtocol {
        uri: uri.to_owned(),
        protocol: Protocol::Https as i32,
    }
}

/// Exactly what a pre-0.0.3 build wrote: a singular `transport` object and
/// no schema marker.
const LEGACY_HELPER: &str = r#"{
    "channel_id": 42,
    "transport": { "uri": "https://helper.example/derec", "protocol": 0 },
    "peer_role": "Helper",
    "status": "Paired",
    "created_at": 1700000000
}"#;

#[test]
fn a_pre_0_0_3_helper_record_still_loads() {
    let decoded: HelperChannel =
        serde_json::from_str(LEGACY_HELPER).expect("a record written before the list shape");

    assert_eq!(
        decoded.transports.len(),
        1,
        "the singular `transport` is lifted into a one-element list"
    );
    assert_eq!(decoded.transports[0].uri, "https://helper.example/derec");
    assert_eq!(decoded.channel_id, ChannelId(42));
    assert_eq!(decoded.status, ChannelStatus::Paired);
}

#[test]
fn a_pre_0_0_3_replica_record_still_loads() {
    let legacy = r#"{
        "channel_id": 9,
        "replica_id": 3,
        "transport": { "uri": "https://member.example/derec", "protocol": 0 },
        "role": "Source",
        "status": "Paired"
    }"#;

    let decoded: ReplicaMember = serde_json::from_str(legacy).expect("legacy replica row");

    assert_eq!(decoded.transports.len(), 1);
    assert_eq!(decoded.transports[0].uri, "https://member.example/derec");
    assert_eq!(decoded.replica_id, ReplicaId(3));
}

/// A record without a status is refused rather than read as a default
/// status: a default would make an unconfirmed channel a confirmed one.
#[test]
fn a_helper_record_without_a_status_is_refused() {
    let stored = r#"{"schema_version":4,"channel_id":9,"transports":[{"uri":"https://helper.example/derec","protocol":0}],"communication_info":{},"peer_role":"Helper","created_at":0,"weight":1}"#;

    let error = serde_json::from_str::<HelperChannel>(stored)
        .expect_err("a helper record without a status must be refused");

    assert!(error.to_string().contains("status"), "got {error}");
}

#[test]
fn a_replica_record_without_a_status_is_refused() {
    let stored = r#"{"schema_version":4,"channel_id":9,"replica_id":3,"transports":[{"uri":"https://member.example/derec","protocol":0}],"communication_info":{},"role":"Source","created_at":0}"#;

    let error = serde_json::from_str::<ReplicaMember>(stored)
        .expect_err("a replica record without a status must be refused");

    assert!(error.to_string().contains("status"), "got {error}");
}

/// A stored record listing a protocol twice reads back with the first
/// endpoint of each protocol, as every endpoint list does.
#[test]
fn a_stored_record_keeps_the_first_endpoint_of_each_protocol() {
    let stored = r#"{"schema_version":3,"channel_id":9,"replica_id":3,"transports":[{"uri":"https://first.example/derec","protocol":0},{"uri":"grpcs://member.example:443","protocol":1},{"uri":"https://second.example/derec","protocol":0}],"communication_info":{},"role":"Source","status":"Paired","created_at":0}"#;

    let decoded: ReplicaMember = serde_json::from_str(stored).expect("a v3 replica row");

    let kept: Vec<&str> = decoded.transports.iter().map(|t| t.uri.as_str()).collect();
    assert_eq!(
        kept,
        ["https://first.example/derec", "grpcs://member.example:443"]
    );
}

/// A member row written before `handover_channel` existed has none.
#[test]
fn a_v3_replica_record_reads_with_no_handover_channel() {
    let v3 = r#"{"schema_version":3,"channel_id":9,"replica_id":3,"transports":[{"uri":"https://member.example/derec","protocol":0}],"communication_info":{},"role":"Source","status":"Paired","created_at":0}"#;

    let decoded: ReplicaMember = serde_json::from_str(v3).expect("a v3 replica row");

    assert_eq!(decoded.handover_channel, None);
}

/// The field is written only when set, so a member row without one keeps
/// the exact text the Go and .NET bridges rebuild.
#[test]
fn a_handover_channel_is_written_only_when_set() {
    let mut member = ReplicaMember {
        channel_id: ChannelId(9),
        replica_id: ReplicaId(3),
        transports: endpoint("https://member.example/derec").into(),
        communication_info: HashMap::new(),
        role: ReplicaRole::Source,
        status: ChannelStatus::Paired,
        created_at: 0,
        handover_channel: None,
    };
    assert_eq!(
        serde_json::to_string(&member).expect("serializes"),
        r#"{"schema_version":4,"channel_id":9,"replica_id":3,"transports":[{"uri":"https://member.example/derec","protocol":0}],"communication_info":{},"role":"Source","status":"Paired","created_at":0}"#
    );

    member.handover_channel = Some(ChannelId(7));
    let json = serde_json::to_string(&member).expect("serializes");
    assert_eq!(
        json,
        r#"{"schema_version":4,"channel_id":9,"replica_id":3,"transports":[{"uri":"https://member.example/derec","protocol":0}],"communication_info":{},"role":"Source","status":"Paired","created_at":0,"handover_channel":7}"#
    );
    let reloaded: ReplicaMember = serde_json::from_str(&json).expect("reloads");
    assert_eq!(reloaded.handover_channel, Some(ChannelId(7)));
}

/// The loud-failure property the `transport` -> `transports` change was
/// made to keep. Defaulting these to an empty list would produce a channel
/// that looks paired and can never be reached.
#[test]
fn a_record_naming_no_endpoint_is_refused() {
    let no_endpoint = r#"{ "channel_id": 42, "peer_role": "Helper", "status": "Paired" }"#;
    let err = serde_json::from_str::<HelperChannel>(no_endpoint)
        .expect_err("a record with neither spelling must not default to no endpoints");
    assert!(
        err.to_string().contains("names no transport endpoint"),
        "the error has to say what is wrong with the record: {err}"
    );

    let empty_list =
        r#"{ "channel_id": 42, "transports": [], "peer_role": "Helper", "status": "Paired" }"#;
    let err = serde_json::from_str::<HelperChannel>(empty_list)
        .expect_err("an explicitly empty list is as unreachable as an absent one");
    assert!(
        err.to_string().contains("empty `transports`"),
        "the error has to distinguish empty from absent: {err}"
    );
}

/// A record written before `weight` existed is a Helper on one subshare,
/// which is what every publish gave it then. The schema version does not
/// move for an additive field.
#[test]
fn a_record_without_a_weight_reads_as_one() {
    let current = r#"{
        "schema_version": 3,
        "channel_id": 42,
        "transports": [{ "uri": "https://helper.example/derec", "protocol": 0 }],
        "peer_role": "Helper",
        "status": "Paired"
    }"#;
    let decoded: HelperChannel = serde_json::from_str(current).expect("a v3 record");
    assert_eq!(decoded.weight, 1);

    let legacy: HelperChannel = serde_json::from_str(LEGACY_HELPER).expect("a pre-0.0.3 record");
    assert_eq!(legacy.weight, 1);
}

/// `0` is never a valid weight, so a stored `0` comes from a writer that
/// predates the field and reads as `1`, the same rule the protobuf roster
/// applies.
#[test]
fn a_stored_weight_of_zero_reads_as_one() {
    let zero = r#"{
        "schema_version": 3,
        "channel_id": 42,
        "transports": [{ "uri": "https://helper.example/derec", "protocol": 0 }],
        "peer_role": "Helper",
        "status": "Paired",
        "weight": 0
    }"#;
    let decoded: HelperChannel = serde_json::from_str(zero).expect("a v3 record");
    assert_eq!(decoded.weight, 1);
}

#[test]
fn a_stored_weight_round_trips() {
    let record = HelperChannel {
        channel_id: ChannelId(42),
        transports: endpoint("https://helper.example/derec").into(),
        communication_info: HashMap::new(),
        peer_role: SenderKind::Helper,
        status: ChannelStatus::Paired,
        created_at: 1_700_000_000,
        weight: 3,
    };
    let json = serde_json::to_string(&record).expect("serializes");
    let reloaded: HelperChannel = serde_json::from_str(&json).expect("reloads");
    assert_eq!(reloaded.weight, 3);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&json).unwrap()["schema_version"],
        serde_json::json!(4)
    );
}

/// A record from a build that knew a shape this one does not must not be
/// read and written back with the unknown fields silently dropped.
#[test]
fn a_newer_schema_version_is_refused() {
    let from_the_future = format!(
        r#"{{
            "schema_version": {},
            "channel_id": 42,
            "transports": [{{ "uri": "https://helper.example/derec", "protocol": 0 }}],
            "peer_role": "Helper",
            "status": "Paired"
        }}"#,
        CHANNEL_RECORD_SCHEMA_VERSION + 1
    );

    let err = serde_json::from_str::<HelperChannel>(&from_the_future)
        .expect_err("a future schema version must be refused, not truncated");
    assert!(
        err.to_string().contains("understands at most"),
        "the error has to name the version gap: {err}"
    );
}

/// Both spellings present is what a careful migration leaves behind — it
/// added the list without deleting what it replaced.
#[test]
fn the_list_wins_when_both_spellings_are_present() {
    let both = r#"{
        "channel_id": 42,
        "transport": { "uri": "https://stale.example/derec", "protocol": 0 },
        "transports": [
            { "uri": "https://current.example/derec", "protocol": 0 },
            { "uri": "grpcs://current.example:443", "protocol": 1 }
        ],
        "peer_role": "Helper",
        "status": "Paired"
    }"#;

    let decoded: HelperChannel = serde_json::from_str(both).expect("both spellings present");

    assert_eq!(decoded.transports.len(), 2, "the list is authoritative");
    assert_eq!(decoded.transports[0].uri, "https://current.example/derec");
}

/// What this build writes, asserted against the serialized text: the
/// marker is stamped, the list is the only endpoint spelling emitted, and
/// the superseded one is never written back.
#[test]
fn a_written_record_carries_the_marker_and_only_the_list() {
    let record = HelperChannel {
        channel_id: ChannelId(42),
        transports: endpoint("https://helper.example/derec").into(),
        communication_info: HashMap::new(),
        peer_role: SenderKind::Helper,
        status: ChannelStatus::Paired,
        created_at: 1_700_000_000,
        weight: 1,
    };

    let json: serde_json::Value =
        serde_json::to_value(&record).expect("a channel record serializes");

    assert_eq!(
        json["schema_version"],
        serde_json::json!(CHANNEL_RECORD_SCHEMA_VERSION),
        "every record this build writes is stamped"
    );
    assert!(json["transports"].is_array());
    assert!(
        json.get("transport").is_none(),
        "the pre-0.0.3 spelling is read, never written: {json}"
    );

    // The exact text, not just the fields: the Go and .NET bridges
    // rebuild this JSON from their own structs rather than passing the
    // bytes through, and their encoders are ordered hand-written mirrors
    // of this one. Asserting the string is what makes a field added here
    // — or reordered — fail on the Rust side too, instead of only in a
    // hand-written SDK expectation that nothing cross-checks.
    assert_eq!(
        serde_json::to_string(&record).expect("serializes"),
        r#"{"schema_version":4,"channel_id":42,"transports":[{"uri":"https://helper.example/derec","protocol":0}],"communication_info":{},"peer_role":"Helper","status":"Paired","created_at":1700000000,"weight":1}"#
    );
}

/// A record written by this build reads back identically, and a record
/// upgraded from the legacy shape is indistinguishable from one written
/// natively once it has been through a save.
#[test]
fn an_upgraded_record_is_stable_once_rewritten() {
    let upgraded: HelperChannel = serde_json::from_str(LEGACY_HELPER).expect("legacy record loads");

    let rewritten = serde_json::to_string(&upgraded).expect("serializes");
    let reloaded: HelperChannel = serde_json::from_str(&rewritten).expect("its own output reloads");

    assert_eq!(reloaded.transports.len(), upgraded.transports.len());
    assert_eq!(reloaded.transports[0].uri, upgraded.transports[0].uri);
    assert_eq!(reloaded.channel_id, upgraded.channel_id);
    assert_eq!(reloaded.created_at, upgraded.created_at);
    assert!(
        serde_json::from_str::<serde_json::Value>(&rewritten).unwrap()["schema_version"]
            == serde_json::json!(CHANNEL_RECORD_SCHEMA_VERSION),
        "the upgrade is persisted, so the next read needs no lifting"
    );
}

/// The records travel inside `ChannelRecord`, so the compatibility has to
/// survive the enum's tagging rather than only working on the inner type.
#[test]
fn the_compatibility_survives_the_channel_record_wrapper() {
    let legacy = format!(r#"{{ "Helper": {LEGACY_HELPER} }}"#);

    let decoded: ChannelRecord =
        serde_json::from_str(&legacy).expect("a legacy record inside its wrapper");

    match decoded {
        ChannelRecord::Helper(h) => assert_eq!(h.transports.len(), 1),
        other => panic!("expected a helper record, got {other:?}"),
    }
}
