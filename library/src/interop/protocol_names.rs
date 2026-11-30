// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The enum names every binding exposes to its host.

use derec_proto::Protocol;
use serde::de::Error;

#[cfg(any(target_arch = "wasm32", test))]
use crate::protocol::KeyRotation;
use crate::protocol::UnpairAck;
#[cfg(any(target_arch = "wasm32", feature = "ffi", test))]
use crate::protocol::utils::reserved_keys::{
    DEREC_DEPRECATED_BELOW_KEY, DEREC_KEY_ROTATION_KEY, DEREC_MIN_PROTOCOL_VERSION_KEY,
    DEREC_PROTOCOL_VERSION_KEY, DEREC_REPLICA_ID_KEY,
};

/// Maps a transport protocol *name* to its wire discriminant.
///
/// Case-insensitive; accepts exactly `"https"` and `"grpc"` — the two
/// protocol-family names, not the four URI schemes each admits. `https://`
/// and `http://` both name `Protocol::Https`; `grpcs://` and `grpc://` both
/// name `Protocol::Grpc`.
///
/// Lives here rather than beside
/// [`crate::transport::protocol_for_scheme`](crate::transport) because names
/// only cross the binding seams (WASM and FFI): every other layer derives
/// the protocol from a URI instead of taking a bare string. Both directions
/// go through this single pair so the name/discriminant pairing cannot drift
/// between bindings.
pub(crate) fn protocol_name_to_discriminant(name: &str) -> Option<i32> {
    match name.to_lowercase().as_str() {
        "https" => Some(Protocol::Https.into()),
        "grpc" => Some(Protocol::Grpc.into()),
        _ => None,
    }
}

/// Inverse of [`protocol_name_to_discriminant`]: maps a wire discriminant
/// back to its lowercase protocol name. `None` for any discriminant outside
/// the defined `Protocol` variants.
pub(crate) fn protocol_discriminant_to_name(discriminant: i32) -> Option<&'static str> {
    match Protocol::try_from(discriminant).ok()? {
        Protocol::Https => Some("https"),
        Protocol::Grpc => Some("grpc"),
    }
}

/// Reads a transport `protocol` field written either as its name
/// (`"https"`, `"grpc"`) or as its wire discriminant. Names are what every
/// app-facing surface uses; the discriminant stays accepted so a binding's
/// own marshalling of a typed enum needs no name lookup. A discriminant is
/// passed through unchanged and validated where the endpoint is built.
pub(crate) fn protocol_from_name_or_discriminant<'de, D>(de: D) -> Result<i32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum NameOrDiscriminant {
        Discriminant(i32),
        Name(String),
    }
    match <NameOrDiscriminant as serde::Deserialize>::deserialize(de)? {
        NameOrDiscriminant::Discriminant(d) => Ok(d),
        NameOrDiscriminant::Name(name) => protocol_name_to_discriminant(&name)
            .ok_or_else(|| Error::custom(format!("unknown transport protocol {name:?}"))),
    }
}

/// Reads a transport `protocol` field written as its name only.
#[cfg_attr(not(any(target_arch = "wasm32", feature = "ffi")), allow(dead_code))]
pub(crate) fn protocol_from_name<'de, D>(de: D) -> Result<i32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let name = <String as serde::Deserialize>::deserialize(de)?;
    protocol_name_to_discriminant(&name)
        .ok_or_else(|| Error::custom(format!("unknown transport protocol {name:?}")))
}

/// Maps an unpair-ack *name* to its [`crate::protocol::UnpairAck`] variant.
///
/// Accepts exactly `"required"` and `"not_required"`, the names every binding
/// exposes, so the host passes the name through and the library decides
/// whether it is valid.
pub(crate) fn unpair_ack_from_name(name: &str) -> Option<UnpairAck> {
    match name {
        "required" => Some(UnpairAck::Required),
        "not_required" => Some(UnpairAck::NotRequired),
        _ => None,
    }
}

/// Inverse of [`unpair_ack_from_name`]: the name every binding exposes for
/// an unpair-ack variant.
pub(crate) fn unpair_ack_to_name(ack: UnpairAck) -> &'static str {
    match ack {
        UnpairAck::Required => "required",
        UnpairAck::NotRequired => "not_required",
    }
}

/// Accepts exactly `"off"`, `"preferred"` and `"required"`, the names the
/// serde form of [`KeyRotation`] writes.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn key_rotation_from_name(name: &str) -> Option<KeyRotation> {
    serde_json::from_value(serde_json::Value::String(name.to_owned())).ok()
}

/// The reserved `communication_info` key names by role, the one object both
/// bindings hand their host.
#[cfg(any(target_arch = "wasm32", feature = "ffi", test))]
#[derive(serde::Serialize)]
pub(crate) struct ReservedKeyNames {
    min_protocol_version: &'static str,
    protocol_version: &'static str,
    deprecated_below: &'static str,
    key_rotation: &'static str,
    replica_id: &'static str,
}

#[cfg(any(target_arch = "wasm32", feature = "ffi", test))]
pub(crate) const RESERVED_KEY_NAMES: ReservedKeyNames = ReservedKeyNames {
    min_protocol_version: DEREC_MIN_PROTOCOL_VERSION_KEY,
    protocol_version: DEREC_PROTOCOL_VERSION_KEY,
    deprecated_below: DEREC_DEPRECATED_BELOW_KEY,
    key_rotation: DEREC_KEY_ROTATION_KEY,
    replica_id: DEREC_REPLICA_ID_KEY,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Either {
        #[serde(deserialize_with = "protocol_from_name_or_discriminant")]
        protocol: i32,
    }

    #[test]
    fn a_binding_input_takes_the_name_or_the_discriminant() {
        let read = |json: &str| serde_json::from_str::<Either>(json).map(|e| e.protocol);
        assert_eq!(read(r#"{"protocol":"https"}"#).unwrap(), 0);
        assert_eq!(read(r#"{"protocol":"grpc"}"#).unwrap(), 1);
        assert_eq!(read(r#"{"protocol":1}"#).unwrap(), 1);
        assert!(read(r#"{"protocol":"ftp"}"#).is_err());
    }

    #[test]
    fn unpair_ack_names_are_exact() {
        assert_eq!(unpair_ack_from_name("required"), Some(UnpairAck::Required));
        assert_eq!(
            unpair_ack_from_name("not_required"),
            Some(UnpairAck::NotRequired)
        );
        for alias in ["Required", "notrequired", "fire_and_forget", ""] {
            assert_eq!(unpair_ack_from_name(alias), None, "{alias:?}");
        }
    }

    #[test]
    fn every_unpair_ack_round_trips_through_its_name() {
        for ack in [UnpairAck::Required, UnpairAck::NotRequired] {
            assert_eq!(unpair_ack_from_name(unpair_ack_to_name(ack)), Some(ack));
        }
    }

    #[test]
    fn every_protocol_round_trips_through_its_name() {
        for protocol in [Protocol::Https, Protocol::Grpc] {
            let name = protocol_discriminant_to_name(protocol.into()).expect("defined protocol");
            assert_eq!(protocol_name_to_discriminant(name), Some(protocol.into()));
        }
    }

    #[test]
    fn an_undefined_discriminant_has_no_name() {
        assert_eq!(protocol_discriminant_to_name(99), None);
    }

    #[test]
    fn key_rotation_names_are_the_three_modes_and_nothing_else() {
        assert_eq!(key_rotation_from_name("off"), Some(KeyRotation::Off));
        assert_eq!(
            key_rotation_from_name("preferred"),
            Some(KeyRotation::Preferred)
        );
        assert_eq!(
            key_rotation_from_name("required"),
            Some(KeyRotation::Required)
        );
        for bad in ["", "Off", "true", "sometimes"] {
            assert_eq!(key_rotation_from_name(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn reserved_key_names_name_every_reserved_key() {
        assert_eq!(
            serde_json::to_value(RESERVED_KEY_NAMES).expect("serializable"),
            serde_json::json!({
                "min_protocol_version": "derec.min_protocol_version",
                "protocol_version": "derec.protocol_version",
                "deprecated_below": "derec.deprecated_below",
                "key_rotation": "derec.key_rotation",
                "replica_id": "derec.replica_id",
            })
        );
    }
}
