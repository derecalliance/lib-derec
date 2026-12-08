// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The enum names every binding exposes to its host.

use serde::de::Error;

use derec_library::interop_support::protocol_name_to_discriminant;
#[cfg(any(target_arch = "wasm32", test))]
use derec_library::protocol::KeyRotation;
#[cfg(any(target_arch = "wasm32", feature = "ffi", test))]
use derec_library::protocol::utils::reserved_keys::{
    DEREC_DEPRECATED_BELOW_KEY, DEREC_KEY_ROTATION_KEY, DEREC_MIN_PROTOCOL_VERSION_KEY,
    DEREC_PROTOCOL_VERSION_KEY, DEREC_REPLICA_ID_KEY,
};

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
