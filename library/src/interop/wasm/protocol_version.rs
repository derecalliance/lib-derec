use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

use crate::Error;
use crate::interop::protocol_names::RESERVED_KEY_NAMES;
use crate::interop::wasm::ts_bindings_utils::{js_error, js_error_from_lib};
use crate::protocol_version::{self as policy, ProtocolVersion};

#[derive(Serialize, Deserialize)]
struct ProtocolVersionJs {
    major: u32,
    minor: u32,
}

impl From<ProtocolVersion> for ProtocolVersionJs {
    fn from(version: ProtocolVersion) -> Self {
        Self {
            major: version.major,
            minor: version.minor,
        }
    }
}

impl From<ProtocolVersionJs> for ProtocolVersion {
    fn from(version: ProtocolVersionJs) -> Self {
        Self {
            major: version.major,
            minor: version.minor,
        }
    }
}

pub(crate) fn version_to_js(version: ProtocolVersion) -> Result<JsValue, JsValue> {
    serde_wasm_bindgen::to_value(&ProtocolVersionJs::from(version))
        .map_err(|e| js_error("serialize", e.to_string()))
}

fn from_js(value: JsValue, what: &str) -> Result<ProtocolVersion, JsValue> {
    serde_wasm_bindgen::from_value::<ProtocolVersionJs>(value)
        .map(ProtocolVersion::from)
        .map_err(|e| js_error("invalid_input", format!("{what}: {e}")))
}

/// The DeRec protocol version this build speaks — the `protocolVersionMajor`
/// / `protocolVersionMinor` it writes into every envelope it produces —
/// as `{ major, minor }`.
#[wasm_bindgen(js_name = "protocol_version")]
pub fn protocol_version() -> Result<JsValue, JsValue> {
    version_to_js(policy::current())
}

/// The oldest protocol version this build accepts from a peer, as
/// `{ major, minor }`.
#[wasm_bindgen(js_name = "minSupportedProtocolVersion")]
pub fn min_supported_version() -> Result<JsValue, JsValue> {
    version_to_js(policy::min_supported())
}

/// The version below which a peer is still accepted but is slated for
/// removal, as `{ major, minor }`.
#[wasm_bindgen(js_name = "deprecatedBelowProtocolVersion")]
pub fn deprecated_below() -> Result<JsValue, JsValue> {
    version_to_js(policy::deprecated_below())
}

/// Parses `"<major>.<minor>"` into `{ major, minor }`. Rejects with code
/// `invalid_input` for any other text.
#[wasm_bindgen(js_name = "parseProtocolVersion")]
pub fn parse_protocol_version(text: &str) -> Result<JsValue, JsValue> {
    let version = text
        .parse::<ProtocolVersion>()
        .map_err(|error| js_error_from_lib(Error::from(error)))?;
    version_to_js(version)
}

/// Orders two `{ major, minor }` versions: `-1` when `a` is older than `b`,
/// `0` when equal, `1` when newer.
#[wasm_bindgen(js_name = "compareProtocolVersions")]
pub fn compare_protocol_versions(a: JsValue, b: JsValue) -> Result<i32, JsValue> {
    let a = from_js(a, "a")?;
    let b = from_js(b, "b")?;
    Ok(a.cmp(&b) as i32)
}

/// The reserved `communication_info` key names as an object from each key's
/// role (`min_protocol_version`, `protocol_version`, `deprecated_below`,
/// `key_rotation`, `replica_id`) to its key string.
#[wasm_bindgen(js_name = "reservedKeys")]
pub fn reserved_keys() -> Result<JsValue, JsValue> {
    RESERVED_KEY_NAMES
        .serialize(&serde_wasm_bindgen::Serializer::new())
        .map_err(|e| js_error("serialize", e.to_string()))
}
