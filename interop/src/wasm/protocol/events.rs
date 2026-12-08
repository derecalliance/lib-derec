// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Converts [`DeRecEvent`] values to plain JS objects for TypeScript
//! consumers.
//!
//! The wire shape is shared with the FFI bridge via
//! [`crate::events_wire`] — see that module for the
//! per-variant docs and the field-name conventions.

use serde::Serialize;
use serde_wasm_bindgen::Serializer;
use wasm_bindgen::JsValue;

use crate::events_wire as wire;
use crate::wasm::ts_bindings_utils::js_error;
use derec_library::protocol::DeRecEvent;

pub fn event_to_js(event: DeRecEvent) -> Result<JsValue, JsValue> {
    let mirror = wire::Event::from_event(event).map_err(|e| js_error("wasm_serialize_error", e))?;
    let serializer = Serializer::new()
        .serialize_maps_as_objects(true)
        .serialize_missing_as_null(true);
    mirror
        .serialize(&serializer)
        .map_err(|e| js_error("wasm_serialize_error", e.to_string()))
}
