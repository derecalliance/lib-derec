// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! C FFI accessor for the reserved `derec.` keys of `communication_info`.

use std::ffi::{CString, c_char};
use std::ptr;

use crate::ffi::guard::guard_or;

use crate::protocol_names::RESERVED_KEY_NAMES;

/// The reserved `communication_info` key names as a UTF-8 JSON object mapping
/// each key's role (`min_protocol_version`, `protocol_version`,
/// `deprecated_below`, `key_rotation`, `replica_id`) to its key string.
///
/// Returns an owned, NUL-terminated string; the caller releases it with
/// [`derec_free_string`](crate::ffi::common::derec_free_string). Null only
/// if the library panicked.
#[unsafe(no_mangle)]
pub extern "C" fn derec_reserved_keys() -> *mut c_char {
    guard_or(
        || {
            let json =
                serde_json::to_string(&RESERVED_KEY_NAMES).expect("reserved key names serialize");
            CString::new(json)
                .expect("reserved key names contain no NUL")
                .into_raw()
        },
        |_message| ptr::null_mut(),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::ffi::CStr;

    use super::*;
    use crate::ffi::common::derec_free_string;

    #[test]
    fn the_reserved_keys_are_the_protocol_constants() {
        let raw = derec_reserved_keys();
        let json = unsafe { CStr::from_ptr(raw) }
            .to_str()
            .expect("UTF-8")
            .to_owned();
        derec_free_string(raw);
        let keys: HashMap<String, String> =
            serde_json::from_str(&json).expect("a JSON object of strings");
        assert_eq!(keys["min_protocol_version"], "derec.min_protocol_version");
        assert_eq!(keys["protocol_version"], "derec.protocol_version");
        assert_eq!(keys["deprecated_below"], "derec.deprecated_below");
        assert_eq!(keys["key_rotation"], "derec.key_rotation");
        assert_eq!(keys["replica_id"], "derec.replica_id");
        assert_eq!(keys.len(), 5);
    }
}
