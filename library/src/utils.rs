// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(target_arch = "wasm32")]
use js_sys::Date;

/// `skip_serializing_if` predicate for a `u32` field omitted at its
/// default.
pub fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// Seconds since the Unix epoch, from the system clock.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Seconds since the Unix epoch, from the JavaScript host's clock.
#[cfg(target_arch = "wasm32")]
pub(crate) fn now_secs() -> u64 {
    (Date::now() / 1000.0) as u64
}
