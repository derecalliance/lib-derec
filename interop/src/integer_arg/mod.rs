// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Checked reads of the integer arguments a binding receives from a host
//! whose numbers do not map one to one onto the library's integer types.
//!
//! A value is accepted only when it is exactly an integer in the target
//! type's range: nothing is wrapped, truncated or rounded on its way to the
//! library. A refusal names the argument and the accepted range.

/// `value` as a `u32`: an integer in `0..=4294967295`.
pub(crate) fn u32_from_f64(value: f64, name: &str) -> Result<u32, String> {
    if value.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&value) {
        Ok(value as u32)
    } else {
        Err(format!("{name} must be an integer in 0..=4294967295"))
    }
}

/// `value` as an `i32`: an integer in `-2147483648..=2147483647`, for an
/// enum argument the library itself then judges.
pub(crate) fn i32_from_f64(value: f64, name: &str) -> Result<i32, String> {
    if value.fract() == 0.0 && (f64::from(i32::MIN)..=f64::from(i32::MAX)).contains(&value) {
        Ok(value as i32)
    } else {
        Err(format!(
            "{name} must be an integer in -2147483648..=2147483647"
        ))
    }
}

/// `value` as a `u64`: an integer in `0..=18446744073709551615`.
pub(crate) fn u64_from_i128(value: i128, name: &str) -> Result<u64, String> {
    u64::try_from(value)
        .map_err(|_| format!("{name} must be an integer in 0..=18446744073709551615"))
}

#[cfg(test)]
mod tests;
