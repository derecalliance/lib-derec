// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use std::ffi::CStr;

use super::*;
use crate::ffi::error::{DEREC_CATEGORY_OK, derec_free_error};

#[test]
fn a_body_that_returns_is_passed_through() {
    let mut error = guard(|| ffi_error(DEREC_CODE_INVARIANT, "from the body"));
    assert_eq!(error.code, DEREC_CODE_INVARIANT);
    let message = unsafe { CStr::from_ptr(error.message) }.to_str().unwrap();
    assert_eq!(message, "from the body");
    unsafe { derec_free_error(&mut error) };
}

#[test]
fn a_panic_becomes_an_invariant_error() {
    let mut error: DeRecError = guard(|| panic!("index out of range"));
    assert_ne!(error.category, DEREC_CATEGORY_OK);
    assert_eq!(error.code, DEREC_CODE_INVARIANT);
    let message = unsafe { CStr::from_ptr(error.message) }.to_str().unwrap();
    assert_eq!(
        message,
        "internal error: the library panicked: index out of range"
    );
    unsafe { derec_free_error(&mut error) };
}

#[test]
fn a_panic_with_a_formatted_message_keeps_it() {
    let message = guard_or(
        || -> String { panic!("channel {} missing", 7) },
        |message| message,
    );
    assert_eq!(
        message,
        "internal error: the library panicked: channel 7 missing"
    );
}
