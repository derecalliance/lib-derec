use std::ptr;

use super::*;
use crate::interop::ffi::error::derec_free_error;

fn code(result: Result<&str, DeRecError>) -> i32 {
    let mut err = result.expect_err("refused");
    let code = err.code;
    unsafe { derec_free_error(&mut err) };
    code
}

#[test]
fn utf8_arg_keeps_an_embedded_nul() {
    let text = "1.0\0junk";
    let read = unsafe { utf8_arg(text.as_ptr(), text.len(), "text") }.ok();
    assert_eq!(read, Some(text));
}

#[test]
fn utf8_arg_reads_a_null_empty_range_as_the_empty_string() {
    assert_eq!(unsafe { utf8_arg(ptr::null(), 0, "text") }.ok(), Some(""));
}

#[test]
fn utf8_arg_refuses_a_null_pointer_with_a_length() {
    assert_eq!(
        code(unsafe { utf8_arg(ptr::null(), 3, "text") }),
        DEREC_CODE_FFI_NULL_PTR
    );
}

#[test]
fn utf8_arg_refuses_invalid_utf8() {
    let bytes = [0xff, 0xfe];
    assert_eq!(
        code(unsafe { utf8_arg(bytes.as_ptr(), bytes.len(), "text") }),
        DEREC_CODE_FFI_BAD_UTF8
    );
}
