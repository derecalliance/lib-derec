use crate::protocol_version;
use std::ptr;

use super::*;
use crate::interop::ffi::error::{
    DEREC_CODE_FFI_BAD_UTF8, DEREC_CODE_FFI_NULL_PTR, DEREC_CODE_INVALID_INPUT, DEREC_CODE_OK,
};

fn parse_bytes(text: &[u8]) -> Result<(u32, u32), i32> {
    let result = unsafe { derec_protocol_version_parse(text.as_ptr(), text.len()) };
    match result.error.code {
        DEREC_CODE_OK => Ok((result.version.major, result.version.minor)),
        code => {
            assert_eq!(
                (result.version.major, result.version.minor),
                (0, 0),
                "the version is zeroed on error"
            );
            Err(code)
        }
    }
}

fn parse(text: &str) -> Result<(u32, u32), i32> {
    parse_bytes(text.as_bytes())
}

#[test]
fn parse_round_trips() {
    for current in [
        derec_protocol_version(),
        derec_protocol_min_supported_version(),
        derec_protocol_deprecated_below(),
    ] {
        let text = format!("{}.{}", current.major, current.minor);
        assert_eq!(parse(&text), Ok((current.major, current.minor)));
    }
    assert_eq!(parse("0.12"), Ok((0, 12)));
}

#[test]
fn parse_rejects_malformed() {
    for bad in [
        "", "1", "1.", ".1", "1.2.3", "a.b", "-1.0", "1.0 ", " 1.0", "+1.0",
    ] {
        assert_eq!(parse(bad), Err(DEREC_CODE_INVALID_INPUT), "{bad:?}");
    }
}

#[test]
fn parse_reads_the_whole_buffer_including_an_embedded_nul() {
    assert_eq!(parse("1.0\0junk"), Err(DEREC_CODE_INVALID_INPUT));
    assert_eq!(parse("1.0\0"), Err(DEREC_CODE_INVALID_INPUT));
    assert_eq!(parse_bytes(&b"1.0junk"[..3]), Ok((1, 0)));
}

#[test]
fn parse_reports_null_pointers_and_bad_utf8() {
    assert_eq!(
        unsafe { derec_protocol_version_parse(ptr::null(), 3) }
            .error
            .code,
        DEREC_CODE_FFI_NULL_PTR
    );
    assert_eq!(
        unsafe { derec_protocol_version_parse(ptr::null(), 0) }
            .error
            .code,
        DEREC_CODE_INVALID_INPUT
    );
    assert_eq!(parse_bytes(&[0xff, 0xfe]), Err(DEREC_CODE_FFI_BAD_UTF8));
}

#[test]
fn compare_orders() {
    assert_eq!(derec_protocol_version_compare(0, 9, 1, 0), -1);
    assert_eq!(derec_protocol_version_compare(1, 0, 1, 0), 0);
    assert_eq!(derec_protocol_version_compare(1, 1, 1, 0), 1);
    assert_eq!(derec_protocol_version_compare(2, 0, 1, 9), 1);
}

#[test]
fn the_range_accessors_report_the_rust_values() {
    let min = derec_protocol_min_supported_version();
    assert_eq!(
        ProtocolVersion::from(min),
        protocol_version::min_supported()
    );
    let below = derec_protocol_deprecated_below();
    assert_eq!(
        ProtocolVersion::from(below),
        protocol_version::deprecated_below()
    );
}
