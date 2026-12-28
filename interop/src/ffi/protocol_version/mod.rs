// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! C FFI accessors for DeRec protocol versions: the current version, the
//! range this SDK accepts, and parsing and ordering of the `"<major>.<minor>"`
//! form peers advertise. Parsing and ordering are those of
//! [`ProtocolVersion`]; nothing here decides anything itself.

use std::cmp::Ordering;

use crate::ffi::common::utf8_arg;
use crate::ffi::error::{DeRecError, from_lib_error, success};
use crate::ffi::guard::{guard, guard_or};
use derec_library::Error;
use derec_library::protocol_version::{self, ProtocolVersion};

#[repr(C)]
pub struct DeRecProtocolVersion {
    pub major: u32,
    pub minor: u32,
}

impl From<ProtocolVersion> for DeRecProtocolVersion {
    fn from(version: ProtocolVersion) -> Self {
        Self {
            major: version.major,
            minor: version.minor,
        }
    }
}

/// Result type for [`derec_protocol_version_parse`] and
/// `derec_protocol_effective_min_protocol_version`.
#[repr(C)]
pub struct DeRecProtocolVersionResult {
    pub error: DeRecError,
    /// The version. Zeroed on error.
    pub version: DeRecProtocolVersion,
}

impl From<DeRecError> for DeRecProtocolVersionResult {
    fn from(error: DeRecError) -> Self {
        Self {
            error,
            version: DeRecProtocolVersion { major: 0, minor: 0 },
        }
    }
}

impl From<DeRecProtocolVersion> for ProtocolVersion {
    fn from(version: DeRecProtocolVersion) -> Self {
        Self {
            major: version.major,
            minor: version.minor,
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn derec_protocol_version() -> DeRecProtocolVersion {
    guard_or(
        || protocol_version::current().into(),
        |_message| DeRecProtocolVersion { major: 0, minor: 0 },
    )
}

/// The oldest protocol version this SDK accepts from a peer. See
/// [`protocol_version::min_supported`].
#[unsafe(no_mangle)]
pub extern "C" fn derec_protocol_min_supported_version() -> DeRecProtocolVersion {
    guard_or(
        || protocol_version::min_supported().into(),
        |_message| DeRecProtocolVersion { major: 0, minor: 0 },
    )
}

/// The version below which a peer is still accepted but is slated for
/// removal. See [`protocol_version::deprecated_below`].
#[unsafe(no_mangle)]
pub extern "C" fn derec_protocol_deprecated_below() -> DeRecProtocolVersion {
    guard_or(
        || protocol_version::deprecated_below().into(),
        |_message| DeRecProtocolVersion { major: 0, minor: 0 },
    )
}

/// Parses `"<major>.<minor>"` from the `text_len` UTF-8 bytes at `text_ptr`.
/// The whole buffer is the text, so an embedded NUL byte is part of it and
/// makes it not a version. The error is `DEREC_CODE_FFI_NULL_PTR` for a null
/// `text_ptr` with a non-zero `text_len`, `DEREC_CODE_FFI_BAD_UTF8` for text
/// that is not UTF-8 and `DEREC_CODE_INVALID_INPUT` for text that is not a
/// version; the version is zeroed on error.
///
/// # Safety
///
/// `text_ptr`/`text_len` must describe a readable byte range; `text_ptr` may
/// be null when `text_len` is zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn derec_protocol_version_parse(
    text_ptr: *const u8,
    text_len: usize,
) -> DeRecProtocolVersionResult {
    guard(|| {
        let text = match unsafe { utf8_arg(text_ptr, text_len, "text_ptr") } {
            Ok(text) => text,
            Err(error) => return error.into(),
        };
        match text.parse::<ProtocolVersion>() {
            Ok(version) => DeRecProtocolVersionResult {
                error: success(),
                version: version.into(),
            },
            Err(error) => from_lib_error(Error::from(error)).into(),
        }
    })
}

/// Orders two versions: `-1` when `a` is older than `b`, `0` when equal, `1`
/// when newer.
#[unsafe(no_mangle)]
pub extern "C" fn derec_protocol_version_compare(
    a_major: u32,
    a_minor: u32,
    b_major: u32,
    b_minor: u32,
) -> i32 {
    guard_or(
        || {
            let a = ProtocolVersion {
                major: a_major,
                minor: a_minor,
            };
            let b = ProtocolVersion {
                major: b_major,
                minor: b_minor,
            };
            match a.cmp(&b) {
                Ordering::Less => -1,
                Ordering::Equal => 0,
                Ordering::Greater => 1,
            }
        },
        |_message| 0,
    )
}

#[cfg(test)]
mod tests;
