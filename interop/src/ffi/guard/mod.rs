// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Keeping a panic inside the library.
//!
//! A panic that reaches an `extern "C"` function aborts the host process, so
//! every exported function runs its body through [`guard`] or [`guard_or`].
//! The library does not panic on any input; a panic is a library bug, and
//! the call that hit it fails with `DEREC_CODE_INVARIANT` while the host
//! keeps running. The protocol handle stays usable: its lock recovers from
//! poisoning, and the protocol's state lives in the application's stores.

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};

use super::error::{DEREC_CODE_INVARIANT, DeRecError, ffi_error};

/// Run `body`, turning a panic into a `DEREC_CODE_INVARIANT` error result.
pub(crate) fn guard<R: From<DeRecError>>(body: impl FnOnce() -> R) -> R {
    guard_or(body, |message| {
        ffi_error(DEREC_CODE_INVARIANT, message).into()
    })
}

/// Run `body`, answering a panic with `on_panic`, which receives a message
/// describing it. For functions whose return type carries no error.
pub(crate) fn guard_or<R>(body: impl FnOnce() -> R, on_panic: impl FnOnce(String) -> R) -> R {
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(result) => result,
        Err(payload) => on_panic(format!(
            "internal error: the library panicked: {}",
            panic_message(payload.as_ref())
        )),
    }
}

fn panic_message(payload: &(dyn Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("no message")
}

#[cfg(test)]
mod tests;
