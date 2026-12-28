// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The message a binding's error carries.
//!
//! A store backend error displays as its kind alone ("secret store backend
//! error") and keeps the detail as its source, which a Rust caller reads
//! through [`Error::source`]. A binding's error has only the message, so the
//! message names each source too, unless the text already contains it.

use std::error::Error;

/// `err` followed by each source in its chain that the text does not already
/// contain, joined with `": "`.
pub(crate) fn with_sources(err: &(dyn Error + 'static)) -> String {
    let mut message = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        let text = cause.to_string();
        if !text.is_empty() && !message.contains(&text) {
            message.push_str(": ");
            message.push_str(&text);
        }
        source = cause.source();
    }
    message
}

#[cfg(test)]
mod tests;
