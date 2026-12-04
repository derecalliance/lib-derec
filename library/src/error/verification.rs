// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use derec_primitives::verification::VerificationError as Primitive;

/// Why a verification response was refused or does not answer the challenge.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VerificationError {
    /// The Helper refused to answer the challenge; `status` and `memo` are
    /// what it answered with.
    #[error("verification response indicates a non-OK status (status={status}): {memo}")]
    NonOkStatus {
        /// The `StatusEnum` value the peer reported.
        status: i32,
        /// The peer's reason.
        memo: String,
    },

    /// The response names another nonce, secret or version than the
    /// challenge it claims to answer.
    #[error(
        "verification response does not match the outstanding request: \
         field={field} expected={expected} got={got}"
    )]
    ResponseBindingMismatch {
        /// The first field that differs: `nonce`, `secret_id` or `version`.
        field: &'static str,
        /// The challenge's value.
        expected: u64,
        /// The response's value.
        got: u64,
    },
}

/// A primitive's verification error reads as the variant of the same name.
impl From<Primitive> for VerificationError {
    fn from(error: Primitive) -> Self {
        match error {
            Primitive::NonOkStatus { status, memo } => Self::NonOkStatus { status, memo },
            Primitive::ResponseBindingMismatch {
                field,
                expected,
                got,
            } => Self::ResponseBindingMismatch {
                field,
                expected,
                got,
            },
        }
    }
}
