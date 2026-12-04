// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

/// Why a verification response was refused or does not answer the challenge.
#[derive(Debug, thiserror::Error)]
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
    /// challenge it claims to answer; see
    /// [`VerifyShareResponseExt::validate_binding`](crate::extensions::verify_share_response::VerifyShareResponseExt::validate_binding).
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
