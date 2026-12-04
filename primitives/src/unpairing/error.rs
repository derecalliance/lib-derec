// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

/// Why an unpair response reported a refusal.
#[derive(Debug, thiserror::Error)]
pub enum UnpairingError {
    /// The peer refused the unpair; `status` and `memo` are what it answered
    /// with.
    #[error("unpair response indicates a non-OK status (status={status}): {memo}")]
    NonOkStatus {
        /// The `StatusEnum` value the peer reported.
        status: i32,
        /// The peer's reason.
        memo: String,
    },
}
