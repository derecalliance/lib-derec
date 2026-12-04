// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use derec_primitives::unpairing::UnpairingError as Primitive;

/// Why an unpair response reported a refusal.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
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

/// A primitive's unpairing error reads as the variant of the same name.
impl From<Primitive> for UnpairingError {
    fn from(error: Primitive) -> Self {
        match error {
            Primitive::NonOkStatus { status, memo } => Self::NonOkStatus { status, memo },
        }
    }
}
