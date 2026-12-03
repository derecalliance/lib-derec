// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use derec_primitives::discovery::DiscoveryError as Primitive;

/// Why a discovery response reported a refusal.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DiscoveryError {
    /// The Helper refused to list what it holds; `status` and `memo` are
    /// what it answered with.
    #[error("discovery response indicates a non-OK status (status={status}): {memo}")]
    NonOkStatus {
        /// The `StatusEnum` value the peer reported.
        status: i32,
        /// The peer's reason.
        memo: String,
    },
}

/// A primitive's discovery error reads as the variant of the same name.
impl From<Primitive> for DiscoveryError {
    fn from(error: Primitive) -> Self {
        match error {
            Primitive::NonOkStatus { status, memo } => Self::NonOkStatus { status, memo },
        }
    }
}
