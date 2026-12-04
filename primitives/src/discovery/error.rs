// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

/// Why a discovery response reported a refusal.
#[derive(Debug, thiserror::Error)]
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
