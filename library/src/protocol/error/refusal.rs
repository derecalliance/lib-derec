// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use derec_proto::StatusEnum;
use derec_types::models::Refusal;

/// The answer a helper sends the owner for a [`Refusal`] its share store
/// returned. The app picks the reason; this alone decides the wire status
/// and memo.
pub(crate) trait RefusalReply {
    /// The [`StatusEnum`] the helper answers the owner with.
    fn status(self) -> StatusEnum;

    /// The memo the helper answers the owner with.
    fn memo(self) -> &'static str;
}

impl RefusalReply for Refusal {
    fn status(self) -> StatusEnum {
        match self {
            Self::TooFrequent => StatusEnum::TooFrequent,
            Self::SizeLimitExceeded => StatusEnum::SizeLimitExceeded,
            Self::Rejected => StatusEnum::Rejected,
        }
    }

    fn memo(self) -> &'static str {
        match self {
            Self::TooFrequent => "refused by the helper: too frequent",
            Self::SizeLimitExceeded => "refused by the helper: size limit exceeded",
            Self::Rejected => "refused by the helper",
        }
    }
}
