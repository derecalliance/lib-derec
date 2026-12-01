// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

#[cfg(any(feature = "ffi", target_arch = "wasm32"))]
pub(crate) mod wire;

mod event;
mod flow;
mod pending_action;
mod reasons;
mod recovery;
pub(crate) mod seal;

pub use event::DeRecEvent;
pub use flow::{DeRecFlow, UnpairAck};
pub use pending_action::{
    Action, AutoAcceptPolicy, ChannelRequest, FailedRequest, PendingAction, PendingActionKind,
    ReplyTarget,
};
pub use reasons::{IgnoreReason, ReplicaSyncFailureReason, ShareRejectReason, VerifyFailureReason};
pub use recovery::{
    CorruptionReason, NotRestoredReason, RecoverFailureReason, RecoveryCandidate, RecoveryHelper,
};
