// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use derec_proto::{VerifyShareRequestMessage, VerifyShareResponseMessage};

use crate::error::Error;

/// The anti-replay gate binding a `VerifyShareResponse` to the request it
/// answers, attached as a method so a new call site cannot process a
/// response without running it.
///
/// A verification response is only meaningful against the challenge that
/// produced it: the nonce is what makes the helper's hash unforgeable, and
/// `secret_id`/`version` are what stop a valid answer about one share being
/// replayed as an answer about another. Checking that inline made the gate a
/// block of code someone could forget to copy into the next reader.
pub trait VerifyShareResponseExt {
    /// `Ok(())` when the response names the same `(nonce, secret_id,
    /// version)` triple as `request`.
    ///
    /// Takes the whole request rather than the three values: they are all
    /// integers, so a call site passing them individually can transpose two
    /// and still compile, and the check would then pass on a response it
    /// should reject.
    ///
    /// Run this **before** the status and hash checks — a replayed response
    /// can be structurally sound and still be answering a different
    /// question.
    ///
    /// # Errors
    ///
    /// [`VerificationError::ResponseBindingMismatch`](crate::verification::VerificationError::ResponseBindingMismatch)
    /// naming the first of
    /// the three fields that differs, with both values.
    fn validate_binding(&self, request: &VerifyShareRequestMessage) -> Result<(), Error>;
}

impl VerifyShareResponseExt for VerifyShareResponseMessage {
    fn validate_binding(&self, request: &VerifyShareRequestMessage) -> Result<(), Error> {
        use crate::verification::VerificationError;

        let mismatch = |field: &'static str, expected: u64, got: u64| {
            Error::from(VerificationError::ResponseBindingMismatch {
                field,
                expected,
                got,
            })
        };
        if self.nonce != request.nonce {
            return Err(mismatch("nonce", request.nonce, self.nonce));
        }
        if self.secret_id != request.secret_id {
            return Err(mismatch("secret_id", request.secret_id, self.secret_id));
        }
        if self.version != request.version {
            return Err(mismatch(
                "version",
                u64::from(request.version),
                u64::from(self.version),
            ));
        }
        Ok(())
    }
}
