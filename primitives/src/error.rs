// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The error every primitive returns.
//!
//! Each flow has its own error type ([`PairingError`], [`SharingError`], …)
//! for the faults specific to its messages; [`Error`] wraps them next to the
//! faults any flow can hit: a malformed envelope, an endpoint the transport
//! policy refuses, a protobuf that does not decode.
//!
//! The enums list only what the primitives raise. They are exhaustive, so a
//! variant added or removed is a breaking change a caller's `match` is told
//! about.

use crate::derec_message::DeRecMessageBuilderError;
use crate::discovery::DiscoveryError;
use crate::pairing::PairingError;
use crate::recovery::RecoveryError;
use crate::sharing::SharingError;
use crate::transport::TransportValidationError;
use crate::unpairing::UnpairingError;
use crate::verification::VerificationError;

/// The result every primitive returns.
pub type Result<T> = core::result::Result<T, Error>;

/// A message a primitive could not produce or read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A pairing message was refused or could not be built.
    #[error(transparent)]
    Pairing(#[from] PairingError),

    /// A recovery message was refused, or the shares did not rebuild the
    /// secret.
    #[error(transparent)]
    Recovery(#[from] RecoveryError),

    /// A discovery response reported a refusal.
    #[error(transparent)]
    Discovery(#[from] DiscoveryError),

    /// A secret could not be split, or a sharing message was refused.
    #[error(transparent)]
    Sharing(#[from] SharingError),

    /// A verification response was refused or answers another challenge.
    #[error(transparent)]
    Verification(#[from] VerificationError),

    /// An unpair response reported a refusal.
    #[error(transparent)]
    Unpairing(#[from] UnpairingError),

    /// An envelope could not be built, or its payload did not decrypt.
    #[error(transparent)]
    DeRecMessage(#[from] DeRecMessageBuilderError),

    /// An endpoint failed [`TransportPolicy`](crate::transport::TransportPolicy)
    /// validation.
    #[error(transparent)]
    Transport(#[from] TransportValidationError),

    /// An argument the caller passed is out of range or malformed.
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),

    /// Bytes that should be a protobuf message did not decode.
    #[error("protobuf decode error")]
    ProtobufDecode(#[source] prost::DecodeError),

    /// A message broke one of the protocol's invariants: an envelope and
    /// its payload disagree on their timestamp or protocol version, or a
    /// required field is absent.
    #[error("internal invariant violated: {0}")]
    Invariant(&'static str),

    /// A peer advertised no endpoint the [`TransportPolicy`] admits.
    ///
    /// Typically every endpoint it offered was plaintext while plaintext is
    /// not opted into. Terminal: delivery is push-only, so a peer that
    /// cannot be reached cannot be sent a rejection either.
    ///
    /// [`TransportPolicy`]: crate::transport::TransportPolicy
    #[error(
        "peer advertised no usable transport endpoint; all {offered} offer(s) \
         were refused by transport policy"
    )]
    NoUsableEndpoint {
        /// How many endpoints the peer offered before filtering.
        offered: usize,
    },
}
