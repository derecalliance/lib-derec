// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Behaviour attached to `derec-proto` messages.
//!
//! Almost everything the protocol reads off the wire is a `derec-proto` type,
//! and every one of them is generated. An inherent `impl` on a foreign type is
//! impossible, so the behaviour that belongs *to* a message — validating it,
//! reading what it advertises, converting it to the shape the core protocol
//! uses — is attached through an extension trait instead.
//!
//! One file per trait, named for the type it extends. Bring a trait into scope
//! at the call site (`use derec_primitives::extensions::contact_message::ContactMessageExt
//! as _;`) and call the methods on the value itself.
//!
//! # Why these are traits and not free functions
//!
//! A free `validate(&contact)` is a function a new call site can forget to
//! call. `contact.validate()?` reads as part of handling the message, sits in
//! autocomplete next to the type's own fields, and puts the rule in one place
//! rather than once per reader — which is what each of these replaced.

/// The endpoints a message advertises, and where to send its reply.
pub mod advertised_endpoints;
pub(crate) mod committed_derec_share;
/// Validating and building a [`ContactMessage`](derec_proto::ContactMessage).
pub mod contact_message;
/// The status and memo every response carries.
pub mod derec_result;
pub(crate) mod derec_share;
pub(crate) mod pair_request;
pub(crate) mod request_message;
/// Validating a [`TransportProtocol`](derec_proto::TransportProtocol) endpoint.
pub mod transport_protocol;
/// Binding a verification response to the challenge it answers.
pub mod verify_share_response;
