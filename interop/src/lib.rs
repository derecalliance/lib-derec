// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The C ABI and WebAssembly bindings the DeRec SDKs for other languages are
//! built from: everything that exists so a host language can reach the
//! protocol, and nothing that is part of the protocol itself. The protocol
//! is `derec-library`; this crate only marshals to and from it.
//!
//! `ffi` and `wasm` are compiled under mutually exclusive `cfg`s — the
//! first requires `not(target_arch = "wasm32")` and the `ffi` feature, the
//! second requires `wasm32` — so neither can own something the other also
//! needs. `dto` holds what both depend on, as a sibling of the two rather
//! than inside either.

#[cfg(any(target_arch = "wasm32", feature = "ffi"))]
mod builder_dependency;

pub mod dto;

#[cfg(any(target_arch = "wasm32", feature = "ffi"))]
mod events_wire;

#[cfg(any(target_arch = "wasm32", feature = "ffi"))]
mod communication_info_wire;

// Private: the C ABI is exported by the linker from the `#[unsafe(no_mangle)]
// extern "C"` items inside, not by Rust visibility, so nothing is gained by
// making the module path public and it would invite Rust callers onto a
// surface shaped for C.
#[cfg(all(not(target_arch = "wasm32"), feature = "ffi"))]
mod ffi;

#[cfg(any(target_arch = "wasm32", test))]
mod integer_arg;

#[cfg(any(target_arch = "wasm32", feature = "ffi"))]
mod pending_action_wire;

pub(crate) mod protocol_names;

#[cfg(any(target_arch = "wasm32", test))]
mod strict_json;

#[cfg(any(target_arch = "wasm32", feature = "ffi"))]
mod recovered_secret;

#[cfg(any(target_arch = "wasm32", feature = "ffi"))]
mod error_message;

#[cfg(any(target_arch = "wasm32", feature = "ffi"))]
mod secret_batch;

#[cfg(any(target_arch = "wasm32", feature = "ffi"))]
mod secret_value;

#[cfg(target_arch = "wasm32")]
pub mod wasm;

/// The library's in-memory store and transport doubles, which use only its
/// public API.
#[cfg(test)]
#[path = "../../library/tests/support/protocol_doubles.rs"]
mod protocol_doubles;
