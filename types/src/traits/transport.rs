// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The transport interface and the future it returns.

use crate::models::TransportError;
use derec_proto::TransportProtocol;
use std::result;
use std::sync::Arc;
use std::{future::Future, pin::Pin};

/// Type-erased future returned by [`DeRecTransport::send`]. See
/// [`SecretStoreFuture`](super::SecretStoreFuture) for the `Send` rules.
#[cfg(target_arch = "wasm32")]
pub type TransportFuture<'a> =
    Pin<Box<dyn Future<Output = result::Result<(), TransportError>> + 'a>>;
/// Type-erased future returned by [`DeRecTransport::send`]. See
/// [`SecretStoreFuture`](super::SecretStoreFuture) for the `Send` rules.
#[cfg(not(target_arch = "wasm32"))]
pub type TransportFuture<'a> =
    Pin<Box<dyn Future<Output = result::Result<(), TransportError>> + Send + 'a>>;

/// Fails to compile if `TransportFuture` loses `Send` on a native target. See the
/// assertion beside [`SecretStoreFuture`](super::SecretStoreFuture) for why the
/// bound is keyed on `target_arch`.
#[cfg(not(target_arch = "wasm32"))]
const _: () = {
    const fn require_send<T: Send>() {}
    require_send::<TransportFuture<'static>>();
};

/// Outbound transport abstraction.
///
/// The library calls `send` whenever it needs to deliver bytes to a peer.
/// The `endpoint` value comes from the `TransportProtocol` stored during
/// pairing.
///
/// # This is a mailbox, not a phone call
///
/// The protocol is peer-to-peer and symmetric: **every participant has an
/// address, and answering someone means posting to their address.** There is
/// no notion of "the connection this message arrived on". A reply produced
/// while handling an inbound message is not returned to the caller — it is
/// handed to `send`, addressed to the peer's endpoint, and
/// `DeRecProtocol::process` returns only
/// `DeRecEvent`s describing what happened.
///
/// When both sides are reachable services this is all that is needed, and the
/// natural implementation is a one-way push — an HTTP `POST` to
/// `endpoint.uri`, a queue publish, an email. A reply simply arrives at the
/// peer later as a fresh inbound message.
///
/// # When the peer has no address
///
/// A phone, a browser tab, or anything behind NAT cannot be posted to, so a
/// push-style `send` drops the reply and the exchange stalls without an
/// error. Such a deployment builds the protocol per request with a transport
/// that collects what it emits, and answers on the connection the request
/// came in on with the collected message whose `trace_id` echoes the
/// request's. The `derec_library::protocol::traits` module documents the
/// pattern with a worked example.
///
/// # Executor independence
///
/// Same as [`DeRecSecretStore`](super::DeRecSecretStore); `send` returns [`TransportFuture`].
pub trait DeRecTransport {
    /// Deliver `message` to a peer, reachable at any of `endpoints`.
    ///
    /// `endpoints` are the endpoints that peer advertised, in the order it
    /// offered them, filtered to those this library will record — plaintext
    /// and malformed entries are already gone. The library does **not**
    /// rank them: which endpoint to dial, and whether to fall back to
    /// another when one is unreachable, is transport mechanism and belongs
    /// to the implementation. Only this side knows which of its transports
    /// are healthy, cheap, or currently reachable.
    ///
    /// Delivery to **any one** endpoint is success. Return an error only
    /// when the message reached none of them:
    /// [`TransportError::SendFailed`], or [`TransportError::Backend`] to
    /// carry the cause. Every SDK reports either as a failed send.
    ///
    /// `endpoints` is never empty: the library refuses to record a peer it
    /// filtered every endpoint away from, so a channel that exists has at
    /// least one usable address.
    ///
    /// # Deliver once
    ///
    /// Every entry addresses the **same peer**, so delivering to all of them
    /// sends one authenticated message several times. Stop at the first
    /// success. The protocol's handlers are idempotent, so a duplicate does
    /// not corrupt state, but it is still a duplicate to anything counting
    /// messages, and a peer entitled to treat re-delivery as a replay will.
    ///
    /// # Hosts a peer chooses
    ///
    /// Every endpoint here was supplied by a peer: at pairing, in a channel
    /// update, or in a request's `replyToTransports`. The library holds them
    /// to the transport policy and to one endpoint per protocol (see
    /// [`Transports`](crate::models::Transports)), but it does
    /// not judge the host, because only the application knows its own
    /// network: a helper on a home or office network is a valid deployment.
    /// A transport running on a server should refuse destinations it must
    /// not reach on a peer's say-so, such as loopback, private and
    /// link-local addresses. A transport that tries the endpoints in order,
    /// stopping at the first that accepts, also tells the peer which of them
    /// accepted.
    fn send(&self, endpoints: &[TransportProtocol], message: Vec<u8>) -> TransportFuture<'_>;
}

impl<T: DeRecTransport + ?Sized> DeRecTransport for Box<T> {
    fn send(&self, endpoints: &[TransportProtocol], message: Vec<u8>) -> TransportFuture<'_> {
        (**self).send(endpoints, message)
    }
}

impl<T: DeRecTransport + ?Sized> DeRecTransport for &mut T {
    fn send(&self, endpoints: &[TransportProtocol], message: Vec<u8>) -> TransportFuture<'_> {
        (**self).send(endpoints, message)
    }
}

/// A transport can be shared; a store cannot.
///
/// `Arc` never yields `&mut T`, and every store trait has at least one
/// `&mut self` method, so `Arc<dyn DeRecChannelStore>` and friends cannot
/// exist. [`DeRecTransport`] is the one trait whose methods are all `&self`,
/// which is also why it is the one worth sharing — a transport is typically a
/// pooled client held across requests.
///
/// Use [`Box<T>`](Box) or `&mut T` for the stores; both are implemented for
/// every trait here.
impl<T: DeRecTransport + ?Sized> DeRecTransport for Arc<T> {
    fn send(&self, endpoints: &[TransportProtocol], message: Vec<u8>) -> TransportFuture<'_> {
        (**self).send(endpoints, message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::test_support::{Fake, calls, now, through_a_borrow};
    use std::future;

    impl DeRecTransport for Fake {
        fn send(&self, _: &[TransportProtocol], _: Vec<u8>) -> TransportFuture<'_> {
            self.record("send");
            Box::pin(future::ready(Err(TransportError::SendFailed)))
        }
    }

    fn transport(transport: &mut impl DeRecTransport) {
        assert!(matches!(
            now(transport.send(&[], vec![1])),
            Err(TransportError::SendFailed)
        ));
    }

    #[test]
    fn a_box_forwards_every_method() {
        assert_eq!(calls(Box::new, transport), ["send"]);
    }

    #[test]
    fn a_type_erased_box_forwards_every_method() {
        let erase = |fake: Fake| -> Box<dyn DeRecTransport> { Box::new(fake) };
        assert_eq!(calls(erase, transport), ["send"]);
    }

    #[test]
    fn a_borrow_forwards_every_method() {
        assert_eq!(through_a_borrow(|s| transport(s)), ["send"]);
    }

    #[test]
    fn an_arc_forwards_send() {
        assert_eq!(calls(Arc::new, transport), ["send"]);
    }
}
