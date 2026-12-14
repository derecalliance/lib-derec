// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! What the per-trait tests share: a fake that logs the methods it is
//! called through, and a way to drive the ready futures it returns.

use std::cell::RefCell;
use std::future::{self, Future};
use std::pin::Pin;
use std::rc::Rc;
use std::result;
use std::task::{Context, Poll, Waker};

/// Drive a future the fakes return, all of which are ready at once.
pub(super) fn now<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("a fake never waits"),
    }
}

pub(super) type Log = Rc<RefCell<Vec<&'static str>>>;

/// One fake behind every trait: each method records its name and answers
/// with a fixed value.
pub(super) struct Fake(pub(super) Log);

impl Fake {
    pub(super) fn record(&self, method: &'static str) {
        self.0.borrow_mut().push(method);
    }
}

pub(super) fn ready<T, E>(
    value: T,
) -> Pin<Box<dyn Future<Output = result::Result<T, E>> + Send + 'static>>
where
    T: Send + 'static,
    E: Send + 'static,
{
    Box::pin(future::ready(Ok(value)))
}

/// Run `exercise` against a fresh fake wrapped by `wrap`, and return the
/// methods the fake saw.
pub(super) fn calls<W>(
    wrap: impl FnOnce(Fake) -> W,
    exercise: impl FnOnce(&mut W),
) -> Vec<&'static str> {
    let log = Log::default();
    let mut wrapped = wrap(Fake(Rc::clone(&log)));
    exercise(&mut wrapped);
    drop(wrapped);
    Rc::try_unwrap(log).unwrap().into_inner()
}

/// Run `exercise` against a `&mut Fake`, so the trait is reached through
/// the `&mut T` impl rather than the fake's own.
pub(super) fn through_a_borrow(exercise: impl FnOnce(&mut &mut Fake)) -> Vec<&'static str> {
    calls(|fake| fake, |fake| exercise(&mut &mut *fake))
}
