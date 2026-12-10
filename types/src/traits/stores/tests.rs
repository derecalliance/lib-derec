// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use super::*;
use crate::models::{ChannelId, SecretValue, Share};
use crate::traits::test_support::{Fake, Log, now};
use std::rc::Rc;

fn fake_with(log: &Log) -> Fake {
    Fake(Rc::clone(log))
}

#[test]
fn identity_into_stores_returns_the_same_fields() {
    let logs: [Log; 5] = Default::default();
    let stores = DeRecStores {
        channels: fake_with(&logs[0]),
        shares: fake_with(&logs[1]),
        secrets: fake_with(&logs[2]),
        user_secrets: fake_with(&logs[3]),
        state: fake_with(&logs[4]),
    };

    let mut stores = stores.into_stores();

    now(DeRecChannelStore::save_many(
        &mut stores.channels,
        1,
        Vec::new(),
    ))
    .unwrap();
    now(DeRecShareStore::save_many(
        &mut stores.shares,
        1,
        Vec::<(ChannelId, Share)>::new(),
    ))
    .unwrap();
    now(DeRecSecretStore::save_many(
        &mut stores.secrets,
        1,
        Vec::<(ChannelId, SecretValue)>::new(),
    ))
    .unwrap();
    now(DeRecUserSecretStore::remove(&mut stores.user_secrets, 1)).unwrap();
    now(DeRecStateStore::save_many(&mut stores.state, 1, Vec::new())).unwrap();

    let seen: Vec<_> = logs.iter().map(|log| log.borrow().clone()).collect();
    assert_eq!(
        seen,
        vec![
            vec!["save_many"],
            vec!["save_many"],
            vec!["save_many"],
            vec!["remove"],
            vec!["save_many"],
        ]
    );
}
