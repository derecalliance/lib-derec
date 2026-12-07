// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! Every item `derec-interop` takes from `derec_library::interop_support` is
//! reachable through that path, so moving or narrowing one fails here before
//! it fails the SDK build.

use derec_library::interop_support::{
    Category, Code, CommunicationInfoExt, KeyRingChain, SEAL_LEN, Seal, classify, layer_config,
    now_secs, pending_action_epoch, pending_action_from_parts, pending_action_into_parts,
    pending_action_seal, pending_action_seal_verifies,
};
use derec_library::protocol::DeRecProtocolConfig;
use derec_library::{Error, PairingError};

#[test]
fn a_seal_is_32_bytes_and_round_trips() {
    assert_eq!(SEAL_LEN, 32);
    let seal = Seal::from_bytes([9; SEAL_LEN]);
    assert_eq!(seal.as_bytes(), &[9; SEAL_LEN]);
}

#[test]
fn classify_names_the_flow_and_the_code() {
    let (category, code) = classify(&Error::Pairing(PairingError::EmptyTransportUri));
    assert_eq!(category, Category::Pairing);
    assert_eq!(Category::from_i32(category as i32), Some(category));
    assert_eq!(category.name(), "pairing");
    assert_eq!(category.c_name(), "pairing\0");
    assert_eq!(Code::from_i32(code as i32), Some(code));
}

#[test]
fn layering_an_empty_config_keeps_the_held_one() {
    let held = DeRecProtocolConfig::default();
    let mut layered = held.clone();
    layer_config(&mut layered, DeRecProtocolConfig::default());
    assert_eq!(layered, held);
}

#[test]
fn the_clock_is_past_2026() {
    assert!(now_secs() > 1_767_225_600);
}

/// The traits and the pending-action accessors are named so a change to
/// their path or signature fails to compile here.
#[allow(dead_code)]
fn names_the_rest() {
    fn takes_trait<T: CommunicationInfoExt + ?Sized>() {}
    fn takes_chain<T: KeyRingChain>() {}
    let _ = (
        pending_action_epoch,
        pending_action_from_parts,
        pending_action_into_parts,
        pending_action_seal,
        pending_action_seal_verifies,
    );
}
