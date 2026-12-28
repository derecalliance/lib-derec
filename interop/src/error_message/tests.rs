// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use derec_library::Error;
use derec_library::protocol::SecretStoreError;

use super::*;

#[test]
fn a_store_backend_error_names_its_detail() {
    let err = Error::from(SecretStoreError::Backend(
        "secret store returned a PairingSecret record for a SharedKey request".into(),
    ));
    let message = with_sources(&err);
    assert!(
        message.ends_with(": secret store returned a PairingSecret record for a SharedKey request"),
        "{message}"
    );
}

#[test]
fn a_source_already_in_the_message_is_not_repeated() {
    let err = Error::InvalidInput("channel has no shared key — not yet paired");
    assert_eq!(with_sources(&err), err.to_string());
}
