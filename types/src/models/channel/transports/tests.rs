// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use super::{EmptyTransports, Transports};
use derec_proto::{Protocol, TransportProtocol};

fn endpoint(uri: &str) -> TransportProtocol {
    TransportProtocol {
        uri: uri.to_owned(),
        protocol: Protocol::Https as i32,
    }
}

#[test]
fn an_empty_list_is_refused() {
    assert_eq!(Transports::new(Vec::new()), Err(EmptyTransports));
    assert_eq!(Transports::try_from(Vec::new()), Err(EmptyTransports));
}

#[test]
fn the_endpoints_keep_the_order_they_were_given_in() {
    let given = vec![grpc("grpcs://a.example:443"), endpoint("https://a.example")];

    let transports = Transports::new(given.clone()).expect("two endpoints");

    assert_eq!(transports.as_slice(), given.as_slice());
    assert_eq!(transports.into_vec(), given);
}

fn grpc(uri: &str) -> TransportProtocol {
    TransportProtocol {
        uri: uri.to_owned(),
        protocol: Protocol::Grpc as i32,
    }
}

#[test]
fn one_endpoint_per_protocol_is_kept_as_given() {
    let given = vec![endpoint("http://a.example"), grpc("grpcs://a.example:443")];

    let transports = Transports::new(given.clone()).expect("two endpoints");

    assert_eq!(transports.into_vec(), given);
}

#[test]
fn a_later_endpoint_for_a_listed_protocol_is_dropped() {
    let given = vec![
        endpoint("https://a.example"),
        grpc("grpcs://a.example:443"),
        endpoint("https://b.example"),
        grpc("grpcs://b.example:443"),
    ];

    let transports = Transports::new(given.clone()).expect("four endpoints");

    assert_eq!(
        transports.as_slice(),
        [endpoint("https://a.example"), grpc("grpcs://a.example:443")]
    );
    assert_eq!(
        Transports::try_from(given)
            .expect("four endpoints")
            .into_vec(),
        vec![endpoint("https://a.example"), grpc("grpcs://a.example:443")]
    );
}

#[test]
fn a_single_endpoint_always_makes_a_list() {
    let transports = Transports::from(endpoint("https://a.example"));

    assert_eq!(transports.as_slice(), [endpoint("https://a.example")]);
}
