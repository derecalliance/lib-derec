// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use super::Schema;
use crate::PostgresStoresError;

#[test]
fn accepts_lowercase_identifiers() {
    let longest = format!("a{}", "b".repeat(62));
    for name in ["derec", "_x", "a1_b", longest.as_str()] {
        let schema = Schema::parse(name).expect("valid schema name");
        assert_eq!(schema.as_str(), name);
    }
}

#[test]
fn rejects_unsafe_names() {
    let too_long = format!("a{}", "b".repeat(63));
    for name in [
        "",
        "Derec",
        "1abc",
        "der-ec",
        "derec\"; drop table x; --",
        too_long.as_str(),
    ] {
        match Schema::parse(name) {
            Err(PostgresStoresError::InvalidSchemaName(rejected)) => assert_eq!(rejected, name),
            other => panic!("expected InvalidSchemaName for {name:?}, got {other:?}"),
        }
    }
}

#[test]
fn table_quotes_both_parts() {
    let schema = Schema::parse("derec").expect("valid schema name");
    assert_eq!(schema.table("channels"), "\"derec\".\"channels\"");
}
