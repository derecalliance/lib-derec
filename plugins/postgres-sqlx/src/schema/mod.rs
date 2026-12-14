// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The Postgres schema the DeRec tables live in.
//!
//! The name is spliced into SQL as a quoted identifier, so it is restricted
//! to lowercase identifiers that need no escaping and that Postgres stores
//! exactly as written.

use crate::PostgresStoresError;

/// Longest identifier Postgres keeps without truncating.
const MAX_IDENTIFIER_LEN: usize = 63;

/// A validated schema name, safe to quote into SQL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Schema(String);

impl Schema {
    /// Accepts `^[a-z_][a-z0-9_]{0,62}$` only.
    pub(crate) fn parse(name: &str) -> Result<Schema, PostgresStoresError> {
        let mut chars = name.chars();
        let valid_start = chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_');
        let valid_rest = chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if valid_start && valid_rest && name.len() <= MAX_IDENTIFIER_LEN {
            Ok(Schema(name.to_owned()))
        } else {
            Err(PostgresStoresError::InvalidSchemaName(name.to_owned()))
        }
    }

    /// The qualified, quoted table name: `"<schema>"."<name>"`.
    pub(crate) fn table(&self, name: &str) -> String {
        format!("\"{}\".\"{name}\"", self.0)
    }

    /// The schema name as given.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests;
