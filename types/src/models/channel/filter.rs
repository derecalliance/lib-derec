// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

//! The filters that narrow a channel store's listings.

use super::{ChannelStatus, ReplicaRole};
#[cfg(doc)]
use super::{HelperChannel, ReplicaMember};
use crate::models::{ChannelId, ReplicaId};
use derec_proto::SenderKind;
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// Narrows a listing from [`DeRecChannelStore`](crate::traits::DeRecChannelStore).
///
/// Every field is a *restriction*, and every field's empty value means "do not
/// restrict on this" — so [`Default`] selects everything and is equivalent to
/// an unfiltered listing. Restrictions combine with AND, and `exclude` is
/// applied last, overriding `ids`.
///
/// # Returning everything is correct
///
/// **Ignoring the filter entirely and returning every record under the
/// `secret_id` is a correct implementation**, and the one to write unless
/// there is a measured reason not to. The protocol re-applies the filter to
/// whatever a listing returns and drops anything it excludes, so a superset is
/// trimmed to exactly the right set before anything acts on it.
///
/// # Pushing it into the query is an optimization you opt into
///
/// A store *may* translate the filter into a `WHERE` clause or a key-condition
/// expression and return only the matching rows. That saves transferring rows
/// the caller would discard, which costs bandwidth everywhere and real money
/// on a metered backing such as DynamoDB, which bills by bytes read.
///
/// It also moves this type's semantics into a query language by hand, and the
/// error that matters is asymmetric. The library's re-check is a **one-way**
/// guarantee: dropping rows can enforce an upper bound, so returning too
/// *many* costs only the transfer. It cannot recover a row that was never
/// returned. A pushdown that selects too *few* is wrong in a way nothing here
/// can detect — no exception, no event, no log line. The protocol simply fails
/// to act, and what that looks like is a share that was never published.
///
/// So treat pushdown as a performance claim about your own query, and verify
/// it: `fixtures/channel_filter.json` is a table of
/// `(records, filter, expected)` cases covering the clauses that are easy to
/// get subtly wrong — empty-means-unrestricted per field, `role` as an
/// optional, and `exclude` applied *after* `ids`. Every binding's test suite
/// drives it, and a store that pushes down should be driven through it too.
///
/// [`ChannelFilter::matches`] is the same predicate the library re-checks
/// with, exported so a store that cannot express the filter as a query can
/// apply it in memory without re-deriving the rules.
///
/// The listing methods state which record field each of `status`, `role` and
/// the id fields refers to.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(Serialize, Deserialize),
    serde(
        default,
        bound = "Role: Serialize + serde::de::DeserializeOwned, Id: Serialize + serde::de::DeserializeOwned"
    )
)]
pub struct ChannelFilter<Role, Id> {
    /// Restrict to these ids. Empty selects every record.
    pub ids: Vec<Id>,
    /// Restrict to these statuses. Empty selects any status.
    pub status: Vec<ChannelStatus>,
    /// Restrict to this role. `None` selects any role.
    pub role: Option<Role>,
    /// Omit these ids, applied after `ids`. Empty omits nothing.
    pub exclude: Vec<Id>,
}

impl<Role, Id> Default for ChannelFilter<Role, Id> {
    fn default() -> Self {
        Self {
            ids: Vec::new(),
            status: Vec::new(),
            role: None,
            exclude: Vec::new(),
        }
    }
}

impl<Role: PartialEq, Id: PartialEq> ChannelFilter<Role, Id> {
    /// Whether a record with these attributes survives the filter.
    ///
    /// A store whose backing cannot express the restrictions as a query can
    /// list and call this, which is correct but transfers the rows the filter
    /// was meant to leave behind.
    pub fn matches(&self, id: &Id, status: ChannelStatus, role: &Role) -> bool {
        (self.ids.is_empty() || self.ids.contains(id))
            && (self.status.is_empty() || self.status.contains(&status))
            && self.role.as_ref().is_none_or(|wanted| wanted == role)
            && !self.exclude.contains(id)
    }
}

/// Narrows [`DeRecChannelStore::replicas`](crate::traits::DeRecChannelStore::replicas).
///
/// Ids are [`ReplicaMember::replica_id`] and the role is
/// [`ReplicaMember::role`].
pub type ReplicaFilter = ChannelFilter<ReplicaRole, ReplicaId>;

/// Narrows [`DeRecChannelStore::helpers`](crate::traits::DeRecChannelStore::helpers).
///
/// Ids are [`HelperChannel::channel_id`] and the role is the **peer's**
/// [`HelperChannel::peer_role`].
pub type HelperFilter = ChannelFilter<SenderKind, ChannelId>;

#[cfg(test)]
mod tests {
    use super::*;

    fn member(
        id: u64,
        status: ChannelStatus,
        role: ReplicaRole,
    ) -> (ReplicaId, ChannelStatus, ReplicaRole) {
        (ReplicaId(id), status, role)
    }

    /// The contract every field rests on: empty means "do not restrict".
    /// A store that reads `ids: []` as "no rows" instead of "all rows"
    /// silently returns nothing, and the flow above it does nothing at all.
    #[test]
    fn a_default_filter_admits_everything() {
        let filter = ReplicaFilter::default();
        let (id, status, role) = member(1, ChannelStatus::Pending, ReplicaRole::Destination);
        assert!(filter.matches(&id, status, &role));
    }

    #[test]
    fn ids_restrict_to_the_listed_members() {
        let filter = ReplicaFilter {
            ids: vec![ReplicaId(1), ReplicaId(2)],
            ..Default::default()
        };
        for id in [1, 2] {
            let (id, status, role) = member(id, ChannelStatus::Paired, ReplicaRole::Source);
            assert!(filter.matches(&id, status, &role));
        }
        let (id, status, role) = member(3, ChannelStatus::Paired, ReplicaRole::Source);
        assert!(!filter.matches(&id, status, &role));
    }

    /// The status list is an allow-list, not a single value: the sharing
    /// flow needs `Paired` *and* `Unpairing` on one listing, because a
    /// departing member learns its removal completed by receiving the
    /// version that omits it.
    #[test]
    fn status_is_an_allow_list() {
        let filter = ReplicaFilter {
            status: vec![ChannelStatus::Paired, ChannelStatus::Unpairing],
            ..Default::default()
        };
        for status in [ChannelStatus::Paired, ChannelStatus::Unpairing] {
            let (id, status, role) = member(1, status, ReplicaRole::Destination);
            assert!(filter.matches(&id, status, &role));
        }
        let (id, status, role) = member(1, ChannelStatus::Pending, ReplicaRole::Destination);
        assert!(!filter.matches(&id, status, &role));
    }

    #[test]
    fn role_restricts_when_set_and_admits_when_none() {
        let filter = ReplicaFilter {
            role: Some(ReplicaRole::Destination),
            ..Default::default()
        };
        let (id, status, role) = member(1, ChannelStatus::Paired, ReplicaRole::Destination);
        assert!(filter.matches(&id, status, &role));
        let (id, status, role) = member(1, ChannelStatus::Paired, ReplicaRole::Source);
        assert!(!filter.matches(&id, status, &role));

        let any = ReplicaFilter::default();
        assert!(any.matches(&id, status, &role));
    }

    /// Six flows exclude this device's own row, which `replicas()` returns
    /// deliberately so the group stays reconstructible from the stores.
    #[test]
    fn exclude_omits_the_named_members() {
        let filter = ReplicaFilter {
            exclude: vec![ReplicaId(7)],
            ..Default::default()
        };
        let (id, status, role) = member(7, ChannelStatus::Paired, ReplicaRole::Source);
        assert!(!filter.matches(&id, status, &role));
        let (id, status, role) = member(8, ChannelStatus::Paired, ReplicaRole::Source);
        assert!(filter.matches(&id, status, &role));
    }

    /// `exclude` is applied after `ids`, so naming the same member in both
    /// omits it rather than admitting it. Stated because the successor pick
    /// and the fan-out filters compose these two fields on one call.
    #[test]
    fn exclude_overrides_ids() {
        let filter = ReplicaFilter {
            ids: vec![ReplicaId(1), ReplicaId(2)],
            exclude: vec![ReplicaId(2)],
            ..Default::default()
        };
        let (id, status, role) = member(1, ChannelStatus::Paired, ReplicaRole::Source);
        assert!(filter.matches(&id, status, &role));
        let (id, status, role) = member(2, ChannelStatus::Paired, ReplicaRole::Source);
        assert!(!filter.matches(&id, status, &role));
    }

    #[test]
    fn restrictions_combine_with_and() {
        let filter = ReplicaFilter {
            status: vec![ChannelStatus::Paired],
            role: Some(ReplicaRole::Destination),
            exclude: vec![ReplicaId(9)],
            ..Default::default()
        };
        let (id, status, role) = member(1, ChannelStatus::Paired, ReplicaRole::Destination);
        assert!(filter.matches(&id, status, &role));

        // Each of the three, violated on its own.
        let (id, status, role) = member(1, ChannelStatus::Pending, ReplicaRole::Destination);
        assert!(!filter.matches(&id, status, &role));
        let (id, status, role) = member(1, ChannelStatus::Paired, ReplicaRole::Source);
        assert!(!filter.matches(&id, status, &role));
        let (id, status, role) = member(9, ChannelStatus::Paired, ReplicaRole::Destination);
        assert!(!filter.matches(&id, status, &role));
    }

    /// The helper alias carries the peer's `SenderKind`, not a `ReplicaRole`
    /// — the two listings differ in that one type, which is why the filter
    /// is generic over it.
    #[test]
    fn the_helper_alias_filters_on_sender_kind() {
        let filter = HelperFilter {
            role: Some(SenderKind::Helper),
            ..Default::default()
        };
        assert!(filter.matches(&ChannelId(1), ChannelStatus::Paired, &SenderKind::Helper));
        assert!(!filter.matches(&ChannelId(1), ChannelStatus::Paired, &SenderKind::Owner));
    }
}
