//! The serializable state projections, at the path they had before they moved
//! to [`derec_types::models`].

/// Moved to [`derec_types::models::StateKeyRecord`].
#[deprecated(
    since = "1.0.0-alpha.2",
    note = "import `StateKeyRecord` from `derec_types::models` (or \
            `derec_library::protocol::types`); `protocol::types::state_record` \
            will be removed at 1.0.0"
)]
pub type StateKeyRecord = derec_types::models::StateKeyRecord;

/// Moved to [`derec_types::models::StateItemRecord`].
#[deprecated(
    since = "1.0.0-alpha.2",
    note = "import `StateItemRecord` from `derec_types::models` (or \
            `derec_library::protocol::types`); `protocol::types::state_record` \
            will be removed at 1.0.0"
)]
pub type StateItemRecord = derec_types::models::StateItemRecord;

/// Moved to [`derec_types::models::ReplicaDiscoveryReport`].
#[deprecated(
    since = "1.0.0-alpha.2",
    note = "import `ReplicaDiscoveryReport` from `derec_types::models` (or \
            `derec_library::protocol::types`); `protocol::types::state_record` \
            will be removed at 1.0.0"
)]
pub type ReplicaDiscoveryReport = derec_types::models::ReplicaDiscoveryReport;
