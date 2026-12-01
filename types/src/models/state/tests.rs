use super::*;

/// Pins the discriminants callers are told they may store. Appending a
/// variant needs a new line below; renumbering an existing one breaks data at
/// rest in every deployment that has stored it. See the matching test of
/// `SecretKind` for why the numbers are named here rather than in a fixture.
#[test]
fn state_kind_discriminants_are_unchanged() {
    assert_eq!(StateKind::PendingVerification as u8, 0);
    assert_eq!(StateKind::PendingRecovery as u8, 1);
    assert_eq!(StateKind::PendingUnpair as u8, 2);
    assert_eq!(StateKind::SharingRound as u8, 3);
    assert_eq!(StateKind::PendingReplicaDiscovery as u8, 4);
}
