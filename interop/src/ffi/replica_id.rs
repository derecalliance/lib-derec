// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use crate::ffi::guard::guard_or;

/// A fresh replica identity. See [`derec_library::generate_replica_id`]: the caller
/// persists it once per device and passes the same value on every protocol
/// init. Never `0`, unless the library panicked (for instance when the
/// operating system's random source fails): `0` is not a valid replica id,
/// so a protocol init given it fails.
#[unsafe(no_mangle)]
pub extern "C" fn derec_generate_replica_id() -> u64 {
    guard_or(derec_library::generate_replica_id, |_message| 0)
}

#[cfg(test)]
mod tests {
    use derec_library::types::ReplicaId;

    #[test]
    fn a_generated_id_is_a_valid_replica_id() {
        for _ in 0..64 {
            let id = super::derec_generate_replica_id();
            assert!(
                ReplicaId::try_from(id).is_ok(),
                "{id} is not a valid replica id"
            );
        }
    }
}
