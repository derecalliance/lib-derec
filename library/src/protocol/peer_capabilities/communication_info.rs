//! The capability entries of a `communication_info` that is published or
//! stored.

use super::capabilities::PeerCapabilities;
use super::key_rotation::PeerKeyRotation;
use crate::protocol::utils::reserved_keys::{
    DEREC_DEPRECATED_BELOW_KEY, DEREC_KEY_ROTATION_KEY, DEREC_MIN_PROTOCOL_VERSION_KEY,
    strip_reserved,
};
use crate::protocol_version::ProtocolVersion;
use std::collections::HashMap;
use std::str::FromStr;

/// A roster row's `communication_info` as it is published and as it is stored
/// from a published secret: the free-form entries and exactly the four
/// capability entries, normalised. A row that states none reads as the
/// defaults, an unreadable value as its default, and every other reserved
/// key is dropped.
pub(crate) fn roster_communication_info(info: &HashMap<String, String>) -> HashMap<String, String> {
    let mut row = strip_reserved(info);
    row.extend(PeerCapabilities::from(info));
    row
}

/// The entries of a peer's update that can change what is stored for it: its
/// free-form entries, and the minimum version, deprecation threshold and
/// key-rotation stance it states readably, normalised.
///
/// The peer's version, its replica id, any other reserved key and any
/// unreadable value are not part of it. This is both what the application is
/// shown for the update and what an accepted update stores.
pub(crate) fn announced_info(incoming: &HashMap<String, String>) -> HashMap<String, String> {
    let mut info = strip_reserved(incoming);
    if let Some(min) = readable::<ProtocolVersion>(incoming, DEREC_MIN_PROTOCOL_VERSION_KEY) {
        info.insert(DEREC_MIN_PROTOCOL_VERSION_KEY.to_owned(), min);
    }
    if let Some(below) = readable::<ProtocolVersion>(incoming, DEREC_DEPRECATED_BELOW_KEY) {
        info.insert(DEREC_DEPRECATED_BELOW_KEY.to_owned(), below);
    }
    if let Some(rotation) = readable::<PeerKeyRotation>(incoming, DEREC_KEY_ROTATION_KEY) {
        info.insert(DEREC_KEY_ROTATION_KEY.to_owned(), rotation);
    }
    info
}

/// The normalised form of the value `info` states for `key`, or `None` when
/// it states none or an unreadable one. Surrounding whitespace is ignored, as
/// at pairing.
fn readable<T: FromStr + ToString>(info: &HashMap<String, String>, key: &str) -> Option<String> {
    info.get(key)?
        .trim()
        .parse::<T>()
        .ok()
        .map(|v| v.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_update_reads_padded_values_as_pairing_does() {
        let incoming = HashMap::from([
            (
                DEREC_MIN_PROTOCOL_VERSION_KEY.to_owned(),
                " 1.0 ".to_owned(),
            ),
            (DEREC_DEPRECATED_BELOW_KEY.to_owned(), "0.1\n".to_owned()),
            (DEREC_KEY_ROTATION_KEY.to_owned(), " enabled".to_owned()),
        ]);
        assert_eq!(
            announced_info(&incoming),
            HashMap::from([
                (DEREC_MIN_PROTOCOL_VERSION_KEY.to_owned(), "1.0".to_owned()),
                (DEREC_DEPRECATED_BELOW_KEY.to_owned(), "0.1".to_owned()),
                (DEREC_KEY_ROTATION_KEY.to_owned(), "enabled".to_owned()),
            ])
        );
    }
}
