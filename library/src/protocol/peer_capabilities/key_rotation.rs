//! A peer's key-rotation stance, as it travels in `communication_info`.

use crate::Error;
use crate::protocol::KeyRotation;
use std::fmt;
use std::str::FromStr;

/// A peer's key-rotation stance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum PeerKeyRotation {
    /// The peer does not know key rotation; also what an absent or
    /// unrecognised value reads as.
    #[default]
    Unsupported,
    /// The peer knows key rotation and has it off.
    Disabled,
    /// The peer rotates keys.
    Enabled,
}

impl PeerKeyRotation {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::Disabled => "disabled",
            Self::Enabled => "enabled",
        }
    }
}

impl FromStr for PeerKeyRotation {
    type Err = Error;

    /// Parses the wire form, case-sensitively and without surrounding
    /// whitespace.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "unsupported" => Ok(Self::Unsupported),
            "disabled" => Ok(Self::Disabled),
            "enabled" => Ok(Self::Enabled),
            _ => Err(Error::InvalidInput(
                "key rotation must be \"unsupported\", \"disabled\" or \"enabled\"",
            )),
        }
    }
}

impl fmt::Display for PeerKeyRotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<PeerKeyRotation> for &'static str {
    fn from(rotation: PeerKeyRotation) -> Self {
        rotation.as_str()
    }
}

/// The stance a device with this setting advertises: `disabled` when off,
/// `enabled` otherwise.
impl From<KeyRotation> for PeerKeyRotation {
    fn from(setting: KeyRotation) -> Self {
        match setting {
            KeyRotation::Off => Self::Disabled,
            KeyRotation::Preferred | KeyRotation::Required => Self::Enabled,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_STANCES: [(PeerKeyRotation, &str); 3] = [
        (PeerKeyRotation::Unsupported, "unsupported"),
        (PeerKeyRotation::Disabled, "disabled"),
        (PeerKeyRotation::Enabled, "enabled"),
    ];

    #[test]
    fn an_unstated_stance_defaults_to_unsupported() {
        assert_eq!(PeerKeyRotation::default(), PeerKeyRotation::Unsupported);
    }

    #[test]
    fn every_stance_writes_its_wire_form() {
        for (stance, wire) in ALL_STANCES {
            assert_eq!(stance.as_str(), wire);
            assert_eq!(stance.to_string(), wire);
            let as_str: &'static str = stance.into();
            assert_eq!(as_str, wire);
        }
    }

    #[test]
    fn every_wire_form_parses_back_to_its_stance() {
        for (stance, wire) in ALL_STANCES {
            assert_eq!(wire.parse::<PeerKeyRotation>().unwrap(), stance);
        }
    }

    #[test]
    fn an_unrecognised_wire_form_is_refused() {
        for bad in [
            "", "ENABLED", "Disabled", " enabled", "enabled ", "yes", "true",
        ] {
            assert!(
                matches!(bad.parse::<PeerKeyRotation>(), Err(Error::InvalidInput(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_setting_maps_to_the_stance_it_advertises() {
        for (setting, stance) in [
            (KeyRotation::Off, PeerKeyRotation::Disabled),
            (KeyRotation::Preferred, PeerKeyRotation::Enabled),
            (KeyRotation::Required, PeerKeyRotation::Enabled),
        ] {
            assert_eq!(PeerKeyRotation::from(setting), stance);
            let into: PeerKeyRotation = setting.into();
            assert_eq!(into, stance);
        }
    }
}
