// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 DeRec Alliance. All rights reserved.

use crate::{Error, Result};
use ark_serialize::{CanonicalDeserialize as _, CanonicalSerialize as _};
use derec_cryptography::pairing::PairingSecretKeyMaterial;
use derec_types::models::PairingKeyMaterial;

/// Conversions between live pairing secret key material and the opaque
/// [`PairingKeyMaterial`] a secret store holds, keeping the `ark-serialize`
/// encoding an implementation detail that never crosses the public API.
pub(crate) trait PairingKeyMaterialExt: Sized {
    /// Serialize live pairing secret key material into the store-boundary
    /// form. The pairing handlers call this before handing the value to the
    /// secret store.
    fn from_secret(material: &PairingSecretKeyMaterial) -> Self;

    /// Reconstruct live pairing secret key material from the store-boundary
    /// form. The pairing handlers call this after loading the value from the
    /// secret store. A decode failure means the persisted bytes were
    /// corrupted or truncated, which is an internal invariant violation
    /// rather than valid caller input.
    fn to_secret(&self) -> Result<PairingSecretKeyMaterial>;
}

impl PairingKeyMaterialExt for PairingKeyMaterial {
    fn from_secret(material: &PairingSecretKeyMaterial) -> Self {
        let mut buf = Vec::with_capacity(material.compressed_size());
        material
            .serialize_compressed(&mut buf)
            .expect("ark serialization of PairingSecretKeyMaterial is infallible");
        Self::from_bytes(buf)
    }

    fn to_secret(&self) -> Result<PairingSecretKeyMaterial> {
        PairingSecretKeyMaterial::deserialize_compressed(self.as_bytes())
            .map_err(|_| Error::Invariant("stored PairingSecret bytes failed to decode"))
    }
}
