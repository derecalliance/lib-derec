# derec-cryptography

![Crates.io](https://img.shields.io/crates/v/derec-cryptography)
![Docs.rs](https://docs.rs/derec-cryptography/badge.svg)
![License](https://img.shields.io/badge/license-Apache%202.0-blue)

Low-level cryptographic primitives used by the **DeRec protocol implementation**.

This crate contains the low-level cryptographic building blocks required by
`derec-library`, including key generation, encapsulation, and serialization
utilities used by the DeRec pairing and recovery flows.

This crate is **not intended to be used directly by application developers**.
Instead, most users should depend on the higher level SDK `derec-library`
which provides the complete protocol implementation and developer-facing APIs.

---

## Scope

This crate provides implementations and utilities for:

- ML-KEM key encapsulation mechanisms (KEM)
- ECIES key generation and shared secret derivation
- Serialization helpers for elliptic curve keys
- Cryptographic hashing utilities used in the protocol
- Primitives required by DeRec pairing flows
- Envelope encryption for message payload protection
- Replica fingerprint derivation for device-to-device confirmation

The cryptographic constructions rely on well-established cryptographic libraries,
including:

- `arkworks` (elliptic curve arithmetic)
- `ml-kem` (post-quantum key encapsulation)
- `aes-gcm` (authenticated encryption)
- `sha2` (cryptographic hashing)

These libraries are used to implement the cryptographic mechanisms specified
by the DeRec protocol.

---

## Envelope Encryption

The module `pairing::envelope` provides ECIES-style hybrid encryption used to
protect DeRec message payloads.

It combines:

- secp256k1 ECDH (via `pairing::ecies`)
- AES-256-GCM authenticated encryption (via `channel`)

### Design

Encryption follows a standard ECIES pattern:

1. Generate ephemeral keypair
2. Derive shared key via ECDH
3. Encrypt payload using AES-256-GCM
4. Output:

```
[u32 epk_len][epk_bytes][ciphertext]
```

Decryption performs the inverse operation using the recipient secret key.

### Responsibilities

This module:

- encrypts arbitrary byte payloads to a recipient public key
- decrypts ciphertext using a recipient secret key

This module does **not**:

- enforce protocol semantics
- perform signing
- know about higher-level DeRec flows

### Example

```rust
use derec_cryptography::pairing::envelope;

let ciphertext = envelope::encrypt(b"hello", &receiver_pk).unwrap();
let plaintext = envelope::decrypt(&ciphertext, &receiver_sk).unwrap();
```

---

## Pairing Channel Key

`pairing` derives the 32-byte channel key in two steps. The handshake key
combines the ML-KEM shared secret `k1` and the ECDH shared secret `k2`. The
channel key hashes it together with a random fingerprint nonce the initiator
drew in `contact_message`:

```text
commitment  = SHA-256("DeRec fingerprint commitment v1"
                      || mlkem_encapsulation_key || ecies_public_key || nonce)
channel_key = SHA-256("DeRec channel key v1" || handshake_key || nonce)
```

`finish_pairing_initiator` and `finish_pairing_responder` derive the handshake
key with NIST SP 800-227's `KeyCombineCCAH`, which keeps it IND-CCA secure
while either component is:

```text
handshake_key = SHA3-256( k1 || k2 || mlkem_ciphertext || responder_ecies_public_key
                       || initiator_mlkem_encapsulation_key || initiator_ecies_public_key
                       || "DeRec-pair-v1/ML-KEM-1024/secp256k1" )
```

Every input has a fixed size and is checked (`DerecPairingError::InvalidSize`
otherwise). The responder hashes the ciphertext and public key it sent, which
`ResponderSecretKeyMaterial::sent_request` keeps.

Peers before protocol version 1.0 use `k1 XOR k2`. The deprecated
`finish_pairing_initiator_legacy` and `finish_pairing_responder_legacy` pair
with them; the responder one takes `LegacyResponderSecretKeyMaterial`, built
from current material with `From`, or read from responder material an earlier
release stored, which deserializes as `PairingSecretKeyMaterial::LegacyResponder`.
Both parties must use the same pair of functions, or they derive different
keys; choosing is the caller's. The legacy items are removed once versions
below 1.0 are no longer supported.

The responder picks every random input of the handshake key after it has seen
the initiator's public keys. The initiator therefore publishes the commitment
with those keys and reveals the nonce only once the responder has fixed the
handshake key. `finish_pairing_responder` takes the commitment and the
revealed nonce, refuses a nonce that does not open the commitment
(`DerecPairingError::FingerprintCommitmentMismatch`), and returns the channel
key; `finish_pairing_initiator` binds its own nonce. Because the commitment
covers the keys, one made for another initiator's keys does not open over
these. Neither party can steer the channel key, and so the fingerprint below,
by searching over its own contribution.

The commitment, like the `HashedKeys` binding hash `contact_binding_hash`,
concatenates the two keys without their lengths. Each key has a fixed size
(`mlkem::ENCAPSULATION_KEY_SIZE_IN_BYTES`, `ecies::PUBLIC_KEY_SIZE_IN_BYTES`),
and both functions return `DerecPairingError::InvalidSize` for any other, so
no other split of the same bytes can produce the same hash.

---

## Replica Fingerprint

The module `replica` derives a 16-digit decimal fingerprint from the 32-byte
channel key established during pairing. Both devices display this
fingerprint so the user can visually confirm they are pairing with the correct
peer (similar to Bluetooth pairing).

### Algorithm

1. Compute `H = SHA-256(K)` where `K` is the 32-byte shared key.
2. Split `H` into 16 consecutive 2-byte chunks.
3. Interpret each chunk as a big-endian `u16`, then compute `digit = value % 10`.
4. Format the 16 digits as `XXXX-XXXX-XXXX-XXXX`.

The `fingerprint_digits` function is also available for cases that need the raw
digit array (e.g. protobuf serialization).

### Properties

- **Deterministic** — both peers derive the same fingerprint from the same key.
- **No secret material leaked** — the fingerprint is a lossy hash of the key;
  it cannot be reversed to recover the shared key.

### Example

```rust
use derec_cryptography::replica;

let shared_key = [0xABu8; 32];
let fp = replica::fingerprint(&shared_key);

// Formatted as "XXXX-XXXX-XXXX-XXXX"
assert_eq!(fp.len(), 19);
assert!(fp.chars().all(|c| c.is_ascii_digit() || c == '-'));
```

---

## Cargo features

Off by default — a default build pulls in no logging machinery.

| Feature | Enables |
| --- | --- |
| `logging` | `tracing` spans and events across the cryptography layer: key generation, envelope encrypt/decrypt, VSS split and recover, and fingerprint derivation. Adds no overhead when no subscriber is installed, and never records key material or plaintext. |

```toml
[dependencies]
derec-cryptography = { version = "*", features = ["logging"] }
```

`derec-library`'s own `logging` feature does **not** enable this one — turn it
on here as well to see the cryptography layer's spans alongside the protocol's.

---

## Relationship with other crates

The DeRec Rust implementation is composed of multiple crates:

- `derec-library` – main SDK used by applications
- `derec-cryptography` – internal cryptographic primitives
- `derec-proto` – generated protocol message types

Most developers should only interact with `derec-library`.

---

## Security notice

This crate exposes **low-level cryptographic functionality** and does not enforce
the protocol-level safety guarantees required by applications.

Misuse of these primitives may lead to insecure implementations.

Applications should rely on the higher-level SDK provided by `derec-library`,
which implements the full DeRec protocol flows and safety checks.

---

## License

Licensed under the Apache License, Version 2.0.

See the `LICENSE` file for details.

---

## Documentation

Full protocol documentation is available at:

https://derec-alliance.gitbook.io/docs/protocol-specification/protocol-overview

---

## DeRec Alliance

The DeRec Alliance is an open initiative focused on creating standards for decentralized secret recovery.

More information at https://derec.org
