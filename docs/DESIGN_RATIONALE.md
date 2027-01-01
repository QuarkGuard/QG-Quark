# Design notes

This document records the implementation as it exists in the repository. It is not a security proof or a claim that the construction is cryptographically sound.

## Block representation

- Block size: 256 bits (32 bytes).
- Key size: 256 bits (32 bytes).
- State: eight 32-bit words.
- Byte-to-word conversion: little-endian.
- Round count: 24, currently a preliminary parameter.

## Round function

A forward round applies these operations in order:

1. Modular additions on the pairs `(0,1)`, `(2,3)`, `(4,5)`, and `(6,7)`.
2. A chained XOR layer on words 6, 4, 2, and 0.
3. Per-word left rotations using the constants in `quark-core/src/constants.rs`.
4. A one-word cyclic state permutation.

The inverse round applies the inverse operations in reverse order. Unit tests check this algebraic inverse property for fixed and generated states. This confirms invertibility only; it does not establish resistance to cryptanalysis.

## Key schedule

The key schedule stores 25 round keys. For each key, it injects a word-dependent Weyl constant and applies the same forward-round function used by the block transformation. The implementation is in `quark-core/src/key_schedule.rs`.

## Authenticated-encryption wrapper

The wrapper currently derives separate encryption and MAC keys from a 32-byte master key using BLAKE3 context strings. It creates a CTR-like keystream by encrypting a 32-byte block composed of a 24-byte nonce and a 64-bit little-endian counter. A keyed BLAKE3 tag authenticates the nonce, the length-prefixed associated data, and the ciphertext.

This is a custom construction built on an unaudited block cipher. Its use of a keyed hash and a counter does not imply that the complete construction is secure. The low-level API requires callers to ensure nonce uniqueness for each key. The high-level API generates the nonce using `OsRng` and returns errors rather than panicking.

## Password and key handling

- `quark-keygen` uses `rand::rngs::OsRng` for 32-byte keys.
- `quark-kdf` uses Argon2id and HKDF-SHA-256 for password-derived keys.
- Temporary secret buffers use `zeroize` where supported.
- Password generation uses rejection sampling and removes duplicate alphabet characters before sampling.

Memory wiping is best-effort and cannot guarantee removal of every compiler-generated or operating-system copy.

## File container and CLI

The `.qgq` container starts with the `QGQF` magic bytes, a version byte, a 16-byte Argon2id salt, a 24-byte nonce, ciphertext, and a 32-byte authentication tag. The header is authenticated as associated data.

The CLI buffers input in memory and rejects inputs larger than 64 MiB. Output is written through a randomly named temporary file in the destination directory, then persisted. Without `--force`, the final destination is created without clobbering an existing file.

## Analysis status and open work

- The avalanche and branch-number scripts are exploratory measurements, not proofs.
- `analysis/differential_search.py` is a scaffold; no SAT/MILP search is implemented.
- No independent differential, linear, related-key, or side-channel assessment has been completed.
- The 24-round parameter and rotation constants remain provisional.
- The custom cipher and its wrapper must not be used for real data protection.
- Streaming file processing and a formal specification remain future work.
