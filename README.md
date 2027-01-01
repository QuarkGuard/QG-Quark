# QG-Quark

QG-Quark is an experimental cryptography research project. It contains a custom 256-bit ARX block-cipher design, a construction built around that cipher, password-based key derivation, OS-CSPRNG key generation, and a small file-encryption CLI.

> **Research use only.** The custom cipher and the construction built on it have not received independent cryptanalysis or a professional security audit. Do not use QG-Quark to protect real files, credentials, money, or communications.

## Repository layout

| Directory | Purpose |
|---|---|
| `quark-core/` | Block transformation, round function, and key schedule. |
| `quark-aead/` | Experimental authenticated-encryption wrapper and nonce generation. |
| `quark-kdf/` | Argon2id, HKDF-SHA-256, password hashing, and password generation. |
| `quark-keygen/` | 256-bit key generation using the operating-system CSPRNG (`OsRng`). |
| `quark-file/` | Command-line file container implementation. |
| `quark-integration-tests/` | Cross-crate integration tests and known-answer tests. |
| `analysis/` | Standalone Python experiments. These scripts are not security proofs. |
| `docs/` | Design notes and project disclaimer. |

## Build and test

Install a stable Rust toolchain, then run:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
cargo build --workspace --release
```

Run the Python analysis scripts with Python 3.12 or newer:

```sh
python analysis/branch_number.py
python analysis/avalanche_test.py
python analysis/differential_search.py --help
```

The differential-analysis script is currently a command-line scaffold. It does not run a SAT/MILP solver and must not be described as a completed differential cryptanalysis.

## File CLI

The CLI currently limits input files to 64 MiB because it buffers the complete file in memory. Streaming encryption is not implemented.

```sh
cargo run --release -p qg-quark-file -- encrypt input.bin output.qgq
cargo run --release -p qg-quark-file -- decrypt output.qgq restored.bin
```

Existing output files are not overwritten unless `--force` is supplied. The file container uses the `QGQF` magic value, a format version, an Argon2id salt, a nonce, ciphertext, and an authentication tag.

## Library example

```rust
use qg_quark_aead::QuarkAead;
use qg_quark_keygen::generate_key;

fn main() -> Result<(), qg_quark_aead::QuarkAeadError> {
    let key = generate_key();
    let aead = QuarkAead::new(*key);
    let (nonce, ciphertext) = aead.encrypt(b"example", b"context")?;
    let plaintext = aead.decrypt(&nonce, &ciphertext, b"context")?;
    assert_eq!(plaintext, b"example");
    Ok(())
}
```

## Current limitations

- The block cipher is custom and unaudited. Round-trip tests and avalanche measurements do not establish cryptographic security.
- The AEAD wrapper is also custom and has not been proven secure. Do not treat it as a standard AEAD construction.
- The round constants and round count are preliminary.
- The differential-analysis script is incomplete.
- The file CLI is memory-buffered and limited to 64 MiB.
- The test vectors are deterministic regression vectors for this implementation, not standardized or externally verified vectors.

## Security reports

Please do not publish exploit details for real users because this project is not intended for production use. For implementation findings and remaining limitations, see [SECURITY_REVIEW.md](SECURITY_REVIEW.md). For reporting repository issues, see [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).
