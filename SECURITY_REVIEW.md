# Security review — static review, 2027-01-01

This revision has not been compiled or tested: cargo/rustc are unavailable. Previous reported results (56 passing, one failing KAT) are not independently verified.

Changes: integrated supplied PQ sources and a provisional dependency manifest; enabled std for KDF dependencies; length-framed peppered passwords (old peppered hashes require migration); bounded actual CLI reads, zeroizing input buffers, atomic no-clobber output; incremental BLAKE3 MAC without changing authenticated bytes.

KAT unchanged. Experimental QG-Quark cipher is not suitable for real secrets. Hybrid X25519 + ML-KEM-768 uses HKDF and XChaCha20-Poly1305; security requires a sound combiner and at least one secure component. No independent audit. Public-key authenticity and ML-KEM key validation require further review. Secret key files are unencrypted. No sender authentication. Keypair creation is not transactional across two files. No streaming AEAD, KDF format migration or NFC change; legacy password bytes retained. Zeroization remains best effort. No Cargo.lock generated. Dependency compatibility and advisories unverified.

Run cargo test --workspace --no-fail-fast and cargo audit before release. Do not replace the KAT merely to make tests pass.
