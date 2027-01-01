# Contributing to QG-Quark

Thanks for taking an interest in the project.

## Before opening a pull request

Run the following checks locally:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
python -m py_compile analysis/*.py
```

Keep changes focused. Add regression tests for bug fixes and update the documentation when public behavior or file formats change.

## Cryptography-related changes

Do not describe round-trip tests, avalanche measurements, or successful CI runs as evidence of cryptographic security. Explain the exact behavior changed, add reproducible tests, and clearly state what has not been analyzed.

## Pull requests

Use a concise title, explain the reason for the change, list relevant tests, and mention compatibility implications. Do not include secrets, private keys, credentials, or real user data in commits or issues.
