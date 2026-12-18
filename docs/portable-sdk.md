# Independent Rust coverage verifier (development checkpoint)

This std-only Rust implementation targets the public assessment history, pins, and review v1 formats. It is a separate parser, strict schema check, comparison and canonical report projection; it does not call the Node/Python coverage implementations. It is not a legacy receipt, passport, policy or producer verifier.

## Crypto and offline boundary

The Rust client delegates SHA-256 and Ed25519 operations to an **explicitly selected, locally installed and trusted OpenSSL 3 executable**. No Cargo dependencies, package downloads or network calls are required. Select an auditable OpenSSL installation and review its environment/provider configuration (including library paths) independently; a compromised provider invalidates the verification. No implementation-owned signature math or silent substitution occurs. Site pins and the producer's public key must be supplied separately from the history. Historical review does not assert current source integrity, repairs, authorization or compliance.

The command requires an absolute existing **private, owner-controlled scratch directory** (not a shared/public directory). It creates one exclusive child directory with mode 0700 on Unix and inherited private ACLs on Windows. Canonical message, DER public key, signature and digest are processed in named transient files in that directory. The subprocess runs without a shell, accepts only fixed operations and relative file names in that directory, and has a 15-second operation timeout. Normal completion or refusal attempts to unlink only those files and remove the empty child directory. A host crash or cleanup failure can leave assessment data; review retained files securely. This is not secure erase. Do not use a directory modifiable by unrelated principals.

## Build and run

From the repository root, using a local Rust stable toolchain and no package downloads:

```sh
cargo build --manifest-path rust/Cargo.toml --offline
cargo test --manifest-path rust/Cargo.toml --offline
```

After building, invoke the executable `rust/target/debug/predator-verify-rust` (append `.exe` on Windows) with local paths:

```sh
predator-verify-rust verify history.json pins.json producer.pem --openssl /absolute/path/to/openssl --scratch /absolute/path/to/private-scratch
```

On success stdout is canonical v1 JSON and stderr is its SHA-256 digest. A refusal returns exit status 1, no report. The v1 wire trust label remains `producer_signature_verified_by_cli` for interoperable report digests; the implementation and OpenSSL identity should be recorded independently. This is not independently witnessed field qualification or a self-contained WASM distribution.

## Optional native conformance harness

```sh
node rust/conformance.mjs /absolute/path/to/predator-verify-rust /absolute/path/to/openssl
```

The harness compares byte-identical signed reports and canonical digests for four valid scenarios including the pinned signed demonstration, baseline variation, and newly generated ephemeral synthetic signatures. It also requires both implementations to refuse 13 invalid cases, including malformed strict JSON, tampering, wrong key/head, missing baseline, cutoff and invalid scalars. The test suite exercises cleanup. It uses exclusively synthetic data; the test signing key is generated in process and not written to disk.

## Qualification status

Windows native rustc 1.95.0 source build and both Rust unit tests (JSON canonical/strict and key/scalar bounds) passed. Native Git-bundled OpenSSL 3.5.4 and Node 24.18.0 passed 4/4 signed canonical replay cases and 13/13 invalid/refusal cases, including scratch cleanup in all runs. The fixed public demo produced `sha256:c09618ec39cdf8e63636e30ad68e39dbc73c89aa599e38044ee77b0f40677683` byte-for-byte against the incumbent Node output. The new synthetic replay uses an intentionally ephemeral signing key, so its digest varies on each run. Cargo invocation, other native platforms, performance, penetration review and independent field qualification remain unexecuted. This is a source development checkpoint, not a stable package release.

Go and WASM cross-compilation, multiple native operating systems, performance profiling and any standalone cryptographic provider for WASM are still open. No private keys, proprietary source or real customer evidence belong in the distribution.
