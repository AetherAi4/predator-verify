# Install Predator Verify offline

The 0.3.0 engineering checkpoint runs on Node.js 22 or later. The CLI has zero runtime dependencies. Node alone builds, inspects, checksums and signs a local release. npm is optional unless installing the package or invoking the npm script aliases.

## Run from a checkout

From the repository root, generate and verify a synthetic sample with one command.

```sh
node packages/coverage/cli.mjs demo
```

The demo prints the review and the path to a new OS temp directory. It saves the signed sample in `transfer/`, the generated public key and pins in `trust/`, and the replay outputs in `report.json` and `report.html`. Open the HTML report directly in a browser. Supply a new directory to retain the files at a chosen location.

```sh
node packages/coverage/cli.mjs demo demo-review
```

The sample generates an ephemeral Ed25519 private key in memory. Its history, key and pins demonstrate same-host verification with synthetic observations. Use a separately obtained producer public key and recipient-controlled site pins to verify an actual history.

```sh
node packages/coverage/cli.mjs coverage HISTORY.json --trusted-key PRODUCER.pub.pem --pins SITE.json
node packages/coverage/cli.mjs explain HISTORY.json --trusted-key PRODUCER.pub.pem --pins SITE.json
node packages/coverage/cli.mjs compare HISTORY.json --trusted-key PRODUCER.pub.pem --pins SITE.json
node packages/coverage/cli.mjs verify HISTORY.json --trusted-key PRODUCER.pub.pem --pins SITE.json
```

By default these commands print human-readable views. `--json` emits the same canonical assessment report on each path. `--html` emits the same standalone report. Successful review commands emit the canonical report fingerprint on stderr. Save HTML with shell redirection and open the saved file directly.

Exit code `0` means the requested operation completed. In a signed review it establishes integrity under the supplied producer key and site pins. `1` means verification or a local operation failed. `2` means the arguments were malformed. Signature verification covers the producer's statements. It leaves original evidence, current health, repair and custody unassessed.

## Build and install a local package

From a known checkout, run the release packaging script with an unused output directory and an existing parent.

```sh
node scripts/release.mjs pack dist
node scripts/release.mjs verify dist
node scripts/release.mjs inspect dist
```

The Node-only packaging script reads the declared public package files twice and creates two identical, sorted ustar/gzip archives with fixed file modes, owner IDs, timestamps, and gzip OS metadata. It writes `aether-predator-verify-0.3.0.tgz` plus `SHA256SUMS` only to a new output directory. Repeat from identical source bytes with the same Node.js/zlib version to compare the archive SHA-256. The npm script aliases `npm run pack:release -- dist`, `release:verify`, and `release:inspect` remain available; npm itself is not invoked by the release script. The package is marked private to prevent registry publication.

The verify and inspect commands check the manifest, then inspect the bounded archive without extracting it. They refuse unsafe paths, links, unexpected headers, duplicate/case-colliding paths, missing export targets, and a different package identity or dependencies. The inventory command prints JSON with archive and per-file SHA-256 values. The format deliberately accepts the canonical archives made by this release script, not arbitrary tarball variants (including standard npm-generated packs). This is a structural check, not a software safety verdict: compare with an independently obtained expected checksum or trusted owner key before installation.

Use a separate local npm project to install the archive. Replace the example archive path with the actual absolute path.

```sh
npm init --yes --offline
npm install --offline --ignore-scripts --no-audit --no-fund /absolute/path/aether-predator-verify-0.3.0.tgz
npm exec --offline -- predator-verify --version
npm exec --offline -- predator-verify demo
```

Open `node_modules/aether-predator-verify/web/index.html` directly for the interactive offline interface. The SDK provides the `aether-predator-verify/coverage`, `/adapters`, `/intelligence`, `/passport` `/trust` and `/control-map` subpaths.

## Verify an optional owner signature

The archive checksum binds the exact package bytes to the supplied manifest. A signed manifest additionally binds those bytes to a separately obtained Ed25519 public key.

An owner with an existing Ed25519 PKCS#8 PEM private key can explicitly sign the verified manifest.

```sh
node scripts/release.mjs sign dist --key /separate/location/owner.pem
```

Keep the private key outside the checkout and release directory. Share the archive, `SHA256SUMS` and optional `SHA256SUMS.sig`. Recipients obtain the owner public key from an independent trusted source and run the following command from a checkout of this version before installing the archive.

```sh
node scripts/release.mjs verify dist --trusted-key /separate/location/owner.pub.pem
```

The release script verifies the checksum of the archive and the detached Ed25519 signature on the manifest. A key must be explicitly provided to check signer identity. Sample assessment keys are ephemeral and are only used in the demo.

## Reproduce the release tests

From a source checkout, run `node --test tests/distribution.test.mjs` for the CLI demo, deterministic package, inventory, malformed archive refusals and ephemeral synthetic signing cases. Run `npm test` separately to include the native npm offline install case. The synthetic test signer is not an official Aether AI LLC release signer, and the package remains unpublished until the release gate is independently met.
