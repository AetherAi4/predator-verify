# Offline browser review

Open [web/index.html](../web/index.html) from your local checkout or release archive. It is a complete HTML file. It needs no server, package installation, or internet connection. The first review uses a bundled, signed synthetic example.

1. Select **Import history**.
2. Choose the transferred assessment history JSON. In the two trust fields, choose the site pins JSON and Ed25519 producer public key PEM that you obtained independently of the transferred history.
3. Select **Verify and open**. If any check fails, the browser clears the current review, displays the refusal, and moves keyboard focus to the refusal message.

The input limits are 8 MiB for the history, 8 KiB for the pins, and 4 KiB for the public key. The history format allows 64 snapshots with up to 256 rows in each. The app accepts signed portable assessment histories. For legacy receipt formats, use the Node CLI.

| View | What it shows |
|---|---|
| Overview | Assessment completeness, integrity and custody status, coverage totals, and review priorities |
| Findings | Observed fact, unknown condition, and next request, with search and change filtering |
| Compare | Prior and latest observation states and the resulting comparison |
| Coverage | Checks reported, missing, or additional relative to a recipient-selected baseline |
| Timeline | Verified snapshot sequence, timestamps, completeness, and pinned positions |
| Evidence | Signed evidence and context references, observation time, expiry, and cache flags |
| Trust | Supplied key and pin fingerprints, the pinned head and baseline, and verification limits |
| Reports | Download the canonical JSON review and its SHA-256 digest |

Findings, Compare, Coverage and Evidence display at most 40 matching check/asset pairs per page. The search and filter controls show the matching-row count, page number and previous/next actions. **Clear filters** resets the query and filter and returns to the first page. These UI controls do not alter the full canonical report. The overview orders missing, differing and non-current evidence first as a review convenience; it is not a security severity or remediation ranking.

Select **Clear review** to remove the current report projection and reset selected input files from the app; it cannot delete previously downloaded files or guarantee physical memory erasure. The synthetic example and separate-file import remain available. Keyboard users can move directly into the workspace using the skip link, navigate views, and press Escape to dismiss the import panel when verification is not running. Every populated view retains the integrity-only and custody-not-assessed banner.

## Trust and compatibility

Integrity verifies the producer’s signatures, ordered chain, identity, pinned head, selected baseline when present, and cutoff using the supplied key and pins. Custody remains unassessed. Evidence digests refer to material outside the app. The success state carries no claim about the original evidence, service health, repair, custody, authorization, or provenance of the files you selected. The example bundles all three inputs for demonstration.

The browser needs a local-file context with native Web Crypto Ed25519 and SHA-256. Browser versions and managed settings vary. Opening the synthetic example checks whether the environment supports verification. If your browser refuses Ed25519 or Web Crypto from local files, use the Node CLI. See [Web Crypto verification](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/verify) and [secure contexts](https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Secure_Contexts).

The app processes inputs in memory. It has no network requests, third-party libraries, or persistent browser data. Use the explicit download buttons to save a report or checksum. A hash-based content security policy permits only the bundled script and stylesheet.

The Reports download uses the existing v1 canonical review format. It preserves the historical machine value `producer_signature_verified_by_cli` for byte-for-byte compatibility with Node. The live Trust view identifies browser Web Crypto as the method. The digest covers canonical JSON bytes before the final line feed. A JSON download contains the report projection. Reverify the source history with the separately held pins and key when sharing trust results.

## Rebuild and check

From the repository root with Node 22 or newer:

~~~sh
node web/build.mjs
node web/build.mjs --check
node --test web/browser.test.mjs
~~~

The build extracts strict parsing, canonical encoding, assessment validation, and review projection from the Node implementation. It replaces the Node byte, hash, and signature operations with Web APIs, embeds the public synthetic sample, and hashes the two inline blocks for the CSP. The tests use native Node Web Crypto to execute the exact verifier embedded in the browser artifact and compare the exported report and checksum with the Node verifier. They cover tampering, a truncated chain, wrong pins or key, and malformed inputs.

For a browser smoke test, open the HTML as a local file and confirm that the example shows integrity verified and custody not assessed. Open each navigation item, filter Findings for `identity`, and download the review JSON and checksum from Reports. Generate a new signed sample with `node packages/coverage/demo.mjs fresh-review`, import its three files, and compare the report to the CLI's `--json` output. With a copy of the generated history, change an observation and confirm the app refuses it. Repeat with a changed head in a copy of the pins.

### Optional native browser smoke test

On an installed Chromium or Microsoft Edge browser, run the local, no-install automation against the emitted HTML (Node 22+):

~~~sh
node web/smoke-browser.mjs "/absolute/path/to/chromium-or-msedge"
~~~

The smoke test creates an isolated temporary browser profile, binds DevTools to an ephemeral loopback port, blocks outgoing HTTP(S) and WebSocket requests from the app page, and uses only generated synthetic assessment history. It checks the real browser's local-file Web Crypto, eight views, clear/reset, 85-row pagination, search, exact report and checksum download bytes, failure clearing and request/exception monitoring. It prints browser and Node versions, artifact/report SHA-256, and completed checkpoints; missing browser support returns a failure, not a claimed pass. The browser security sandbox is not disabled. This automated smoke is not the five-reader timed usability or independently witnessed two-machine replay gate; actual browser accessibility and field qualification still require those separate checks.
