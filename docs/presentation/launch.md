# Predator Verify launch material

## Repository About

**Description**

Offline verification for signed assessment histories and receipts. Compare changes, track evidence gaps, and review results without a cloud account.

**Topics**

`offline-first`, `digital-signatures`, `evidence-verification`, `security-assessment`, `audit-trail`, `ed25519`, `nodejs`

**Social preview**

Upload [social-preview.png](../assets/social-preview.png) in the repository's social preview setting. The file is a 1280 × 640 PNG. [GitHub instructions](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/customizing-your-repositorys-social-media-preview)

## Announcement draft

Can a teammate replay an assessment review with only the export, a trusted public key, and the site pins?

Predator Verify is an MIT-licensed command-line tool for reviewing signed assessment histories and receipts offline. Its coverage report shows the last recorded observation, what evidence is missing, and what to request next. Comparing snapshots keeps reused or expired evidence visible alongside newly observed changes.

Try it from a clone with Node.js 22 or later using `node packages/coverage/cli.mjs demo`. The synthetic example includes a missing expected check, a reused observation, and a newly matching observation. The demo generates a verified report you can open locally.

Verification checks the producer signature, history chain, and site pins. An assessment review still depends on the quality of its source observations and on how you obtained your trust files.

If you try the demo, I’d like to hear whether the report makes the next evidence request clear and which parts of the trust setup need more context.

[Predator Verify on GitHub](https://github.com/AetherAi4/predator-verify)

## Demo walkthrough

1. Clone the repository and run `node packages/coverage/cli.mjs demo` on Node.js 22 or later.
2. Open the `report.html` generated in the directory printed by the CLI. Show the expected coverage baseline and the missing check.
3. Compare the newly matching observation with the reused observation. Point out the source timestamps and the evidence behind those outcomes.
4. Show what remains unknown and the next evidence request. The demo includes sample trust files. For an operational review, obtain the trusted key and pins through a separately authorized channel.

Use the included synthetic inputs for public walkthroughs and captures.

## Launch only after qualification

- Publish a tagged release and reproducible archive/checksum only after the native installation and field gates are recorded. Never describe the package as officially signed unless the authorized release key and independent verification are actually documented.
- Link the current versioned release and qualification record from the README. Until then, describe the repository as a development checkpoint, not a production-certified security product.
- Ask users of genuinely relevant formats (SARIF, SBOMs and offline assessment exports) for specific compatibility reports and invite contributors to test their own synthetic cases. Avoid mass tagging, reciprocal stars, or exaggerated benchmark/security claims.
- Record weekly unique visitors, clones, external contributors and completed integrations in the repository traffic worksheet. Report actual counts and dates, distinguishing GitHub traffic from meaningful product usage; do not represent roadmap targets as current adoption.
