# Contributing to Predator Verify

Thank you for helping make independent security evidence review accessible. Contributions should operate on public formats and synthetic test data.

1. Fork and clone this repository. Use Node.js 22+ (24.18+ is needed for legacy hybrid receipt checks). Run `npm test` before changes.
2. Pick a focused issue or open a proposal describing input, expected behavior, trust assumptions and how to test it.
3. Include new positive and negative tests in the same change. Keep canonical report v1 stable; version new formats. No remote fetch, telemetry, auto trust, hidden execution, or proprietary material.
4. Run tests, demo and relevant offline check, and attach actual command results to the PR. Record platform and tool versions. Hosted Actions may be unavailable; local qualification output is useful.
5. Use synthetic samples and public format references. Never attach live customer records, security logs, keys or private source. See [Security](SECURITY.md) for vulnerability reports.

Useful first contributions include additional synthetic fixtures, parser refusal cases, accessibility improvements, new documented adapter support and verified cross-platform test results. Maintainers review acceptance, provenance, bounded execution and trust before merge.
