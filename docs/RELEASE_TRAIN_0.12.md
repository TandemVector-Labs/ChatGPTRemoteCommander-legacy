# Release Train 0.12 — one development candidate: 0.12.0.122 (`0.12.0-dev.122`)

**Status: NoPromote / `INTEGRATION_CANDIDATE_NOT_FINAL`.** No public Stable, installation promotion or unattended update is authorized. The sole source of development, merge and qualification is the [personal repository](https://github.com/GOD13emad/ChatGPTRemoteCommander). Organizational `main` is intended to contain a README only until accepted personal Stable.

## Numbering contract

| Purpose | Current / next |
|---|---|
| Owner-facing development label | `0.12.0.122`; future builds increment monotonically |
| npm/Electron/Plugin SemVer | `0.12.0-dev.122`; future builds increment monotonically |
| First Stable release | `v0.12.1` in personal first |
| Future release train | `0.12.x` → `0.13.x` → qualified updates → `1.0.0` |

Both development labels represent one product, not two versions or two source branches. The machine-readable source-of-truth is [release-train-0.12.json](release-train-0.12.json).

## Consolidation and acceptance queue

1. **Personal integration:** review [personal integration PR #797](https://github.com/GOD13emad/ChatGPTRemoteCommander/pull/797) and all still-active developer PRs; selectively forward-port unique tested organizational changes including [org PR #118](https://github.com/TandemVector-Labs/ChatGPTRemoteCommander/pull/118). No blind merge of old trees. Keep exactly one approved integration writer.
2. **Security:** remediate CodeQL against exact integrated head; require official scanner verification and independent CODEOWNER review without dismissals or ruleset bypass.
3. **Functional and release gates:** cross-platform Core/GUI/Browser/Control Center, Windows/Linux/headless native installer/updater R157; owner G01/J01, protected HTTPS/mTLS, Signed Worker, Release Provenance, compatible pinned dependencies, native credential isolation and qualified fleet/recovery.
4. **Personal Stable:** freeze a single source commit, build and verify artifacts, publish and read back authorized first Stable `v0.12.1` in personal GitHub after independent gate acceptance.
5. **Downstream organization:** verify README-only organization active tree; after personal Stable admission transfer precisely the accepted source/build and traceable provenance by protected review. Historical branches/repositories are not current update feeds.

**Current objective is one 0.12.0.122 candidate, not claimed final integration.** Only a status supported by exact tests may be marked PASS. Historical tests never transfer to a new SHA. Earlier v0.12.0 release approval remains historical. The standing 2026-12-05 unsigned **distribution-mode** authorization applies to v0.12.1 and subsequent versions, but does not permit release before all remaining NoPromote acceptance gates pass.

See the [single owner release authority](RELEASE_AUTHORITY.md).
