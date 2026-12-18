---
name: verify-and-release-gates
description: "Runs Boasaba pre-PR quality gates matching .sumex/pipeline.ts (fmt, clippy, fuzz-clippy, tests, cargo-mutants, coverage >= 80%, cargo-deny, uirapia SAST, and sync-agents)."
license: Apache-2.0
---

# Verify Boasaba Quality & Release Gates

Run the unified deterministic scripts matching `.sumex/pipeline.ts` (`pre_pr` -> `release` -> `scheduled`) and `.github/workflows/*.yml`:

1. **Unified Pre-PR Gate (SPDX headers, `shellcheck`, harness parity, `fmt`, anti-panic `clippy`, `fuzz-clippy`, `test --locked`, `RUSTDOCFLAGS="-D warnings" doc`, `cargo deny`, `uirapia scan --git-history=auto`):**
   ```bash
   ./scripts/verify.sh --strict
   ```
2. **Pre-Release Parity Gate (`verify.sh --strict` + coverage `>= 80%`, workflow SHA/injection audit, DCO history, link audit, SARIF 2.1.0, `advisories status`, CycloneDX 1.6 `--with-vex` SBOM, OpenVEX v0.2.0):**
   ```bash
   ./scripts/release-check.sh --tag vX.Y.Z
   ```
3. **Scheduled Deep Mutation Gate:**
   ```bash
   cargo mutants --in-place --no-shuffle --timeout 30
   ```
