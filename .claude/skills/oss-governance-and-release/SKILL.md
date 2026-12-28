---
name: oss-governance-and-release
description: "Audits boasaba Apache-2.0/OpenSSF compliance, enforces quatiara-only boundaries, runs DCO/deny/uirapia gates, validates ordered launch, and cuts SLSA releases."
license: Apache-2.0
---

# Open-Source Governance & Verifiable Release Workflow (`boasaba`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Steps

1. **Pre-Publish OpenSSF & Isolation Audit:**
   - Confirm `Cargo.toml` depends ONLY on `quatiara` plus standard Rust crypto/transport/serde crates (`aws-lc-rs`, `rustls`, `tonic`, `serde`, `serde_json`, `thiserror`, `base64`) and never `ibitus-os` crates.
   - Verify `LICENSE`, `NOTICE`, `SECURITY.md`, `GOVERNANCE.md`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `.github/CODEOWNERS`, `deny.toml`, `uirapia.toml`, `.uirapia-baseline.json` (OpenVEX v0.2.0), anti-panic lints, and DCO `Signed-off-by` trailers via the unified pre-PR gate:
     ```bash
     ./scripts/verify.sh --strict
     ```

2. **Public Repository Launch & GitHub Hardening (After `fike/quatiara`):**
   - `boasaba` CI checks out `fike/quatiara`. Validate via sibling `../ibitus-os/scripts/bootstrap-github-repos.sh --dry-run` (then `--execute`), verifying `main` branch protection (`Verify Orchestrator Adapter Crate`, `Verify DCO Signed-off-by`), Private Vulnerability Reporting, Dependabot alerts/updates, and Secret Scanning + Push Protection.

3. **Cut a Verifiable SemVer Release (`vX.Y.Z`):**
   - Update `CHANGELOG.md`, run `./scripts/release-check.sh --tag vX.Y.Z` (requires `uirapia >= 0.3.0`; validates SARIF 2.1.0 via `uirapia scan . --git-history=auto --format sarif`, `uirapia advisories status`, CycloneDX 1.6 `--with-vex` SBOM, and OpenVEX v0.2.0 triage), push tag `vX.Y.Z`, and verify `.github/workflows/release.yml` publishes the adapter tarball, `boasaba-vX.Y.Z.cdx.json` SBOM, `SHA256SUMS.txt`, SLSA Build Provenance, and `SHA256SUMS.txt.sigstore.json`.
