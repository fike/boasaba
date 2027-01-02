# Contributing to Boasaba

<!-- SPDX-License-Identifier: Apache-2.0 -->

Boasaba follows an **Issue-First**, **Test-Driven Development (TDD)** workflow under Rust 2024 (`rust-version = "1.98"`).

## Mandatory Architecture & Safety Invariants

- **Strict ADR-0001 Decoupling:** Never add a dependency on `ibitus-os` crates (`ipisd`, `oquenad`, `ocad`, `pisasud`, `tecus`, etc.). `boasaba` communicates exclusively via [`quatiara`](https://github.com/fike/quatiara) (`tag = "v0.3.0"` in `Cargo.toml`) and standard Rust transport/crypto crates.
- **No `unsafe` or Production Panics:** `Cargo.toml` and `src/` enforce `#![forbid(unsafe_code)]` and `[lints.clippy]` denying `unwrap_used`, `expect_used`, `panic`, and `dbg_macro` outside tests.
- **Fail-Closed Mappings:** Untrusted workloads and `io_uring` workloads must never map to `CotisTier::Oci`; unknown `RuntimeClass` strings, unpinned Tier-1 images, and writable `virtio-fs` DAX mounts must fail closed.
- **Signed Commits & DCO:** Use Conventional Commits and sign every commit with both DCO and your SSH signing key (`git commit -s -S`). Never force-merge or bypass CI gates.

## Repository Layout

| Path | Purpose |
| :--- | :--- |
| `src/tier_mapper.rs` | `TierMapper`, `RuntimeClassRequest`, `WorkloadClass`, `VerifiedTrustProof` |
| `src/cri.rs` | `OrchestratorBridge`, `DefaultCriTranslator`, `TrustAttestationSigner`, `TrustedWorkloadVerifier` |
| `src/client.rs` | `BoasabaClient` (PQ-TLS 1.3 mTLS, atomic rollback, `v0.3.0` RPCs) |
| `src/cri_v1/` | CRI v1 `RuntimeService`/`ImageService` (`service.rs`), streaming (`streaming.rs`), `v0.2.0 <-> v0.3.0` skew (`skew.rs`), UDS `SO_PEERCRED` (`mod.rs`) |
| `src/bin/boasaba-cri.rs` | Standalone `boasaba-cri` CRI v1 UDS daemon |
| `tests/` | `mtls_bridge.rs`, `cri_v1_conformance.rs`, `protocol_skew.rs` |
| `fuzz/` | `fuzz_tier_mapper_and_cri` LibFuzzer target (`fuzz/Cargo.toml`, `fuzz/Cargo.lock`, `fuzz/deny.toml`) |
| `scripts/` | Unified verification (`verify.sh`), pre-release (`release-check.sh`), packaging (`package-release.sh`), agent sync (`sync-agents.sh`, `test-sync-agents.sh`) |

## Build, Test & Verification Workflows (`.sumex/pipeline.ts`)

```bash
# 1. Pre-PR unified gate (SPDX, bash -n / shellcheck, harness parity, fmt, anti-panic clippy,
#    fuzz-clippy, workspace tests, RUSTDOCFLAGS="-D warnings" doc, cargo-deny, dry-runs, uirapia):
./scripts/verify.sh --strict

# 2. Pre-release parity gate (adds >=80% coverage, workflow SHA/injection audit, DCO history,
#    relative Markdown link check, SemVer/CHANGELOG/quatiara pin parity, SARIF 2.1.0, CycloneDX 1.6 SBOM, OpenVEX v0.2.0):
./scripts/release-check.sh --tag v0.3.0

# 3. Run release-check without re-running verify.sh --strict when already executed:
./scripts/release-check.sh --tag v0.3.0 --skip-verify

# 4. Deep scheduled mutation gate:
cargo mutants --in-place --no-shuffle --timeout 30
```

## Pre-PR Contributor Checklist

- [ ] Verify `Cargo.toml` keeps `quatiara` pinned at `tag = "v0.3.0"` and introduces zero `ibitus-os` dependencies.
- [ ] Add or update unit/integration tests in `tests/` (including `protocol_skew.rs` if touching `v0.3.0` RPCs) and update [`README.md`](./README.md) / rustdoc if CLI flags or public APIs changed.
- [ ] Ensure every new source, script, manifest, or workflow file carries `SPDX-License-Identifier: Apache-2.0`.
- [ ] Run `./scripts/verify.sh --strict` and `./scripts/release-check.sh --tag v0.3.0` locally with zero errors.
- [ ] Commit cleanly with `git commit -s -S` (DCO `Signed-off-by:` + SSH signature) using Conventional Commits.

## Multi-Agent Harness

Edit `AGENTS.md`, `src/AGENTS.md`, or `.agents/` and run `./scripts/sync-agents.sh` to update `CLAUDE.md`, `GEMINI.md`, `.claude/`, `.cursor/`, `.vscode/mcp.json`, `.mcp.json`, and `.github/{agents,copilot-instructions.md}`. Verify parity with `./scripts/test-sync-agents.sh`.
