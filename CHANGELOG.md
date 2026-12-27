# Changelog

<!-- SPDX-License-Identifier: Apache-2.0 -->

All notable changes to Boasaba are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-27

### Added

- **Pinned `quatiara 0.2.0` & Shared Validation Parity (`#21`, `#26`, `#30`)**: Pinned `fike/quatiara` by git `rev` (`292d5ce`) for standalone CI/Sumex builds and adopted shared `quatiara::validation` helpers across `TierMapper`, `DefaultCriTranslator`, and `BoasabaClient`.
- **Ed25519 `trust_attestation` Verification & Forwarding (`#17`, `#30`)**: Added strict verification and forwarding of `CotisSpec.trust_attestation` payloads alongside canonical domain parity (`TRUST_ATTESTATION_DOMAIN_V2`) with `ibitus-os/crates/ocad`.
- **Sumex CI Cutover & Offline Release Packaging (`#19`, `#22`, `#23`, `#24`, `#31`)**: Promoted `.sumex/pipeline.ts` to primary CI (retiring redundant GitHub Actions `ci.yml`), added offline release packaging/SARIF/Scorecard scripts, tracked `fuzz/Cargo.lock` with fuzz `cargo-deny` and structured fuzzing, ported `scripts/sync-agents.sh` fixes, and refreshed `v0.2.0` docs.

### Fixed

- **`BoasabaClient` & CRI Boundary Hardening (`#17`, `#18`)**: Hardened rollback handling, stop/remove ID validation, SPIFFE trust-domain pinning, and CRI mount/command/env denylists.
- **Release Signing Order (`#19`)**: Signed `SHA256SUMS.txt` with Sigstore Cosign before uploading release assets; verified `93.43%` workspace line coverage and `0` Uirapia findings.

## [0.1.0] - 2026-12-18

### Added

- **Live mTLS `BoasabaClient` Bridge (`src/client.rs`, `tests/mtls_bridge.rs`)**: Added TLS 1.3 mutual-TLS gRPC client (`unix://` and `https://`) driving `quatiara.v0.CotisService` sandbox lifecycle RPCs (`AllocateCotis`, `StartCotis`, `StopCotis`, `FreeCotis`, `ListCotes`) while maintaining zero dependencies on `ibitus-os` crates (`97.01%` line coverage, `22` mutants / `0` missed).
- **Fail-Closed Tier Mapper & CRI Translator (`src/tier_mapper.rs`, `src/cri.rs`)**: Maps external `RuntimeClass` requests across Tier 1 OCI, Tier 2A Firecracker, Tier 2B Cloud Hypervisor, and Tier 3 WASI 0.3 while rejecting unknown classes, untrusted OCI requests, `io_uring` on OCI/WASI, and enforcing `DiskCacheMode::Writeback` on MicroVMs alongside private-namespace `AllocateCotisRequest` translation.
- **Multi-Agent Harness & Zero-Drift Sync (`AGENTS.md`, `src/AGENTS.md`, `.agents/`, `scripts/sync-agents.sh`)**: Skills (`orchestrator-tier-mapping`, `tech-writer-docs`, `oss-governance-and-release`, `verify-and-release-gates`, `sync-agent-harness`), subagents (`isolation-tier-reviewer`, `tech-writer`, `release-governance-steward`, `verification-mutant-hunter`), and multi-IDE adapter projection.
- **OpenSSF Governance, Quality & Release Parity Gates (`scripts/verify.sh`, `scripts/release-check.sh`, `Cargo.toml`, `.sumex/pipeline.ts`, `.github/workflows/`)**: Enforced `[lints.clippy]` forbidding non-test `unwrap_used`/`expect_used`/`panic`/`dbg_macro`, SHA-pinned CI/DCO/CodeQL/Scorecard/SLSA workflows, `deny.toml`, [`uirapia.toml`](./uirapia.toml), [`fuzz/`](./fuzz) (`fuzz_tier_mapper_and_cri`), and `cargo mutants` gate enforcement.

### Fixed

- **Wave A Hardening & Release Tag Alignment (`#2`, `#3`)**: Enforced SPIFFE SAN pinning and fail-closed TLS/CRI input validation in `BoasabaClient`, pinned `.github/workflows/release.yml` sibling `fike/quatiara` checkout to matching release tags, and validated `97.01%` workspace line coverage with Uirapia v0.3.0 (`0` findings, SARIF 2.1.0, CycloneDX 1.6 SBOM, OpenVEX v0.2.0).
