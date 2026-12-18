# Changelog

<!-- SPDX-License-Identifier: Apache-2.0 -->

All notable changes to Boasaba are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-18

### Added

- **Live mTLS `BoasabaClient` Bridge (`src/client.rs`, `tests/mtls_bridge.rs`)**: Added TLS 1.3 mutual-TLS gRPC client (`unix://` and `https://`) driving `quatiara.v0.CotisService` sandbox lifecycle RPCs (`AllocateCotis`, `StartCotis`, `StopCotis`, `FreeCotis`, `ListCotes`) while maintaining zero dependencies on `ibitus-os` crates (`97.01%` line coverage, `22` mutants / `0` missed).
- **Fail-Closed Tier Mapper & CRI Translator (`src/tier_mapper.rs`, `src/cri.rs`)**: Maps external `RuntimeClass` requests across Tier 1 OCI, Tier 2A Firecracker, Tier 2B Cloud Hypervisor, and Tier 3 WASI 0.3 while rejecting unknown classes, untrusted OCI requests, `io_uring` on OCI/WASI, and enforcing `DiskCacheMode::Writeback` on MicroVMs alongside private-namespace `AllocateCotisRequest` translation.
- **Multi-Agent Harness & Zero-Drift Sync (`AGENTS.md`, `src/AGENTS.md`, `.agents/`, `scripts/sync-agents.sh`)**: Skills (`orchestrator-tier-mapping`, `tech-writer-docs`, `oss-governance-and-release`, `verify-and-release-gates`, `sync-agent-harness`), subagents (`isolation-tier-reviewer`, `tech-writer`, `release-governance-steward`, `verification-mutant-hunter`), and multi-IDE adapter projection.
- **OpenSSF Governance, Quality & Release Parity Gates (`scripts/verify.sh`, `scripts/release-check.sh`, `Cargo.toml`, `.sumex/pipeline.ts`, `.github/workflows/`)**: Enforced `[lints.clippy]` forbidding non-test `unwrap_used`/`expect_used`/`panic`/`dbg_macro`, SHA-pinned CI/DCO/CodeQL/Scorecard/SLSA workflows, `deny.toml`, [`uirapia.toml`](./uirapia.toml), [`fuzz/`](./fuzz) (`fuzz_tier_mapper_and_cri`), and `cargo mutants` gate enforcement.

### Fixed

- **Wave A Hardening & Release Tag Alignment (`#2`, `#3`)**: Enforced SPIFFE SAN pinning and fail-closed TLS/CRI input validation in `BoasabaClient`, pinned `.github/workflows/release.yml` sibling `fike/quatiara` checkout to matching release tags, and validated `97.01%` workspace line coverage with Uirapia v0.3.0 (`0` findings, SARIF 2.1.0, CycloneDX 1.6 SBOM, OpenVEX v0.2.0).
