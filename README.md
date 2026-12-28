# Boasaba

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Boasaba** *(from Old Tupi **boasaba** — **"bridge"**)* is the optional external orchestrator bridge (Kubernetes CRI / Nomad) for **IbitusOS**, implemented in **Rust 2024** (`#![forbid(unsafe_code)]`) under **Apache-2.0**.

> **What is IbitusOS?** An immutable, zero-root, API-first distributed server operating system where workloads run inside isolated compartments called **Cotes** (singular **Cotis**) managed over post-quantum TLS 1.3 **mTLS** (mutual TLS, authenticating both client and server) gRPC APIs instead of SSH or host shells.

- **Portal:** [https://fike.github.io/ibitus-os/](https://fike.github.io/ibitus-os/) · **5-Min Intro:** [IbitusOS in 5 Minutes](https://fike.github.io/ibitus-os/docs/tutorials/ibitusos-in-5-minutes.html) · **Docs Guide:** [Connecting External Orchestrators via Boasaba](https://fike.github.io/ibitus-os/docs/how-to/external-orchestrators-boasaba.html)

---

## Principle of Least Awareness Boundary

In strict compliance with [`ADR-0001`](https://github.com/fike/quatiara/blob/main/docs/adr/ADR-0001-hybrid-four-repo-topology.md), `boasaba` depends on [`quatiara`](https://github.com/fike/quatiara) (the shared contracts and Cedar policy library, pinned at `v0.2.0`) alongside standard Rust transport/crypto libraries (`aws-lc-rs`, `rustls`, `tonic`, `serde`, `serde_json`, `thiserror`, `base64`)—and **never** imports or links [`ibitus-os`](https://github.com/fike/ibitus-os) internals. IbitusOS nodes remain sovereign over local resources without learning cluster-scheduler schemas.

> **Current Implementation Scope (`v0.2.0`):** `boasaba` is a Rust library crate providing the stateless fail-closed `TierMapper`, `DefaultCriTranslator` (`AllocateCotisRequest` builder with Ed25519 `trust_attestation` verification/forwarding and shared `quatiara::validation` parity), LibFuzzer target, and the live **TLS 1.3 mTLS** `BoasabaClient` (`src/client.rs`, `93.43%` workspace line coverage, `181/221` mutants caught) speaking Protobuf service `ibitus.v0.CotisService` (Rust module `quatiara::v0`) to `oquenad`/`ocad`. Tier 2 Firecracker/Cloud Hypervisor MicroVMs and Tier 3 WASI 0.3 execution inside `ocad` remain scheduled for Phase 3.

---

## Fail-Closed Tier Mapping (`TierMapper::map_verified`)

![IbitusOS Fail-Closed Multi-Tier Cotis Admission and Isolation Architecture](./docs/assets/multi-tier-cotis-isolation.svg)

`TierMapper::map(req)` calls `map_verified(req, None)` and **always rejects** Tier 1 OCI with `MapperError::UnverifiedTrustedWorkload`—even when `trusted_workload == true`. Callers must verify an Ed25519 envelope via `TrustedWorkloadVerifier` (or `DefaultCriTranslator::with_trust_verifier(...)`) to mint a `VerifiedTrustProof`.

| `runtime_class` | `WorkloadClass` | `quatiara::v0::CotisTier` | Security & Durability Guarantees |
| :--- | :--- | :--- | :--- |
| `ibitus-oci`, `youki` | `TrustedFirstParty` | `CotisTier::Oci` (`Oci`) | Requires `VerifiedTrustProof` (`map_verified`); refuses `trusted_workload == false`, `requires_io_uring == true`, or any `disk_cache_mode` |
| `ibitus-firecracker`, `firecracker` | `UntrustedEphemeral` | `CotisTier::MicrovmEphemeral` (`MicrovmEphemeral`) | KVM isolation; enforces `Writeback` or stricter block durability |
| `ibitus-ch`, `cloud-hypervisor` | `StatefulMultiTenant` | `CotisTier::MicrovmStateful` (`MicrovmStateful`) | Low p99 tail latency, hotplug, VFIO, `virtio-fs` DAX (no 9P) |
| `ibitus-wasi`, `wasi-0.3` | `WasiCapability` | `CotisTier::WasiCapability` (`WasiCapability`) | Zero ambient authority (`ibitus:cotis@0.1.0`); refuses `io_uring` or any `disk_cache_mode` |
| Any unrecognized string | — | **Rejected** | Fails closed with `MapperError::UnknownRuntimeClass` |

Additionally, `DefaultCriTranslator::translate_allocate` **fails closed** (`BridgeError::InvalidMount`) when `virtio_fs_dax == true` on a writable (`read_only == false`) mount or non-MicroVM tier (it never silently clears `virtio_fs_dax`), and validates optional workload SPIFFE URIs via `quatiara::spiffe::SpiffeId::parse`.

---

## Verification & Quality Gates

- **Statement coverage:** `93.43%` lines across `tier_mapper.rs`, `cri.rs`, and `client.rs` (`cargo-llvm-cov`)
- **Mutation testing:** `181/221` mutants caught in `v0.2.0` (`cargo mutants --in-place --no-shuffle --timeout 30`)
- **AppSec scan:** `0` findings (`uirapia scan .`)

```bash
# Recommended unified pre-PR gate:
./scripts/verify.sh --strict

# Or run individual checks:
./scripts/test-sync-agents.sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path fuzz/Cargo.toml --bins -- -D warnings
cargo test --workspace --locked
cargo doc --workspace --no-deps
cargo mutants --in-place --no-shuffle --timeout 30
cargo deny check
cargo deny --manifest-path fuzz/Cargo.toml check
cargo llvm-cov --workspace --summary-only --fail-under-lines 80
uirapia scan . --git-history=auto
```

The speculative CI DAG lives in [`.sumex/pipeline.ts`](./.sumex/pipeline.ts) with AppSec policy in [`uirapia.toml`](./uirapia.toml).

## License

Licensed under the [Apache License, Version 2.0](./LICENSE). See [`NOTICE`](./NOTICE), [`SECURITY.md`](./SECURITY.md), [`GOVERNANCE.md`](./GOVERNANCE.md), and [`AGENTS.md`](./AGENTS.md).
