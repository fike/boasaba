# Boasaba

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Boasaba** *(from Old Tupi **boasaba** — **"bridge"**)* is the optional external orchestrator bridge (Kubernetes CRI / Nomad) for **IbitusOS**, implemented in **Rust 2024** (`#![forbid(unsafe_code)]`) under **Apache-2.0**.

- **Portal:** [https://fike.github.io/ibitus-os/](https://fike.github.io/ibitus-os/) · **Docs Guide:** [Connecting External Orchestrators via Boasaba](https://fike.github.io/ibitus-os/docs/how-to/external-orchestrators-boasaba.html)

---

## Principle of Least Awareness Boundary

In strict compliance with [`ADR-0001`](../quatiara/docs/adr/ADR-0001-hybrid-four-repo-topology.md), `boasaba` imports **only** [`quatiara`](../quatiara) (`serde`, `thiserror`) and never links or depends on [`ibitus-os`](../ibitus-os) internals. IbitusOS nodes remain sovereign over local resources without learning cluster-scheduler schemas.

> **Current Implementation Scope:** `boasaba` provides the stateless fail-closed `TierMapper`, `DefaultCriTranslator` (`AllocateCotisRequest` builder with Ed25519 `trust_attestation` verification/forwarding and shared `quatiara::validation` parity), LibFuzzer target, and the live **TLS 1.3 mTLS** `BoasabaClient` (`src/client.rs`, `92.98%` workspace line coverage) speaking `quatiara.v0.CotisService` to `oquenad`/`ocad`. Tier 2 Firecracker/Cloud Hypervisor VMMs and WASI 0.3 execution inside `ocad` remain scheduled for Phases 2–3.

---

## Fail-Closed Tier Mapping (`TierMapper::map`)

![IbitusOS Fail-Closed Multi-Tier Cotis Admission and Isolation Architecture](./docs/assets/multi-tier-cotis-isolation.svg)

| `runtime_class` | `WorkloadClass` | `quatiara::v0::CotisTier` | Security & Durability Guarantees |
| :--- | :--- | :--- | :--- |
| `ibitus-oci`, `youki` | `TrustedFirstParty` | `CotisTier::Oci` (`Oci`) | Refused when `trusted_workload == false` or `requires_io_uring == true` |
| `ibitus-firecracker`, `firecracker` | `UntrustedEphemeral` | `CotisTier::MicrovmEphemeral` (`MicrovmEphemeral`) | KVM isolation; enforces `Writeback` or stricter block durability |
| `ibitus-ch`, `cloud-hypervisor` | `StatefulMultiTenant` | `CotisTier::MicrovmStateful` (`MicrovmStateful`) | Low p99 tail latency, hotplug, VFIO, `virtio-fs` DAX (no 9P) |
| `ibitus-wasi`, `wasi-0.3` | `WasiCapability` | `CotisTier::WasiCapability` (`WasiCapability`) | Zero ambient authority (`ibitus:cotis@0.1.0`); refuses `io_uring` |
| Any unrecognized string | — | **Rejected** | Fails closed with `MapperError::UnknownRuntimeClass` |

Additionally, `DefaultCriTranslator::translate_allocate` enables `virtio_fs_dax` strictly when `m.read_only && m.virtio_fs_dax` holds and validates optional workload SPIFFE URIs via `quatiara::spiffe::SpiffeId::parse`.

---

## Verification & Quality Gates

- **Statement coverage:** `92.98%` lines across `tier_mapper.rs`, `cri.rs`, and `client.rs` (`cargo-llvm-cov`)
- **Mutation testing:** scheduled via `cargo mutants --in-place --no-shuffle --timeout 30` (run against the full crate to track surviving boundary mutants)
- **AppSec scan:** `0` findings (`uirapia scan .`)

```bash
./scripts/test-sync-agents.sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path fuzz/Cargo.toml --bins -- -D warnings
cargo test --workspace --locked
cargo mutants --in-place --no-shuffle --timeout 30
cargo deny check
cargo llvm-cov --workspace --summary-only --fail-under-lines 80
uirapia scan .
```

The speculative CI DAG lives in [`.sumex/pipeline.ts`](./.sumex/pipeline.ts) with AppSec policy in [`uirapia.toml`](./uirapia.toml).

## License

Licensed under the [Apache License, Version 2.0](./LICENSE). See [`NOTICE`](./NOTICE), [`SECURITY.md`](./SECURITY.md), [`GOVERNANCE.md`](./GOVERNANCE.md), and [`AGENTS.md`](./AGENTS.md).
