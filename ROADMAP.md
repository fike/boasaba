# Boasaba Roadmap

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Phase 0–1 — Contract Mapping & Live mTLS Client (`v0.1.0`–`v0.2.0`)
- [x] Fail-closed `TierMapper` enforcing OCI trust, `io_uring`, and MicroVM `WRITEBACK` invariants
- [x] External sandbox translation (`DefaultCriTranslator`: `ExternalSandboxRequest` -> `quatiara::v0::AllocateCotisRequest`) with Ed25519 `trust_attestation` envelope verification and forwarding (`CotisSpec.trust_attestation`)
- [x] Shared workload command, environment, and mount validation parity via `quatiara::validation`
- [x] Live TLS 1.3 mTLS `BoasabaClient` (`src/client.rs`) with SPIFFE SAN pinning over HTTPS and UDS (`unix:///`) speaking `ibitus.v0.CotisService` (Rust `quatiara::v0`)

## Phase 3 — Production CRI / Nomad Bridges (`v0.3.0+`)
- Implement gRPC Kubernetes CRI `RuntimeService` / `ImageService` adapter backed by `oquenad` mTLS client (`quatiara::v0::{CotisServiceClient, StorageServiceClient}`)
- Implement Nomad task driver plugin using identical `TierMapper` guardrails
