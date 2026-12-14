# Boasaba Roadmap

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Phase 0–1 — Contract Mapping Foundation (Current)
- [x] Fail-closed `TierMapper` enforcing OCI trust, `io_uring`, and MicroVM `WRITEBACK` invariants
- [x] External sandbox translation (`ExternalSandboxRequest` -> `quatiara::v0::AllocateCotisRequest`)

## Phase 3 — Production CRI / Nomad Bridges
- Implement gRPC Kubernetes CRI `RuntimeService` / `ImageService` adapter backed by `oquenad` mTLS client (`quatiara::v0::{CotisServiceClient, StorageServiceClient}`)
- Implement Nomad task driver plugin using identical `TierMapper` guardrails
