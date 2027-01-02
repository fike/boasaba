# Boasaba Roadmap

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Phase 0–1 — Contract Mapping & Live mTLS Client (`v0.1.0`–`v0.2.0`)
- [x] Fail-closed `TierMapper` enforcing OCI trust, `io_uring`, and MicroVM `WRITEBACK` invariants
- [x] External sandbox translation (`DefaultCriTranslator`: `ExternalSandboxRequest` -> `quatiara::v0::AllocateCotisRequest`) with Ed25519 `trust_attestation` envelope verification and forwarding (`CotisSpec.trust_attestation`)
- [x] Shared workload command, environment, and mount validation parity via `quatiara::validation`
- [x] Live TLS 1.3 mTLS `BoasabaClient` (`src/client.rs`) with SPIFFE SAN pinning over HTTPS and UDS (`unix:///`) speaking `ibitus.v0.CotisService` (Rust `quatiara::v0`)

## Phase 3 — Production CRI / Nomad Bridges

### Shipped in `v0.3.0`
- [x] Standalone `boasaba-cri` CRI v1 UDS daemon (`src/bin/boasaba-cri.rs`) serving `runtime.v1.RuntimeService` and `runtime.v1.ImageService` over `SO_PEERCRED`-hardened `0600` UDS backed by `quatiara::v0::{CotisServiceClient, StorageServiceClient, NodeServiceClient}`
- [x] Loopback-only HTTP/1.1 CRI streaming bridge (`Exec`, `Attach`, `PortForward`) with single-use CSPRNG tokens (`STREAM_TOKEN_TTL = 60s`), `cri-state.json` (`0600`) restart persistence, 10 s SVID/CA hot-reload, and lazy reconnect on `oquenad` restart
- [x] `ImageService` hardening (`PullImage` SHA-256 digest extraction, dedicated `StorageService.RemoveImage`, `ImageFsInfo` via `GetStorageDiskUsage`) and `v0.2.0 <-> v0.3.0` `ibitus.v0` protocol skew classification (`src/cri_v1/skew.rs`)

### Planned (`v0.4.0+`)
- [ ] Implement Nomad task driver plugin using identical `TierMapper` guardrails
- [ ] Implement `boasaba-capi` Cluster API provider integration
- [ ] Full upstream Kubernetes Sonobuoy / `critest` conformance suite against live Tier 2 (`ibitus-firecracker`, `ibitus-ch`) and Tier 3 (`ibitus-wasi`) runtimes in `ocad`
