# Boasaba

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Boasaba** *(from Old Tupi **boasaba** — **"bridge"**)* is the optional external orchestrator bridge (Kubernetes CRI / Nomad) for **IbitusOS**, implemented in **Rust 2024** (`#![forbid(unsafe_code)]`) under **Apache-2.0**.

> **What is IbitusOS?** An immutable, zero-root, API-first distributed server operating system where workloads run inside isolated compartments called **Cotes** (singular **Cotis**) managed over post-quantum TLS 1.3 **mTLS** (mutual TLS, authenticating both client and server) gRPC APIs instead of SSH or host shells.

- **Portal:** [https://fike.github.io/ibitus-os/](https://fike.github.io/ibitus-os/) · **5-Min Intro:** [IbitusOS in 5 Minutes](https://fike.github.io/ibitus-os/docs/tutorials/ibitusos-in-5-minutes.html) · **Docs Guide:** [Connecting External Orchestrators via Boasaba](https://fike.github.io/ibitus-os/docs/how-to/external-orchestrators-boasaba.html)

---

## Principle of Least Awareness Boundary

In strict compliance with [`ADR-0001`](https://github.com/fike/quatiara/blob/main/docs/adr/ADR-0001-hybrid-four-repo-topology.md), `boasaba` depends on [`quatiara`](https://github.com/fike/quatiara) (the shared contracts and Cedar policy library, pinned at `tag = "v0.3.0"` in [`Cargo.toml`](./Cargo.toml)) alongside standard Rust transport/crypto libraries (`aws-lc-rs`, `rustls`, `tonic`, `serde`, `serde_json`, `thiserror`, `base64`)—and **never** imports or links [`ibitus-os`](https://github.com/fike/ibitus-os) internals. IbitusOS nodes remain sovereign over local resources without learning cluster-scheduler schemas.

> **Current Implementation Scope (`v0.3.0`):** `boasaba` ships **both** a **Rust library crate** and the **`boasaba-cri` Kubernetes CRI v1 UDS daemon** (`src/bin/boasaba-cri.rs`) speaking `ibitus.v0` (`quatiara::v0`) over PQ-TLS 1.3 mTLS (`87.59%` line coverage, `31/0` `tier_mapper.rs`/`skew.rs` mutants caught):
> - **Included (`v0.3.0`):** Fail-closed `TierMapper`, `DefaultCriTranslator` (`OrchestratorBridge` trait, Ed25519 `trust_attestation` v2, `quatiara::validation` parity), LibFuzzer target (`fuzz/fuzz_targets/fuzz_tier_mapper_and_cri.rs`), `BoasabaClient` (`src/client.rs`), and **`boasaba-cri`** (CRI v1 `RuntimeService` + `ImageService` over hardened `0600` `SO_PEERCRED` UDS, loopback streaming bridge for `exec`/`attach`/`port-forward`, `0600` `cri-state.json` restart persistence, 10 s SVID/CA hot-reload, lazy HTTP/2 reconnect on `oquenad` restart, digest extraction in `PullImage`, dedicated `StorageService.RemoveImage`, and `v0.2.0 <-> v0.3.0` protocol skew handling).
> - **Planned (`v0.4.0+`):** Nomad task driver plugin, `boasaba-capi`, full Sonobuoy conformance, and general-availability Tier 2/3 runtime wiring inside `ocad` (see [`ROADMAP.md`](./ROADMAP.md)).

### `boasaba` vs. `ibctl` — When to Choose Which

| Need | Use | Why |
| :--- | :--- | :--- |
| Automated scheduler integration (Kubernetes CRI / library embedding) | **`boasaba` / `boasaba-cri`** | Library crate (`TierMapper`, `OrchestratorBridge`, `BoasabaClient`) plus CRI v1 UDS daemon speaking least-privilege Cedar role `orchestrator` |
| Human Day-2 ops, OTA, doctor, networking, attestation, Debug PTY | **`ibctl`** (CLI binary) | Covers all 7 `ibitus.v0` services, contexts, `--nodes` fan-out, and interactive PTYs |

---

## For Operators: Running & Troubleshooting `boasaba-cri`

`boasaba-cri` listens on a hardened UNIX Domain Socket (`0600`, symlink-refusing, optional `SO_PEERCRED` UID check via `--allowed-peer-uid`), connects lazily to `oquenad` over PQ-TLS 1.3 mTLS with 10-second SVID/CA file hot-reload and automatic reconnect, and exposes a loopback-only HTTP/1.1 streaming bridge for `exec`, `attach`, and `port-forward`.

### CLI Usage & Flags (`src/bin/boasaba-cri.rs`)

```bash
boasaba-cri \
  --endpoint https://127.0.0.1:7443 \
  --sni localhost \
  --ca-cert /etc/boasaba/ca.pem \
  --client-cert /etc/boasaba/orchestrator.pem \
  --client-key /etc/boasaba/orchestrator.key \
  --trust-domain ibitus.internal \
  --listen /run/boasaba/cri.sock \
  --streaming-addr 127.0.0.1:0 \
  --state-dir /var/lib/boasaba \
  --allowed-peer-uid 1000
```

| Flag | Default | Purpose & Validation Rules |
| :--- | :--- | :--- |
| `--endpoint <URL>` | *(required)* | `oquenad` PQ-TLS 1.3 mTLS endpoint (`https://host:port` or `unix:///...`) |
| `--ca-cert <PATH>` | *(required)* | PEM CA root bundle for server verification (hot-reloaded every 10 s) |
| `--client-cert <PATH>` | *(required)* | Client X.509-SVID PEM certificate (e.g., `spiffe://<DOMAIN>/role/operator/cri` or `orchestrator`; hot-reloaded every 10 s) |
| `--client-key <PATH>` | *(required)* | Client X.509-SVID private key PEM (hot-reloaded every 10 s) |
| `--trust-domain <DOMAIN>` | *(required)* | Expected SPIFFE trust domain (pins `spiffe://<DOMAIN>/system/oquenad`) |
| `--listen <PATH\|unix://PATH>` | `/run/boasaba/cri.sock` | CRI v1 UDS socket path; **must be absolute** (refuses symlinks/non-sockets, publishes `0600`) |
| `--sni <HOST>` | *(derived from endpoint)* | Optional TLS SNI hostname override |
| `--spiffe-only` | `false` | Verify peer strictly via SPIFFE URI SAN (`ServerVerificationMode::SpiffeOnly`, for pure URI-SAN SPIRE SVIDs without DNS/IP SANs) |
| `--trust-anchor <KID=BASE64_32B_KEY>` | *(repeatable)* | Ed25519 Tier-1 `trust_attestation` public key (32-byte raw key, standard Base64; repeatable for key rotation) |
| `--default-runtime-handler <HANDLER>` | `ibitus-firecracker` | Default `RuntimeClass` when omitted by `kubelet` |
| `--streaming-addr <LOOPBACK:PORT>` | `127.0.0.1:0` | Loopback-only HTTP/1.1 streaming bridge (`exec`/`attach`/`port-forward`); non-loopback IPs are rejected |
| `--state-dir <DIR>` | *(none)* | **Absolute** directory persisting `cri-state.json` atomically at `0600` (max `4 MiB`; refuses symlinks) |
| `--allowed-peer-uid <UID>` | *(disabled / any local peer)* | Enforces kernel `SO_PEERCRED` peer UID matching `0` or `<UID>` on the CRI UDS |
| `--help` \| `-h`, `--version` \| `-V` | — | Print usage or `boasaba-cri 0.3.0` and exit |

### CRI Pod & Container Annotations

When `kubelet` invokes `RunPodSandbox` or `CreateContainer`, `boasaba-cri` honors these optional annotations:
- `ibitus.io/image`: Overrides the default sandbox pause image reference (`oci://registry.internal/ibitus-pause@sha256:0000...`).
- `ibitus.io/command`: Overrides the default sandbox entrypoint (`/usr/libexec/ibitus/ibitus-cotis-probe`).
- `ibitus.io/trust-attestation-b64`: Base64-encoded JSON `TrustAttestationEnvelope` (`version = 2`, TTL <= `15 min`, clock skew <= `30 s`) required for Tier 1 OCI (`ibitus-oci` / `youki`) sandboxes and containers.

### Security, Digest Pinning & `v0.2.0 <-> v0.3.0` Skew Guarantees

- **Digest-pinned OCI pulls (`PullImage`):** `boasaba-cri` validates `image_ref`, rejects unsupported digest algorithms (e.g. `@sha512:...`) or malformed `@sha256:` digests with `InvalidArgument`, and extracts lowercase 64-hex `@sha256:` digests cleanly without duplicating `sha256:`. On `v0.3.0` `pisasud`, pulls without a pinned `@sha256:...` digest fail closed with `InvalidArgument`.
- **Single-image removal (`RemoveImage`):** Invokes `StorageService.RemoveImage` directly and never triggers `PruneImages`.
- **Hardened streaming bridge:** Mints single-use 32-byte CSPRNG hex tokens (`60 s` TTL, max `256` active tokens, max `64` concurrent streams); wrong-route probes burn the token, and real `ExecCotis`/`AttachCotis`/`PortForwardCotis` failures return `501 Not Implemented` or `502 Bad Gateway` (never silent `200 OK`).
- **`v0.2.0 <-> v0.3.0` protocol skew:** Calls requiring `v0.3.0` `oquenad` RPCs (`ExecCotis`, `AttachCotis`, `PortForwardCotis`, `GetCotisStats`, `ListCotisStats`, `RemoveImage`, `GetHardwareInventory`, `GetTopology`, and `CreateContainer` `parent_cotis_id` echo) return actionable `Unimplemented` errors referencing `IbitusOS >= v0.3.0`. `ImageFsInfo` falls back cleanly from `GetStorageDiskUsage` to `GetStatePartitionStatus` on `v0.2.0` nodes.
- **Live `critest v1.32.0`:** `2/2` non-pull `Runtime info` conformance tests PASS against live `oquenad`/`ocad`/`pisasud`; unpinned `Image Manager` specs are intentionally rejected by the mandatory SHA-256 digest invariant.

### Step-by-Step Operator Checklist (Deploying `boasaba-cri`)

1. **Provision identity & trust materials:**
   - [ ] Obtain the node CA bundle (`ca.pem`), an `orchestrator`-authorized client X.509-SVID (`orchestrator.pem` + `orchestrator.key`) within the node's SPIFFE trust domain, and the Ed25519 Tier-1 CI public key(s) (`<KID>=<BASE64_32B_KEY>`) matching `ocad`'s `--trust-attestation-anchors`.
   - [ ] Verify the node's `oquenad` endpoint (`https://<host>:7443` or `unix:///run/ibitus/oquenad.sock`) is reachable and exposes `spiffe://<trust_domain>/system/oquenad` (pass `--spiffe-only` if `oquenad` uses a pure URI-SAN SPIRE SVID without DNS/IP SANs).
2. **Prepare runtime directories with strict permissions:**
   - [ ] Create `--state-dir` (e.g., `/var/lib/boasaba`, mode `0700`, owned by the `boasaba-cri` service user, never a symlink) so `cri-state.json` (`0600`) survives daemon restarts.
   - [ ] Determine the `kubelet` UID and pass `--allowed-peer-uid <KUBELET_UID>` so kernel `SO_PEERCRED` rejects all local non-root/non-kubelet peers on `--listen`.
3. **Start `boasaba-cri` and verify CRI readiness:**
   - [ ] Launch `boasaba-cri` with the flags above (omit `--sni` unless routing through a proxy/tunnel whose endpoint hostname differs from the server cert SAN).
   - [ ] Confirm CRI `Version` and `Status` report `RuntimeReady=true` and `NetworkReady=true` (for example via `crictl --runtime-endpoint unix:///run/boasaba/cri.sock info`).
4. **Operate & rotate keys without downtime:**
   - [ ] Rotate client SVIDs or CA bundles by atomically replacing `--client-cert`/`--client-key`/`--ca-cert` on disk; `boasaba-cri` reloads them within 10 seconds without dropping existing connections.
   - [ ] Rotate Tier-1 `trust_attestation` keys by passing both old and new `--trust-anchor <KID=BASE64_32B_KEY>` flags across nodes before switching CI signers, then removing the retired `KID` after the maximum `15 min` envelope TTL elapses.
   - [ ] If a `v0.2.0` node returns `UNIMPLEMENTED` for stats, exec/attach/port-forward, `RemoveImage`, or Nested Cotes (`parent_cotis_id` dropped), upgrade the target node to `IbitusOS >= v0.3.0`.

---

## For Developers: Library Quickstart (`BoasabaClient` & `TierMapper`)

### Crate Module Map

| Module / Binary | Responsibility |
| :--- | :--- |
| `src/tier_mapper.rs` | Fail-closed `TierMapper::map` / `map_verified`, `RuntimeClassRequest`, `WorkloadClass`, `VerifiedTrustProof`, resource bounds |
| `src/cri.rs` | `OrchestratorBridge`, `DefaultCriTranslator`, `TrustAttestationSigner`, `TrustedWorkloadVerifier`, `ExternalSandboxRequest`, `ExternalMount`, `quatiara::validation` enforcement |
| `src/client.rs` | `BoasabaClient` (PQ-TLS 1.3 mTLS via `quatiara::transport`, atomic `AllocateCotis` + `StartCotis` rollback, `v0.3.0` stats/exec/storage/hardware RPCs) |
| `src/cri_v1/` | CRI v1 `RuntimeService` & `ImageService` (`service.rs`), loopback streaming bridge (`streaming.rs`), `v0.2.0 <-> v0.3.0` skew classification (`skew.rs`), `SO_PEERCRED` UDS listener (`mod.rs`) |
| `src/bin/boasaba-cri.rs` | Standalone `boasaba-cri` CLI parser, SVID/CA hot-reloader, and graceful `SIGTERM`/`SIGINT` server lifecycle |

### Minimal Rust Quickstart (`BoasabaClient`)

```rust
use boasaba::{
    BoasabaClient, BoasabaEndpoint, ExternalSandboxRequest, MtlsClientMaterials,
    RuntimeClassRequest, TransportTimeouts, TrustAttestationSigner, build_mtls_client_config,
};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
// 1. Sign a Tier-1 provenance envelope (or use a pre-signed envelope from CI)
let signer = TrustAttestationSigner::generate()?
    .with_kid("ci-key-1")?
    .with_scope("node-01")?;
let mut req = ExternalSandboxRequest {
    sandbox_id: "web-01".into(),
    image_ref: "oci://registry.internal/web@sha256:0000000000000000000000000000000000000000000000000000000000000000".into(),
    command: vec!["/usr/bin/web".into()],
    env: Default::default(),
    runtime: RuntimeClassRequest {
        runtime_class: "ibitus-oci".into(),
        trusted_workload: true,
        requires_io_uring: false,
        disk_cache_mode: None,
        memory_max_bytes: 128 * 1024 * 1024,
        pids_max: 64,
        cpu_quota_micros: None,
        cpu_period_micros: None,
        io_weight: None,
    },
    workload_spiffe_uri: Some("spiffe://ibitus.internal/workload/web-01".into()),
    mounts: vec![],
    trust_attestation_b64: None,
};
req.trust_attestation_b64 = Some(signer.sign(&req)?);

// 2. Connect over PQ-TLS 1.3 mTLS and allocate + start atomically
let materials = MtlsClientMaterials::from_pem_files("ca.pem".as_ref(), "orch.pem".as_ref(), "orch.key".as_ref())?;
let tls = build_mtls_client_config(&materials, "ibitus.internal")?;
let endpoint = BoasabaEndpoint::parse("https://127.0.0.1:7443")?;
let client = BoasabaClient::connect(&endpoint, tls, Some("localhost"), TransportTimeouts::default())
    .await?
    .with_trust_verifier(signer.verifier()?);

let record = client.run_pod_sandbox(&req).await?;
println!("started cotis {}", record.cotis_id);
# Ok(())
# }
```

> **Rollback semantics (`BoasabaClientError::RollbackFailed`):** `run_pod_sandbox` executes `AllocateCotis` then `StartCotis`. If `StartCotis` fails, it attempts best-effort `StopCotis` followed by `FreeCotis` and verifies `removed == true`; if cleanup also fails, it surfaces `RollbackFailed { start_error, rollback_error }` instead of swallowing the leaked Cotis. Custom schedulers can implement the `OrchestratorBridge` trait (`src/cri.rs`) directly.

---

## Fail-Closed Tier Mapping (`TierMapper::map_verified`)

![IbitusOS Fail-Closed Multi-Tier Cotis Admission and Isolation Architecture](./docs/assets/multi-tier-cotis-isolation.svg)

`TierMapper::map(req)` calls `map_verified(req, None)` and **always rejects** Tier 1 OCI with `MapperError::UnverifiedTrustedWorkload`—even when `trusted_workload == true`. Callers must verify an Ed25519 envelope via `TrustedWorkloadVerifier` (or `DefaultCriTranslator::with_verifier(...)` / `DefaultCriTranslator::with_trust_verifier(...)`) to mint a `VerifiedTrustProof`.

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

- **Statement coverage:** `87.59%` lines (`83.40%` regions, `78.34%` functions) across library, `boasaba-cri`, and `cri_v1` conformance tests (`cargo-llvm-cov`)
- **Mutation testing:** `tier_mapper.rs` + `cri_v1/skew.rs`: `31/0` viable caught (`100%`)
- **AppSec scan:** `0` findings (`uirapia scan . --git-history=auto`)

```bash
# Recommended unified pre-PR gate:
./scripts/verify.sh --strict

# Pre-release OpenSSF, link, coverage, SBOM/SARIF & tag parity gate:
./scripts/release-check.sh --tag v0.3.0

# Or run individual checks:
./scripts/test-sync-agents.sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --manifest-path fuzz/Cargo.toml --bins -- -D warnings
cargo test --workspace --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo mutants --in-place --no-shuffle --timeout 30
cargo deny check
cargo deny --manifest-path fuzz/Cargo.toml check
cargo llvm-cov --workspace --summary-only --fail-under-lines 80
uirapia scan . --git-history=auto
```

### Developer & Contributor Checklist

- [ ] Preserve `ADR-0001`: depend only on `quatiara` (`tag = "v0.3.0"`), never on `ibitus-os` crates.
- [ ] Enforce `#![forbid(unsafe_code)]` and zero production `unwrap`/`expect`/`panic`/`dbg!` calls.
- [ ] Keep `README.md`, rustdoc, and [`CONTRIBUTING.md`](./CONTRIBUTING.md) aligned with `src/bin/boasaba-cri.rs`, `src/client.rs`, `src/cri.rs`, and `src/tier_mapper.rs`.
- [ ] Run `./scripts/verify.sh --strict` and `./scripts/release-check.sh --tag v0.3.0` before signing commits (`git commit -s -S`). See [`CONTRIBUTING.md`](./CONTRIBUTING.md) for full details.

The speculative CI DAG lives in [`.sumex/pipeline.ts`](./.sumex/pipeline.ts) with AppSec policy in [`uirapia.toml`](./uirapia.toml).

## License

Licensed under the [Apache License, Version 2.0](./LICENSE). See [`NOTICE`](./NOTICE), [`SECURITY.md`](./SECURITY.md), [`GOVERNANCE.md`](./GOVERNANCE.md), and [`AGENTS.md`](./AGENTS.md).
