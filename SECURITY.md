# Security Policy

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Boasaba** translates untrusted external orchestrator manifests (Kubernetes RuntimeClass / CRI requests, Nomad task specs) into Protobuf `ibitus.v0.CotisSpec` (Rust `quatiara::v0::CotisSpec`) allocations. Flaws in runtime-tier mapping or durability guards could weaken isolation guarantees and are treated as **P0 priorities**.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.2.x` / `main` | Yes |

## Coordinated Vulnerability Disclosure (CVD)

**Do not open public GitHub issues for suspected security vulnerabilities.**

Please report vulnerabilities privately via **[GitHub Security Advisories (Private Vulnerability Reporting)](https://github.com/fike/boasaba/security/advisories/new)**, including:
1. Affected module (`tier_mapper`, `cri`, `client`).
2. Minimal reproduction request bypassing tier isolation, `io_uring` gating, `DiskCacheMode::Writeback`, Ed25519 provenance attestation, or TLS 1.3 mTLS / SPIFFE SAN pinning.
3. Impact assessment.

### Response Targets (OpenSSF Best Practices)
- **Acknowledgement:** within **48 hours**.
- **Triage & Severity Confirmation:** within **5 business days**.
- **Fix & Coordinated Advisory / CVE Publication:** target **14–30 days**.

## In-Scope Security Invariants

- **Strict Tier Isolation:** Untrusted workloads and `io_uring` workloads cannot map to `COTIS_TIER_OCI`.
- **Fail-Closed RuntimeClass Mapping:** Unknown runtime classes return errors rather than falling back to shared-kernel containers.
- **MicroVM Write Durability:** All MicroVM allocations enforce `DISK_CACHE_MODE_WRITEBACK` (or stricter) by default.
- **Ed25519 Provenance Attestation Forwarding:** Trusted Tier-1 OCI requests require a valid, clock-bounded, digest-pinned Ed25519 provenance envelope forwarded in `CotisSpec.trust_attestation`.
- **mTLS Transport & SPIFFE Pinning:** `BoasabaClient` enforces TLS 1.3 mutual authentication and exact `oquenad` SPIFFE SAN pinning over HTTPS and UDS transports.
