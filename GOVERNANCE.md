# Project Governance (`GOVERNANCE.md`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

**Boasaba** (from Old Tupi *boasaba*, meaning "bridge") provides optional external orchestrator bridges (Kubernetes CRI, Nomad) targeting IbitusOS nodes strictly through [`quatiara`](https://github.com/fike/quatiara) APIs. It is governed in alignment with **The Apache Way** and **OpenSSF Best Practices**.

## 1. Mission & Non-Negotiable Principles

1. **Apache-2.0 Open Source:** All adapter code, tests, and documentation are licensed under the [Apache License, Version 2.0](./LICENSE).
2. **Principle of Least Awareness:** `boasaba` MUST depend ONLY on `quatiara` contracts (plus standard crypto/transport crates) and NEVER link against `ibitus-os` internal crates (`tecus`, `ibitus-cotis-rt`, `ipisd`, `oquenad`, `pisasud`, `arond`, `pisand`, `ocad`, `maiand`, `ibctl`).
3. **Fail-Closed Tier Mapping:** Unknown runtime classes, untrusted workloads attempting Tier 1 OCI execution, and `io_uring` workloads on Tier 1 OCI or Tier 3 WASI are unconditionally rejected.
4. **Safe Rust Only:** Enforces `#![forbid(unsafe_code)]`.

## 2. Governance & Quality Gates

- **Lead Maintainer (`@fike`):** Holds final tie-breaking decision authority on releases and security advisories.
- **DCO Sign-Off:** Commits must be signed off (`git commit -s`).
- **Mandatory Quality Gates:** `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked`, `cargo deny check`, line coverage `>= 80%`, and `uirapia scan .`.
