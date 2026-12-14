# Orchestrator Adapter Rules (`src/AGENTS.md`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Rules applying to `src/` in **Boasaba**:

1. **Physical Isolation from `ibitus-os`:** Never add `ipisd`, `oquenad`, `ocad`, `arond`, `pisand`, `maiand`, or `tecus` to `Cargo.toml`. Consume only `quatiara` node contracts.
2. **Fail-Closed RuntimeClass Mapping:** Unknown runtime class identifiers must return `MapperError::UnknownRuntimeClass`, never falling back to shared-kernel Tier 1 OCI.
3. **Trust & `io_uring` Enforcement:** Reject `trusted_workload == false` on Tier 1 OCI and reject `requires_io_uring == true` on Tier 1 OCI / Tier 3 WASI.
4. **MicroVM Write Durability (ADR-0006):** Default MicroVMs to `DiskCacheMode::Writeback` and reject `DiskCacheMode::Unspecified`.
5. **Safe Rust & Zero Surviving Mutants:** Enforce `#![forbid(unsafe_code)]`, 100% behavioral assertions killing `cargo mutants --in-place --no-shuffle --timeout 30`, and warning-free `fuzz/` targets.
