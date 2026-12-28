---
name: orchestrator-tier-mapping
description: "Workflow for extending Kubernetes CRI or Nomad translation in Boasaba while preserving fail-closed tier isolation and MicroVM write durability."
license: Apache-2.0
---

# Orchestrator Tier Mapping & CRI Bridge (`boasaba`)

1. Confirm the target node RPC exists in [`quatiara`](https://github.com/fike/quatiara) (`proto/ibitus/v0/`). Never link `ibitus-os` crates directly.
2. Enforce fail-closed handling for every new `RuntimeClass` alias or workload capability flag in `src/tier_mapper.rs`.
3. Ensure MicroVM allocations default to `DiskCacheMode::Writeback` and reject `DiskCacheMode::Unspecified`.
4. Add unit tests + fuzz coverage in `fuzz/fuzz_targets/fuzz_tier_mapper_and_cri.rs`, then run:
   `cargo test --workspace --locked`
   `cargo mutants --in-place --no-shuffle --timeout 30`
