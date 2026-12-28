---
name: tech-writer-docs
description: "Reviews and updates boasaba README.md and rustdoc documentation, validating TierMapper/CRI parity, fail-closed guarantees, and links to ibitus-os docs."
license: Apache-2.0
---

# `boasaba` Technical Writing & Adapter Sync

<!-- SPDX-License-Identifier: Apache-2.0 -->

## Workflow

1. **Inspect Crate Ground Truth First:**
   - Read `Cargo.toml`, `src/lib.rs`, `src/tier_mapper.rs`, `src/cri.rs`, and `src/client.rs` before editing prose or API examples.
   - Verify no `ibitus-os` host crates appear in `Cargo.toml` and confirm exact type names (`CotisTier`, `DiskCacheMode`, `TierMapper`, `WorkloadClass`, `DefaultCriTranslator`).

2. **Enforce Boundary & Fail-Closed Accuracy:**
   - Explicitly document that untrusted workloads and `io_uring` requests fail closed or elevate out of `CotisTier::Oci`, unknown runtime classes are rejected, and MicroVMs default to `DiskCacheMode::Writeback`.
   - Separate verified PoC-1 unit/translation guarantees from planned Phase 3 end-to-end execution via `ocad`.

3. **Keep Cross-Repo Links & Rustdoc Synchronized:**
   - Keep `README.md` linked accurately to `https://fike.github.io/ibitus-os/docs/how-to/external-orchestrators-boasaba.html` and `https://github.com/fike/quatiara`.
   - Ensure `cargo doc --no-deps` builds cleanly with zero broken intra-doc links or warnings.

4. **Verify Before Finishing:**
   ```bash
   ./scripts/test-sync-agents.sh
   cargo test --workspace --locked
   cargo doc --no-deps
   uirapia scan .
   ```
