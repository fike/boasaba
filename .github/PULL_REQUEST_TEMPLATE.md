<!-- SPDX-License-Identifier: Apache-2.0 -->

## Linked Issue

Closes #

## Summary

- Describe the orchestrator bridge or tier mapping change concisely.
- Confirm zero coupling to `ibitus-os` internal crates.

## Verification Checklist

- [ ] Commits are signed off with Developer Certificate of Origin (`git commit -s`)
- [ ] `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` pass locally
- [ ] `cargo test --workspace --locked` and line coverage (`>= 80%`) pass locally
- [ ] `cargo deny check` and `uirapia scan .` report zero violations or findings
