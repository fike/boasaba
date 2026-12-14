# Agent Guidelines (`boasaba`)

<!-- SPDX-License-Identifier: Apache-2.0 -->

`boasaba` bridges external cluster orchestrators to sovereign IbitusOS nodes via `quatiara`.

## Non-Negotiable Rules

1. **Physical Isolation:** NEVER add `ibitus-os` crates (`ipisd`, `oquenad`, `ocad`, `tecus`) as dependencies. Depend ONLY on `quatiara`.
2. **Fail-Closed Security Mappings:** Untrusted workloads and `io_uring` workloads must never map to `CotisTier::Oci`; unknown runtime classes must fail closed.
3. **No Unsafe Rust or Production Panics:** `boasaba` enforces `#![forbid(unsafe_code)]` plus `[lints.clippy]` denying `unwrap_used`, `expect_used`, `panic`, and `dbg_macro` outside tests.
4. **Multi-Agent Harness (`AGENTS.md`, `src/AGENTS.md`, `.agents/`):** Never hand-edit generated files (`CLAUDE.md`, `GEMINI.md`, `.claude/`, `.cursor/`, `.github/agents/`, `.github/copilot-instructions.md`, `.mcp.json`, `.vscode/mcp.json`). Run `./scripts/sync-agents.sh` after editing sources.
5. **Documentation Discipline (`README.md`, `src/` rustdoc):** Keep `README.md` and rustdoc synchronized with `src/tier_mapper.rs`, `src/cri.rs`, and `../ibitus-os/docs/how-to/external-orchestrators-boasaba.md`, preserving `boasaba`'s `quatiara`-only isolation boundary and fail-closed guarantees.
6. **Unified Gates Before Commit or Release:**
   - Pre-PR gate: `./scripts/verify.sh --strict` (SPDX headers, `shellcheck`, harness parity, `fmt`, anti-panic `clippy`, `fuzz-clippy`, `test --locked`, `RUSTDOCFLAGS="-D warnings" doc`, `deny`, `uirapia scan`)
   - Pre-release parity gate: `./scripts/release-check.sh --tag vX.Y.Z` (`>= 80%` coverage, SHA-pinned workflows, DCO history, link audit, SARIF / CycloneDX SBOM)
   - Deep mutation gate (`scheduled` in `.sumex/pipeline.ts`): `cargo mutants --in-place --no-shuffle --timeout 30`
7. **Git Hygiene:** Use Conventional Commits with DCO sign-off (`git commit -s`).
