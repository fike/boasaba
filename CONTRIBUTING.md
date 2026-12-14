# Contributing to Boasaba

<!-- SPDX-License-Identifier: Apache-2.0 -->

Boasaba follows an **Issue-First**, **Test-Driven Development (TDD)** workflow.

## Mandatory Rules

- Never add a direct dependency on `ibitus-os` crates (`boasaba` communicates strictly via `quatiara` contracts).
- Sign off all commits with DCO (`git commit -s`) using Conventional Commits.

## Mandatory Local Verification (`.sumex/pipeline.ts`)

```bash
# Pre-PR unified gate (SPDX, shellcheck, harness parity, fmt, anti-panic clippy, fuzz, tests, rustdoc, deny, uirapia):
./scripts/verify.sh --strict

# Pre-release parity gate (adds >=80% coverage, workflow SHA/injection audit, DCO history, links, SARIF/SBOM):
./scripts/release-check.sh --tag v0.1.0

# Deep scheduled mutation check:
cargo mutants --in-place --no-shuffle --timeout 30
```

## Multi-Agent Harness

Edit `AGENTS.md`, `src/AGENTS.md`, or `.agents/` and run `./scripts/sync-agents.sh` to update `CLAUDE.md`, `GEMINI.md`, `.claude/`, `.cursor/`, `.vscode/mcp.json`, `.mcp.json`, and `.github/{agents,copilot-instructions.md}`.
