// SPDX-License-Identifier: Apache-2.0
import { definePipeline, step } from "@sumex/sdk";

export default definePipeline({
  name: "boasaba-ci",
  schedule: { cron: "20 14 * * 0" },
  steps: [
    // Stage: pre_pr
    step("verify-agents", {
      command: ["./scripts/test-sync-agents.sh"],
      inputs: [
        "AGENTS.md",
        "src/AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md",
        ".mcp.json",
        ".agents/**/*",
        ".claude/**/*",
        ".cursor/**/*",
        ".vscode/**/*",
        ".github/agents/**/*",
        ".github/copilot-instructions.md",
        "scripts/sync-agents.sh",
        "scripts/test-sync-agents.sh",
      ],
      resources: { vcpus: 1, memory_mb: 512, timeout_ms: 60000 },
    }),
    step("shellcheck", {
      command: [
        "shellcheck",
        "scripts/release-check.sh",
        "scripts/sync-agents.sh",
        "scripts/test-sync-agents.sh",
        "scripts/verify.sh",
      ],
      inputs: ["scripts/*.sh"],
      resources: { vcpus: 1, memory_mb: 512, timeout_ms: 60000 },
    }),
    step("fmt", {
      command: ["cargo", "fmt", "--all", "--", "--check"],
      inputs: ["Cargo.toml", "src/**/*.rs"],
      resources: { vcpus: 2, memory_mb: 1024, timeout_ms: 60000 },
    }),
    step("check", {
      command: ["cargo", "check", "--workspace", "--message-format=json"],
      inputs: ["Cargo.toml", "Cargo.lock", "src/**/*.rs"],
      env_allowlist: ["CARGO_TARGET_DIR"],
      ast_early_cutoff: { enabled: true, languages: ["rust"] },
      distiller: "cargo",
      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 180000 },
    }),
    step("clippy", {
      depends_on: ["check"],
      command: ["cargo", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"],
      inputs: ["Cargo.toml", "Cargo.lock", "clippy.toml", "src/**/*.rs"],
      env_allowlist: ["CARGO_TARGET_DIR"],
      distiller: "cargo",
      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 180000 },
    }),
    step("fuzz-clippy", {
      command: ["cargo", "clippy", "--manifest-path", "fuzz/Cargo.toml", "--bins", "--", "-D", "warnings"],
      inputs: ["Cargo.toml", "Cargo.lock", "fuzz/Cargo.toml", "fuzz/fuzz_targets/**/*.rs", "src/**/*.rs"],
      env_allowlist: ["CARGO_TARGET_DIR"],
      distiller: "cargo",
      resources: { vcpus: 2, memory_mb: 2048, timeout_ms: 180000 },
    }),
    step("rustdoc", {
      depends_on: ["check"],
      command: ["env", "RUSTDOCFLAGS=-D warnings", "cargo", "doc", "--workspace", "--no-deps"],
      inputs: ["Cargo.toml", "Cargo.lock", "src/**/*.rs"],
      env_allowlist: ["CARGO_TARGET_DIR"],
      distiller: "cargo",
      resources: { vcpus: 2, memory_mb: 2048, timeout_ms: 180000 },
    }),
    step("test-unit", {
      depends_on: ["check"],
      command: ["cargo", "test", "--workspace", "--locked"],
      inputs: ["Cargo.toml", "Cargo.lock", "src/**/*.rs"],
      env_allowlist: ["CARGO_TARGET_DIR"],
      flakiness: { retry_on_fail: true, max_retries: 1 },
      distiller: "cargo",
      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 180000 },
    }),
    step("test-coverage", {
      depends_on: ["test-unit"],
      command: ["cargo", "llvm-cov", "--workspace", "--summary-only", "--fail-under-lines", "80"],
      inputs: ["Cargo.toml", "Cargo.lock", "src/**/*.rs"],
      env_allowlist: ["CARGO_TARGET_DIR"],
      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 300000 },
    }),
    step("deny-check", {
      command: ["cargo", "deny", "check"],
      inputs: ["Cargo.toml", "Cargo.lock", "deny.toml"],
      resources: { vcpus: 2, memory_mb: 1024, timeout_ms: 120000 },
    }),
    step("sast-uirapia", {
      command: ["uirapia", "scan", "."],
      inputs: ["src/**/*.rs", "AGENTS.md", ".agents/**/*", ".github/**/*", "uirapia.toml"],
      resources: { vcpus: 2, memory_mb: 1024, timeout_ms: 60000 },
    }),

    // Stage: release
    step("release-check", {
      stage: "release",
      depends_on: ["verify-agents", "shellcheck", "clippy", "rustdoc", "test-coverage", "deny-check", "sast-uirapia"],
      cache_policy: "disabled",
      command: ["./scripts/release-check.sh"],
      inputs: ["Cargo.toml", "Cargo.lock", "CHANGELOG.md", "scripts/*.sh", ".github/**/*"],
      env_allowlist: ["CARGO_TARGET_DIR"],
      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 300000 },
    }),

    // Stage: scheduled
    step("test-mutation", {
      stage: "scheduled",
      depends_on: ["test-unit"],
      cache_policy: "disabled",
      command: ["cargo", "mutants", "--in-place", "--no-shuffle", "--timeout", "30"],
      inputs: ["Cargo.toml", "Cargo.lock", "src/**/*.rs"],
      env_allowlist: ["CARGO_TARGET_DIR"],
      resources: { vcpus: 4, memory_mb: 4096, timeout_ms: 300000 },
    }),
  ],
});
