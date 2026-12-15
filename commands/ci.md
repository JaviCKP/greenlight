---
description: Audit GitHub Actions critical path and emit one CI Master Plan
argument-hint: "[target-path]"
---

# `/greenlight:ci` — CI Critical-Path Audit & Turbo Plan

Audit GitHub Actions workflows and critical-path workloads in the target repository (`$ARGUMENTS`, defaulting to `.`) and output **ONE complete, quantified CI Master Plan** upfront before editing YAML.

## Engineering Standard (Relentless Ambition, Zero Shortcuts)

- **Treat slow CI as a broken developer feedback loop.** Push toward the hardware floor: **<2-minute PR push-to-green** where physics permits, **max/min shard ratio < 1.25×**, and **10×–100× faster dependency/lint/typecheck steps** via native toolchains (`uv`, `ruff`, `oxlint`, `tsgo`, `cargo-nextest`, `mold`/`lld`).
- **Never stop at minor YAML cosmetics when a 5×–10× critical-path lever exists** (`t=0` decoupling, build-once artifacts, LPT/hash sharding, DB `tmpfs`, content-hash/BuildKit `zstd` caching, safe `paths-filter` + `ci-gate`).
- **Zero weakened coverage or hung checks.** Keep full verification on `main`, and pair every `paths-filter` with a single `if: always()` `ci-gate` aggregator job.

## Execution Protocol

1. **Instant CI & Stack Telemetry First (Before Manual Grepping):**
   Run Greenlight's stdlib auditors against the target path (`${CLAUDE_PLUGIN_ROOT}` in Claude Code, or this plugin's root directory in Antigravity/Cursor/Codex/OpenCode):
   ```bash
   python "${CLAUDE_PLUGIN_ROOT}/scripts/audit_ci.py" "${ARGUMENTS:-.}"
   python "${CLAUDE_PLUGIN_ROOT}/scripts/detect_stack.py" "${ARGUMENTS:-.}"
   ```
2. **Map the Full Push-to-Green Critical Path:**
   - Follow [ci-turbo/SKILL.md](../skills/ci-turbo/SKILL.md) and load [github-actions-patterns.md](../skills/ci-turbo/references/github-actions-patterns.md) and [runtimes-bun-uv-runners.md](../skills/ci-turbo/references/runtimes-bun-uv-runners.md) as needed.
   - When GitHub CLI access is available, inspect recent per-job wall times (`gh run list`, `gh run view <id>`).
   - Map all 5 layers: L1 harness/boot overhead inside jobs, L2 CI service DBs & worker counts, L3 build/test hotspots, L4 shard skew & stragglers, and L5 DAG `needs:` / concurrency / caches / `paths-filter` / runner hardware ROI.
3. **Emit ONE Complete CI Master Plan Upfront:**
   Present the prioritized Master Plan table (`Layer`, `Critical-Path Sink & Evidence`, `Exact Files`, `Fix`, `Est. Delta`, `Guardrail`) with projected critical-path before → after wall time **before modifying any workflow or config**.
4. **Verify Against the CI Gate:**
   After applying approved changes, re-run `python "${CLAUDE_PLUGIN_ROOT}/scripts/audit_ci.py" "${ARGUMENTS:-.}" --strict` and report the critical-path waterfall, shard balance (<1.25×), warm-cache proof, and `ci-gate` branch-protection safety.
