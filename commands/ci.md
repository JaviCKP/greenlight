---
description: Audit GitHub Actions / GitLab CI critical path with live telemetry and emit one CI Master Plan
argument-hint: "[target-path]"
---

# `/greenlight:ci` — CI Critical-Path Audit & Turbo Plan

Audit CI workflows (GitHub Actions, GitLab CI, Dockerfiles) and live run telemetry in the target repository (`$ARGUMENTS`, defaulting to `.`) and output **ONE complete, quantified CI Master Plan** ordered by **measured minutes saved per PR** before editing YAML.

## Engineering Standard (Relentless Ambition, Zero Shortcuts)

- **Treat slow CI as a broken developer feedback loop.** Push toward the hardware floor: **<2-minute PR push-to-green** where physics permits, **max/min shard ratio < 1.25×**, affected-only PR test execution, and **10×–100× faster dependency/lint/typecheck steps** via native toolchains (`uv`, `ruff`, `oxlint`, `tsgo`, `cargo-nextest`, `mold`/`lld`).
- **Never stop at minor YAML cosmetics when a 5×–10× critical-path lever exists** (`t=0` decoupling, affected-only PR runs, build-once artifacts, LPT/hash sharding, DB `tmpfs`, lockfile-first Dockerfiles, content-hash/BuildKit `zstd` caching, safe `paths-filter` + `ci-gate`).
- **Zero weakened coverage or hung checks.** Keep full verification on `main` and `merge_group` (or GitLab merge trains), set `timeout-minutes` on every job, and never mask failures with `|| true` or `continue-on-error: true`.

## Execution Protocol

1. **Instant Live + Static CI Telemetry First (Before Manual Grepping):**
   Run Greenlight's stdlib auditors against the target path (`${CLAUDE_PLUGIN_ROOT}` in Claude Code, or this plugin's root directory in Antigravity/Cursor/Codex/OpenCode):
   ```bash
   python "${CLAUDE_PLUGIN_ROOT}/scripts/audit_ci.py" "${ARGUMENTS:-.}"
   python "${CLAUDE_PLUGIN_ROOT}/scripts/detect_stack.py" "${ARGUMENTS:-.}"
   python "${CLAUDE_PLUGIN_ROOT}/scripts/ci_history.py" "${ARGUMENTS:-.}" --limit 20 --save-snapshot before_ci.json
   ```
2. **Map the Full Push-to-Green Critical Path:**
   - Follow [ci-turbo/SKILL.md](../skills/ci-turbo/SKILL.md) and load [github-actions-patterns.md](../skills/ci-turbo/references/github-actions-patterns.md) (or [gitlab-ci-patterns.md](../skills/ci-turbo/references/gitlab-ci-patterns.md) for `.gitlab-ci.yml`) and [runtimes-bun-uv-runners.md](../skills/ci-turbo/references/runtimes-bun-uv-runners.md).
   - Use `ci_history.py`'s measured critical path (p50/p95), queue wait, setup% vs test% breakdown, shard skew ratio, flake rate, and cancelled-run waste to rank every bottleneck across all 5 layers by **minutes saved per PR**.
3. **Emit ONE Complete CI Master Plan Upfront:**
   Present the prioritized Master Plan table (`Layer`, `Critical-Path Sink & Evidence`, `Exact Files`, `Fix`, `Est. Delta`, `Guardrail`) with projected critical-path before → after wall time **before modifying any workflow or config**.
4. **Verify Against the CI & Integrity Gates:**
   After applying approved changes, regenerate `.ci/durations.json` (`ci_history.py --generate-durations`), run `audit_ci.py "${ARGUMENTS:-.}" --strict`, run `verify_integrity.py verify "${ARGUMENTS:-.}" --base main`, and report the `ci_history.py --compare before_ci.json after_ci.json` proof table.
