---
description: Audit brittle tests into KEEP_STRICT vs SAFE_TO_RELAX invariants
argument-hint: "[target-path-or-test-glob]"
---

# `/greenlight:brittle` — High-Signal Brittle Test Audit

Audit tests in the target scope (`$ARGUMENTS`, defaulting to `.`) to eliminate slow, noisy "paralysis by analysis" tests while keeping **100%** of behavioral, security, and contract invariants airtight.

## Engineering Standard (Zero Weakened Invariants)

- **Every test must earn its milliseconds.** Replace brittle mirrors and slow E2E permutations with fast, structural/behavioral invariants that catch real bugs at millisecond speed and never break on benign feature additions.
- **`KEEP_STRICT` is untouchable:** Never weaken, skip, or delete tests defending **security boundaries, RLS/multi-tenant isolation, ACL/role denials, forbidden actions, wire/API schema conformance, cryptographic/canonical hashes, data-loss/migration safety, or append-only audit invariants**.
- **Refactor, never blindly delete:** Every `SAFE_TO_RELAX` rewrite must explicitly state *what brittle coupling was removed* and *what real invariant remains enforced*.

## Execution Protocol

1. **Instant Telemetry & Rubric First:**
   Run Greenlight's static test scanner against the target scope (`${CLAUDE_PLUGIN_ROOT}` in Claude Code, or this plugin's root directory in Antigravity/Cursor/Codex/OpenCode):
   ```bash
   python "${CLAUDE_PLUGIN_ROOT}/scripts/audit_tests.py" "${ARGUMENTS:-.}"
   ```
   - Follow Mode B of [high-signal-tests/SKILL.md](../skills/high-signal-tests/SKILL.md).
   - Consult [brittle-vs-invariant.md](../skills/high-signal-tests/references/brittle-vs-invariant.md) and [fast-by-design-patterns.md](../skills/high-signal-tests/references/fast-by-design-patterns.md).
2. **Scan Target Tests for Brittle Signals:**
   Inspect test files in `$ARGUMENTS` (or the repo test directories) for:
   - Hardcoded magic counts (`len(tools) == 36`, exact route/component counts)
   - Duplicated registries (`EXPECTED_APPS`, mirrored static lists)
   - Volatile HTML/CSS/DOM snapshots or assertions on third-party framework internals
   - Slow browser/DB permutations duplicating logic better verified by pure millisecond unit tests
   - Per-test `sleep()`, `waitForTimeout()`, or heavy setup repeated across trivial permutations
3. **Emit ONE Complete Classification Table Upfront:**
   Before editing any test file, present a table classifying every candidate strictly into **`KEEP_STRICT`** or **`SAFE_TO_RELAX`** with: `File:Line`, `Classification`, `Brittle Coupling / Protected Invariant`, and `Proposed Structural Rewrite` (or `Keep Untouched`).
4. **Verify After Approved Refactors:**
   - Confirm **0** `KEEP_STRICT` assertions were weakened.
   - Run a **fault-injection sanity check** (confirm refactored tests still fail if the guarded bug/security violation is reintroduced).
   - Run touched tests in parallel and verify sub-50ms unit setup overhead.
