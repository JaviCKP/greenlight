---
name: high-signal-tests
description: >-
  Write tests that are fast by construction and high-signal from day 1 across
  Python, TypeScript, Go, Rust, and Playwright, and audit existing suites to
  eliminate brittle "paralysis by analysis" tests (hardcoded magic counts,
  duplicated registries, framework internals) while strictly preserving real
  behavioral, security, RLS, ACL, schema, and fail-closed invariants.
---

# High-Signal Tests

Write tests that catch real regressions at millisecond speed and never break on benign refactors or feature additions. Pairs directly with **Layer 4** of `test-speed-audit` and `ci-turbo`.

**Relentless Engineering Ambition:** Treat slow, noisy suites as bugs. Push unit tests to the **physical hardware floor** (**sub-second unit suites**, **<10ms pure unit tests**, **10×–100× faster hot loops**, and **<2-minute PR CI**). Never settle for an incremental 15–20% tweak when a 5×–50× architectural shift (pushing pure invariants out of E2E/DB into pure units, collapsing redundant fixture setups) exists — and **NEVER weaken a single assertion, security check, or isolation guarantee**.

## Non-Negotiable Rules

1. **Every test must defend a real invariant or user-visible behavior.** If a test fails only when you add a valid feature — and never catches a bug — it is noise, not coverage.
2. **Never weaken assertions, security checks, or isolation guarantees.** RLS isolation, ACL denials, forbidden actions, auth boundaries, schema conformance, and canonical output hashes are `KEEP_STRICT` permanently.
3. **Choose the lightest runtime layer that proves the invariant.** Pure logic stays DB-free and DOM-free; reserve full browser/E2E tests for real multi-layer user journeys.
4. **Fast by construction beats optimizing later.** Avoid per-test subprocesses, disk temp-dir storms, real password hashing, global `-count=1`, `@DirtiesContext`, and `sleep()` from commit #1.

---

## Mode A: Authoring Fast, High-Signal Tests (New Code)

Follow this checklist whenever writing tests for a new feature or bug fix:

1. **Pick the lowest valid layer:**
   - Pure transform, parser, policy engine, reducer → **pure unit test** (no DB, no DOM, no network, <10ms; Rust `#[test]` module, Go `t.Parallel()` unit, Vitest `node`, DB-free `pytest`).
   - SQL query, RLS policy, migration, API contract → **integration test** using module-scoped read-only seeds, PG `TEMPLATE` clones, or minimal targeted rows (no full-app fixture dumps).
   - UI state & accessibility → **component test** (`happy-dom`, accessible role/label queries, no brittle CSS class or DOM nesting assertions).
   - End-to-end wiring / auth / streaming → **1–3 high-value E2E journeys**, not 30 permutations of validation logic already covered in unit tests.
2. **Assert behavior & structural invariants, never incidental mirrors:**
   - Assert *"every registered tool has a valid schema, unique name, and non-empty description"* instead of `assert len(tools) == 36`.
   - Assert *"unauthorized tenant receives 403 and zero rows"* instead of asserting exact error punctuation.
3. **Keep setup zero-I/O and isolation-safe:**
   - Inject clocks, IDs, and temp paths; ban `time.sleep` / `waitForTimeout`.
   - Avoid module-level monkeypatches (`vi.mock`) unless truly required — prefer dependency injection so tests run in fast `isolate: false` pools and Go `t.Parallel()`.
4. **Add one fail-closed negative case for every security/validation boundary:**
   - Test both *"valid input succeeds"* and *"missing/malformed/unauthorized input is rejected safely"*.

---

## Mode B: Brittle Test Audit (Killing "Paralysis by Analysis")

When auditing an existing suite that constantly breaks on unrelated PRs or wastes CI minutes verifying trivia:

1. **Run instant static telemetry first** (`<plugin_root>` is `${CLAUDE_PLUGIN_ROOT}` in Claude Code or this plugin's directory in Antigravity/Cursor/Codex/OpenCode) to surface hardcoded counts, skips, sleeps, and the Vitest `isolate: false` split in <100ms:
   ```bash
   python <plugin_root>/scripts/audit_tests.py .
   ```
2. **Classify every suspect test strictly into one of two buckets:**
   - **`KEEP_STRICT` (Never relax):** Security boundaries, RLS/multi-tenant isolation, ACL/role checks, forbidden-action denials, wire/API schema conformance, cryptographic/canonical hashes, data-loss/migration safety, append-only audit guards.
   - **`SAFE_TO_RELAX` (Refactor to structural/behavioral invariant):** Hardcoded magic counts (`len(tools) == 36`), duplicated registries (`EXPECTED_DJANGO_APPS`, mirrored UI component lists), exact snapshot dumps of volatile HTML/CSS, assertions testing third-party framework internals, redundant E2E permutations duplicating unit coverage.
3. **Refactor — never blindly delete:**
   - Replace hardcoded counts/lists with **structural invariants** (all registered items satisfy contract X, no duplicates, forbidden items absent, required core subset `CORE <= registered`).
   - Consolidate duplicate setup-heavy tests into 1 table-driven test (`@pytest.mark.parametrize`, `it.each`, Go `t.Run` table) sharing a read-only fixture.
4. **Document every audit decision:** For each changed test, state in one line *what brittle coupling was removed* and *what invariant is still enforced*.

---

## Load References Only as Needed

- **`SAFE_TO_RELAX` vs. `KEEP_STRICT` rubric with before/after rewrites** → [references/brittle-vs-invariant.md](references/brittle-vs-invariant.md)
- **Fast-by-design authoring patterns (DB-free units, read-only seeds, DI over `vi.mock`, table-driven contracts)** → [references/fast-by-design-patterns.md](references/fast-by-design-patterns.md)

---

## Verification Gate

Before finishing a test-authoring or audit pass:
1. **Invariant check:** Confirm zero `KEEP_STRICT` assertions (RLS, ACL, schema, forbidden actions, canonical hashes) were weakened or removed.
2. **Fault-injection sanity check:** Confirm each new/refactored test still **fails** when the bug or security violation it guards is reintroduced.
3. **Speed & isolation check:** Run touched tests in parallel (`pytest -n auto`, `vitest run --sequence.shuffle.files`, `go test -race -shuffle=on`, `cargo nextest run`) and confirm unit setup overhead is negligible (<50ms).
