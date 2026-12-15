# Fast-by-Design Test Authoring Patterns

Load this reference when writing new test suites or refactoring slow fixture architectures so speed and isolation are built in from day 1.

---

## 1. Keep Pure Unit Tests 100% DB-Free & I/O-Free

- **When to use:** Business rules, pricing, risk scoring, serializers, policy evaluators, parsers, state reducers.
- **Expected speed:** <10ms per test; 500 unit tests in <2s.
- **Pattern:** Separate pure domain functions from repository/ORM calls ("functional core, imperative shell"). Pass plain dataclasses/dicts/TypedDicts into unit tests — never mark a pure unit file with `@pytest.mark.django_db` or mount `jsdom` when `node` suffices.
- **Guardrail:** Keep integration tests for the thin shell (SQL queries, RLS, HTTP wiring) so schema/ORM drift is still caught.

---

## 2. Read-Only `scope="module"` DB Seeds + Targeted Cleanup

- **When to use:** Heavy read-only query, reporting, permission-matrix, or search suites where 20+ tests read the same complex multi-table dataset.
- **Expected speed:** 5×–15× faster than re-seeding per test.
- **Pattern:**
  - Create the immutable baseline dataset **once** in a `scope="module"` (or `setUpTestData`) fixture.
  - Individual tests run read-only assertions or wrap small writes in a per-test savepoint rollback.
  - For non-rollback tests (`TransactionTestCase`), clean only tables touched by the test (or use selective `pg_relation_size > 0` cleanup).
- **Guardrail:** Never mutate a shared module-scoped record in place without a savepoint rollback; mark read-only fixtures explicitly (`readonly_catalog_seed`) so future authors don't mutate them.

---

## 3. Prefer Dependency Injection Over Module Mocking (`vi.mock` / `monkeypatch`)

- **When to use:** Designing components, services, and API clients in JS/TS and Python.
- **Expected speed:** Enables Vitest `isolate: false` (2.5×–4× faster) and avoids pytest cache invalidations.
- **Pattern:** Accept collaborators (`fetch`, `clock`, `repo`, `onSubmit`) as optional parameters or React props/context with production defaults. Tests pass lightweight stubs directly instead of mutating global module registries via `vi.mock()`.
- **Guardrail:** When a test *must* use `vi.mock()` / `vi.doMock()`, keep it isolated in a dedicated file so Vitest's auto-detector routes only that file to `dom-isolated` / `node-isolated`.

---

## 4. Parameterized Table-Driven Contract Tests

- **When to use:** Validating 10–50 rules, permissions, error codes, or edge cases against the same function or endpoint.
- **Expected speed:** 3×–10× less setup boilerplate; clearer failure diagnostics.
- **Pattern:** Use `@pytest.mark.parametrize` or `it.each(...)` with explicit, readable case IDs (`ids=[...]`) covering happy paths, boundary values, and fail-closed rejections in one compact table.
- **Guardrail:** Don't hide completely different test setups behind complex `if/else` branching inside a single parameterized body — split into 2 clean tables instead.

---

## 5. Deterministic Time, IDs & Waiting (Zero Flakes by Construction)

- **Never sleep:** Replace `time.sleep(1)` / `page.wait_for_timeout(1000)` with event/condition waits (`Condition.wait`, Playwright web-first `expect(locator)` assertions, or polling helper with short 20ms interval and clear failure message).
- **Freeze clocks explicitly:** Pass a `clock` callable or use `freezegun`/`vi.useFakeTimers()` (restored in `afterEach`) so tests never fail at midnight, month-end, or DST transitions.
- **Unique ephemeral ports & paths:** Always bind test servers to port `0` (`127.0.0.1:0`) and isolate file writes inside `tmp_path` / worker temp dirs so `pytest -n auto` works from commit #1.
- **Reusable E2E auth (`storageState`) or per-spec actors:** Never repeat 30s-window MFA/TOTP logins across every E2E spec on a single shared user; authenticate once in setup (`storageState`) or give each spec/shard its own synthetic actor.
