# Stack Playbook 1: Python (`pytest`, Django, FastAPI, PostgreSQL, DuckDB, SQLite)

Load this reference only when the repository uses Python / `pytest`. Covers verified wins from production suites (including an 816-test DuckDB + HTTP/SSE + PDF + Playwright suite cut from **9m20s–20m flaky → 4m11s cold / 4m15s warm**, 100% green, 0 orphans, and a Django + PostgreSQL 17 FORCE RLS monorepo cut from **40–50m → 7–11m**).

---

## 1. Layer 1 — Harness, Subprocesses, FastAPI & Zero-I/O Isolation

### In-Process Server Thread vs. `subprocess.Popen`
- **Symptom:** Integration/API tests boot a subprocess server per test (~2s/test on Windows, ~400ms on Linux).
- **Fix:** Run HTTP/WSGI/ASGI servers in a daemon thread bound to ephemeral port `0` (`server_address[1]`, ~2ms). For **FastAPI**, prefer `httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test")` + `app.dependency_overrides` to skip TCP sockets entirely.
- **Guardrail:** Keep an explicit `subprocess=True` escape hatch for tests verifying CLI exit codes, raw stdout/stderr, or abrupt `SIGKILL`/`SIGTERM` recovery.

### Merge Repeated CLI Invocations Into 1 Process
- **Symptom:** Shell loops invoking `manage.py <cmd>` or `python -m <tool>` N times across apps/modules (e.g., 43× `manage.py lintmigrations` taking **4–6m**).
- **Fix:** Replace with a single Python entrypoint that initializes Django/app loaders once and shares caches across all targets (**4–6m → 3.67s**, ~80×).
- **Guardrail:** Reset per-target mutable state between iterations so failure in app A never masks or taints app B.

### Zero-I/O `autouse` Isolation & Content-Hashed Fixture Caches
- **Zero-I/O `autouse`:** Never call `tmp_path_factory.mktemp()` multiple times per unit test (kills NTFS on Windows). Allocate **one** worker-scoped temp dir and hand each test unique sanitized child filenames (`worker_tmp / f"{digest}.db"`), cutting unit suites ~2× (225 tests: **28.0s → 13.8s**).
- **Content-hashed fixture cache:** Cache expensive immutable seeds/recordings (>5s build) under `.pytest_cache/<name>/<sha256>/` keyed by SHA-256 of `src/` + non-binary data + test inputs. Use atomic temp-dir build + rename, lockfile with stale-PID recovery, and auto-prune old hashes (keep last 2–3).
- **Guardrails:** Preserve exact folder basenames when tests assert entity keys (`<tmp>/<unique>/<exact_basename>`). Automatically bypass the cache whenever monkeypatched config/env/paths are active. On Windows, retry `os.replace()` briefly on transient AV `PermissionError`.

---

## 2. Layer 2 — PostgreSQL, DuckDB & SQLite Concurrency

### PostgreSQL Test-Only Turbo (`tmpfs` + `TEMPLATE` + Selective Flush + Per-Role Pool)
1. **RAM-backed `tmpfs` + durability-off (test containers ONLY):**
   ```yaml
   command: >
     postgres -c fsync=off -c synchronous_commit=off
              -c full_page_writes=off -c autovacuum=off -c max_connections=200
   ```
   Migrate **once** into a template DB per session/shard, then clone per xdist worker (`CREATE DATABASE test_gw0 WITH TEMPLATE test_template;`) paired with `--reuse-db`.
2. **Selective `DO $$` flush (5×–12× on `TransactionTestCase` / RLS suites, e.g., 87s → 7s):**
   Replace full-schema `flush` / `ALTER TABLE DISABLE TRIGGER` loops with one `DO $$` block deleting only tables where `pg_relation_size(c.oid) > 0`:
   ```sql
   DO $$
   DECLARE r record;
   BEGIN
     SET LOCAL session_replication_role = 'replica';
     FOR r IN
       SELECT n.nspname, c.relname
       FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE c.relkind = 'r' AND n.nspname = 'public'
         AND pg_relation_size(c.oid) > 0
         AND c.relname <> ALL (ARRAY['django_migrations', 'django_content_type'])
     LOOP
       EXECUTE format('DELETE FROM %I.%I', r.nspname, r.relname);
     END LOOP;
   END $$;
   ```
3. **Persistent per-role connection pool:** Keep 1 connection per DB role per worker and execute `RESET ALL;` (not just `RESET ROLE`, so session GUCs like `app.tenant_id` never bleed).
- **Guardrails:** Never apply durability-off flags outside ephemeral test/CI containers; keep automatic fallback to full flush on sequence/privilege/multi-DB edge cases, and unconditionally clear in-memory ORM caches (`ContentType.objects.clear_cache()`) plus baseline ID watermarks inside that full-flush fallback so subsequent tests never hit stale-PK `IntegrityError`s. Wrap any test running `REVERSE_SQL`/`FORWARD_SQL`, `MigrationExecutor`, or raw DDL on a shared shard DB in `transaction.atomic()` with `transaction.set_rollback(True)` and assert `before == after` catalog/routine snapshots (or isolate it on a cloned `TEMPLATE` DB) so shard order never corrupts later tests; explicitly test append-only/audit triggers separately since `replica` role bypasses triggers during cleanup.

### DuckDB / SQLite Inside Parallel Workers
1. **Cap worker threads (`threads=1`):** DuckDB defaults to host cores (`20 threads × 8 xdist workers = 160 threads` thrashing CPU). Force `threads=1` inside xdist workers.
2. **OS file lock over DB lockfile:** Replace secondary DB lockfiles (~20ms/open) with `fcntl.flock` (POSIX) / `msvcrt.locking` (Windows) (~0.02ms).
3. **Stat-based schema check:** Skip redundant `CREATE TABLE IF NOT EXISTS` migrations when `(st_ino, st_mtime_ns, st_size, wal_exists)` is unchanged.
4. **Scoped `keep_open()`:** Keep one connection open across single-process batch writes and defer post-batch refreshes once in `finally:`.
- **Guardrail:** Never enter a `ThreadPoolExecutor` inside a main-thread `RLock` `keep_open()` context without an explicit owner/`is_open()` guard (deadlock risk). Release exclusive write locks before running read-only summaries.

---

## 3. Layer 3 — Core App & Test-Call Hotspots (Profile with `cProfile` First!)

| Hotspot (Verified in Production) | Concrete Replacement | Verified Speedup | Guardrail |
| :--- | :--- | :---: | :--- |
| **Repeated `typst.compile()` PDF/font scans** | Reuse a persistent worker-scoped `typst.Compiler` / shared font world; pass explicit `font_paths` and avoid scanning full OS font dirs on every render | **2.2×** (`PDF report E2E`: **53.5s → 24.4s cold**) | Pass dynamic content via virtual file dicts or reload changed templates cleanly; verify canonical PDF/text parity |
| **Uncached YAML config / directory reads** | Cache parsed YAML & `rglob("*.yaml")` keyed by `(path, st_mtime_ns, st_size)` + parent/subdir `st_mtime_ns` | **3,565 disk reads → 0.01s** (~20× per glob) | Expose cache clear hook for tests writing/monkeypatching YAML files; invalidate on mtime/size change |
| **Per-entity N+1 provenance / grant SQL loops** | Bulk SQL preloads (single query into lookup dict) or PostgreSQL `unnest(...)` batch queries; defer post-batch index/view refresh once in `finally:` | **4.1×–145×** (replay 109.7s → 26.8s; grants 13.85s → 0.095s) | Preserve exact NULL / empty-array / ordering semantics; verify canonical SHA-256 bit-identity |
| **`PBKDF2PasswordHasher` in tests (~267ms/user)** | Fast test-only hasher (`MD5PasswordHasher`) in `settings_test.py` | **10×–50×** on auth suites | Keep 1 strict test asserting production settings use strong PBKDF2/Argon2 |
| **Pure-Python `jsonschema` on large contracts** | `jsonschema-rs` (Rust drop-in bindings) | **3×–10×** (AI/MCP contracts 208s → 30s) | Verify JSON Schema draft parity (`Draft202012Validator`) and custom format checkers |
| **Multi-MB YAML parsing (>5% of wall time)** | `yaml.CSafeLoader` (C libyaml) | Up to **7×** on 69k-line YAML | **Profile first:** only ~6% gain on small files; skip unless YAML is a measured hotspot |
| **O(N²) string slicing / scanning loops** | Single-pass precompiled regex / streaming scan | **6×–300×** (governance 92.3s → 0.25s) | Add boundary test cases (empty, unicode, nested tokens) |

---

## 4. Layer 4 — Scheduling (`pytest-xdist` + LPT in `pytest_collection_modifyitems`)

- **Kill tail stragglers with LPT ordering (Longest Processing Time First):** Sort collected tests descending by historical duration right inside `conftest.py` so the heaviest tests start at `t=0` across `pytest -n auto --dist=worksteal` workers (zero extra plugin needed locally):
  ```python
  def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
      weights = load_durations_map(".ci/durations.json")  # nodeid -> seconds
      if weights:
          items.sort(key=lambda item: weights.get(item.nodeid, 0.0), reverse=True)
  ```
- **Choose the right xdist scheduler:**
  - `--dist=worksteal` + LPT: best default for mixed suites with slow stragglers.
  - `--dist=loadscope`: best when heavy `scope="module"` / `scope="class"` fixtures dominate.
  - `--dist=loadgroup` + `@pytest.mark.xdist_group("web")`: isolates resource-bound or Playwright-vs-`anyio` tests onto dedicated workers.
- **Run only affected tests on PRs (`pytest-testmon`):** For large Python repos, add `pytest-testmon` (`pytest --testmon`, caching `.testmondata` keyed on branch with `main` fallback via `actions/cache@v6`) so feature PRs execute only tests whose coverage graph touched modified code — keeping the full suite on `main` and `merge_group`.
- **Tooling baseline:** Always pair Python CI with `astral-sh/setup-uv@v10` + `uv sync --frozen` (5×–20× faster than `pip`/`poetry`) and `ruff check` (10×–50× faster than `flake8`/`black`/`isort`).
- **Guardrail:** Regenerate `.ci/durations.json` automatically via `python scripts/ci_history.py --generate-durations` whenever any slow test file speeds up by >25% — stale LPT weights skew both local workers and `pytest-split` CI shards.
