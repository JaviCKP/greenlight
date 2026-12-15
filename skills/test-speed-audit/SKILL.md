---
name: test-speed-audit
description: >-
  Run a complete 5-layer diagnostic sweep and accelerate slow or flaky test
  suites across Python (pytest/Django/FastAPI/PostgreSQL/DuckDB/SQLite),
  TypeScript/JS (Vitest 3-4/Bun/React/Next.js), Playwright E2E, Go (go test),
  and Rust (cargo-nextest) by 2x-10x without weakening assertions, security
  invariants, or isolation. Emits ONE complete Master Plan upfront before edits.
---

# Test Speed Audit

Treat slow test suites as bugs and eliminate them in **one complete pass**: run instant stack/CI telemetry first, diagnose all 5 layers upfront, present **ONE quantified Master Plan**, and execute cleanly with zero piecemeal "Wave 1 done, oh wait we missed N+1 SQL and PDF font reloads" loops.

**Relentless Engineering Ambition:** Push every suite toward the **physical hardware floor** — **sub-second unit suites**, **10×–100× faster hot loops**, and **<2-minute PR CI**. Never settle for an incremental 15–20% tweak when a 5×–50× architectural lever exists (eliminating subprocess boots, `tmpfs` + `TEMPLATE` DB clones, worker browser singletons, compiler/font-world reuse, `t=0` CI decoupling) — and **NEVER weaken a single assertion, security check, or isolation guarantee**.

## Non-Negotiable Rules

1. **Run diagnostic scripts & audit all 5 layers BEFORE proposing or making any edit.** Never fix the first slow fixture and stop; audit harness, DB/concurrency, core hotspots, scheduling/suite quality, and CI critical path in one shot.
2. **Never weaken coverage, assertions, or security invariants.** Keep all RLS, ACL, fail-closed, schema conformance, and canonical output hashes 100% intact.
3. **Scope unsafe speedups strictly to test/CI.** `fsync=off`, `tmpfs`, fast password hashers, or `debug = 0` must never leak into production defaults.
4. **Prove isolation, never assume it.** Verify parallel stability (`pytest -n auto` ×2, Vitest `--sequence.shuffle.files` ×2, `go test -race -shuffle=on`, `cargo nextest`) and confirm zero orphan processes.
5. **Keep escape hatches.** Preserve explicit opt-ins (`subprocess=True`, full-flush fallback) for tests that genuinely verify CLI stdout, process death, or DB trigger/privilege edges.

---

## Step 1: Complete 5-Layer Diagnostic Sweep (Mandatory Before Any Edit)

### 1A. Run Instant Stack, Test & CI Telemetry First (Before Manual Grepping)

Always invoke Greenlight's zero-dependency stdlib entrypoint first (`<plugin_root>` is `${CLAUDE_PLUGIN_ROOT}` in Claude Code or this plugin's directory in Antigravity/Cursor/Codex/OpenCode). It runs `scripts/detect_stack.py`, `scripts/audit_tests.py`, and `scripts/audit_ci.py` together in one pass:

```bash
python <plugin_root>/scripts/greenlight.py .
```

Run the individual scripts (`detect_stack.py`, `audit_tests.py`, `audit_ci.py`) or `--json` when you need full untruncated findings for a specific layer.

Use the emitted stack list, test antipattern findings (including the Vitest `isolate: false` partition map), baseline commands, and CI findings to jump straight into deep profiling — no blind grepping.

### 1B. Capture Baseline & Deep Hotspots for the Repo's Stack(s)

| Stack | Baseline Wall + Top Slowest | Deep Hotspot Profiler |
| :--- | :--- | :--- |
| **Python / pytest** | `pytest --durations=25 --durations-min=0.5` | `python -m cProfile -s cumtime -m pytest -n0 <slow_file>` |
| **TS / JS (Vitest / Bun)** | `vitest run --reporter=verbose` (check transform/setup/env/tests footer) | `vitest run --cpu-prof` / inspect `vi.mock` & barrel imports |
| **Playwright E2E** | `playwright test --reporter=list` or `pytest -m web --durations=20` | `--trace=on` / inspect browser launches, worker slots, sleeps |
| **Go (`go test`)** | `gotestsum --format testname -- -v ./...` or `go test -json ./...` | `go test -cpuprofile=cpu.out -memprofile=mem.out ./pkg/...` |
| **Rust (`cargo-nextest`)** | `cargo nextest run --status-level=slow` (or `cargo test -- --report-time`) | `cargo build --tests --timings` (compile/link vs test execution) |

### 1C. Inspect ALL 5 Layers in One Shot

Do **not** skip a layer just because an earlier layer already looks slow:

1. **Layer 1 — Test Harness & Isolation Overhead**
   Check for per-test `subprocess.Popen`/server boots, repeated CLI invocations in loops (e.g., 43× `manage.py`), `autouse` NTFS/disk temp-dir storms, per-test browser launches, or heavy session/context rebuilds (`@DirtiesContext`, redundant builds).
2. **Layer 2 — Database & Concurrency Overhead**
   Check for disk-backed Postgres lacking `tmpfs` + `TEMPLATE` clones + `fsync=off`, full-schema flushes / `ALTER TABLE` trigger loops vs. selective flush, container cgroup RAM vs. `os.availableParallelism()` OOMs (Vitest/Node), serial shared-actor E2E auth/TOTP waits, embedded DB thread oversubscription (DuckDB `threads=1`), DB lockfiles vs. OS locks, missing per-role pools, or unparallelized Go subtests (`t.Parallel()`).
3. **Layer 3 — Core App & Test-Call Hotspots**
   Profile the top slowest *call* phases: N+1 SQL or per-row grant/provenance loops, uncached YAML/JSON reads or PDF/font compilation (e.g., `typst.Compiler` font-world reuse), O(N²) string/regex loops, slow password hashers (`PBKDF2`), pure-Python `jsonschema`, slow debug-mode Rust crypto crates, or unused downstream work that can short-circuit.
4. **Layer 4 — Scheduling & Test-Suite Quality**
   Check for tail stragglers (missing LPT ordering in `pytest_collection_modifyitems`, stale `durations.json`, unsharded Playwright/nextest), shard-order DB pollution (shared-DB DDL without rollback, stale ORM caches after flush), E2E selector drift after UI edits (audit all specs in one pass locally), global `go test -count=1` cache busting, and brittle "paralysis by analysis" magic-count tests (cross-apply `high-signal-tests`).
5. **Layer 5 — CI Critical Path**
   Inspect `.github/workflows/*.yml` (or CI config) for serial `needs:` blocking core tests behind builds/Chromium, missing lockfile / BuildKit `zstd` / `sccache` / `rust-cache` / Turborepo caches, missing `paths-filter` + required aggregator job, or CPU-pegged 2-vCPU runners (coordinate workflow changes with `ci-turbo`).

---

## Step 2: Emit ONE Complete, Quantified Master Plan Upfront

Before editing any file, present **one unified Master Plan** covering **100%** of bottlenecks discovered across Layers 1–5:

```markdown
### Master Optimization Plan (Baseline: <cold> cold / <warm> warm, <N> tests)

| # | Layer | Bottleneck & Measured Cost | Exact Files | Concrete Fix | Est. Delta | Guardrail |
| :-: | :--- | :--- | :--- | :--- | :---: | :--- |
| 1 | L1 Harness | ... | `path/to/file` | ... | -45s | Keep `subprocess=True` escape hatch |
| 2 | L2 DB/Conc | ... | `path/to/file` | ... | -60s | Test-only `tmpfs` + `RESET ALL` |
| 3 | L3 Core | ... | `path/to/file` | ... | -35s | Verify canonical SHA-256 parity |
| 4 | L4 Sched | ... | `path/to/file` | ... | -25s | Regenerate `durations.json` |
| 5 | L5 CI | ... | `.github/...` | ... | -4m CI | `ci-gate` required check |

**Projected Total:** <before> → **<after>** (<X>× speedup) | **Execution Order:** 1 → 2 → 3 → 4 → 5
```

Execute the approved plan cleanly in logical dependency order (typically Harness/DB → Core Hotspots → Concurrency/Scheduling → CI), re-measuring after major groups to verify each delta matches prediction.

---

## Step 3: Load ONLY the Matching Stack Playbook(s)

Keep context lean — read **only** the 1–2 stack references present in the target repository, plus the pitfalls checklist:

- **Python (`pytest`, Django, FastAPI, PostgreSQL, DuckDB, SQLite, `typst`, `uv`, `ruff`)** → [references/stacks/python-pytest-db.md](references/stacks/python-pytest-db.md)
- **TypeScript / JavaScript (`Vitest 3/4`, `Bun`, React, Next.js, `happy-dom`, `vmThreads`, `oxlint`, `tsgo`, Turborepo)** → [references/stacks/js-vitest-bun.md](references/stacks/js-vitest-bun.md)
- **Playwright & Browser E2E (worker singleton, semaphores, SSE shutdown, `anyio`, `--shard` + `blob`)** → [references/stacks/playwright-e2e.md](references/stacks/playwright-e2e.md)
- **Go (`go test`, `t.Parallel()`, `-race` split, `gotestsum`, PG `TEMPLATE`, `golangci-lint` v2)** → [references/stacks/go-test.md](references/stacks/go-test.md)
- **Rust (`cargo-nextest`, `--archive-file` + `--partition hash`, `sccache`, `mold`/`lld`, `cargo-hakari`)** → [references/stacks/rust-nextest.md](references/stacks/rust-nextest.md)
- **Production Pitfalls & Hard Guardrails (deadlocks, Windows locks, Vitest 4 traps, cache bugs)** → [references/pitfalls-and-guardrails.md](references/pitfalls-and-guardrails.md) *(always skim before touching locks, caches, or shared pools)*

---

## Step 4: Mandatory Verification Gate

Never declare completion until all four checks pass and are reported:

1. **Before / After Benchmark Table:** Cold + warm wall times, identical passing test count, 0 new skips/xfails.
2. **Parallel & Order-Independence Proof:**
   - Python: full parallel suite (`pytest -n auto`) green **2×** + 0 orphan processes; shared-DB DDL tests must roll back cleanly (`before == after` catalog/routine parity) and full-flush fallbacks must clear ORM caches.
   - TS/JS: `vitest run --sequence.shuffle.files` green **2× consecutively** whenever `isolate: false` is used.
   - Go: `gotestsum -- -race -shuffle=on ./...` green without `-count=1` workarounds.
   - Rust: `cargo nextest run` green across all workspace targets with 0 leaked subprocesses.
3. **Determinism / Fidelity Parity:** For E2E replays, PDF/report renders, or fixture generators, confirm canonical output hashes (SHA-256) or normalized outputs match baseline.
4. **Refresh Duration & Shard Maps:** Regenerate `durations.json` / LPT ordering weights after >25% suite speedups so schedulers don't misplace newly fast tests.
