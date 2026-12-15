---
name: ci-turbo
description: >-
  Run a complete 5-layer CI & suite diagnostic sweep upfront and accelerate
  CI/CD pipelines (GitHub Actions, monorepos, Python, TypeScript, Playwright,
  Go, Rust, JVM) by 2x-6x via t=0 critical-path decoupling, LPT/hash sharding,
  content-hash & BuildKit zstd caching, safe paths-filter, and ROI-driven
  native toolchains/runners. Emits ONE complete Master Plan before editing.
---

# CI Turbo

Treat slow CI as a bug and attack the **entire critical path** — workflow DAG, caching, sharding, runners, **and** the slow test/build workloads inside those jobs. Run instant telemetry first, diagnose all 5 layers upfront, and deliver **ONE complete Master Plan** before editing YAML.

**Relentless Engineering Ambition:** Push toward the **physical hardware floor** — **<2-minute PR CI**, **sub-second unit suites**, and **10×–100× hot-loop speedups**. Never settle for a 15–20% YAML tweak when a 5×–50× architectural lever exists (`t=0` decoupling, build-once artifacts, LPT/hash sharding, DB `tmpfs`, native toolchains, L1–L4 suite fixes) — and **NEVER weaken a single assertion, security check, `main` coverage gate, or isolation guarantee**.

## Non-Negotiable Rules

1. **Run `audit_ci.py` + `detect_stack.py` and sweep all 5 layers BEFORE editing YAML.** Optimizing a workflow while ignoring a 4-minute N+1 SQL or cold Chromium storm inside a job forces 3 repeat passes.
2. **Never weaken `main` / merge-queue coverage or assertions.** Path filtering and focal/non-race PR checks speed up PR feedback; `main` (and release branches) run the full matrix.
3. **Never silently hang required status checks.** Pair `paths-filter` with a lightweight `if: always()` aggregator job (`ci-gate`) and point GitHub Branch Protection only to `ci-gate`.
4. **Refresh shard weights after every major speedup.** Stale `durations.json` files actively slow CI by stranding optimized tests on near-empty shards.
5. **Protect the focal fast path & diagnose before re-pushing.** Keep transversal CI/harness edits (`.github/workflows/**`, `conftest.py`, `vite.config.*`, impact maps) out of feature PRs when possible so path/impact filters stay fast. For deterministic failures, audit sibling cases locally until green before pushing; reserve `gh run rerun <id> --failed` strictly for verified runner/resource flakes after fixing the resource.

---

## Step 1: Complete 5-Layer CI & Critical-Path Diagnostic Sweep

First, run Greenlight's zero-dependency stdlib auditors before manual grepping (`<plugin_root>` is `${CLAUDE_PLUGIN_ROOT}` in Claude Code or this plugin's directory in Antigravity/Cursor/Codex/OpenCode):

```bash
python <plugin_root>/scripts/audit_ci.py .
python <plugin_root>/scripts/detect_stack.py .
```

Then inspect recent runs (`gh run list`, `gh run view <id> --log` / per-job wall times), workflow files (`.github/workflows/*.yml`), and test/build configs across **ALL 5 layers** in one shot:

| Layer | What to Inspect in CI + Repo | Classic Red Flags |
| :--- | :--- | :--- |
| **1. Harness & Boot Overhead** | Setup steps, test runners, build/browser installs per shard | `npm run build` or `playwright install` inside backend/core jobs; repeated CLI loops; rebuilding Rust/Go/web assets on every shard instead of build-once |
| **2. DB & Concurrency** | Service containers, test DB config, worker counts | Postgres without `tmpfs`/`fsync=off`/`TEMPLATE`; DuckDB thread oversubscription; Vitest/Chromium cgroup OOMs (`availableParallelism()` or low `NODE_OPTIONS` heap caps); `-race` blocking fast PR loop |
| **3. Core Build & Test Hotspots** | Slowest steps/tests inside critical-path jobs | N+1 SQL, uncached PDF/font/YAML compilation, slow `tsc`/`eslint`, Rust DWARF linking without `mold`/`lld`/`debug = 0`/`cargo-hakari`, Go `-count=1` busting `GOCACHE` |
| **4. Scheduling & Suite Quality** | Shard max/min ratio, stragglers, flaky reruns | Max/min shard ratio >1.25×; missing LPT (`durations.json`), Playwright `--shard`+`blob`, or `nextest --partition hash:i/n`; brittle magic-count tests breaking PRs |
| **5. CI Critical Path & Infra** | `needs:` graph, concurrency, caches, path filters, runners | Serial `needs:` blocking core tests at `t=0`; no `cancel-in-progress`; missing `uv`/pnpm/`sccache`/`rust-cache`/BuildKit `zstd`; no `paths-filter`+`ci-gate`; CPU-pegged 2-vCPU runners or teardown logs masking failures without `$GITHUB_STEP_SUMMARY` |

---

## Step 2: Emit ONE Complete, Quantified Master Plan Upfront

Before editing any workflow or test file, present **one prioritized Master Plan** spanning all 5 layers:

```markdown
### CI + Suite Master Plan (Current Critical Path: <X>m, Billable: <Y>m/PR)

| # | Layer | Critical-Path Sink & Evidence | Exact Files | Fix | Est. Delta | Guardrail |
| :-: | :--- | :--- | :--- | :--- | :---: | :--- |
| 1 | L5 CI | Backend waits on web build | `.github/workflows/ci.yml` | Decouple core at `t=0` | -3m30s | Keep `fail-fast: false` |
| 2 | L2 DB | Disk-backed PG service | `.github/workflows/ci.yml` | `tmpfs` + `fsync=off` | -2m10s | Ephemeral CI service only |
| 3 | L3 Core | Slow `tsc` + `eslint` | `package.json`, `turbo.json` | `oxlint` + `tsgo` | -1m40s | Parity check on `main` |
| 4 | L4 Shard | Shard 3 straggler (8m vs 2m) | `.ci/durations.json` | LPT / `--partition hash` | -4m00s | Auto-refresh weights |
| 5 | L5 Filter | Docs PR runs full E2E | `.github/workflows/ci.yml` | `paths-filter` + `ci-gate` | -9m docs | Always full on `main` |

**Projected Critical Path:** <before> → **<after>** (<X>× faster) | **Handoffs:** Execute L1–L4 code fixes via `test-speed-audit` / `high-signal-tests` in the same campaign.
```

---

## Step 3: Execute the 5 CI Turbo Levers

1. **Decouple at `t=0` (Zero-Cost Critical-Path Win):** Start core tests, lint (`ruff`/`oxlint`/`golangci-lint --new-from-merge-base=main`), typecheck (`tsgo`/`mypy`), and builds in parallel at `t=0`. Never install Chromium or run `npm build` in non-web jobs. Build once and pass artifacts (`web-dist`, `cargo nextest archive`).
2. **Balance Shards with LPT / Hash Partitioning:** Target max/min shard time **< 1.25×** with `fail-fast: false` on test matrices (surface all shard errors in one pass) and `$GITHUB_STEP_SUMMARY` failure digests (`if: always()`) so container teardown logs never hide pytest/Vitest tracebacks. Use `pytest-split` + committed `durations.json` (LPT), Playwright `--shard=i/n` + `fullyParallel: true` + `blob` merge (`actions/download-artifact@v4` `merge-multiple: true`), `gotestsum` + package chunking, or `cargo nextest run --archive-file ... --partition hash:i/n`.
3. **Cache by Content Hash & Cancel Stale Runs:** Enable PR-only `concurrency: cancel-in-progress` (never on `main`). Cache lockfiles (`astral-sh/setup-uv`, `pnpm`/`bun`, `actions/setup-go@v5`), compiler objects (`Swatinem/rust-cache@v2` + `sccache`, Turborepo remote cache), and Docker BuildKit with `compression=zstd`.
4. **Split PR Focal vs. `main` Full Matrix:** Gate heavy surfaces on PRs with `dorny/paths-filter@v3` (always include `.github/workflows/**` + lockfiles in every filter) and enforce branch protection strictly via a single `ci-gate` aggregator job.
5. **Upgrade Toolchains & Runners by Measured ROI:** Swap `pip`→`uv`, `eslint`→`oxlint --type-aware`, `tsc`→`tsgo`, `cargo test`→`cargo-nextest` + `mold`/`lld`, and benchmark ARM64 (`ubuntu-24.04-arm`) or NVMe runners (Blacksmith, WarpBuild, Depot) once software bottlenecks are cleared.

> **Bonus Cheat Sheet — Java / Spring Boot CI (6 High-ROI Rules):**
> 1. **Kill `@DirtiesContext`** — wipes Spring's TestContext cache and reboots the container; use `@Transactional` rollback or targeted `@AfterEach` cleanup.
> 2. **Standardize `@MockitoBean`** (Spring Boot 3.4+, replaces `@MockBean`) in a shared base class — every unique mock combination boots a new ApplicationContext.
> 3. **Audit context cache misses** via `org.springframework.test.context.cache=DEBUG` and raise `spring.test.context.cache.maxSize=64` if valid contexts evict early.
> 4. **Prefer test slices** (`@WebMvcTest`, `@DataJpaTest`) over blanket `@SpringBootTest` whenever full-context wiring isn't needed.
> 5. **Share a singleton `@ServiceConnection` Testcontainers DB** (with `tmpfs`) across tests instead of booting a fresh container per class.
> 6. **Enable Gradle caching & parallelism** (`gradle/actions/setup-gradle@v4`, `--build-cache --parallel`, right-sized `maxHeapSize`); avoid `--rerun-tasks` in CI.

---

## Step 4: Load References Only as Needed

- **GitHub Actions YAML templates (`t=0` split, LPT sharding, Playwright blob merge, Rust nextest archive, `paths-filter` + `ci-gate`, BuildKit `zstd`)** → [references/github-actions-patterns.md](references/github-actions-patterns.md)
- **Toolchain & runner ROI matrix (`uv`, `oxlint`, `tsgo`, `bun` vs Vitest, Go/Rust/JVM tools, ARM64 vs Blacksmith/WarpBuild/Depot)** → [references/runtimes-bun-uv-runners.md](references/runtimes-bun-uv-runners.md)

---

## Step 5: Mandatory Verification Gate

Before merging CI changes, verify and report all four checks:
1. **Critical-path waterfall:** Before vs. after push-to-green wall time and per-job breakdown.
2. **Shard balance:** Slowest vs. fastest shard wall time (ratio **< 1.25×**).
3. **Warm cache proof:** Confirm cache hits on a second commit touching only application code.
4. **Branch protection safety:** Confirm both a docs-only PR and a full-stack PR resolve `ci-gate` cleanly (zero stuck "Expected — Waiting for status" checks).
