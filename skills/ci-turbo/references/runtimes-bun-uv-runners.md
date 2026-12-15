# Runtimes, Native Toolchains & Fast Runners ROI Matrix (2025–2026)

Load this reference when deciding whether to swap package managers, test runners, linters, linkers, typecheckers, or CI runner hardware.

---

## 1. Toolchain & Runtime ROI Decision Table

| Stack | Upgrade | Expected Speedup | Migration Risk | When to Adopt | Key Caveat / Guardrail |
| :--- | :--- | :---: | :---: | :--- | :--- |
| **Python** | `pip`/`poetry` → **`uv`** | 5×–20× install/venv | Very low | Always (CI + local) | Use `uv sync --frozen` + `astral-sh/setup-uv` cache |
| **Python** | `flake8`/`black`/`isort` → **`ruff`** | 10×–50× lint/format | Very low | Always | Pin `ruff` version in lockfile for deterministic rules |
| **Python** | `jsonschema` → **`jsonschema-rs`** | 3×–10× validation | Very low | Schema/contract-heavy suites | Verify draft version & custom format checkers |
| **TS / JS** | `eslint` → **`oxlint --type-aware`** (`oxlint-tsgolint`) | 10×–20× lint | Low | Always as fast first-pass gate (built-in `vitest` rules) | Keep tiny ESLint pass only for unported custom plugins |
| **TS / JS** | `tsc --noEmit` → **`tsgo`** (`@typescript/native-preview`) | 5×–10× typecheck | Low–Medium | Large TS repos (>20s typecheck) | Verify parity against `tsc --noEmit` on `main` while TS 7 preview matures |
| **TS / JS** | `npm`/`yarn` → **`pnpm`** or **`bun install`** | 3×–10× install | Low | Always in CI | Enforce `--frozen-lockfile` |
| **TS / JS** | Vitest → **`bun test`** (Pure TS / CLI / Libs) | 5×–20× cold start | Low | Pure logic, microservices, scripts | `bun test` does **not** typecheck — keep `tsgo`/`tsc` step |
| **TS / JS** | Vitest → **`bun test`** (React/Vite/Next.js) | Mixed (often negative) | **High** | Simple DOM setups only | Split `bunfig.toml` preloads + missing Vite/`vi.mock` parity. **Prefer Vitest 3/4 multi-project (`happy-dom` + `isolate: false`) instead.** |
| **Go** | Full `golangci-lint` → **v2 `--new-from-merge-base=main`** | 3×–15× PR lint | Very low | Every Go PR workflow | Needs `fetch-depth: 0` (or base SHA); keep full lint on `main` |
| **Go** | Raw `go test` → **`gotestsum`** + `GOCACHE` (drop `-count=1`) | 2×–5× incremental | Very low | Every Go repo | Split `-race` into parallel CI job; keep full `-race` on `main` |
| **Rust** | `cargo test` → **`cargo-nextest`** (`archive` + `--partition hash`) | 1.5×–3× + linear sharding | Very low | Every Rust workspace | Keep 1 `cargo test --doc` step (nextest skips doctests) |
| **Rust** | GNU `ld` → **`rust-lld`** (default Rust 1.90+) or **`mold`** | 2×–7× linking | Very low | Every Linux Rust repo | Pair with `Swatinem/rust-cache@v2`, `sccache` (`CARGO_INCREMENTAL=0`), `cargo-hakari`, and `split-debuginfo = "unpacked"` |
| **DB (All)** | Disk Postgres → **`tmpfs` + `TEMPLATE` + `fsync=off`** | 2×–4× DB tests | Low | Every Postgres integration suite | Strictly test/CI containers only; ensure RAM headroom for `tmpfs` |
| **JVM** | `@DirtiesContext` / scattered `@MockitoBean` → **TestContext cache + Gradle build cache** | 2×–6× Spring suites | Low | Every Spring Boot repo | Audit with `org.springframework.test.context.cache=DEBUG`; avoid `--rerun-tasks` |

---

## 2. CI Runner Hardware ROI Matrix

Optimize software bottlenecks **first** (5-layer audit: decoupling, DB `tmpfs`, fixture caching, Vitest `happy-dom`, `cargo-nextest`, LPT sharding), then evaluate hardware if runners remain CPU/I/O bound.

| Runner Option | Typical Speedup vs. `ubuntu-latest` (2–4 vCPU) | Cost Profile | Best Fit | Guardrail |
| :--- | :---: | :--- | :--- | :--- |
| **Standard `ubuntu-latest`** | 1× (baseline) | Baseline | Lightweight lint, small unit suites, docs | Avoid for heavy Docker builds, Rust workspaces, or 4+ parallel Chromium workers |
| **GitHub ARM64 (`ubuntu-24.04-arm`)** | 1.3×–2× (higher perf/dollar) | Lower per-minute than x64 larger runners | Pure Node/TS, Go, Rust, Python (with manylinux aarch64 wheels), multi-arch containers | Verify native wheels/binaries (Playwright Chromium ARM64, proprietary SDKs) before switching |
| **Drop-in NVMe Multi-Core Runners (Blacksmith, WarpBuild, Depot)** | **2×–5×** (1-line `runs-on` change) | Often **cheaper total bill** than slow 40m GitHub runs (faster vCPUs + NVMe + sticky caches) | Heavy monorepos, Docker builds, Playwright shards, Rust/C++/Go builds, large Postgres suites | Check SOC2/data-residency/secret-isolation requirements; keep `runs-on` parameterized for instant fallback to `ubuntu-latest` |
| **GitHub Larger Runners (8–16 vCPU)** | 2×–3.5× | Higher per-minute, zero vendor onboarding | Strict enterprise compliance environments unable to add third-party runner vendors | Right-size worker counts (`-n 8` on 8 vCPU, Playwright semaphore capped) so you never pay for idle cores |
| **Self-hosted Docker / cgroup-capped runners** | Cost-driven (0 GitHub billing minutes) + warm local caches | Fixed local/VM compute; skip Actions cache downloads when `runner.environment != 'github-hosted'` | High-frequency monorepos, DinD Postgres/Redis suites, predictable private workloads | Size RAM to `workers × peak_worker_RSS + headroom` (never bump vCPUs without RAM); explicitly cap tool `maxWorkers` so `os.availableParallelism()` does not spawn host-scale workers into a cgroup limit; keep `runs-on` fallback to `ubuntu-24.04` |

---

## 3. Quick ROI Ordering (Do This First)

1. **Zero-cost YAML wins (Day 1):** `concurrency: cancel-in-progress`, `t=0` core vs. build/web split, `uv` / `ruff` / `oxlint` / `golangci-lint --new-from-merge-base`, Playwright `--shard` + `blob` merge, `cargo nextest archive`.
2. **5-layer suite wins (Day 2–3):** Execute the full `test-speed-audit` Master Plan (DB `tmpfs`+`TEMPLATE`, selective flush, Vitest multi-project, worker Chromium singleton, `typst.Compiler` / YAML caches, LPT `durations.json`).
3. **Hardware wins (Day 4, if still >8–10m):** Benchmark ARM64 or Blacksmith/WarpBuild/Depot on the single slowest critical-path job first — measure wall-clock drop and cost per run before migrating all workflows.
