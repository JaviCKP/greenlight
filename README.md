<p align="center">
  <img src="assets/banner.svg" alt="greenlight: a CI pipeline going from 48 minutes to 7 minutes" width="100%">
</p>

<p align="center">
  <a href="https://github.com/JaviCKP/greenlight/actions/workflows/ci.yml"><img src="https://github.com/JaviCKP/greenlight/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-0f172a?style=flat-square" alt="MIT license"></a>
</p>

greenlight is a zero-dependency agent plugin & CLI suite that makes test suites and
CI pipelines fast without deleting, skipping, masking, or loosening a single
assertion. It works with Claude Code, Cursor, Codex, OpenCode, Windsurf, Copilot
and Antigravity.

It exists because "make the tests faster" usually goes like this. The agent finds
one slow fixture, shaves 15%, and calls it done. You ask again; it finds an N+1
query. You ask again; it finds the font cache. Three rounds later CI still takes
40 minutes, because nobody measured the live `needs:` critical path or checked
why setup takes 50% of every job.

greenlight measures **real CI runs** (`ci_history.py`) alongside all five static
layers — harness, database, hot code, scheduling/affected-tests, CI & Dockerfiles
— hands you **one plan ranked by minutes saved per PR** before editing a file,
and proves mathematically (`verify_integrity.py`) that zero tests or assertions
were dropped when it finishes.

## Reproducible Public Benchmarks

Run `python scripts/greenlight.py <repo>` on any public repository below to reproduce
these exact results (zero external dependencies, Python 3.10+ stdlib only):

| Public Repo | Workflows | Scan Time | Grade (Score) | High-Signal Findings Surfaced |
| :-- | --: | --: | :-- | :-- |
| [`vitejs/vite`](https://github.com/vitejs/vite) | 13 | 20ms | **A (100/100)** | 0 findings |
| [`pallets/flask`](https://github.com/pallets/flask) | 5 | 5ms | **A (100/100)** | 0 findings |
| [`vitest-dev/vitest`](https://github.com/vitest-dev/vitest) | 15 | 26ms | **A (98/100)** | 1× `missing-timeout-minutes` |
| [`tokio-rs/tokio`](https://github.com/tokio-rs/tokio) | 7 | 34ms | **B (88/100)** | 25× `missing-timeout-minutes`, 2× `missing-paths-filter` |
| [`astral-sh/ruff`](https://github.com/astral-sh/ruff) | 30 | 150ms | **B (85/100)** | 1× `missing-concurrency`, 1× `missing-paths-filter` |
| [`fastapi/fastapi`](https://github.com/fastapi/fastapi) | 18 | 27ms | **C (73/100)** | 4× `missing-concurrency`, 1× uncached `pip install` |
| [`vercel/next.js`](https://github.com/vercel/next.js) | 31 | 100ms | **C (70/100)** | 1× `serial-needs` (`test-bench` → `build-next`), 2× `missing-node-cache`, 1× `go-cache-disabled` |
| [`django/django`](https://github.com/django/django) | 18 | 31ms | **D (57/100)** | 6× `pip-without-uv-or-cache`, 5× `postgres-without-tmpfs`, 1× `ci-masked-failure` |
| [`pydantic/pydantic`](https://github.com/pydantic/pydantic) | 10 | 57ms | **D (54/100)** | 26× `missing-timeout-minutes`, 5× `pip`, 2× `missing-paths-filter`, 1× `missing-concurrency`, 1× `postgres-without-tmpfs` |
| [`microsoft/playwright`](https://github.com/microsoft/playwright) | 28 | 56ms | **F (33/100)** | 11× `missing-node-cache`, 4× `missing-concurrency`, 5× `missing-timeout-minutes` |

You can also run live telemetry against any public repo right now:

```sh
python scripts/ci_history.py --repo pydantic/pydantic --workflow ci.yml --limit 10
```

## Production Case Studies

Two private production codebases, anonymized. The same tests pass before and
after. Nothing skipped, nothing marked `xfail`, nothing loosened.

**Case A** — Python 3.12, DuckDB, Typst PDF rendering, Playwright, HTTP/SSE. 816 tests.

| | Before | After | What did it |
| :-- | --: | --: | :-- |
| Full suite | 9m20s–20m, flaky | **4m11s** cold, **4m15s** warm, 0 flakes | Server in-process on a thread, one Chromium per worker, DuckDB `threads=1`, longest-first ordering |
| Heavy E2E replay | 109.65s | **26.75s** | Bulk SQL preloads instead of per-row lookups. Output SHA-256 identical to baseline |
| PDF report E2E | 53.5s | **24.4s** | One `typst.Compiler` per worker instead of rescanning system fonts on every render |
| Playwright web suite, 53 tests | ~350s | **77.2s** | Worker-scoped browser, fresh `BrowserContext` per test, CPU semaphore across workers |

**Case B** — Django, PostgreSQL 17 with `FORCE ROW LEVEL SECURITY`, Redis, React and Vitest monorepo.

| | Before | After | What did it |
| :-- | --: | --: | :-- |
| CI, push to green | 40–50m | **7–11m** | Core jobs start at `t=0`, Postgres on `tmpfs` with `TEMPLATE` clones, longest-first sharding |
| Vitest, 166 files | 193s | **72s** | `happy-dom` projects, `isolate: false` only where a shuffled double run proves it safe |
| Migration linter, 43 runs | 4–6m | **3.67s** | One Python process sharing a `MigrationLoader` instead of 43 `manage.py` boots |
| Legal SQL / RLS suite | 87s | **7s** | Flush only tables that have rows; one persistent pool per role with `RESET ALL` |

In both cases the biggest win was not the first thing the agent found.

## Install

With the [skills CLI](https://skills.sh) (Claude Code, Cursor, Codex, OpenCode, Windsurf, Copilot):

```sh
npx skills add JaviCKP/greenlight
npx skills add JaviCKP/greenlight --list                     # see what's inside
npx skills add JaviCKP/greenlight --skill test-speed-audit   # just one skill
npx skills add JaviCKP/greenlight -g                         # every repo on this machine
```

As a Claude Code plugin, which also gives you the slash commands and real-time anti-cheat hook:

```text
/plugin marketplace add JaviCKP/greenlight
/plugin install greenlight@greenlight
```

By hand, for Antigravity or any agent that reads `.agents/skills/`. Commit the
folder and your whole team gets it:

```sh
git clone https://github.com/JaviCKP/greenlight.git /tmp/greenlight
mkdir -p .agents/skills && cp -r /tmp/greenlight/skills/* .agents/skills/
```

## Try it

Paste one of these into your agent. They are deliberately ambitious: told to make
tests "faster", agents stop at the first 20%. Told where the floor is, they go
looking for it.

**The full sweep.** Start here.

```text
Use greenlight's test-speed-audit and ci-turbo skills on this repo. Before you
edit anything, snapshot assertion integrity, measure live CI with ci_history.py,
and profile all five layers: harness, database and concurrency, application
hotspots, scheduling/affected-tests, and the CI critical path. Then give me one
plan ranked by minutes saved per PR before editing a file.

Aim for a 10× speedup and sub-second unit tests. Zero weakened assertions,
zero new skips/xfails/.only, zero inflated retries, and prove Rule #2 with
verify_integrity.py at the end.
```

**CI critical path with live telemetry.**

```text
Use ci-turbo. Run scripts/ci_history.py on the last 20 runs, map the real
needs: critical path (p50/p95), setup vs test phase breakdown, shard skew, and
flaky commits. Plan to get PR feedback under 5 minutes with t=0 decoupling,
affected-only PR tests, LPT sharding (<1.25×), merge_group safety, and ci-gate.
```

**Tests that break on every valid change.**

```text
Use high-signal-tests. Find the tests that fail whenever we add a legitimate
feature: hardcoded counts, mirrored registries, snapshot dumps. Classify each
as KEEP_STRICT or SAFE_TO_RELAX and say why. Rewrite only the SAFE_TO_RELAX
ones into structural invariants. Anything touching auth, RLS, ACL, schema or
fail-closed behaviour is KEEP_STRICT, no exceptions.
```

## What's in it

### Commands

Available when installed as a Claude Code plugin. Each one runs the scripts below
first, then returns one complete plan before any edit.

| Command | Does |
| :-- | :-- |
| `/greenlight:audit` | Snapshots Rule #2 integrity, runs `greenlight.py` (stack, test, CI, and optional live history in one pass) plus your stack's profiler, and returns one quantified Master Plan. |
| `/greenlight:ci` | Runs `audit_ci.py`, `detect_stack.py`, and `ci_history.py` over GitHub Actions / GitLab CI / Dockerfiles, maps the real critical path, and returns one plan ranked by minutes saved per PR. |
| `/greenlight:brittle` | Runs `audit_tests.py` and sorts brittle tests into `KEEP_STRICT` and `SAFE_TO_RELAX`. Never touches a security, RLS, ACL or schema invariant. |

### Scripts

Python standard library only. Windows, macOS and Linux. Run everything in one command, or run each check on its own.

- [`scripts/greenlight.py`](scripts/greenlight.py) runs stack detection, CI/Dockerfile audit, static test audit, and optional live CI history (`--with-history` / `--history-json`) in a single pass with a calibrated `A–F` scorecard (per-rule diminishing returns + estimated minutes saved/PR). Supports `--json` and `--strict`.
- [`scripts/ci_history.py`](scripts/ci_history.py) pulls real GitHub Actions runs, jobs, and step timings (via `gh api`, `GITHUB_TOKEN`, or offline `--from-json`) to compute the **real `needs:` DAG critical path (p50/p95)**, queue wait time, setup% vs test% per job, matrix shard max/min skew, flaky commits (same SHA failing then passing), and cancelled runner-minutes wasted. Also includes `--compare before.json after.json` for automated Before → After proof tables and `--generate-durations` to build `.ci/durations.json` straight from local or `main` JUnit XML artifacts with LPT shard simulation.
- [`scripts/verify_integrity.py`](scripts/verify_integrity.py) enforces Greenlight Rule #2 mathematically: snapshots test counts, assertion counts, skips/xfails/ignores, `.only` filters, CI failure masking (`|| true`, `continue-on-error: true`, `allow_failure: true`), and max retry configs — and fails with exit code `1` if any regression appears (`snapshot` + `verify`, or zero-setup `verify --base main`).
- [`scripts/audit_ci.py`](scripts/audit_ci.py) scans `.github/workflows/*.yml` (following local reusable workflows, respecting `setup-uv@v5+` auto-caching and `merge_group`), `.gitlab-ci.yml`, and `Dockerfile*` (layer ordering `COPY . .` before deps, BuildKit cache mounts, `.dockerignore`), flagging serial `needs:`, missing `concurrency`/`interruptible`, missing `timeout-minutes`, masked test failures, EOL actions, disk-backed Postgres, `CARGO_INCREMENTAL=1` + `sccache`, and Go `-count=1`.
- [`scripts/detect_stack.py`](scripts/detect_stack.py) detects stacks, DBs, runners, GitHub Actions, GitLab CI, Dockerfiles, and prints exact **baseline**, **deep profile**, and **affected-only PR** commands (`pytest --testmon`, `vitest --changed`, `turbo --affected`, `nx affected`, `cargo nextest -E 'rdeps(...)'`).
- [`scripts/audit_tests.py`](scripts/audit_tests.py) scans test files across Python, TypeScript/JS, Go, Java and Rust for fixed sleeps, cold subprocess and per-test browser launches, `autouse` `mktemp` storms, uncached YAML loads in loops, brittle magic counts (`>= 5`), skipped tests, `@DirtiesContext`, Django flush cache traps, and Go `t.Setenv` + `t.Parallel`, plus a Vitest `isolate: false` partition map.

### Real Anti-Cheat Guardrail (Hook + Verifier)

Greenlight enforces Rule #2 ("zero deleted assertions, zero skips, zero cheating") on **two** layers:

1. **Real-time `PostToolUse` hook ([`hooks/hooks.json`](hooks/hooks.json) + [`scripts/guardrail_hook.py`](scripts/guardrail_hook.py)):** Inspects edits to test files, CI workflows (`.github/workflows/*.yml`, `.gitlab-ci.yml`), and test runner configs (`playwright.config.*`, `vitest.config.*`, `jest.config.*`, `pytest.ini`, `pyproject.toml`, `nextest.toml`). Immediately flags **deleted assertions**, **deleted tests**, `@pytest.mark.xfail`/`skip`, `it.only`/`test.only`/`describe.only`/`fit`, `describe.skip`/`test.fixme`/`xit`, `@Disabled`/`@Ignore`, `#[ignore]`, `t.Skip*`, fixed sleeps, CI failure masking (`|| true`, `continue-on-error: true`, `allow_failure: true`), vacuous assertions (`assert True`), and inflated retry counts (`retries: 0 -> 3`, `--reruns`). Set `GREENLIGHT_GUARDRAIL_BLOCK=1` for hard blocking mode.
2. **Baseline-vs-After verifier ([`scripts/verify_integrity.py`](scripts/verify_integrity.py)):** Counts every test function, assertion, skip/xfail, `.only`, CI failure mask, and retry setting across the repo before vs. after (or directly against `--base main`) and fails with exit code `1` on any regression.

### Skills

Each `SKILL.md` is a short router (~110 lines). It loads only the playbooks that match your repo, keeping agent context lean.

| Skill | Use it for |
| :-- | :-- |
| [`test-speed-audit`](skills/test-speed-audit/SKILL.md) | Slow or flaky suites. Five-layer sweep, Rule #2 snapshot, one plan, stack fixes behind isolation and determinism checks. Ships with [20 production pitfalls](skills/test-speed-audit/references/pitfalls-and-guardrails.md). |
| [`ci-turbo`](skills/ci-turbo/SKILL.md) | Slow pipelines. Live `ci_history.py` critical-path telemetry, `t=0` decoupling, affected-only PR runs, LPT sharding, `merge_group`, timeouts, Dockerfiles. See [GitHub Actions patterns](skills/ci-turbo/references/github-actions-patterns.md), [GitLab CI patterns](skills/ci-turbo/references/gitlab-ci-patterns.md), and [runtimes & affected-test ROI](skills/ci-turbo/references/runtimes-bun-uv-runners.md). |
| [`high-signal-tests`](skills/high-signal-tests/SKILL.md) | Tests that break on refactors and catch nothing. See the [brittle vs. invariant rubric](skills/high-signal-tests/references/brittle-vs-invariant.md) and [fast-by-design patterns](skills/high-signal-tests/references/fast-by-design-patterns.md). |

### Stack playbooks

| Stack | Playbook | Covers |
| :-- | :-- | :-- |
| Python | [`python-pytest-db.md`](skills/test-speed-audit/references/stacks/python-pytest-db.md) | `pytest-xdist`, `pytest-testmon`, Django/FastAPI, Postgres `tmpfs` + `TEMPLATE`, selective flush, DuckDB `threads=1`, Typst font reuse, LPT ordering, `uv` |
| TypeScript | [`js-vitest-bun.md`](skills/test-speed-audit/references/stacks/js-vitest-bun.md) | `bun test` vs Vitest multi-project, `isolate: false`, Vitest 4 `vmThreads`, cgroup RAM sizing, `vitest --changed`, `turbo --affected`, `nx affected`, `oxlint`, `tsgo` |
| Playwright | [`playwright-e2e.md`](skills/test-speed-audit/references/stacks/playwright-e2e.md) | Worker-scoped browser, CPU semaphore, clean SSE shutdown, `storageState` / TOTP watermarks, `--shard` + `blob` merge, `--only-changed` |
| Go | [`go-test.md`](skills/test-speed-audit/references/stacks/go-test.md) | Keeping `GOCACHE` useful (drop `-count=1`), `t.Parallel()` with `t.Cleanup`, splitting `-race`, `gotestsum` sharding, `golangci-lint` v2 |
| Rust | [`rust-nextest.md`](skills/test-speed-audit/references/stacks/rust-nextest.md) | `cargo-nextest` archives, hash partitions, `rdeps()` affected PRs, `sccache` + `CARGO_INCREMENTAL=0`, `rust-lld`/`mold`, `cargo-hakari` |
| JVM | [`ci-turbo/SKILL.md`](skills/ci-turbo/SKILL.md) | Six rules for Spring Boot: kill `@DirtiesContext`, `@MockitoBean`, `TestContext` cache, slices, Testcontainers `tmpfs`, Gradle build cache |

## Rules the skills enforce

1. **Measure before editing.** Live CI critical path (`ci_history.py`), baseline wall times, and real profiles for every layer.
2. **Never delete, skip, mask, or soften an assertion.** Enforced in real time by `guardrail_hook.py` and verified mathematically by `verify_integrity.py`.
3. **Test-only speedups stay in tests.** `fsync=off`, `tmpfs`, fast password hashers, and `debug = 0` never reach production config.
4. **Prove isolation.** Parallel and shuffled runs pass twice in a row (`pytest -n auto`, Vitest `--sequence.shuffle.files`, `go test -race -shuffle=on`, `cargo nextest`), with zero orphan processes.
5. **Keep the escape hatches.** Tests that really check CLI stdout, a killed process, or a trigger edge case keep an explicit opt-in to the slow path.

## Layout

```text
.claude-plugin/        plugin and marketplace manifests for Claude Code
plugin.json            Antigravity manifest
commands/              /greenlight:audit, /greenlight:ci, /greenlight:brittle
hooks/                 auto-discovered PostToolUse anti-cheat guardrail hook
scripts/               greenlight.py, ci_history.py, verify_integrity.py,
                       detect_stack.py, audit_ci.py, audit_tests.py, guardrail_hook.py
skills/
  test-speed-audit/    SKILL.md, 20 pitfalls, five stack playbooks
  ci-turbo/            SKILL.md, GitHub Actions, GitLab CI, runtimes/affected-tests
  high-signal-tests/   SKILL.md, brittle-vs-invariant rubric, fast-by-design patterns
tests/                 zero-dependency self-tests for all scripts, hook, and skills
.github/workflows/     CI for this repo, which dogfoods every auditor + Rule #2 gate
```

## Contributing

The most useful contributions are measured: a technique, the before and after,
the command that produced it, and what it can break. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE).
