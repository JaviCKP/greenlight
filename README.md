<p align="center">
  <img src="assets/banner.svg" alt="greenlight: a CI pipeline going from 48 minutes to 7 minutes" width="100%">
</p>

<p align="center">
  <a href="https://github.com/JaviCKP/greenlight/actions/workflows/ci.yml"><img src="https://github.com/JaviCKP/greenlight/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-0f172a?style=flat-square" alt="MIT license"></a>
</p>

greenlight is a set of agent skills that make test suites and CI pipelines fast
without deleting, skipping or loosening a single assertion. It works with Claude
Code, Cursor, Codex, OpenCode, Windsurf, Copilot and Antigravity.

It exists because "make the tests faster" usually goes like this. The agent finds
one slow fixture, shaves 15%, and calls it done. You ask again; it finds an N+1
query. You ask again; it finds the font cache. Three rounds later CI still takes
40 minutes, because nobody looked at the `needs:` graph.

greenlight makes the agent measure all five layers first — harness, database,
hot code, scheduling, CI — and hand you **one plan with numbers on it** before it
edits a file.

## Numbers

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

As a Claude Code plugin, which also gives you the slash commands:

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
edit anything, profile all five layers: harness, database and concurrency,
application hotspots, scheduling, and the CI critical path. Then give me one
plan with measured baselines, exact files, and projected before → after times.

Aim for a 10× speedup and sub-second unit tests. Don't stop at a 20% tweak if
an architectural 10× win is sitting on the table. Zero weakened assertions,
zero new skips, and any canonical output hashes must match the baseline.
```

**One slow file, down to the floor.**

```text
tests/<slow_file> takes 87 seconds. Profile it and work out the physical floor:
how fast would it run if the only cost were the queries and I/O it actually
needs? Tell me that number, then get as close to it as you can. Every RLS and
ACL assertion stays byte-for-byte as it is.
```

**CI critical path.**

```text
Use ci-turbo. Pull the last 20 runs with gh, map the critical path, and plan to
get pull-request feedback under 5 minutes: every core test job starting at t=0,
shards within 1.25× of each other, caches keyed on lockfile hashes, and a
ci-gate job as the only required check. main keeps the full matrix.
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
| `/greenlight:audit` | Runs the full five-layer sweep, starting with `greenlight.py` (stack, test, and CI telemetry in one pass) plus the profiler for your stack. Returns one quantified master plan. |
| `/greenlight:ci` | Runs `audit_ci.py` over `.github/workflows/*.yml`, maps the critical path, and returns one CI plan. |
| `/greenlight:brittle` | Runs `audit_tests.py` and sorts brittle tests into `KEEP_STRICT` and `SAFE_TO_RELAX`. Never touches a security, RLS, ACL or schema invariant. |

### Scripts

Python standard library only. Windows, macOS and Linux. Run everything in one command, or run each check on its own. Every script finishes in under 0.2 seconds.

- [`scripts/greenlight.py`](scripts/greenlight.py) runs all three checks below in
  a single pass, prints an `A–F` scorecard (0–100), Vitest partition stats, the
  highest-severity CI and test findings, and the exact profiling commands and
  playbooks to load next. Supports `--json` and `--strict` for CI gating.
- [`scripts/detect_stack.py`](scripts/detect_stack.py) finds what the repo runs on:
  Python and pytest, TypeScript with Vitest, Bun or Next.js, Playwright, Go, Rust,
  JVM and Spring Boot, plus the databases. It prints the exact profiling commands
  to run and which stack playbooks to load.
- [`scripts/audit_ci.py`](scripts/audit_ci.py) reads `.github/workflows/*.yml`
  and flags serial `needs:` chains, missing `concurrency: cancel-in-progress`,
  Chromium installed in jobs that never open a browser, missing caches,
  `CARGO_INCREMENTAL` fighting `sccache`, and a global Go `-count=1`.
- [`scripts/audit_tests.py`](scripts/audit_tests.py) scans test files across
  Python, TypeScript/JS, Go, Java and Rust for fixed sleeps, cold subprocess and
  per-test browser launches, `autouse` `mktemp` storms, uncached YAML loads in
  loops, brittle magic counts (`>= 5`), skipped tests, `@DirtiesContext`, and Go
  `t.Setenv` + `t.Parallel`. For JS/TS suites it also prints a Vitest
  `isolate: false` partition map (`dom-shared` vs. `dom-isolated`).

```text
$ python scripts/greenlight.py .
Greenlight Audit | Grade D (53/100) | 18.4ms
Target: /path/to/repo

Detected:  stacks: python, typescript-js, playwright | runners: pytest, uv, vitest | db: postgres | workflows: 1 | test files: 18
Summary:   CI 3 (high: 3, medium: 0, low: 0) | Tests 2 (high: 1, medium: 1, info: 0)
Vitest:    dom-shared 14/17 (82.4%) isolate:false candidates | dom-isolated 3 (17.6%)

CI Findings (3):
  [HIGH] [missing-concurrency] .github/workflows/ci.yml:1 (job: (workflow))
  [HIGH] [serial-needs-build-blocks-core] .github/workflows/ci.yml:10 (job: backend)
  [HIGH] [pip-without-uv-or-cache] .github/workflows/ci.yml:14 (job: backend)

Test Findings (2):
  [HIGH] [fixed-sleep] tests/test_api.py:3
  [MEDIUM] [brittle-magic-count] tests/test_api.py:4
```

### Guardrail hook

When installed as a Claude Code plugin, [`hooks/hooks.json`](hooks/hooks.json)
registers a `PostToolUse` hook on `Edit|Write` backed by
[`scripts/guardrail_hook.py`](scripts/guardrail_hook.py). It checks only newly
added lines in test files; if an edit adds a fixed sleep or a test skip
(`time.sleep(`, `waitForTimeout(`, `@pytest.mark.skip`, `test.skip(`, `it.skip(`,
`t.Skip(`, `#[ignore]`), it returns a one-line Rule #2 reminder via
`additionalContext`. It always exits `0`, never blocks edits, and stays silent
on everything else.

### Skills

Each `SKILL.md` is a short router of about 100 lines. It loads only the playbooks
that match your repo, so the agent's context stays small.

| Skill | Use it for |
| :-- | :-- |
| [`test-speed-audit`](skills/test-speed-audit/SKILL.md) | Slow or flaky suites. Five-layer sweep, one plan, then stack-specific fixes behind isolation and determinism checks. Ships with [16 production pitfalls](skills/test-speed-audit/references/pitfalls-and-guardrails.md). |
| [`ci-turbo`](skills/ci-turbo/SKILL.md) | Slow pipelines. `t=0` job decoupling, balanced sharding, content-hash caching, `paths-filter` with a `ci-gate` check, runner and toolchain trade-offs. See [GitHub Actions patterns](skills/ci-turbo/references/github-actions-patterns.md) and [runtimes and runners](skills/ci-turbo/references/runtimes-bun-uv-runners.md). |
| [`high-signal-tests`](skills/high-signal-tests/SKILL.md) | Tests that break on refactors and catch nothing. See the [brittle vs. invariant rubric](skills/high-signal-tests/references/brittle-vs-invariant.md) and [fast-by-design patterns](skills/high-signal-tests/references/fast-by-design-patterns.md). |

### Stack playbooks

| Stack | Playbook | Covers |
| :-- | :-- | :-- |
| Python | [`python-pytest-db.md`](skills/test-speed-audit/references/stacks/python-pytest-db.md) | `pytest-xdist`, Django and FastAPI, Postgres `tmpfs` + `TEMPLATE`, selective flush, DuckDB threads, Typst font reuse, LPT ordering, `uv` |
| TypeScript | [`js-vitest-bun.md`](skills/test-speed-audit/references/stacks/js-vitest-bun.md) | When `bun test` beats Vitest and when it doesn't, `test.projects`, `isolate: false` safely, the Vitest 4 `vmThreads` trap, `oxlint`, `tsgo` |
| Playwright | [`playwright-e2e.md`](skills/test-speed-audit/references/stacks/playwright-e2e.md) | Worker-scoped browser, CPU semaphore, clean SSE shutdown, `--shard` with `blob` merge |
| Go | [`go-test.md`](skills/test-speed-audit/references/stacks/go-test.md) | Keeping `GOCACHE` useful, `t.Parallel()` with `t.Cleanup`, splitting `-race` out of the fast loop, `gotestsum` sharding |
| Rust | [`rust-nextest.md`](skills/test-speed-audit/references/stacks/rust-nextest.md) | `cargo-nextest` archives and hash partitions, `sccache` with `CARGO_INCREMENTAL=0`, `mold` / `lld`, `cargo-hakari` |
| JVM | [`ci-turbo/SKILL.md`](skills/ci-turbo/SKILL.md) | Six rules for Spring Boot: drop `@DirtiesContext`, keep the `TestContext` cache warm, slices, Gradle build cache |

## Rules the skills enforce

1. **Measure before editing.** Baseline wall time and a real profile for every layer. No guessed bottlenecks.
2. **Never delete or soften an assertion.** RLS policies, ACL denials, fail-closed checks, schema contracts and canonical output hashes stay exactly as they are.
3. **Test-only speedups stay in tests.** `fsync=off`, `tmpfs`, fast password hashers and `debug = 0` never reach production config.
4. **Prove isolation.** Parallel and shuffled runs pass twice in a row (`pytest -n auto`, Vitest `--sequence.shuffle.files`, `go test -race -shuffle=on`, `cargo nextest`), with no orphan processes left behind.
5. **Keep the escape hatches.** Tests that really check CLI stdout, a killed process or a trigger edge case keep an explicit opt-in to the slow path.

## Layout

```text
.claude-plugin/        plugin and marketplace manifests for Claude Code
plugin.json            Antigravity manifest
commands/              /greenlight:audit, /greenlight:ci, /greenlight:brittle
hooks/                 auto-discovered PostToolUse anti-cheat guardrail hook
scripts/               greenlight.py, detect_stack.py, audit_ci.py, audit_tests.py, guardrail_hook.py
skills/
  test-speed-audit/    SKILL.md, pitfalls, five stack playbooks
  ci-turbo/            SKILL.md, GitHub Actions patterns, runtimes and runners
  high-signal-tests/   SKILL.md, brittle-vs-invariant rubric, fast-by-design patterns
tests/                 self-tests for the scripts, hook and skill files
.github/workflows/     CI for this repo, which runs in seconds
```

## Contributing

The most useful contributions are measured: a technique, the before and after,
the command that produced it, and what it can break. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE).
