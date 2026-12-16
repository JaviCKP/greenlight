# GitHub Actions Acceleration Patterns

Load this reference when editing `.github/workflows/*.yml` to decouple jobs at `t=0`, shard pytest/Playwright/Go/Rust, cache layers, add `merge_group` / `timeout-minutes` / affected-only PR runs, or optimize Dockerfiles.

---

## 1. Concurrency Cancel-in-Progress (PRs Only, Merge-Queue Safe) & `timeout-minutes`

- **When to use:** Always on PR workflows.
- **Expected speedup:** Eliminates runner queuing from rapid force-pushes/fixup commits and prevents hung tests from burning GitHub's 6-hour (360m) default timeout.
- **Pattern:**
  ```yaml
  on:
    push:
      branches: [main]
    pull_request:
    merge_group:

  concurrency:
    group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
    cancel-in-progress: ${{ github.event_name == 'pull_request' }}

  jobs:
    core:
      runs-on: ubuntu-latest
      timeout-minutes: 15   # Always set (~2x p95) — default is 360m (6h)!
  ```
- **Guardrail:** Always fall back to `github.run_id` (not `github.ref`) for non-PR events! GitHub Actions only keeps 1 running + 1 pending run per concurrency group even with `cancel-in-progress: false`, so sharing `github.ref` on `main`, `merge_group`, or `workflow_dispatch` still cancels the queued 2nd run when a 3rd push arrives while the 1st is running. Using `github.run_id` gives every non-PR run its own unique group while still cancelling superseded PR runs.

---

## 2. `t=0` Pipeline Decoupling (Core vs. Build/Web)

- **When to use:** Backend or non-browser tests currently wait on `npm run build` or share a runner that installs Playwright Chromium.
- **Expected speedup:** Cuts 2–5m directly off the critical path and removes 400MB+ browser installs from core shards.
- **Pattern:**
  ```yaml
  jobs:
    acceptance-core:
      # Starts at t=0 — NO npm build, NO Playwright install
      runs-on: ubuntu-latest
      timeout-minutes: 15
      strategy:
        fail-fast: false
        matrix:
          shard: [1, 2, 3, 4]
      steps:
        - uses: actions/checkout@v7
        - uses: astral-sh/setup-uv@v10 # enable-cache: auto is default on v5+
        - run: uv sync --frozen --no-dev --group test
        - run: >-
            uv run pytest -m "not web" -n auto --dist=worksteal
            --splits 4 --group ${{ matrix.shard }}
            --durations-path .ci/durations.json
            --junitxml=junit-${{ matrix.shard }}.xml

    web-build:
      # Starts at t=0 in parallel with acceptance-core
      runs-on: ubuntu-latest
      timeout-minutes: 10
      steps:
        - uses: actions/checkout@v7
        - uses: actions/setup-node@v7
          with: { node-version: "22", cache: pnpm }
        - run: pnpm install --frozen-lockfile && pnpm run build
        - uses: actions/upload-artifact@v7
          with: { name: web-dist, path: dist/, retention-days: 1 }

    acceptance-web:
      needs: [web-build]
      runs-on: ubuntu-latest
      timeout-minutes: 15
      strategy:
        fail-fast: false
        matrix:
          shard: [1, 2]
      steps:
        - uses: actions/checkout@v7
        - uses: actions/download-artifact@v8
          with: { name: web-dist, path: dist/ }
        - uses: astral-sh/setup-uv@v10
        - run: uv run playwright install chromium --with-deps
        - run: uv run pytest -m web -n 2 --splits 2 --group ${{ matrix.shard }}
  ```
- **Guardrail:** Keep `fail-fast: false` on sharded test matrices so developers see **all** shard failures in one CI cycle.

---

## 3. LPT Duration-Weighted Sharding + Automated `durations.json` Refresh

- **When to use:** Any sharded suite where shards finish >1.25× apart (`python scripts/ci_history.py .` measures real shard skew automatically).
- **Expected speedup:** 20%–45% wall-time drop on skewed matrices.
- **Pattern:** Use `pytest-split` (`--algorithm=least_duration`) with a committed `.ci/durations.json` (plus `pytest_collection_modifyitems` LPT sorting locally). Regenerate `.ci/durations.json` automatically from local JUnit XMLs or the latest green `main` artifacts:
  ```bash
  # From latest green main JUnit artifacts:
  python scripts/ci_history.py --generate-durations --repo owner/repo --branch main --output .ci/durations.json --shards 4
  # Or from local JUnit XML directory:
  python scripts/ci_history.py --generate-durations --junit test-results/ --output .ci/durations.json --shards 4
  ```
- **Guardrail:** Whenever you speed up a heavy test file (>25%), regenerate `.ci/durations.json` so LPT doesn't strand newly fast files on near-empty shards.

---

## 4. Playwright Native Sharding + Blob Merge

- **When to use:** JS/TS Playwright suites >25 tests running on GitHub Actions.
- **Expected speedup:** Near-linear scaling with shard count (4 shards ≈ 3.2×–3.8× faster) with one unified HTML report.
- **Pattern:** Configure `fullyParallel: true` and `reporter: process.env.CI ? [['blob']] : [['html']]` in `playwright.config.ts`:
  ```yaml
  playwright:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    strategy:
      fail-fast: false
      matrix:
        shardIndex: [1, 2, 3, 4]
        shardTotal: [4]
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with: { node-version: "22", cache: pnpm }
      - run: npx playwright test --shard=${{ matrix.shardIndex }}/${{ matrix.shardTotal }}
      - uses: actions/upload-artifact@v7
        if: ${{ !cancelled() }} # Always upload even on test failure
        with:
          name: blob-report-${{ matrix.shardIndex }}
          path: blob-report
          retention-days: 1

  merge-reports:
    if: ${{ !cancelled() }}
    needs: [playwright]
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/download-artifact@v8
        with: { path: all-blob-reports, pattern: blob-report-*, merge-multiple: true }
      - run: npx playwright merge-reports --reporter html ./all-blob-reports
      - uses: actions/upload-artifact@v7
        with: { name: playwright-report, path: playwright-report }
  ```
- **Guardrail:** Always guard `upload-artifact@v7` with `if: ${{ !cancelled() }}` and pass `merge-multiple: true` in `actions/download-artifact@v8`.

---

## 5. Rust Build-Once (`cargo-nextest` Archive) & Go Fast/Race Split

### Rust: Build Once + Hash-Partitioned Shards
```yaml
rust-build:
  runs-on: ubuntu-latest
  timeout-minutes: 20
  env: { CARGO_INCREMENTAL: "0", RUSTC_WRAPPER: sccache, SCCACHE_GHA_ENABLED: "true" }
  steps:
    - uses: actions/checkout@v7
    - uses: mozilla-actions/sccache-action@v0.0.11
    - uses: Swatinem/rust-cache@v2
    - run: cargo nextest archive --archive-file nextest-archive.tar.zst
    - uses: actions/upload-artifact@v7
      with: { name: nextest-archive, path: nextest-archive.tar.zst, retention-days: 1 }

rust-test:
  needs: [rust-build]
  runs-on: ubuntu-latest
  timeout-minutes: 15
  strategy: { fail-fast: false, matrix: { shard: [1, 2, 3, 4] } }
  steps:
    - uses: actions/checkout@v7
    - uses: actions/download-artifact@v8
      with: { name: nextest-archive }
    - run: cargo nextest run --archive-file nextest-archive.tar.zst --workspace-remap . --partition hash:${{ matrix.shard }}/4
```
*Guardrail:* Add one fast `cargo test --doc` job because `cargo-nextest` skips doctests. Also note that `actions-rust-lang/setup-rust-toolchain` invokes `Swatinem/rust-cache` automatically by default (`cache: true`) — set `cache: false` on `setup-rust-toolchain` if you also add an explicit `Swatinem/rust-cache` step, otherwise cache restore/save runs twice.

### Go: Rolling `GOCACHE` + Supply-Chain Cache Isolation + Parallel `-race` + Incremental `golangci-lint` v2
- **Split immutable `GOMODCACHE` from rolling `GOCACHE` when dropping `-count=1`:** `actions/setup-go`'s built-in cache keys both `GOMODCACHE` and `GOCACHE` on an immutable `go.sum` hash, so once saved it never writes newly computed `go test` cache entries unless `go.sum` changes. Pair dropping `-count=1` with a rolling per-job `GOCACHE` (`go-build-<os>-<job>-<go.sum>-${{ github.run_id }}` with `restore-keys:` falling back to prior runs) separate from immutable `GOMODCACHE` (`go-mod-<os>-<go.sum>`).
- **Supply-chain cache-poisoning nuance (`cache: false`):** Repos that publish release binaries, Docker images, or packages sometimes intentionally set `cache: false` to prevent PR-to-release GitHub Actions cache poisoning. Before removing `cache: false`, check whether the workflow publishes artifacts; if isolation is required, keep release workflows uncached and enable caches on CI jobs with write-restriction to `main` (`save-if: github.ref == 'refs/heads/main'`) or isolated non-release cache keys.
- Run fast non-race `gotestsum --junitfile junit.xml --format testname -- -shuffle=on ./...` at `t=0` in parallel with a dedicated `-race` job (full repo on `main` & `merge_group`).
- Run `golangci-lint run --new-from-merge-base=main` on PRs (checkout with `fetch-depth: 0`).

---

## 6. Safe Path Filtering (`dorny/paths-filter@v4`), Affected-Only PRs & `merge_group`

- **When to use:** Monorepos or full-stack repos where backend, frontend, infra, and docs change independently.
- **Expected speedup:** 50%–95% savings on single-surface and targeted PRs.
- **Pattern:**
  1. Run a 5-second `changes` job using `dorny/paths-filter@v4` (include `.github/workflows/**` and root lockfiles in **every** filter so infra changes trigger everything).
  2. Force all filters true on `push` to `main` **and** on `merge_group` (`github.event_name == 'push' || github.event_name == 'merge_group'`).
  3. Inside changed surfaces on PRs, run **only affected tests** (while `main` and `merge_group` run 100% of tests):
     - **Python:** `pytest --testmon` (cache `.testmondata` keyed on branch/main via `actions/cache@v6`)
     - **Vitest:** `npx vitest run --changed=origin/${{ github.base_ref }}` (with `fetch-depth: 0`)
     - **Turborepo / Nx:** `npx turbo run test --affected` or `npx nx affected -t test --base=origin/${{ github.base_ref }}`
     - **Rust workspace:** compute changed crates from `git diff --name-only` and run `cargo nextest run -E 'rdeps(package(<crate>))'`
     - **Playwright:** `npx playwright test --only-changed=origin/${{ github.base_ref }}`
  4. Add a final `ci-gate` job (`if: always()`, `needs: [backend, frontend, e2e]`) that fails if any needed job has result `failure` or `cancelled`, and succeeds if each is `success` or `skipped`. Point GitHub Branch Protection **only** to `ci-gate`.
- **Guardrail:** Never point branch protection directly to a conditionally skipped job — GitHub leaves skipped required checks hanging forever. Always fall back to the full suite when transversal files (`conftest.py`, `vitest.config.*`, lockfiles, `.github/workflows/**`) change.

---

## 7. Dockerfile Layer Ordering & BuildKit `zstd` Caching

- **When to use:** Any repo with a `Dockerfile` built in CI.
- **Expected speedup:** 2×–6× faster Docker builds across commits.
- **Pattern:**
  1. Always copy **only manifest + lockfiles first**, install dependencies with a BuildKit `--mount=type=cache`, and `COPY . .` **last**:
     ```dockerfile
     FROM python:3.12-slim
     WORKDIR /app
     COPY pyproject.toml uv.lock ./
     RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-install-project
     COPY . .
     RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen
     ```
  2. Always include a `.dockerignore` excluding `.git`, `node_modules`, `.venv`, `target`, `dist`, and coverage artifacts.
  3. In GitHub Actions, use `docker/build-push-action@v7` with `cache-from: type=gha` and `cache-to: type=gha,mode=max,compression=zstd`.
- **Guardrail:** GitHub Actions cache has a 10GB repo cap — set `scope=` per image and avoid `mode=max` on giant ephemeral debug layers that evict dependency caches.

---

## 8. Fast Failure Diagnostics (`$GITHUB_STEP_SUMMARY`, Focal-PR Hygiene & `--failed` Reruns)

- **Write short failure digests to `$GITHUB_STEP_SUMMARY`:** Long Docker/PostgreSQL teardown logs often push pytest or Vitest failure tracebacks past CLI log-tail limits. Emit JUnit summaries unconditionally:
  ```yaml
  - name: Summarize test failures
    if: ${{ failure() }}
    run: |
      python -c '
      import xml.etree.ElementTree as ET, sys
      from pathlib import Path
      p = Path("junit.xml")
      if not p.exists(): sys.exit(0)
      root = ET.parse(p).getroot()
      lines = [f"- `{tc.attrib.get(\"classname\")}.{tc.attrib.get(\"name\")}`"
               for tc in root.iter("testcase")
               if tc.find("failure") is not None or tc.find("error") is not None]
      if lines:
          print("### Failed Tests\n" + "\n".join(lines[:30]))
      ' >> "$GITHUB_STEP_SUMMARY"
  ```
- **Protect the focal fast path:** Avoid bundling transversal CI/harness edits (`.github/workflows/**`, `conftest.py`, `vite.config.*`, impact maps) inside feature PRs unless strictly necessary — they disable `--changed` / affected-test trimming and force the full shard matrix on every commit.
- **Stop blind push-to-push debugging:** Audit sibling cases locally until green before pushing; reserve `gh run rerun <run_id> --failed` strictly for verified runner/OOM flakes once the underlying container resource limit is fixed.
