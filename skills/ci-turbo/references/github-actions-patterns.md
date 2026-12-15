# GitHub Actions Acceleration Patterns

Load this reference when editing `.github/workflows/*.yml` to decouple jobs at `t=0`, shard pytest/Playwright/Go/Rust, cache layers, or add safe path filtering.

---

## 1. Concurrency Cancel-in-Progress (PRs Only)

- **When to use:** Always on PR workflows.
- **Expected speedup:** Eliminates runner queuing from rapid force-pushes/fixup commits.
- **Pattern:**
  ```yaml
  concurrency:
    group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
    cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}
  ```
- **Guardrail:** Never cancel `main` or deployment runs mid-flight (`github.ref != 'refs/heads/main'`).

---

## 2. `t=0` Pipeline Decoupling (Core vs. Build/Web)

- **When to use:** Backend or non-browser tests currently wait on `npm run build` or share a runner that installs Playwright Chromium.
- **Expected speedup:** Cuts 2–5m directly off the critical path and removes 400MB+ browser installs from core shards.
- **Pattern:**
  ```yaml
  jobs:
    acceptance-core:
      # Starts at t=0 — NO npm build, NO Playwright install
      strategy:
        fail-fast: false
        matrix:
          shard: [1, 2, 3, 4]
      steps:
        - uses: actions/checkout@v4
        - uses: astral-sh/setup-uv@v5
          with: { enable-cache: true }
        - run: uv sync --frozen --no-dev --group test
        - run: >-
            uv run pytest -m "not web" -n auto --dist=worksteal
            --splits 4 --group ${{ matrix.shard }}
            --durations-path .ci/durations.json

    web-build:
      # Starts at t=0 in parallel with acceptance-core
      steps:
        - uses: actions/checkout@v4
        - run: pnpm install --frozen-lockfile && pnpm run build
        - uses: actions/upload-artifact@v4
          with: { name: web-dist, path: dist/ }

    acceptance-web:
      needs: [web-build]
      strategy:
        fail-fast: false
        matrix:
          shard: [1, 2]
      steps:
        - uses: actions/checkout@v4
        - uses: actions/download-artifact@v4
          with: { name: web-dist, path: dist/ }
        - run: uv run playwright install chromium --with-deps
        - run: uv run pytest -m web -n 2 --splits 2 --group ${{ matrix.shard }}
  ```
- **Guardrail:** Keep `fail-fast: false` on test matrices so developers see **all** failures in one CI cycle instead of discovering shard 3's failure after fixing shard 1.

---

## 3. LPT Duration-Weighted Sharding + Refresh Rule

- **When to use:** Any sharded suite where shards finish >25% apart.
- **Expected speedup:** 20%–45% wall-time drop on skewed matrices.
- **Pattern:** Use `pytest-split` (`--algorithm=least_duration`) with a committed `.ci/durations.json` (plus `pytest_collection_modifyitems` LPT sorting locally so heaviest tests launch at `t=0`). Combine `pytest-split` across CI runners **and** `pytest-xdist -n auto --dist=worksteal` inside each runner.
- **Guardrail:** Whenever you speed up a heavy test file (e.g., 558s → 89s), **immediately regenerate `.ci/durations.json`**. Otherwise the LPT packer isolates that file on its own nearly-empty shard while overloading the other shards.

---

## 4. Playwright Native Sharding + Blob Merge

- **When to use:** JS/TS Playwright suites >25 tests running on GitHub Actions.
- **Expected speedup:** Near-linear scaling with shard count (4 shards ≈ 3.2×–3.8× faster) with one unified HTML report.
- **Pattern:** Configure `fullyParallel: true` and `reporter: process.env.CI ? [['blob']] : [['html']]` in `playwright.config.ts`:
  ```yaml
  playwright:
    strategy:
      fail-fast: false
      matrix:
        shardIndex: [1, 2, 3, 4]
        shardTotal: [4]
    steps:
      - uses: actions/checkout@v4
      - run: npx playwright test --shard=${{ matrix.shardIndex }}/${{ matrix.shardTotal }}
      - uses: actions/upload-artifact@v4
        if: ${{ !cancelled() }} # Always upload even on test failure
        with:
          name: blob-report-${{ matrix.shardIndex }}
          path: blob-report
          retention-days: 1

  merge-reports:
    if: ${{ !cancelled() }}
    needs: [playwright]
    steps:
      - uses: actions/download-artifact@v4
        with: { path: all-blob-reports, pattern: blob-report-*, merge-multiple: true }
      - run: npx playwright merge-reports --reporter html ./all-blob-reports
      - uses: actions/upload-artifact@v4
        with: { name: playwright-report, path: playwright-report }
  ```
- **Guardrail:** Always guard `upload-artifact` with `if: ${{ !cancelled() }}` (not default `success()`) and pass `merge-multiple: true` in `actions/download-artifact@v4`.

---

## 5. Rust Build-Once (`cargo-nextest` Archive) & Go Fast/Race Split

### Rust: Build Once + Hash-Partitioned Shards
```yaml
rust-build:
  env: { CARGO_INCREMENTAL: "0", RUSTC_WRAPPER: sccache, SCCACHE_GHA_ENABLED: "true" }
  steps:
    - uses: actions/checkout@v4
    - uses: mozilla-actions/sccache-action@v0.0.9
    - uses: Swatinem/rust-cache@v2
    - run: cargo nextest archive --archive-file nextest-archive.tar.zst
    - uses: actions/upload-artifact@v4
      with: { name: nextest-archive, path: nextest-archive.tar.zst, retention-days: 1 }

rust-test:
  needs: [rust-build]
  strategy: { fail-fast: false, matrix: { shard: [1, 2, 3, 4] } }
  steps:
    - uses: actions/checkout@v4
    - uses: actions/download-artifact@v4
      with: { name: nextest-archive }
    - run: cargo nextest run --archive-file nextest-archive.tar.zst --workspace-remap . --partition hash:${{ matrix.shard }}/4
```
*Guardrail:* Add one fast `cargo test --doc` job because `cargo-nextest` skips doctests.

### Go: `GOCACHE` + Parallel `-race` + Incremental `golangci-lint` v2
- Enable `actions/setup-go@v5` with `cache: true` and **drop global `-count=1`** so unchanged packages hit `GOCACHE`.
- Run fast non-race `gotestsum --junitfile junit.xml --format testname -- -shuffle=on ./...` at `t=0` in parallel with a dedicated `-race` job (full repo on `main`).
- Run `golangci-lint run --new-from-merge-base=main` on PRs (checkout with `fetch-depth: 0`).

---

## 6. Safe Path Filtering (`dorny/paths-filter`) + Required Check Aggregator

- **When to use:** Monorepos or full-stack repos where backend, frontend, infra, and docs change independently.
- **Expected speedup:** 50%–90% savings on single-surface PRs.
- **Pattern:**
  1. Run a 5-second `changes` job using `dorny/paths-filter@v3` (include `.github/workflows/**` and root lockfiles in **every** filter so infra changes trigger everything).
  2. On `push` to `main`, force all filters true (`github.event_name == 'push'`).
  3. Add a final `ci-gate` job (`if: always()`, `needs: [backend, frontend, e2e]`) that fails if any needed job has result `failure` or `cancelled`, and succeeds if each is `success` or `skipped`. Point GitHub Branch Protection **only** to `ci-gate`.
- **Guardrail:** Never point branch protection directly to a conditionally skipped job — GitHub leaves skipped required checks hanging forever.

---

## 7. Docker BuildKit `zstd` Caching

- **When to use:** CI jobs building Docker images for services or integration tests.
- **Expected speedup:** 2×–4× faster layer pull/unpack vs. default gzip.
- **Pattern:** Use `docker/build-push-action@v6` with BuildKit `cache-from: type=gha` and `cache-to: type=gha,mode=max,compression=zstd`.
- **Guardrail:** GitHub Actions cache has a 10GB repo cap — set `scope=` per image and avoid `mode=max` on giant ephemeral debug layers that evict dependency caches.

---

## 8. Fast Failure Diagnostics (`$GITHUB_STEP_SUMMARY`, Focal-PR Hygiene & `--failed` Reruns)

- **Write short failure digests to `$GITHUB_STEP_SUMMARY`:** Long Docker/PostgreSQL teardown logs often push pytest or Vitest failure tracebacks past CLI log-tail limits. Emit JUnit summaries or short failure tails unconditionally:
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
- **Stop blind push-to-push debugging:** When a deterministic E2E, lint, or shard failure hits CI, audit **every** sibling spec/test locally and run the exact gate to 100% green before pushing again. Reserve `gh run rerun <run_id> --failed` strictly for verified runner/OOM flakes once the underlying container resource limit is fixed (turning a 15m full rerun into a ~2m targeted job).
