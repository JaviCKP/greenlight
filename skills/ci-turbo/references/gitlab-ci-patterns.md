# GitLab CI Acceleration Patterns

Load this reference when editing `.gitlab-ci.yml` to apply Greenlight's 5 CI levers — `t=0` DAG decoupling (`needs: []`), balanced sharding (`parallel:`), content-hash caching (`cache:key:files`), `interruptible: true`, and `rules:changes` + merge trains.

---

## 1. Auto-Cancel Stale MR Pipelines (`interruptible: true`) & Timeouts

- **When to use:** Always on every GitLab CI pipeline.
- **Expected speedup:** Stops superseded MR pushes from hogging runners and caps hung jobs far below GitLab's 60-minute default.
- **Pattern:**
  ```yaml
  default:
    interruptible: true
    timeout: 15m

  workflow:
    rules:
      - if: $CI_PIPELINE_SOURCE == "merge_request_event"
      - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  ```
- **Guardrail:** Keep `interruptible: false` only on production deploy/release jobs, and enable **Settings → CI/CD → General pipelines → Auto-cancel redundant pipelines**.

---

## 2. `t=0` DAG Decoupling (`needs: []`) & Build-Once Artifacts

- **When to use:** Backend/core test jobs sit in `stage: test` waiting on `stage: build` (frontend bundle) even though they don't need built JS assets.
- **Expected speedup:** Cuts 2–5m directly off the critical path.
- **Pattern:**
  ```yaml
  stages: [build, test, e2e]

  web-build:
    stage: build
    needs: []
    script:
      - pnpm install --frozen-lockfile && pnpm run build
    artifacts:
      paths: [dist/]
      expire_in: 1 hour

  backend-core:
    stage: test
    needs: []  # Starts immediately at t=0 in parallel with web-build!
    parallel: 4
    services:
      - name: postgres:17
        command: ["postgres", "-c", "fsync=off", "-c", "synchronous_commit=off", "-c", "full_page_writes=off"]
    script:
      - uv sync --frozen --no-dev --group test
      - uv run pytest -m "not web" -n auto --dist=worksteal --splits $CI_NODE_TOTAL --group $CI_NODE_INDEX --durations-path .ci/durations.json

  e2e-playwright:
    stage: e2e
    needs: [web-build]  # Only browser E2E waits on web-build
    parallel: 4
    script:
      - npx playwright test --shard=$CI_NODE_INDEX/$CI_NODE_TOTAL
  ```

---

## 3. Content-Hash Caching (`cache:key:files`) & Docker BuildKit

- **Pattern:** Key caches on lockfiles so caches stay warm across code-only commits and invalidate automatically on dependency bumps:
  ```yaml
  .uv-cache:
    variables:
      UV_CACHE_DIR: .uv-cache
    cache:
      key:
        files: [uv.lock]
      paths: [.uv-cache]
      policy: pull-push

  .pnpm-cache:
    cache:
      key:
        files: [pnpm-lock.yaml]
      paths: [.pnpm-store]
  ```
- **Tip:** Use `policy: pull` on matrix test shards and `policy: pull-push` only on a single warm-up/default-branch job so 4 shards don't race re-uploading identical cache archives.

---

## 4. `rules:changes` Path Filtering + Affected-Only PR Runs + Merge Trains

- **Pattern:** Skip heavy unrelated suites on single-surface MRs while forcing the full matrix on `$CI_DEFAULT_BRANCH` and **Merge Trains** (`$CI_MERGE_REQUEST_EVENT_TYPE == "merge_train"`):
  ```yaml
  .backend-rules:
    rules:
      - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
      - if: $CI_MERGE_REQUEST_EVENT_TYPE == "merge_train"
      - changes:
          - backend/**/*
          - pyproject.toml
          - uv.lock
          - .gitlab-ci.yml
  ```
- **Affected-only inside monorepos:** Combine `rules:changes` with `pytest --testmon`, `vitest run --changed=origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME`, `turbo run test --affected`, `nx affected -t test`, or `cargo nextest run -E 'rdeps(...)'` on MR pipelines, keeping the full suite on default branch & merge trains.

---

## 5. Never Mask Failures (`allow_failure: false`)

- Never set `allow_failure: true` or append `|| true` on test jobs to "fix" flakes — fix the root cause and prove 2× parallel stability (Greenlight Rule #2).
