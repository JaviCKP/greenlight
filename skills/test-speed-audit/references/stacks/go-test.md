# Stack Playbook 4: Go (`go test`, `t.Parallel()`, `-race`, `gotestsum`, `golangci-lint` v2)

Load this reference only when the repository uses Go.

---

## 1. Layer 1 & 4 — Package Test Cache Hygiene (Kill the `-count=1` Anti-Pattern)

- **Symptom:** CI scripts or Makefiles hardcode `go test -count=1 ./...` globally, forcing Go to re-execute every unchanged package on every run.
- **Why it hurts:** Go natively caches successful package test results in `GOCACHE` keyed by source files, test files, environment variables read via `os.Getenv`, and files opened by tests. Hardcoding `-count=1` destroys incremental speedups and usually masks **polluted shared state**.
- **GitHub Actions immutable-cache gotcha (`actions/setup-go`):** `actions/setup-go`'s built-in cache keys **both** `GOMODCACHE` and `GOCACHE` on an immutable `go.sum` hash. Once that key is saved, GitHub Actions never overwrites it — so newly computed `go test` results are **never persisted** across commits unless `go.sum` changes!
- **Fix:**
  1. Remove global `-count=1` from default CI and local `make test` targets.
  2. In GitHub Actions, split **immutable `GOMODCACHE`** (`go-mod-<os>-<go.sum>`) from a **rolling per-job `GOCACHE`** keyed with `github.run_id` + `restore-keys:` so fresh test cache entries actually persist from run to run:
     ```yaml
     - uses: actions/setup-go@v7
       with:
         go-version-file: go.mod
         cache: false # Manage GOMODCACHE and rolling GOCACHE separately below
     - name: Cache GOMODCACHE (immutable per go.sum)
       uses: actions/cache@v6
       with:
         path: ~/go/pkg/mod
         key: go-mod-${{ runner.os }}-${{ hashFiles('**/go.sum') }}
         restore-keys: go-mod-${{ runner.os }}-
     - name: Cache GOCACHE (rolling per job so go test results persist)
       uses: actions/cache@v6
       with:
         path: ~/.cache/go-build
         key: go-build-${{ runner.os }}-${{ github.job }}-${{ hashFiles('**/go.sum') }}-${{ github.run_id }}
         restore-keys: |
           go-build-${{ runner.os }}-${{ github.job }}-${{ hashFiles('**/go.sum') }}-
           go-build-${{ runner.os }}-${{ github.job }}-
     ```
  3. Fix shared-state tests with isolated temp dirs (`t.TempDir()`) and isolated DBs so test results are deterministic and cacheable.
  4. Reserve `-count=1` strictly for targeted flake reproduction (`go test -count=10 -race ./pkg/suspect`).

---

## 2. Layer 2 — Safe `t.Parallel()` With Subtests & Order Randomization

- **Key Go nuance:** `go test ./...` runs **different packages** in parallel automatically (`-p`, default = `GOMAXPROCS`), but tests **inside the same package run serially** unless you call `t.Parallel()`.
- **Pattern:**
  ```go
  func TestPricingRules(t *testing.T) {
      t.Parallel()
      cases := []struct{ name string; in int; want int }{ /* ... */ }
      for _, tc := range cases {
          t.Run(tc.name, func(t *testing.T) {
              t.Parallel() // Go 1.22+ scopes loop vars per iteration safely
              // Pure logic or per-test isolated DB/tempdir
          })
      }
  }
  ```
- **Guardrails:**
  1. **Verify with `-shuffle=on`:** Always prove parallel safety with `go test -race -shuffle=on ./...`.
  2. **`t.Setenv` / `t.Chdir` incompatibility:** Go forbids calling `t.Setenv()` or `t.Chdir()` in any test (or ancestor/descendant) that calls `t.Parallel()`. Refactor code to inject config/env structs instead of mutating process globals.
  3. **Watch teardown timing with parallel subtests:** Code after `for ... { t.Run(...) }` runs **before** parallel subtests finish — always put cleanup inside `t.Cleanup(func() { ... })`, never bare `defer` after the loop.

---

## 3. Layer 2 — PostgreSQL `TEMPLATE` + `tmpfs` + Testcontainers Reuse

- **Symptom:** Each package or test boots its own Postgres container or re-runs 50 SQL migrations from scratch.
- **Expected speedup:** **3×–10×** on DB-heavy Go integration suites.
- **Pattern:**
  1. Start **one** Postgres container per package in `TestMain` (or share across local runs via Testcontainers reuse `testcontainers.WithReuseByName("pg-test")` when `TESTCONTAINERS_RYUK_DISABLED` isn't breaking CI cleanup).
  2. Mount Postgres data in RAM (`Tmpfs: map[string]string{"/var/lib/postgresql/data": "rw"}`) with test-only `fsync=off`, `synchronous_commit=off`, `full_page_writes=off`.
  3. Run migrations **once** on `template_test`, close connections to it, and give every `t.Parallel()` test its own cloned DB in milliseconds:
     ```go
     _, err := adminDB.ExecContext(ctx, fmt.Sprintf(
         "CREATE DATABASE %s WITH TEMPLATE template_test", dbName))
     t.Cleanup(func() {
         _, _ = adminDB.Exec(fmt.Sprintf("DROP DATABASE %s WITH (FORCE)", dbName))
     })
     ```
- **Guardrail:** Close all open connections to `template_test` before cloning (Postgres refuses `WITH TEMPLATE` if active sessions exist on the template DB). Keep `tmpfs`/`fsync=off` strictly inside ephemeral test containers.

---

## 4. Layer 2 & 5 — The `-race` Split Strategy (Fast PRs, Zero Race Blind Spots)

- **Trade-off:** Go's `-race` detector adds **2×–10× CPU** and **5×–10× memory** overhead, and disables binary/cache reuse with non-race builds.
- **High-ROI CI architecture:**
  - **Fast PR gate (`t=0`):** Run `gotestsum` **without `-race`** across all packages (or full unit suite) for <60s developer feedback.
  - **Parallel `-race` job (never skipped on `main`):** Run `gotestsum --format testname -- -race -shuffle=on ./...` concurrently in its own CI job (or scoped to modified packages + dependents on PRs, and **100% of packages** on `main`/merge-queue).
- **Guardrail:** Never drop `-race` from `main` or concurrent/network/cache packages — data races in Go are catastrophic in production.

---

## 5. Layer 4 & 5 — `gotestsum`, Duration-Weighted Sharding & `golangci-lint` v2

### `gotestsum` + Sharding
- Wrap `go test -json` with **`gotestsum`** for readable output, JUnit XML reports, and slowest-test diagnostics:
  ```bash
  gotestsum --junitfile junit.xml --format testname -- -shuffle=on ./...
  ```
- **Duration-weighted CI sharding:** Native `go test` lacks built-in `--shard`. Split packages across a GitHub Actions matrix using **`gotestchunk`** (duration-weighted from previous JUnit XML) or `go list ./...` partitioned by historical package timing — keeping max/min shard ratio **< 1.25×**.
- **Profiling hotspots:** Run `go test -cpuprofile=cpu.out -memprofile=mem.out ./pkg/slow` and inspect with `go tool pprof -top cpu.out` before guessing bottlenecks (often bcrypt cost in fixtures, unpooled HTTP clients, or reflection-heavy marshaling).

### Fast Incremental `golangci-lint` v2
- Upgrade to **`golangci-lint` v2** (`version: "2"` schema) and run via `golangci/golangci-lint-action` (caches analyzer artifacts automatically).
- On PRs, lint **only changed lines/files** instead of the entire repo:
  ```bash
  golangci-lint run --new-from-merge-base=main
  # or: golangci-lint run --new-from-rev=${{ github.event.pull_request.base.sha }}
  ```
- **Guardrail:** Ensure `actions/checkout@v7` uses `fetch-depth: 0` (or fetches the PR base commit) so git merge-base resolution succeeds; run full-repo `golangci-lint run` on `main` or nightly when upgrading linter versions.
