# Stack Playbook 5: Rust (`cargo-nextest`, `sccache`, `mold`/`lld`, `cargo-hakari`)

Load this reference only when the repository uses Rust. In Rust, **compile + link time** often dominates test execution — diagnose both with `cargo build --tests --timings` AND `cargo nextest run --status-level=slow`.

---

## 1. Layer 1 & 4 — Why `cargo nextest run` Destroys `cargo test`

- **Problem with `cargo test`:** Runs tests as threads inside one binary per crate, causing global stdout/stderr lock contention, process-global state pollution (`env::set_var`, CWD, global statics), opaque slow-test hangs, and no native sharding.
- **Why `cargo nextest run` wins (typically 1.5×–3× faster execution + zero cross-test pollution):**
  - **Process-per-test parallelism:** Schedules individual tests across all CPU cores with clean process isolation, zero stdout mutex contention, and built-in leak/timeout detection.
  - **Native JUnit XML & retries:** Built-in `.config/nextest.toml` profiles (`[profile.ci]`) emit JUnit XML and detect flaky tests cleanly.
  - **Guardrail:** `cargo nextest` does **not** run doctests — keep one fast `cargo test --doc` step in CI so documentation examples stay verified.

### Build-Once, Run-Many Sharding (`--archive-file` + `--partition hash`)
Never compile the Rust workspace N times across N CI test shards. Build **once**, archive, and shard:

```bash
# Job 1 (builder — single high-CPU runner):
cargo nextest archive --archive-file nextest-archive.tar.zst

# Job 2 (matrix shard 1..N — lightweight runners, NO rustc needed):
cargo nextest run \
  --archive-file nextest-archive.tar.zst \
  --workspace-remap . \
  --partition hash:${{ matrix.shard }}/${{ matrix.total }}
```
- **Why `hash:i/n`:** Deterministically hashes test names so newly added tests stay evenly balanced across shards without hot spots.
- **Affected-only PR runs (`rdeps()`):** In large Rust workspaces, compute changed crates from `git diff --name-only origin/main...HEAD` and run `cargo nextest run -E 'rdeps(package(<changed_crate>))'` on PRs (testing only modified crates + reverse dependents) while running the full workspace on `main` and `merge_group`.

---

## 2. Layer 3 & 5 — Dual Caching (`Swatinem/rust-cache` + `sccache`)

Use **both** layers in CI — they solve different cache-miss modes:

1. **`Swatinem/rust-cache@v2`:** Caches `~/.cargo` registry and workspace `target/` keyed on `Cargo.lock` + Rust version. Huge win when dependencies don't change.
2. **`RUSTC_WRAPPER=sccache`** (via `mozilla-actions/sccache-action` + `SCCACHE_GHA_ENABLED: "true"`): Caches individual crate compilation units across branches and even when `Cargo.lock` changes slightly (one bumped crate no longer invalidates the entire workspace cache).
- **Guardrail:** Disable Cargo incremental compilation in CI (`CARGO_INCREMENTAL=0`) — incremental artifacts break `sccache` hits and bloat `rust-cache` upload/download sizes.

---

## 3. Layer 3 — Fast Linkers (`rust-lld` / `mold`) & Test Profile Tuning

Linking massive debug test binaries is often 30%–50% of CI wall time.

### Fast Linkers (2025–2026 Status)
- **Rust 1.90+ on `x86_64-unknown-linux-gnu`:** `rust-lld` is now the **default bundled linker** (up to 7× faster linking than GNU `ld` with zero extra installation!). If your repo is pinned to Rust <1.90, upgrading gives an instant free linking boost.
- **`mold` on Linux (maximum link speed for giant workspaces):**
  ```toml
  # .cargo/config.toml
  [target.x86_64-unknown-linux-gnu]
  linker = "clang"
  rustflags = ["-C", "link-arg=-fuse-ld=mold"]
  ```
- **`lld` on older Rust / non-x86_64 Linux / Windows / macOS:** Use `lld` (`-C link-arg=-fuse-ld=lld`) where `mold` is unavailable.

### Test Profile & Debug Symbol Tuning (`Cargo.toml`)
Massive DWARF debug tables choke linkers and blow up `target/` cache sizes:
```toml
[profile.dev]
debug = "line-tables-only"     # Or debug = 0 in CI profile for max speed/smallest cache
split-debuginfo = "unpacked"   # Linux/macOS: writes .dwo files, bypasses linker bottleneck

# Optimize slow crypto/hashing/compression/image dependencies even in debug tests!
[profile.dev.package."*"]
opt-level = 2                  # Huge win if tests call argon2/bcrypt/ring/flate2/regex
```
- **Guardrail:** `debug = "line-tables-only"` keeps readable panic stack traces (file + line numbers) at a fraction of full DWARF cost; use `debug = 0` only when you don't need source lines in test backtraces. Setting `[profile.dev.package."*"] opt-level = 2` slightly increases first cold compile time (cached by `sccache`/`rust-cache`) while speeding up test runtime by **3×–20×** on crypto/parsing suites.

---

## 4. Layer 3 — `cargo-hakari` (Stop Recompiling Crates Across Workspace Members)

- **Symptom:** Running `cargo test --workspace` or building different crates recompiles `serde`, `tokio`, or `syn` multiple times with slightly different feature combinations.
- **Fix:** Initialize **`cargo-hakari`** (`cargo hakari init && cargo hakari generate && cargo hakari manage-deps`) to create a tiny `workspace-hack` crate that unifies dependency features across all workspace members.
- **Expected speedup:** **20%–50%** fewer total crate compilations and dramatically higher `sccache` hit rates.
- **Guardrail:** Add a 2-second CI check (`cargo hakari generate --diff` + `cargo hakari verify`) so the workspace hack stays synced whenever `Cargo.toml` dependencies change.

---

## 5. Layer 2 — `tmpfs` Databases & `sqlx::test` / Testcontainers

- **Pattern:** Pair `cargo-nextest`'s process-per-test parallelism with RAM-backed PostgreSQL (`tmpfs` + `fsync=off`, `synchronous_commit=off`, `full_page_writes=off`, `max_connections=200`).
- If using **`sqlx::test`**, it automatically creates an isolated per-test database and runs migrations — mounting Postgres on `tmpfs` turns 300ms DB setups into <15ms. For custom harnesses, migrate once into `template_test` and clone via `CREATE DATABASE ... WITH TEMPLATE`.
- **Guardrail:** Cap `nextest` test threads for heavy DB integration groups via `.config/nextest.toml` `test-groups` (`max-threads = 4`) so 32 parallel processes don't exhaust Postgres `max_connections` or runner RAM.
