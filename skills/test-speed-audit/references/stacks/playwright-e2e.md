# Stack Playbook 3: Playwright & Browser E2E

Load this reference when browser tests (TypeScript `@playwright/test` or Python `pytest-playwright`) are slow, flaky under parallel workers, or hanging during teardown. Proven result: 53 Playwright tests cut from **~350s → 77.20s (4.5×)** with zero flakes and zero orphan browsers.

---

## 1. Per-Worker Lazy Browser Singleton + Clean `BrowserContext` per Test

- **Symptom:** Each test cold-launches a fresh Chromium process (~1–3s overhead per test + heavy memory spikes).
- **Expected speedup:** **3×–5×** across browser suites.
- **Pattern:**
  1. Launch **one** headless Chromium process lazily per worker (`scope="session"` or worker singleton) — **only** if that worker executes a browser test (non-web workers never pay launch cost).
  2. For every test, allocate a brand-new `browser.new_context()` (~15ms) and `context.new_page()`, closing the context in teardown. Each context guarantees clean cookies, `localStorage`, `sessionStorage`, IndexedDB, and HTTP cache.
- **Guardrail:** Never share a `BrowserContext` or `Page` across tests. Register worker-exit cleanup (`atexit` / session finalizer) and verify **0 orphan Chromium processes** after runs (especially on Windows).

---

## 2. Cross-Worker Concurrency Semaphore (Eliminate CPU Thrashing)

- **Symptom:** Running `pytest -n 8` (or high worker counts) triggers sporadic 5-second locator timeouts that vanish under `-n0`.
- **Expected speedup:** Eliminates retries/flakes and often cuts wall time **20%–40%** by preventing context-switch storms.
- **Pattern:** Gate active browser contexts with an OS-level lockfile/semaphore pool capped well below host cores (e.g., **4 browser slots on 12 cores**, **2 slots on 2–4 vCPU CI runners**). Non-browser workers continue at full speed while browser tests queue cleanly for a slot.
- **Guardrail:** Release slots unconditionally in `finally:` and reclaim stale locks via PID liveness checks if a worker crashes hard.

---

## 3. In-Process Server Threads + Clean SSE/WebSocket Shutdown

- **Symptom:** Booting the app via `subprocess.Popen` adds ~2s/test on Windows, and active SSE/streaming connections make test servers hang 5–30s on teardown or spam `ConnectionResetError` tracebacks.
- **Pattern:**
  1. Run the test HTTP/ASGI/WSGI server in an in-process daemon thread on ephemeral port `0` (`127.0.0.1:0`, ~2ms startup). Keep `subprocess=True` strictly as an escape hatch for CLI stdout/kill tests.
  2. Share a `threading.Event` (`stop_event`) and `threading.Condition` with active SSE generator loops.
  3. In teardown: set `stop_event`, call `condition.notify_all()` so blocked generators wake and exit instantly, then invoke `server.shutdown()` + `server.server_close()`.
  4. Silence expected teardown socket resets (`BrokenPipeError`, `ConnectionResetError`, `ConnectionAbortedError`) **only** when `stop_event.is_set()` or client disconnected mid-stream.
- **Guardrail:** Never swallow genuine 5xx server exceptions in handler middleware.

---

## 4. Python `anyio` / `asyncio` Event-Loop Coexistence Guard

- **Symptom:** Under `pytest-xdist`, a worker runs a sync Playwright test followed by an `anyio`/`pytest-asyncio` test and crashes with `Playwright Sync API inside the asyncio loop`.
- **Pattern:** Track whether the worker's lazy sync Playwright singleton is active. Add a `pytest_runtest_setup` / `autouse` hook that cleanly stops the sync Playwright driver (`browser.close(); pw.stop()`) **before** any `anyio`/`asyncio`-marked test runs in that worker, allowing lazy re-init if needed later.
- **Best optimization:** Segregate web tests onto dedicated workers via `@pytest.mark.xdist_group("web")` + `--dist=loadgroup` (or split `acceptance-core` vs `acceptance-web` jobs in CI) so workers never thrash between sync Playwright and asyncio loops.

---

## 5. Native CI Sharding (`--shard` + `blob` Merge + `fullyParallel`)

For `@playwright/test` suites (>25 tests), configure `playwright.config.ts` so CI splits at **individual test granularity** (not uneven file granularity):

```ts
import { defineConfig } from '@playwright/test';

export default defineConfig({
  fullyParallel: true,                   // Test-level distribution across shards
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 2 : 0,       // Retries happen locally inside the shard
  reporter: process.env.CI ? [['blob']] : [['html']],
  use: {
    trace: 'on-first-retry',
    screenshot: 'only-on-failure',
  },
});
```

- Run matrix shards with `npx playwright test --shard=${{ matrix.shard }}/4` (or `npx playwright test --only-changed=origin/main` on targeted frontend PRs, keeping full E2E on `main` and `merge_group`).
- Upload each shard's `blob-report` with `if: ${{ !cancelled() }}` under a unique artifact name `blob-report-${{ matrix.shard }}` via `actions/upload-artifact@v7`.
- Merge in a fast follow-up job (`if: ${{ !cancelled() }}`) via `actions/download-artifact@v8` with `pattern: blob-report-*` and **`merge-multiple: true`**, then `npx playwright merge-reports --reporter html ./all-blob-reports`.
- **Shard sizing rule:** Aim for **5–10 minutes per shard**; over-sharding wastes more minutes on checkout + Chromium setup than it saves.

---

## 6. Eliminate Auth / TOTP / MFA Serial Bottlenecks (`storageState` & Per-Worker Actors)

- **Symptom:** Running 5–10 Playwright specs sequentially (`workers: 1`) against one TOTP/MFA-protected user forces a fresh 30s RFC 6238 window sleep on every login (**~3–5 minutes of dead wall time** even with zero failures).
- **Patterns (zero weakened auth):**
  1. **Setup project + `storageState`:** Perform real interactive login + MFA verification **once** in `auth.setup.ts`, save cookies/session to `storageState`, and reuse it across independent feature specs (keeping 1–2 dedicated specs for interactive login/MFA verification).
  2. **Per-spec / per-shard synthetic actors:** Assign distinct synthetic test users across specs or CI shards so specs execute in parallel without sharing TOTP step windows or brute-force rate-limit buckets.
- **Worker-respawn guardrail:** Persist used TOTP step watermarks `(secret_hash -> last_step)` in a temp file under `os.tmpdir()` rather than in-memory JS `Map`s. When a failing test respawns the Playwright worker, an in-memory map forgets the already-consumed step → `409` replay rejection → retries trip `429` rate limits across all remaining specs.
- **Single-pass UI refactor discipline:** When changing shared primitives (`Switch`, pickers), navigation tabs, or accessible labels, audit **every** selector across all `e2e/*.spec.ts` files in one sweep and verify 100% pass locally before pushing to CI.

---

## 7. Fast Browser Hygiene (Zero Flakes by Construction)

- **Ban `waitForTimeout` / `time.sleep`:** Always use web-first auto-retrying assertions (`await expect(locator).toBeVisible()`, `page.waitForResponse(...)`, `expect(locator).to_have_text(...)`).
- **Pre-build frontend once:** Build static assets in one `web-build` job at `t=0` and download `dist/` into browser shards; never run `npm run build` inside test fixtures.
- **Abort unneeded third-party assets:** Block external analytics, fonts, and avatars via `context.route(...)` unless explicitly under test.
- **Cache Chromium binaries carefully:** In GitHub Actions, skip `playwright install` completely on non-web jobs, and install **only** the browser(s) you test (`playwright install chromium --with-deps`, not all 3 engines).
