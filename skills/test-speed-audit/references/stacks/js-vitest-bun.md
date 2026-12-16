# Stack Playbook 2: TypeScript / JavaScript (`Vitest 3/4`, `Bun`, React, Next.js, `oxlint`, `tsgo`)

Load this reference only when the repository uses TypeScript / JavaScript (Vitest, Bun, React, Next.js, pnpm, or Turborepo).

---

## 1. Decision Tree: When `bun test` Destroys Vitest vs. When Vitest Multi-Project Wins

```text
Is this package pure TS / Node / CLI / backend logic (no Vite plugins, no complex React/Next.js mocking)?
├── YES → `bun test` (5x–20x cold start, sub-50ms loop) + `bun install --frozen-lockfile`
│         Guardrail: `bun test` strips types WITHOUT typechecking — always keep `tsgo`/`tsc --noEmit` in CI.
└── NO (React / Vite / Next.js / RTL / CSS modules / heavy `vi.mock` / `?raw` virtual imports)
    └── Keep **Vitest 3/4 multi-project** (`happy-dom` + `isolate: false` + auto-isolated `vi.mock` + `dom-jsdom` fallback)
        + optionally use `pnpm` or `bun install` for installs + `oxlint` + `tsgo` for lint/typecheck.
```

### Why `bun test` Hurts Complex React / Vite / Next.js Suites
1. **Happy DOM + RTL preload trap:** Static ESM imports evaluate before `GlobalRegistrator.register()`. You cannot register Happy DOM in the same file that imports `@testing-library/react` — you must split `bunfig.toml` preloads (`preload = ["./tests/happydom.ts", "./tests/testing-library.ts"]`) and manually augment `declare module "bun:test"` for `@testing-library/jest-dom`.
2. **Vite & mock parity gaps:** `vi.mock` hoisting, `vi.hoisted()`, Vite virtual modules (`?raw`, `?url`, CSS modules, SVG plugins), and Next.js module mocks are vastly more mature in Vitest than Bun's `mock.module()`.
3. **Best-ROI Hybrid:** Use Vitest multi-project for UI/Next.js apps (proven: 166 frontend files **193s → 72s**, 2.7×), `bun test` for pure-TS packages/CLIs, and `oxlint` + `tsgo` + Turborepo across the whole monorepo.

---

## 2. Vitest 3 / 4 Multi-Project Architecture (2.5×–4× Speedup)

Vitest 4 **deprecated `vitest.workspace.ts`** — configure all projects natively via `test.projects` in `vitest.config.ts`, and note the critical **Vitest 4 pool rule** below.

| Project | Environment | `pool` | `isolate` | Assigned Files |
| :--- | :--- | :--- | :---: | :--- |
| `node-shared` | `node` | `threads` | `false` | Pure utils, reducers, schemas, Next.js route helpers (no module mocks) |
| `node-isolated` | `node` | `vmThreads` | `true` | Node files using `vi.mock`/`vi.doMock`/`vi.stubEnv` (no native C++ addons) |
| `dom-shared` | `happy-dom` | `threads` | `false` | Standard React/UI component tests (no module mocks) |
| `dom-isolated` | `happy-dom` | `threads` / `vmThreads` | `true` | Auto-detected UI tests containing `vi.mock(` / `vi.doMock(` / `next/navigation` mocks |
| `dom-jsdom` | `jsdom` | `threads` | `true` | Tiny explicit allowlist (e.g., 5–10 files) genuinely incompatible with `happy-dom` |

### Critical Vitest 4 Pool Gotcha (`vmThreads` vs. `isolate: false`)
- **Rule:** In Vitest 4, VM pools (`pool: 'vmThreads'` / `'vmForks'`) **enforce per-file VM isolation natively and CANNOT be combined with `isolate: false`**.
- Use **`pool: 'threads'`** (or `'forks'`) for `isolate: false` shared projects (`dom-shared`, `node-shared`).
- Use **`pool: 'vmThreads'`** for fast *isolated* projects (`isolate: true`) where you need 30%–50% faster per-file isolation than standard `forks` — **guardrail:** native C++ addons (`canvas`, `bcrypt`, `better-sqlite3`, `sharp`) can fail inside Node VM contexts; route those to `pool: 'forks'`.
- **Pool options:** Legacy `poolOptions` were flattened in Vitest 4; set `maxWorkers` directly at top-level or per-project (`maxWorkers: process.env.CI ? 4 : '50%'`).

### Modern `vitest.config.ts` Template
```ts
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    maxWorkers: process.env.CI ? 4 : '50%',
    clearMocks: true,
    projects: [
      {
        extends: true,
        test: {
          name: 'dom-shared',
          environment: 'happy-dom',
          pool: 'threads',        // Required for isolate: false in Vitest 4
          isolate: false,
          environmentOptions: {
            happyDOM: {
              settings: {
                disableJavaScriptFileLoading: true,
                disableCSSFileLoading: true,
                disableIframePageLoading: true,
                fetch: { disableSameOriginPolicy: false },
              },
            },
          },
          include: sharedDomFiles, // Auto-partitioned by scanning for vi.mock/vi.doMock
        },
      },
      {
        extends: true,
        test: {
          name: 'dom-isolated',
          environment: 'happy-dom',
          pool: 'vmThreads',      // Fast isolated VM pool (isolate: true default)
          include: isolatedDomFiles,
        },
      },
      // ... node-shared, node-isolated, dom-jsdom
    ],
  },
});
```

### Mandatory Guardrails for `isolate: false`
1. **Auto-detect isolated files at config load (<30ms for 200 files):** Regex-scan test files for `vi.mock(`, `vi.doMock(`, `vi.resetModules(`, `vi.stubEnv(`, or `vi.stubGlobal(` and route matches automatically to `*-isolated`.
2. **Strict `afterEach` cleanup in `setupFiles`:** `cleanup(); vi.restoreAllMocks(); vi.useRealTimers(); localStorage.clear(); sessionStorage.clear();`.
3. **2× Shuffle Gate:** Every `isolate: false` change MUST pass `vitest run --sequence.shuffle.files` **twice consecutively**. Any failing file either has a cleanup leak or belongs in `*-isolated`.
4. **Next.js fast-layer hygiene:** Test App Router Route Handlers and Server Actions as direct functions in `node-shared`, UI components in `dom-shared` (`happy-dom`), and reserve `next build && next start` strictly for a small Playwright E2E suite.
5. **Kill barrel-file transform bloat:** If Vitest's footer shows high `transform` time, replace giant `index.ts` re-export barrels (especially icon packs like `lucide-react`) with direct imports or Vite `resolve.alias`.

### Right-Sizing `maxWorkers`, Heap & Timeouts on Container Runners
- **Container cgroup mismatch:** Inside Docker or cgroup-capped runners (e.g., 2–4 vCPU / 1.5–4 GiB RAM on a 20-thread host), `os.availableParallelism()` leaks host CPU count. Whenever config/lockfile changes bypass `--changed` and trigger the full suite, unconstrained Vitest spawns 6–10 workers (~750–900 MiB RSS each) and triggers silent OOM `Killed` (exit 137).
- **Size workers to RAM:** Cap `maxWorkers` by container RAM headroom (`Math.max(1, Math.min(cap, Math.floor((ramMiB - 512) / 850)))`), e.g., 2–4 workers on 3–5 GiB runners.
- **Avoid low V8 heap caps on multi-worker Vitest:** Never set `NODE_OPTIONS="--max-old-space-size=1024"` (or `<=1536`) in CI jobs running parallel Vitest workers — tight per-process V8 caps cause GC thrashing and OOMs even when container RAM exists; reduce `maxWorkers` instead.
- **Raise CI `testTimeout` for container contention:** Set `testTimeout: process.env.CI ? 15_000 : 5_000` so synchronous component suites running alongside full CI parallelism do not flake at 5000ms under CPU contention without loosening assertions.

### Vitest Browser Mode (`@vitest/browser` / `@vitest/browser-playwright`)
- **Empirical expectation vs. `jsdom`/`happy-dom`:** While `dom-shared` with `isolate: false` routinely delivers **2.4×–7.3×** in `jsdom`/`happy-dom` suites, **Vitest Browser Mode** (`browser: { enabled: true }` running real Chromium via `@vitest/browser-playwright`) is dominated by real browser page/context lifecycle and Vite pre-bundling. Empirical benchmarks (e.g., Svelte/WebGL component suites) show `--no-isolate` yields much smaller gains (**~1.1×–1.3×**, e.g. `48.36s → 41.26s`, 1.17×).
- **What actually moves the needle in Browser Mode:**
  1. **Check Vite `optimizeDeps` caching first:** Ensure `optimizeDeps.include` covers dynamic/lazy imports so Vite does not re-bundle and trigger mid-run browser page reloads.
  2. **Avoid over-investing in `isolate: false` refactors before benchmarking:** Measure `vitest run --no-isolate` on a representative slice first before restructuring shared browser state.
  3. **Shard across runners (`--shard`)** and right-size Chromium instances to container RAM/vCPU headroom rather than relying solely on isolation toggles.

---

## 3. Native Tooling Stack: `oxlint` + `tsgo` + Turborepo + `pnpm`

| Tool | Command / Config | Typical Speedup | Guardrail |
| :--- | :--- | :---: | :--- |
| **`oxlint` + `oxlint-tsgolint`** | `oxlint --type-aware` (includes built-in `vitest` plugin rules) | **10×–20×** vs ESLint + `typescript-eslint` | Keep a tiny ESLint pass only for unported custom plugins until migrated |
| **`tsgo` (`@typescript/native-preview`)** | `tsgo -p tsconfig.json --noEmit` | **5×–10×** vs Node `tsc --noEmit` | Verify parity against `tsc --noEmit` on `main` while TypeScript 7 preview matures |
| **Turborepo root tasks** | Register `//#build:types` & `//#lint` in `turbo.json` + `--affected` on PRs | Near-0s warm CI via remote cache | Declare explicit `outputs` (`dist/**`, `.next/**`) and `dependsOn: ["^build"]` |
| **Affected-only PR runs** | `vitest run --changed=origin/main` / `turbo run test --affected` / `nx affected -t test` | **3×–20×** PR latency | Checkout with `fetch-depth: 0`; always run full suite on `main` & `merge_group` and when lockfiles/configs change |
| **`pnpm` / `bun install`** | `pnpm install --frozen-lockfile` (with `actions/setup-node@v7` `cache: 'pnpm'`) | **3×–10×** vs `npm ci` | Always freeze lockfiles in CI; never run unpinned installs |
