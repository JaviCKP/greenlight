---
description: Run a full 5-layer test & CI speed audit and emit one Master Plan
argument-hint: "[target-path]"
---

# `/greenlight:audit` — Full 5-Layer Speed Audit

Audit the target repository (`$ARGUMENTS`, defaulting to `.`) and deliver **ONE complete, quantified Master Plan** covering all 5 layers before editing any code.

## Engineering Standard (Relentless Ambition, Zero Shortcuts)

- **Treat slow test suites as bugs.** Push toward the physical hardware floor: **sub-second unit suites**, **10×–100× faster hot loops**, and **<2-minute PR CI**.
- **Never stop at a 15–20% tweak when a 5×–50× architectural lever exists** (e.g., killing per-test subprocess boots, `tmpfs` + `TEMPLATE` DB clones, worker browser singletons, compiler/font-world reuse, `t=0` CI decoupling).
- **Zero weakened invariants.** Never relax a single assertion, security/RLS/ACL boundary, schema check, canonical hash, or parallel isolation guarantee.

## Execution Protocol

1. **Instant Telemetry First (Before Manual Grepping):**
   Run Greenlight's unified stdlib entrypoint against the target path (`${CLAUDE_PLUGIN_ROOT}` in Claude Code, or this plugin's root directory in Antigravity/Cursor/Codex/OpenCode). It runs `scripts/detect_stack.py`, `scripts/audit_tests.py`, and `scripts/audit_ci.py` in a single pass with a 0–100 scorecard (use `--json` or run the individual scripts when you need full untruncated lists):
   ```bash
   python "${CLAUDE_PLUGIN_ROOT}/scripts/greenlight.py" "${ARGUMENTS:-.}"
   ```
2. **Load Only the Relevant Playbooks:**
   - Follow [test-speed-audit/SKILL.md](../skills/test-speed-audit/SKILL.md) end-to-end.
   - Read **only** the stack reference(s) printed by `detect_stack.py` plus [pitfalls-and-guardrails.md](../skills/test-speed-audit/references/pitfalls-and-guardrails.md).
3. **Measure & Inspect All 5 Layers in One Shot:**
   - Run the exact baseline profiling command(s) printed by `detect_stack.py` to capture cold/warm wall times and top slowest tests.
   - Audit **L1 Harness & Isolation**, **L2 DB & Concurrency**, **L3 Core App Hotspots**, **L4 Scheduling & Brittle Suite Quality**, and **L5 CI Critical Path** together.
4. **Emit ONE Unified Master Plan Upfront:**
   Output the full quantified Master Plan table (`Layer`, `Bottleneck & Measured Cost`, `Exact Files`, `Concrete Fix`, `Est. Delta`, `Guardrail`, projected speedup, and execution order) **before making any edit**.
5. **Execute & Prove Every Claim:**
   Once approved (or if the user asked to execute immediately), apply fixes in dependency order and pass the 4-point Verification Gate (before/after wall times, 2× parallel stability with 0 orphan processes, hash/fidelity parity, refreshed shard weights).
