# Contributing

greenlight gets better when someone who has sat through a 40-minute pipeline
writes down what actually fixed it. That's the contribution we want most.

## What's useful

- **A new stack playbook**, or a section in an existing one, built from a real
  speedup you measured.
- **A pitfall** you hit in production: the symptom, why it happened, and the fix.
  It goes in the [pitfalls table](skills/test-speed-audit/references/pitfalls-and-guardrails.md).
- **A check** for [`scripts/audit_ci.py`](scripts/audit_ci.py) or a stack for
  [`scripts/detect_stack.py`](scripts/detect_stack.py).
- **A correction.** Flags get renamed and actions get new major versions. If
  something here is out of date, a one-line PR is welcome.

## What every technique needs

Four things, or it doesn't go in:

1. **When it applies.** The situation, stated narrowly enough that an agent can
   tell whether it's in it.
2. **The measured effect.** Before and after, from a real run.
3. **The exact command or config.** Copyable as written.
4. **What it can break.** And the guardrail that stops it.

Report benchmarks like this:

```text
Suite:     Django + Postgres 17, 1,240 tests, 8 xdist workers
Machine:   GitHub-hosted ubuntu-latest, 4 vCPU
Before:    6m12s   (median of 3)
After:     1m48s   (median of 3)
Change:    Postgres data dir on tmpfs, TEMPLATE clone per worker
Tests:     same count passing, 0 new skips
```

One median of three runs on one machine beats a range pulled from memory.

## What we won't merge

- Anything that deletes tests, softens assertions, adds skips or `xfail`, or
  turns off RLS, auth or schema checks to save time.
- Speedups that leak into production config: `fsync=off`, fast password
  hashers or `debug = 0` outside test and CI environments.
- Advice we can't check: "this is usually faster", with no number behind it.

## House rules for the skill files

- **Keep routers short.** Each `skills/*/SKILL.md` is about 100 lines today and
  must stay under 160. Depth goes in `references/`.
- **Load on demand.** A new playbook goes under
  `skills/test-speed-audit/references/stacks/<stack>.md` and is linked from the
  routing list in `skills/test-speed-audit/SKILL.md` and from the stack table in
  `README.md`. Include a baseline profiling command, the four to six changes with
  the best return, and two or three real pitfalls.
- **Scripts use the standard library only.** They must run on Windows, macOS and
  Linux with nothing installed beyond Python.
- **Write plainly.** Short sentences, concrete numbers, no marketing words.
- **Anonymize.** No client or company names, internal URLs, secrets, usernames or
  local file paths, in benchmarks or anywhere else.

## Before you open a PR

Run the self-tests in [`tests/`](tests/test_greenlight.py) the same way CI does;
the command is in [`.github/workflows/ci.yml`](.github/workflows/ci.yml). They
take seconds. Then run both scripts against a repo you know well and check that
what they report is true.
