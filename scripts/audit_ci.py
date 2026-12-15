#!/usr/bin/env python3
"""Zero-dependency GitHub Actions CI bottleneck auditor for Greenlight.

Scans .github/workflows/*.yml and *.yaml with stdlib-only line-aware parsing
and flags high-signal CI critical-path bottlenecks with file, line, and job.

Usage:
    python scripts/audit_ci.py [path] [--json] [--strict]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class StepInfo:
    line: int
    name: str = ""
    uses: str = ""
    run: str = ""
    run_line: int = 0
    with_map: dict[str, str] = field(default_factory=dict)
    env_map: dict[str, tuple[str, int]] = field(default_factory=dict)
    raw_lines: list[tuple[int, str]] = field(default_factory=list)


@dataclass
class JobInfo:
    job_id: str
    line: int
    name: str = ""
    runs_on: str = ""
    needs: list[str] = field(default_factory=list)
    needs_line: int = 0
    strategy_line: int = 0
    has_matrix: bool = False
    has_shard_matrix: bool = False
    has_fail_fast_false: bool = False
    services: dict[str, tuple[int, str]] = field(default_factory=dict)
    env_map: dict[str, tuple[str, int]] = field(default_factory=dict)
    steps: list[StepInfo] = field(default_factory=list)
    raw_lines: list[tuple[int, str]] = field(default_factory=list)


@dataclass
class WorkflowInfo:
    path: str
    has_pr_or_push: bool = False
    has_pull_request: bool = False
    has_top_paths_filter: bool = False
    concurrency_line: int = 0
    has_cancel_in_progress: bool = False
    env_map: dict[str, tuple[str, int]] = field(default_factory=dict)
    jobs: dict[str, JobInfo] = field(default_factory=dict)
    raw_text: str = ""


@dataclass
class Finding:
    rule: str
    severity: str
    file: str
    line: int
    job: str
    message: str
    fix: str


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _unquote(val: str) -> str:
    val = val.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
        return val[1:-1]
    return val


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _split_kv(text: str) -> tuple[str, str] | None:
    stripped = text.strip()
    if not stripped or stripped.startswith("-"):
        return None
    m = re.match(r"^(['\"]?)([A-Za-z0-9_.-]+)\1\s*:(?:\s*(.*))?$", stripped)
    if not m:
        return None
    return m.group(2), (m.group(3) or "").strip()


def _parse_inline_list(val: str) -> list[str]:
    v = val.strip()
    if v.startswith("[") and v.endswith("]"):
        inner = v[1:-1].strip()
        if not inner:
            return []
        return [_unquote(part) for part in inner.split(",") if part.strip()]
    if v:
        return [_unquote(v)]
    return []


def _parse_inline_map(val: str) -> dict[str, str]:
    v = val.strip()
    if not (v.startswith("{") and v.endswith("}")):
        return {}
    inner = v[1:-1].strip()
    if not inner:
        return {}
    result: dict[str, str] = {}
    for pair in inner.split(","):
        kv = _split_kv(pair)
        if kv:
            result[kv[0]] = _unquote(kv[1])
    return result


def _active_shell_lines(run_text: str) -> str:
    return "\n".join(
        line
        for line in run_text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )


def parse_workflow(rel_path: str, text: str) -> WorkflowInfo:
    wf = WorkflowInfo(path=rel_path, raw_text=text)
    lines = text.splitlines()
    n = len(lines)

    # First pass: locate top-level sections (indent == 0)
    top_sections: list[tuple[str, int, int, str]] = []
    for idx, raw in enumerate(lines):
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        if _indent(cleaned) == 0:
            kv = _split_kv(cleaned)
            if kv:
                key, val = kv
                top_sections.append((key, idx, -1, val))

    for s_idx, (key, start, _, val) in enumerate(top_sections):
        end = top_sections[s_idx + 1][1] if s_idx + 1 < len(top_sections) else n
        top_sections[s_idx] = (key, start, end, val)

    for key, start, end, val in top_sections:
        block = [(i + 1, lines[i]) for i in range(start + 1, end)]
        if key in {"on", "true"}:
            _parse_on_block(wf, val, block)
        elif key == "concurrency":
            wf.concurrency_line = start + 1
            inline_conc = _parse_inline_map(val)
            c_inline = inline_conc.get("cancel-in-progress", "").lower()
            if c_inline and c_inline != "false":
                wf.has_cancel_in_progress = True
            for _, raw in block:
                cleaned = _strip_comment(raw).strip()
                if cleaned.startswith("cancel-in-progress:"):
                    cval = cleaned.split(":", 1)[1].strip().lower()
                    if cval and cval != "false":
                        wf.has_cancel_in_progress = True
        elif key == "env":
            for ek, ev in _parse_inline_map(val).items():
                wf.env_map[ek] = (ev, start + 1)
            for lineno, raw in block:
                kv = _split_kv(_strip_comment(raw))
                if kv:
                    wf.env_map[kv[0]] = (_unquote(kv[1]), lineno)
        elif key == "jobs":
            _parse_jobs_block(wf, block)

    return wf


def _parse_on_block(
    wf: WorkflowInfo, inline_val: str, block: list[tuple[int, str]]
) -> None:
    if inline_val:
        events = _parse_inline_list(inline_val)
        if any(e in {"push", "pull_request", "pull_request_target"} for e in events):
            wf.has_pr_or_push = True
        if any(e in {"pull_request", "pull_request_target"} for e in events):
            wf.has_pull_request = True
        return

    in_pr = False
    pr_indent = -1
    for _, raw in block:
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        ind = _indent(cleaned)
        stripped = cleaned.strip()
        if stripped.startswith("- "):
            ev = _unquote(stripped[2:].strip())
            if ev in {"push", "pull_request", "pull_request_target"}:
                wf.has_pr_or_push = True
            if ev in {"pull_request", "pull_request_target"}:
                wf.has_pull_request = True
            continue

        kv = _split_kv(cleaned)
        if not kv:
            continue
        k, _ = kv
        if in_pr and ind <= pr_indent:
            in_pr = False
        if k in {"push", "pull_request", "pull_request_target"}:
            wf.has_pr_or_push = True
        if k in {"pull_request", "pull_request_target"}:
            wf.has_pull_request = True
            in_pr = True
            pr_indent = ind
        elif in_pr and k in {"paths", "paths-ignore"}:
            wf.has_top_paths_filter = True


def _parse_jobs_block(wf: WorkflowInfo, block: list[tuple[int, str]]) -> None:
    if not block:
        return

    # Determine job-key indentation from first non-empty line in jobs block
    job_indent: int | None = None
    job_starts: list[tuple[str, int, int]] = []
    for idx, (lineno, raw) in enumerate(block):
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        ind = _indent(cleaned)
        if job_indent is None:
            job_indent = ind
        if ind == job_indent:
            kv = _split_kv(cleaned)
            if kv:
                job_starts.append((kv[0], lineno, idx))

    for j_i, (job_id, lineno, start_idx) in enumerate(job_starts):
        end_idx = (
            job_starts[j_i + 1][2] if j_i + 1 < len(job_starts) else len(block)
        )
        job_lines = block[start_idx + 1 : end_idx]
        job = _parse_single_job(job_id, lineno, job_lines)
        wf.jobs[job_id] = job


def _parse_single_job(
    job_id: str, lineno: int, job_lines: list[tuple[int, str]]
) -> JobInfo:
    job = JobInfo(job_id=job_id, line=lineno, raw_lines=job_lines)
    prop_indent: int | None = None
    sections: list[tuple[str, int, int, str]] = []

    for idx, (ln, raw) in enumerate(job_lines):
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        ind = _indent(cleaned)
        if prop_indent is None:
            prop_indent = ind
        if ind == prop_indent:
            kv = _split_kv(cleaned)
            if kv:
                sections.append((kv[0], ln, idx, kv[1]))

    for s_i, (key, ln, start_idx, val) in enumerate(sections):
        end_idx = (
            sections[s_i + 1][2] if s_i + 1 < len(sections) else len(job_lines)
        )
        sub = job_lines[start_idx + 1 : end_idx]
        if key == "name":
            job.name = _unquote(val)
        elif key == "runs-on":
            job.runs_on = _unquote(val)
        elif key == "needs":
            job.needs_line = ln
            if val:
                job.needs.extend(_parse_inline_list(val))
            else:
                for _, sraw in sub:
                    sc = _strip_comment(sraw).strip()
                    if sc.startswith("- "):
                        job.needs.append(_unquote(sc[2:].strip()))
        elif key == "strategy":
            job.strategy_line = ln
            inline_strategy = _parse_inline_map(val)
            if inline_strategy.get("matrix"):
                job.has_matrix = True
            if inline_strategy.get("fail-fast", "").lower() == "false":
                job.has_fail_fast_false = True
            for _, sraw in sub:
                sc = _strip_comment(sraw).strip()
                if sc.startswith("matrix:"):
                    job.has_matrix = True
                if re.match(
                    r"^(?:shard\w*|partition\w*|group\w*|chunk\w*)\s*:",
                    sc,
                    re.I,
                ):
                    job.has_shard_matrix = True
                if re.match(r"^fail-fast\s*:\s*false\b", sc, re.I):
                    job.has_fail_fast_false = True
        elif key == "env":
            for ek, ev in _parse_inline_map(val).items():
                job.env_map[ek] = (ev, ln)
            for sln, sraw in sub:
                kv = _split_kv(_strip_comment(sraw))
                if kv:
                    job.env_map[kv[0]] = (_unquote(kv[1]), sln)
        elif key == "services":
            _parse_services(job, sub)
        elif key == "steps":
            job.steps = _parse_steps(sub)

    return job


def _parse_services(job: JobInfo, sub: list[tuple[int, str]]) -> None:
    svc_indent: int | None = None
    starts: list[tuple[str, int, int]] = []
    for idx, (ln, raw) in enumerate(sub):
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        ind = _indent(cleaned)
        if svc_indent is None:
            svc_indent = ind
        if ind == svc_indent:
            kv = _split_kv(cleaned)
            if kv:
                starts.append((kv[0], ln, idx))
    for i, (svc_name, ln, start_idx) in enumerate(starts):
        end_idx = starts[i + 1][2] if i + 1 < len(starts) else len(sub)
        body = "\n".join(r for _, r in sub[start_idx:end_idx])
        job.services[svc_name] = (ln, body)


def _parse_steps(sub: list[tuple[int, str]]) -> list[StepInfo]:
    steps: list[StepInfo] = []
    step_indent: int | None = None
    step_starts: list[tuple[int, int]] = []

    for idx, (ln, raw) in enumerate(sub):
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        ind = _indent(cleaned)
        stripped = cleaned.lstrip()
        if stripped.startswith("- ") or stripped == "-":
            if step_indent is None:
                step_indent = ind
            if ind == step_indent:
                step_starts.append((ln, idx))

    for i, (ln, start_idx) in enumerate(step_starts):
        end_idx = step_starts[i + 1][1] if i + 1 < len(step_starts) else len(sub)
        chunk = sub[start_idx:end_idx]
        steps.append(_parse_single_step(ln, chunk, step_indent or 0))
    return steps


def _parse_single_step(
    start_line: int, chunk: list[tuple[int, str]], step_indent: int
) -> StepInfo:
    step = StepInfo(line=start_line, raw_lines=chunk)
    # Normalize first line so "- uses: foo" becomes "  uses: foo"
    normalized: list[tuple[int, str]] = []
    for idx, (ln, raw) in enumerate(chunk):
        if idx == 0:
            prefix = " " * step_indent
            rest = raw[step_indent:]
            if rest.startswith("- "):
                raw = prefix + "  " + rest[2:]
            elif rest == "-":
                raw = ""
        normalized.append((ln, raw))

    key_indent: int | None = None
    idx = 0
    total = len(normalized)
    while idx < total:
        ln, raw = normalized[idx]
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip():
            idx += 1
            continue
        ind = _indent(cleaned)
        if key_indent is None:
            key_indent = ind
        if ind != key_indent:
            idx += 1
            continue

        kv = _split_kv(cleaned)
        if not kv:
            idx += 1
            continue
        k, v = kv

        if k == "name":
            step.name = _unquote(v)
            idx += 1
        elif k == "uses":
            step.uses = _unquote(v)
            idx += 1
        elif k == "run":
            step.run_line = ln
            if v in {"|", "|-", "|+", ">", ">-", ">+"}:
                block_lines: list[str] = []
                idx += 1
                while idx < total:
                    _, brow = normalized[idx]
                    if brow.strip() and _indent(brow) <= key_indent:
                        break
                    block_lines.append(brow)
                    idx += 1
                step.run = "\n".join(block_lines)
            else:
                step.run = _unquote(v)
                idx += 1
        elif k == "with":
            if v.startswith("{"):
                step.with_map.update(_parse_inline_map(v))
                idx += 1
                continue
            idx += 1
            while idx < total:
                _, wraw = normalized[idx]
                wclean = _strip_comment(wraw).rstrip()
                if wclean.strip() and _indent(wclean) <= key_indent:
                    break
                wkv = _split_kv(wclean)
                if wkv:
                    step.with_map[wkv[0]] = _unquote(wkv[1])
                idx += 1
        elif k == "env":
            if v.startswith("{"):
                for ek, ev in _parse_inline_map(v).items():
                    step.env_map[ek] = (ev, ln)
                idx += 1
                continue
            idx += 1
            while idx < total:
                eln, eraw = normalized[idx]
                eclean = _strip_comment(eraw).rstrip()
                if eclean.strip() and _indent(eclean) <= key_indent:
                    break
                ekv = _split_kv(eclean)
                if ekv:
                    step.env_map[ekv[0]] = (_unquote(ekv[1]), eln)
                idx += 1
        else:
            idx += 1

    return step


FRONTEND_BUILD_NAME_RE = re.compile(
    r"(?:frontend|web|ui|client|assets).*(?:build|bundle)|(?:build).*(?:frontend|web|ui|client|assets)",
    re.I,
)
FRONTEND_BUILD_CMD_RE = re.compile(
    r"\b(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?build\b|\b(?:vite|next|webpack|esbuild)\s+build\b",
    re.I,
)
BACKEND_CORE_NAME_RE = re.compile(
    r"(?:backend|api|core|unit|server|python|pytest|go|rust|test|lint|check)",
    re.I,
)
WEB_ONLY_NAME_RE = re.compile(r"(?:e2e|playwright|browser|web|frontend|ui)", re.I)
PW_INSTALL_RE = re.compile(r"\bplaywright(?:-core)?\s+install\b", re.I)
PW_FILTERED_RUN_RE = re.compile(
    r"(?:\bplaywright\s+test\b|pytest[^\n]*(?:-m['\"]?\s*,?\s*['\"]?(?:web|e2e|browser)|tests?/(?:e2e|web|browser|playwright)))",
    re.I,
)


def _is_frontend_build_job(job: JobInfo) -> bool:
    label = f"{job.job_id} {job.name}"
    if FRONTEND_BUILD_NAME_RE.search(label):
        return True
    runs = "\n".join(s.run for s in job.steps)
    if FRONTEND_BUILD_CMD_RE.search(runs) and not re.search(
        r"\b(?:pytest|go\s+test|cargo\s+(?:test|nextest))\b", runs
    ):
        return True
    return False


def _is_backend_or_core_job(job: JobInfo) -> bool:
    label = f"{job.job_id} {job.name}"
    runs = "\n".join(s.run for s in job.steps)
    if WEB_ONLY_NAME_RE.search(label) or re.search(
        r"\bplaywright\s+test\b", runs
    ):
        return False
    if BACKEND_CORE_NAME_RE.search(label):
        return True
    if re.search(
        r"\b(?:pytest|unittest|go\s+test|cargo\s+(?:test|nextest)|ruff|mypy|golangci-lint)\b",
        runs,
    ):
        return True
    return False


def audit_workflow(wf: WorkflowInfo) -> list[Finding]:
    findings: list[Finding] = []

    # 1. Missing concurrency / cancel-in-progress
    if wf.has_pr_or_push:
        if wf.concurrency_line == 0:
            findings.append(
                Finding(
                    rule="missing-concurrency",
                    severity="high",
                    file=wf.path,
                    line=1,
                    job="(workflow)",
                    message="Workflow lacks top-level `concurrency:` with `cancel-in-progress`.",
                    fix="Add `concurrency: { group: ${{ github.workflow }}-${{ github.ref }}, cancel-in-progress: ${{ github.ref != 'refs/heads/main' }} }` so stale PR runs cancel automatically.",
                )
            )
        elif not wf.has_cancel_in_progress:
            findings.append(
                Finding(
                    rule="missing-cancel-in-progress",
                    severity="high",
                    file=wf.path,
                    line=wf.concurrency_line,
                    job="(workflow)",
                    message="`concurrency:` block does not enable `cancel-in-progress`.",
                    fix="Set `cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}` inside `concurrency:`.",
                )
            )

    # Check workflow-level paths-filter presence
    has_paths_filter_action = any(
        "paths-filter" in s.uses.lower()
        for job in wf.jobs.values()
        for s in job.steps
    )
    has_heavy_job = False

    # Per-job checks
    for job_id, job in wf.jobs.items():
        all_runs = "\n".join(_active_shell_lines(s.run) for s in job.steps)
        all_uses = [s.uses.lower() for s in job.steps if s.uses]
        has_actions_cache = any("actions/cache" in u for u in all_uses)

        # 2. Serial needs: blocking backend/unit/core jobs behind frontend build jobs
        if job.needs and _is_backend_or_core_job(job):
            for dep_id in job.needs:
                dep_job = wf.jobs.get(dep_id)
                if dep_job and _is_frontend_build_job(dep_job):
                    findings.append(
                        Finding(
                            rule="serial-needs-build-blocks-core",
                            severity="high",
                            file=wf.path,
                            line=job.needs_line or job.line,
                            job=job_id,
                            message=f"Core/backend job `{job_id}` waits on frontend/build job `{dep_id}` via `needs:`.",
                            fix=f"Remove `{dep_id}` from `{job_id}.needs` so core/backend tests start in parallel at t=0.",
                        )
                    )

        # 3. Playwright/Chromium installed in a job that does not filter to web/E2E tests
        pw_install_step = next(
            (s for s in job.steps if PW_INSTALL_RE.search(_active_shell_lines(s.run))),
            None,
        )
        if pw_install_step is not None:
            has_heavy_job = True
            runs_filtered_web = bool(PW_FILTERED_RUN_RE.search(all_runs))
            runs_unfiltered_pytest = bool(
                re.search(r"\bpytest\b", all_runs)
                and not re.search(
                    r"pytest[^\n]*(?:-m['\"]?\s*,?\s*['\"]?(?:web|e2e|browser)|tests?/(?:e2e|web|browser|playwright))",
                    all_runs,
                )
            )
            if not runs_filtered_web or runs_unfiltered_pytest:
                findings.append(
                    Finding(
                        rule="playwright-in-non-web-job",
                        severity="high",
                        file=wf.path,
                        line=pw_install_step.run_line or pw_install_step.line,
                        job=job_id,
                        message=f"Job `{job_id}` installs Playwright/Chromium without isolating web/E2E tests.",
                        fix="Split web/E2E tests into a dedicated job (e.g., `pytest -m web` or `playwright test`) and drop `playwright install` from core/unit jobs.",
                    )
                )

        # 4. Unsharded E2E / Playwright test job
        pw_test_step = next(
            (
                s
                for s in job.steps
                if re.search(r"\bplaywright\s+test\b", _active_shell_lines(s.run))
            ),
            None,
        )
        if pw_test_step is not None:
            has_heavy_job = True
            if not job.has_shard_matrix and "--shard" not in all_runs:
                findings.append(
                    Finding(
                        rule="unsharded-playwright",
                        severity="medium",
                        file=wf.path,
                        line=pw_test_step.run_line or pw_test_step.line,
                        job=job_id,
                        message=f"Playwright job `{job_id}` runs unsharded (no `--shard` or shard matrix strategy).",
                        fix="Shard with `strategy.matrix.shard: [1, 2, 3, 4]`, `playwright test --shard=${{ matrix.shard }}/4 --reporter=blob`, and a lightweight merge job.",
                    )
                )

        # 4b. Test matrix missing fail-fast: false
        if (
            job.has_matrix
            and not job.has_fail_fast_false
            and re.search(
                r"\b(?:pytest|playwright\s+test|vitest|go\s+test|cargo\s+(?:test|nextest)|bun\s+test|jest|unittest)\b",
                all_runs,
            )
        ):
            findings.append(
                Finding(
                    rule="matrix-missing-fail-fast-false",
                    severity="medium",
                    file=wf.path,
                    line=job.strategy_line or job.line,
                    job=job_id,
                    message=f"Matrix test job `{job_id}` omits `fail-fast: false`.",
                    fix="Add `fail-fast: false` under `strategy:` so one shard failure does not cancel sibling shards before all errors surface.",
                )
            )

        # Heavy suite hint for paths-filter check
        if re.search(
            r"\b(?:docker\s+build|build-push-action|playwright|cargo\s+(?:build|test|nextest))\b",
            all_runs + "\n" + "\n".join(all_uses),
        ):
            has_heavy_job = True

        # 5. Missing package-manager caches & known footguns
        _audit_job_caches_and_footguns(
            wf, job, all_runs, all_uses, has_actions_cache, findings
        )

    # 6. Missing paths-filter on multi-job PR workflows with heavy jobs
    if (
        wf.has_pull_request
        and not wf.has_top_paths_filter
        and not has_paths_filter_action
        and (len(wf.jobs) >= 3 or (len(wf.jobs) >= 2 and has_heavy_job))
    ):
        findings.append(
            Finding(
                rule="missing-paths-filter",
                severity="medium",
                file=wf.path,
                line=1,
                job="(workflow)",
                message=f"Multi-job PR workflow ({len(wf.jobs)} jobs) has no `paths-filter` or `pull_request.paths` gate.",
                fix="Add `dorny/paths-filter@v3` (include `.github/workflows/**` + lockfiles) paired with a single `if: always()` `ci-gate` aggregator job so docs/frontend-only PRs skip unrelated jobs safely.",
            )
        )

    return findings


def _audit_job_caches_and_footguns(
    wf: WorkflowInfo,
    job: JobInfo,
    all_runs: str,
    all_uses: list[str],
    has_actions_cache: bool,
    findings: list[Finding],
) -> None:
    # Effective env map (workflow + job + steps)
    env_merged: dict[str, tuple[str, int]] = {}
    env_merged.update(wf.env_map)
    env_merged.update(job.env_map)
    for step in job.steps:
        env_merged.update(step.env_map)

    # 5a. pip install without cache / uv
    pip_step = next(
        (
            s
            for s in job.steps
            if re.search(r"\bpip3?\s+install\b", _active_shell_lines(s.run))
        ),
        None,
    )
    if pip_step is not None:
        setup_py = next(
            (s for s in job.steps if "actions/setup-python" in s.uses.lower()),
            None,
        )
        has_pip_cache = bool(
            (setup_py and setup_py.with_map.get("cache")) or has_actions_cache
        )
        uses_uv = any("setup-uv" in u for u in all_uses) or bool(
            re.search(r"\buv\s+(?:pip|sync)\b", all_runs)
        )
        if not uses_uv:
            detail = (
                "without package caching or `uv`"
                if not has_pip_cache
                else "instead of `uv` (`uv sync --frozen`)"
            )
            findings.append(
                Finding(
                    rule="pip-without-uv-or-cache",
                    severity="high" if not has_pip_cache else "medium",
                    file=wf.path,
                    line=pip_step.run_line or pip_step.line,
                    job=job.job_id,
                    message=f"Job `{job.job_id}` runs `pip install` {detail}.",
                    fix="Switch to `astral-sh/setup-uv@v5` (`enable-cache: true`) + `uv sync --frozen` (5x-20x faster installs) or enable `cache: pip` on `actions/setup-python`.",
                )
            )

    # 5b. uv used without cache
    setup_uv = next(
        (s for s in job.steps if "setup-uv" in s.uses.lower()), None
    )
    if setup_uv is not None:
        ec = setup_uv.with_map.get("enable-cache", "").lower()
        if ec != "true" and not has_actions_cache:
            findings.append(
                Finding(
                    rule="missing-uv-cache",
                    severity="medium",
                    file=wf.path,
                    line=setup_uv.line,
                    job=job.job_id,
                    message=f"Job `{job.job_id}` uses `setup-uv` without `enable-cache: true`.",
                    fix="Set `enable-cache: true` on `astral-sh/setup-uv`.",
                )
            )

    # 5c. Node / pnpm / bun missing cache
    setup_node = next(
        (s for s in job.steps if "actions/setup-node" in s.uses.lower()), None
    )
    node_installs = bool(
        re.search(r"\b(?:npm\s+(?:ci|install)|pnpm\s+install|yarn\s+install)\b", all_runs)
    )
    if setup_node is not None and node_installs:
        if not setup_node.with_map.get("cache") and not has_actions_cache:
            findings.append(
                Finding(
                    rule="missing-node-cache",
                    severity="medium",
                    file=wf.path,
                    line=setup_node.line,
                    job=job.job_id,
                    message=f"Job `{job.job_id}` installs Node packages without `actions/setup-node` `cache:`.",
                    fix="Add `cache: pnpm` (or `npm`/`yarn`) to `actions/setup-node`.",
                )
            )

    setup_bun = next(
        (s for s in job.steps if "setup-bun" in s.uses.lower()), None
    )
    if setup_bun is not None and re.search(r"\bbun\s+install\b", all_runs):
        if not has_actions_cache:
            findings.append(
                Finding(
                    rule="missing-bun-cache",
                    severity="low",
                    file=wf.path,
                    line=setup_bun.line,
                    job=job.job_id,
                    message=f"Job `{job.job_id}` runs `bun install` without caching `~/.bun/install/cache`.",
                    fix="Cache `~/.bun/install/cache` keyed on `hashFiles('**/bun.lock*')` via `actions/cache@v4`.",
                )
            )

    # 5d. Go cache disabled or global `go test -count=1`
    setup_go = next(
        (s for s in job.steps if "actions/setup-go" in s.uses.lower()), None
    )
    if setup_go is not None and setup_go.with_map.get("cache", "").lower() == "false":
        findings.append(
            Finding(
                rule="go-cache-disabled",
                severity="medium",
                file=wf.path,
                line=setup_go.line,
                job=job.job_id,
                message=f"Job `{job.job_id}` explicitly disables Go module/build cache (`cache: false`).",
                fix="Remove `cache: false` on `actions/setup-go@v5` so `GOMODCACHE` and `GOCACHE` persist across runs.",
            )
        )
    elif re.search(r"\bgo\s+(?:test|build)\b", all_runs) and setup_go is None and not has_actions_cache:
        findings.append(
            Finding(
                rule="missing-go-cache",
                severity="medium",
                file=wf.path,
                line=job.line,
                job=job.job_id,
                message=f"Job `{job.job_id}` runs `go test/build` without `actions/setup-go` or `actions/cache`.",
                fix="Use `actions/setup-go@v5` (caches `GOMODCACHE` + `GOCACHE` automatically).",
            )
        )

    for step in job.steps:
        if re.search(
            r"\bgo\s+test\b[^\n]*-count=1\b", _active_shell_lines(step.run)
        ):
            findings.append(
                Finding(
                    rule="go-test-count-1",
                    severity="high",
                    file=wf.path,
                    line=step.run_line or step.line,
                    job=job.job_id,
                    message=f"Job `{job.job_id}` passes `-count=1` to `go test`, busting `GOCACHE` on every package.",
                    fix="Drop global `-count=1` and let Go's test result cache skip unchanged packages (use `-count=1` only on targeted flake reproduction runs).",
                )
            )
            break

    # 5e. Rust cache & CARGO_INCREMENTAL=1 + sccache footgun
    runs_cargo = bool(re.search(r"\bcargo\s+(?:test|nextest|build|check|clippy)\b", all_runs))
    uses_rust_cache = any("rust-cache" in u for u in all_uses)
    uses_sccache = any("sccache" in u for u in all_uses) or bool(
        re.search(r"\bsccache\b", all_runs)
    ) or any("sccache" in v.lower() for v, _ in env_merged.values())

    if runs_cargo and not uses_rust_cache and not uses_sccache and not has_actions_cache:
        cargo_step = next(
            s
            for s in job.steps
            if re.search(
                r"\bcargo\s+(?:test|nextest|build|check|clippy)\b",
                _active_shell_lines(s.run),
            )
        )
        findings.append(
            Finding(
                rule="missing-rust-cache",
                severity="high",
                file=wf.path,
                line=cargo_step.run_line or cargo_step.line,
                job=job.job_id,
                message=f"Rust job `{job.job_id}` runs `cargo` without `Swatinem/rust-cache` or `sccache`.",
                fix="Add `Swatinem/rust-cache@v2` (and/or `mozilla-actions/sccache-action` with `CARGO_INCREMENTAL: 0`).",
            )
        )

    if uses_sccache:
        inc_entry = env_merged.get("CARGO_INCREMENTAL")
        inc_in_run = re.search(r"\bCARGO_INCREMENTAL=1\b", all_runs)
        if (inc_entry and inc_entry[0].strip().lower() in {"1", "true"}) or inc_in_run:
            inc_line = inc_entry[1] if inc_entry else job.line
            findings.append(
                Finding(
                    rule="cargo-incremental-with-sccache",
                    severity="high",
                    file=wf.path,
                    line=inc_line,
                    job=job.job_id,
                    message=f"Job `{job.job_id}` sets `CARGO_INCREMENTAL=1` alongside `sccache`, which silently defeats compiler caching.",
                    fix="Set `CARGO_INCREMENTAL: 0` whenever `RUSTC_WRAPPER=sccache` is enabled.",
                )
            )

    # 5f. Postgres service container without tmpfs / fsync=off
    for svc_name, (svc_line, svc_body) in job.services.items():
        low_body = svc_body.lower()
        if "postgres" in svc_name.lower() or "image: postgres" in low_body or "pgvector" in low_body:
            if "tmpfs" not in low_body and "fsync=off" not in low_body:
                findings.append(
                    Finding(
                        rule="postgres-without-tmpfs",
                        severity="medium",
                        file=wf.path,
                        line=svc_line,
                        job=job.job_id,
                        message=f"Postgres service `{svc_name}` in job `{job.job_id}` is disk-backed without `tmpfs` or `fsync=off`.",
                        fix="Mount `--tmpfs /var/lib/postgresql/data:rw,size=1g` and pass `-c fsync=off -c synchronous_commit=off -c full_page_writes=off` in ephemeral CI service containers.",
                    )
                )

    # 5g. Vitest with low V8 heap cap in container runners
    if re.search(r"\bvitest\b", all_runs):
        node_opts = env_merged.get("NODE_OPTIONS")
        if node_opts:
            heap_match = re.search(r"--max-old-space-size=(\d+)", node_opts[0])
            if heap_match and int(heap_match.group(1)) <= 1536:
                findings.append(
                    Finding(
                        rule="vitest-low-heap-cap",
                        severity="medium",
                        file=wf.path,
                        line=node_opts[1],
                        job=job.job_id,
                        message=f"Job `{job.job_id}` caps `NODE_OPTIONS` heap at `--max-old-space-size={heap_match.group(1)}` while running `vitest`.",
                        fix="Drop the low `--max-old-space-size` cap and size Vitest `maxWorkers` to container RAM headroom instead (tight heap limits across parallel workers cause GC thrashing and OOM Killed).",
                    )
                )
        for step in job.steps:
            inline_heap = re.search(
                r"NODE_OPTIONS=[^\n]*--max-old-space-size=(\d+)",
                _active_shell_lines(step.run),
            )
            if inline_heap and int(inline_heap.group(1)) <= 1536:
                findings.append(
                    Finding(
                        rule="vitest-low-heap-cap",
                        severity="medium",
                        file=wf.path,
                        line=step.run_line or step.line,
                        job=job.job_id,
                        message=f"Job `{job.job_id}` sets inline `NODE_OPTIONS` heap cap `--max-old-space-size={inline_heap.group(1)}` for `vitest`.",
                        fix="Drop the tight `--max-old-space-size` cap and size Vitest `maxWorkers` to container RAM headroom instead.",
                    )
                )


def audit_repo(root: Path) -> dict[str, Any]:
    started = time.perf_counter()
    root = root.resolve()
    workflows_dir = root / ".github" / "workflows"

    workflow_files: list[Path] = []
    if workflows_dir.is_dir():
        workflow_files = sorted(
            p
            for p in workflows_dir.iterdir()
            if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
        )

    findings: list[Finding] = []
    scanned: list[str] = []
    for wf_path in workflow_files:
        rel = wf_path.relative_to(root).as_posix()
        scanned.append(rel)
        text = wf_path.read_text(encoding="utf-8", errors="ignore")
        wf_info = parse_workflow(rel, text)
        findings.extend(audit_workflow(wf_info))

    severity_rank = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: (severity_rank.get(f.severity, 9), f.file, f.line, f.rule))

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return {
        "root": str(root),
        "workflows_scanned": scanned,
        "finding_count": len(findings),
        "findings": [asdict(f) for f in findings],
        "elapsed_ms": elapsed_ms,
    }


def format_report(data: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"Greenlight CI Audit ({data['elapsed_ms']}ms)")
    lines.append(f"Target: {data['root']}")
    scanned = data["workflows_scanned"]
    if not scanned:
        lines.append("No GitHub Actions workflows found under .github/workflows/.")
        return "\n".join(lines)

    lines.append(f"Workflows scanned: {len(scanned)} ({', '.join(scanned)})")
    findings = data["findings"]
    if not findings:
        lines.append("PASS: 0 CI bottlenecks found.")
        return "\n".join(lines)

    lines.append(f"Findings: {len(findings)}")
    lines.append("")
    for f in findings:
        lines.append(
            f"[{f['severity'].upper()}] [{f['rule']}] {f['file']}:{f['line']} (job: {f['job']})"
        )
        lines.append(f"  Issue: {f['message']}")
        lines.append(f"  Fix:   {f['fix']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit .github/workflows/*.yml for high-signal CI bottlenecks."
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target repository directory (default: current directory).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any findings are reported.",
    )
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.is_dir():
        print(f"error: target directory not found: {target}", file=sys.stderr)
        return 2

    data = audit_repo(target)
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print(format_report(data))

    if args.strict and data["finding_count"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
