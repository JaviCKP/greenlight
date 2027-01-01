#!/usr/bin/env python3
"""Zero-dependency GitHub Actions live telemetry, critical-path & JUnit durations tool for Greenlight.

Pulls real GitHub Actions runs, ALL job attempts (`filter=all`), and step timings
(via `gh api`, GitHub REST API with GITHUB_TOKEN, or offline JSON snapshots) and calculates:
  - Per-workflow isolated analysis (never mixes jobs across different workflows)
  - Real `needs:` DAG critical path with p50 / p95 wall durations
  - Queue wait time & per-job step breakdown (setup/prep vs build vs test vs teardown)
  - Strict shard imbalance detection (never confuses Node 18/20/22 version matrices with shards)
  - Real flaky run & job detection (reads `filter=all` attempts, `run_attempt > 1`, and same-SHA reruns)
  - Runner-minutes wasted on cancelled / superseded runs
  - Clear separation of MEASURED telemetry sinks vs HEURISTIC static estimates
  - Before vs After proof table (`--compare before.json after.json`)
  - Automated `.ci/durations.json` generation from local or `main` JUnit XML artifacts

Usage:
    python scripts/ci_history.py [path] [--repo owner/repo] [--workflow ci.yml] [--limit 20] [--json]
    python scripts/ci_history.py --from-json snapshot.json [path] [--workflow ci.yml] [--json]
    python scripts/ci_history.py --compare before.json after.json
    python scripts/ci_history.py --generate-durations --junit path/to/junit.xml --output .ci/durations.json [--shards 4]
"""

from __future__ import annotations

import argparse

if __package__:
    from . import greenlight_config
else:
    import greenlight_config
import io
import json
import math
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import audit_ci  # noqa: E402


# ---------------------------------------------------------------------------
# Timestamp, statistics & formatting helpers
# ---------------------------------------------------------------------------

def _parse_iso(ts: str | None) -> float | None:
    if not ts or not isinstance(ts, str):
        return None
    s = ts.strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _duration_s(start_ts: str | None, end_ts: str | None) -> float | None:
    t0 = _parse_iso(start_ts)
    t1 = _parse_iso(end_ts)
    if t0 is None or t1 is None:
        return None
    return max(0.0, t1 - t0)


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    k = (len(ordered) - 1) * (pct / 100.0)
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (k - lo)


def _fmt_dur(seconds: float) -> str:
    sec = max(0.0, seconds)
    if sec < 60.0:
        return f"{sec:.1f}s"
    mins = int(sec // 60)
    rem = sec - mins * 60
    if mins < 60:
        return f"{mins}m{rem:04.1f}s"
    hrs = mins // 60
    rem_m = mins % 60
    return f"{hrs}h{rem_m:02d}m"


# ---------------------------------------------------------------------------
# GitHub repo detection & API fetching (stdlib + optional `gh`)
# ---------------------------------------------------------------------------

def detect_github_repo(root: Path) -> str | None:
    """Detect owner/repo from git remote origin URL without external deps."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "config", "--get", "remote.origin.url"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode != 0:
            return None
        url = proc.stdout.strip()
    except Exception:
        return None

    m = re.search(r"github\.com[:/]([^/\s]+/[^/\s]+?)(?:\.git)?$", url)
    return m.group(1) if m else None


def _gh_api_get(endpoint: str, *, binary: bool = False) -> Any:
    """Call GitHub REST API via `gh api` first, falling back to stdlib urllib."""
    if not binary:
        try:
            proc = subprocess.run(
                ["gh", "api", endpoint],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return json.loads(proc.stdout)
        except (FileNotFoundError, subprocess.TimeoutExpired, json.JSONDecodeError):
            pass

    url = endpoint if endpoint.startswith("http") else f"https://api.github.com/{endpoint.lstrip('/')}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "greenlight-ci-history/2.1",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if not token:
        try:
            tp = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=5)
            if tp.returncode == 0 and tp.stdout.strip():
                token = tp.stdout.strip()
        except Exception:
            pass
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            if binary:
                return raw
            return json.loads(raw.decode("utf-8", errors="ignore"))
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"GitHub API HTTP {exc.code} for {endpoint}: {exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"GitHub API network error for {endpoint}: {exc.reason}") from exc


def fetch_github_runs(
    repo: str,
    *,
    workflow: str | None = None,
    branch: str | None = None,
    limit: int = 20,
    max_jobs_runs: int = 15,
) -> dict[str, Any]:
    """Fetch recent workflow runs and ALL attempts of jobs (`filter=all`) from GitHub Actions API."""
    per_page = max(1, min(100, limit))
    params = [f"per_page={per_page}"]
    if branch:
        params.append(f"branch={branch}")
    query = "&".join(params)

    if workflow:
        ep = f"repos/{repo}/actions/workflows/{workflow}/runs?{query}"
    else:
        ep = f"repos/{repo}/actions/runs?{query}"

    payload = _gh_api_get(ep)
    runs = list(payload.get("workflow_runs", []))[:limit]

    jobs_by_run: dict[str, list[dict[str, Any]]] = {}
    for run in runs[:max_jobs_runs]:
        run_id = run.get("id")
        if run_id is None:
            continue
        # filter=all returns jobs from EVERY run_attempt so reruns/flakes are visible!
        jobs_payload = _gh_api_get(
            f"repos/{repo}/actions/runs/{run_id}/jobs?filter=all&per_page=100"
        )
        jobs_by_run[str(run_id)] = list(jobs_payload.get("jobs", []))

    return {
        "repo": repo,
        "workflow": workflow,
        "branch": branch,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "runs": runs,
        "jobs_by_run": jobs_by_run,
    }


# ---------------------------------------------------------------------------
# Step-phase classification & STRICT shard detection
# ---------------------------------------------------------------------------

_TEARDOWN_RE = re.compile(
    r"^(?:post\s+|complete\s+job|upload|publish\s+artifact|archive|summary|summarize|teardown|clean\s*up|report)",
    re.I,
)
_SETUP_RE = re.compile(
    r"(?:^set\s+up\s+job$|checkout|check\s*out|setup[- ]|set\s+up\s+|install|cache|restore|sync|deps|dependencies|bootstrap|prepare|configure|login|playwright\s+install|init\s+)",
    re.I,
)
_TEST_RE = re.compile(
    r"(?:\btest\b|\btests\b|pytest|vitest|jest|playwright|cypress|e2e|spec|lint|ruff|oxlint|eslint|mypy|pyright|typecheck|tsc|tsgo|clippy|nextest|gotestsum|unittest|check|verify|audit|coverage)",
    re.I,
)
_BUILD_RE = re.compile(
    r"(?:\bbuild\b|compile|bundle|webpack|vite|next\s+build|archive|docker|image|package|dist|assets)",
    re.I,
)


def classify_step_phase(step_name: str) -> str:
    name = (step_name or "").strip()
    if not name:
        return "other"
    if _TEARDOWN_RE.search(name):
        return "teardown"
    if _SETUP_RE.search(name):
        return "setup"
    if _TEST_RE.search(name):
        return "test"
    if _BUILD_RE.search(name):
        return "build"
    return "other"


# Unambiguous shard patterns (fraction `i/N` or explicit shard/partition/chunk/split keyword)
_EXPLICIT_SHARD_PATTERNS: tuple[re.Pattern[str], ...] = (
    # "e2e (1/4)", "playwright [2/4]", "test (shard 3 of 4)"
    re.compile(
        r"^(?P<base>.+?)\s*[\(\[]\s*(?:shard|group|chunk|partition|split)?\s*(?P<idx>\d+)\s*(?:/|\bof\b)\s*(?P<total>\d+)\s*[\)\]]\s*$",
        re.I,
    ),
    # "test (shard 2)", "test (partition-1)", "test [group 3]"
    re.compile(
        r"^(?P<base>.+?)\s*[\(\[]\s*(?:shard|group|chunk|partition|split)[\s:=#-]*(?P<idx>\d+)(?:\s*,\s*\d+)?\s*[\)\]]\s*$",
        re.I,
    ),
    # "test-shard-1", "e2e_partition_2"
    re.compile(
        r"^(?P<base>.+?)[-_ ]+(?:shard|group|chunk|partition|split)[-_ ]*(?P<idx>\d+)\s*$",
        re.I,
    ),
)

# Bare integer candidate (e.g. "acceptance (1)") — ONLY promoted to shard if siblings form 0..k-1 or 1..k!
_BARE_INT_CANDIDATE_RE = re.compile(r"^(?P<base>.+?)\s*[\(\[]\s*(?P<idx>\d+)\s*[\)\]]\s*$")
_VERSION_HINT_RE = re.compile(
    r"\b(?:node|nodejs|python|py|go|golang|rust|ruby|java|jdk|php|ubuntu|macos|windows|postgres|pg|mysql|redis|debian|alpine)\b",
    re.I,
)


def extract_shard_group(job_name: str) -> tuple[str, int, bool] | None:
    """Return (group_base, shard_index, is_explicit) if job_name is a shard or bare-int candidate."""
    name = (job_name or "").strip()
    for pat in _EXPLICIT_SHARD_PATTERNS:
        m = pat.match(name)
        if m:
            base = m.group("base").strip(" -_:/")
            if base:
                return base, int(m.group("idx")), True
    m_bare = _BARE_INT_CANDIDATE_RE.match(name)
    if m_bare:
        base = m_bare.group("base").strip(" -_:/")
        if base and not _VERSION_HINT_RE.search(base):
            return base, int(m_bare.group("idx")), False
    return None


def _is_valid_shard_indices(indices: list[int], is_explicit: bool) -> bool:
    """Verify sibling indices look like real shards (never Node 18/20/22 or port numbers)."""
    unique = sorted(set(indices))
    if len(unique) < 2:
        return False
    if is_explicit:
        return True
    # For bare numbers without "shard" or "/N": MUST be contiguous 0..k-1 or 1..k!
    start = unique[0]
    if start not in (0, 1):
        return False
    return unique == list(range(start, start + len(unique)))


def _normalize_job_key(name: str) -> str:
    """Normalize a GitHub Actions job name to match YAML job IDs/names."""
    base = re.sub(r"\s*\([^)]*\)\s*$", "", name or "").strip()
    return re.sub(r"[^a-z0-9]+", "-", base.lower()).strip("-")


# ---------------------------------------------------------------------------
# Per-workflow grouping & local DAG loader
# ---------------------------------------------------------------------------

def _run_workflow_key(run: dict[str, Any]) -> str:
    path = str(run.get("path") or "").strip()
    if path:
        return Path(path).name
    wf_id = run.get("workflow_id")
    name = str(run.get("name") or "").strip()
    if name:
        return name
    return str(wf_id) if wf_id is not None else "default"


def _select_workflow_runs(
    runs: list[dict[str, Any]],
    jobs_by_run: dict[str, list[dict[str, Any]]],
    workflow_filter: str | None,
) -> tuple[str | None, list[dict[str, Any]], list[str]]:
    """Isolate runs belonging to a single workflow so jobs from different workflows never collide."""
    if not runs:
        return workflow_filter, [], []

    by_wf: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in runs:
        by_wf[_run_workflow_key(r)].append(r)

    if workflow_filter:
        target = Path(workflow_filter).name.lower()
        target_stem = Path(workflow_filter).stem.lower()
        matched: list[dict[str, Any]] = []
        matched_key: str | None = None
        for k, group in by_wf.items():
            if (
                k.lower() == target
                or Path(k).stem.lower() == target_stem
                or any(
                    Path(str(r.get("path") or "")).name.lower() == target
                    or str(r.get("name") or "").lower() in {workflow_filter.lower(), target_stem}
                    for r in group
                )
            ):
                matched.extend(group)
                matched_key = workflow_filter if k.lower() != target else k
        others = sorted(k for k in by_wf if k != matched_key and Path(k).stem.lower() != target_stem)
        return matched_key or workflow_filter, matched, others

    if len(by_wf) == 1:
        only_key = next(iter(by_wf))
        return only_key, by_wf[only_key], []

    # Auto-select primary CI workflow: prefer detailed runs + CI/test naming + highest count
    def wf_score(kv: tuple[str, list[dict[str, Any]]]) -> tuple[int, int, int]:
        wkey, grp = kv
        detailed = sum(1 for r in grp if str(r.get("id", "")) in jobs_by_run)
        is_ci_name = 1 if re.search(r"(?:^ci\b|test|build|check|verify)", wkey, re.I) else 0
        return (detailed > 0, is_ci_name, len(grp))

    selected_key, selected_runs = max(by_wf.items(), key=wf_score)
    others = sorted(k for k in by_wf if k != selected_key)
    return selected_key, selected_runs, others


def _load_local_dag(
    root: Path | None, workflow_filter: str | None = None
) -> dict[str, dict[str, Any]]:
    """Build {job_id: {name, needs, file}} from the matching local `.github/workflows/*.yml`."""
    if root is None or not (root / ".github" / "workflows").is_dir():
        return {}
    wf_dir = root / ".github" / "workflows"
    dag: dict[str, dict[str, Any]] = {}
    wf_files = sorted(
        p for p in wf_dir.iterdir()
        if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
    )
    if workflow_filter:
        target = Path(workflow_filter).name.lower()
        exact = [p for p in wf_files if p.name.lower() == target]
        if exact:
            wf_files = exact
        else:
            # Match by top-level `name:` field
            by_name = []
            for p in wf_files:
                txt = p.read_text(encoding="utf-8", errors="ignore")
                wf_tmp = audit_ci.parse_workflow(p.name, txt)
                if wf_tmp.name.lower() == workflow_filter.lower():
                    by_name.append(p)
            wf_files = by_name

    for wf_path in wf_files:
        rel = wf_path.relative_to(root).as_posix()
        wf = audit_ci.parse_workflow(rel, wf_path.read_text(encoding="utf-8", errors="ignore"))
        for jid, jinfo in wf.jobs.items():
            dag[jid] = {
                "job_id": jid,
                "name": jinfo.name or jid,
                "needs": list(jinfo.needs),
                "file": rel,
            }
    return dag


def _compute_dag_critical_path(
    dag: dict[str, dict[str, Any]],
    job_stats: dict[str, dict[str, Any]],
    metric: str = "p50_s",
) -> dict[str, Any]:
    """Compute the longest (critical) path through the workflow `needs:` DAG."""
    if not dag:
        return {"source": "none", "chain": [], "total_s": 0.0}

    dur_by_norm: dict[str, float] = {}
    for jname, stats in job_stats.items():
        norm = _normalize_job_key(jname)
        val = float(stats.get(metric, 0.0))
        dur_by_norm[norm] = max(dur_by_norm.get(norm, 0.0), val)

    node_dur: dict[str, float] = {}
    for jid, meta in dag.items():
        n_id = _normalize_job_key(jid)
        n_name = _normalize_job_key(meta["name"])
        d = max(dur_by_norm.get(n_id, 0.0), dur_by_norm.get(n_name, 0.0))
        node_dur[jid] = d

    if not any(v > 0 for v in node_dur.values()):
        return {"source": "none", "chain": [], "total_s": 0.0}

    memo: dict[str, tuple[float, list[str]]] = {}
    visiting: set[str] = set()

    def longest(node: str) -> tuple[float, list[str]]:
        if node in memo:
            return memo[node]
        if node in visiting:
            return (node_dur.get(node, 0.0), [node])
        visiting.add(node)
        best_pred = (0.0, [])
        for dep in dag.get(node, {}).get("needs", []):
            if dep in dag:
                cand = longest(dep)
                if cand[0] > best_pred[0]:
                    best_pred = cand
        visiting.remove(node)
        res = (best_pred[0] + node_dur.get(node, 0.0), best_pred[1] + [node])
        memo[node] = res
        return res

    best_total = 0.0
    best_chain: list[str] = []
    for jid in dag:
        tot, chain = longest(jid)
        if tot > best_total:
            best_total = tot
            best_chain = chain

    return {
        "source": "workflow_dag",
        "chain": [
            {"job": j, "duration_s": round(node_dur.get(j, 0.0), 1)}
            for j in best_chain
        ],
        "total_s": round(best_total, 1),
    }


def _compute_observed_critical_path(
    runs: list[dict[str, Any]],
    jobs_by_run: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    """Fallback critical path from observed job start/end timestamps when YAML isn't local."""
    scored_runs: list[tuple[float, str]] = []
    for run in runs:
        if run.get("conclusion") != "success":
            continue
        rid = str(run.get("id", ""))
        if rid not in jobs_by_run or not jobs_by_run[rid]:
            continue
        dur = _duration_s(run.get("run_started_at") or run.get("created_at"), run.get("updated_at"))
        if dur is not None and dur > 0:
            scored_runs.append((dur, rid))
    if not scored_runs:
        return {"source": "none", "chain": [], "total_s": 0.0}

    scored_runs.sort()
    _, median_rid = scored_runs[len(scored_runs) // 2]
    # Use only the latest attempt's jobs for timeline reconstruction
    all_jobs = jobs_by_run[median_rid]
    max_att = max((int(j.get("run_attempt") or 1) for j in all_jobs), default=1)
    jobs = [j for j in all_jobs if int(j.get("run_attempt") or 1) == max_att]

    intervals: list[tuple[float, float, str]] = []
    for j in jobs:
        t0 = _parse_iso(j.get("started_at"))
        t1 = _parse_iso(j.get("completed_at"))
        if t0 is not None and t1 is not None and t1 >= t0:
            intervals.append((t0, t1, str(j.get("name", "job"))))
    if not intervals:
        return {"source": "none", "chain": [], "total_s": 0.0}

    intervals.sort(key=lambda x: x[1])
    cur = intervals[-1]
    chain_rev = [cur]
    while True:
        preds = [
            iv for iv in intervals
            if iv[1] <= cur[0] + 5.0 and iv[1] >= cur[0] - 120.0 and iv is not cur
        ]
        if not preds:
            break
        best_pred = max(preds, key=lambda x: x[1])
        chain_rev.append(best_pred)
        cur = best_pred

    chain_rev.reverse()
    total = sum(iv[1] - iv[0] for iv in chain_rev)
    return {
        "source": "observed_timeline",
        "chain": [
            {"job": iv[2], "duration_s": round(iv[1] - iv[0], 1)}
            for iv in chain_rev
        ],
        "total_s": round(total, 1),
    }


# ---------------------------------------------------------------------------
# Core telemetry analysis
# ---------------------------------------------------------------------------

def analyze_history(
    snapshot: dict[str, Any],
    *,
    repo_root: Path | None = None,
    ci_audit: dict[str, Any] | None = None,
    workflow_filter: str | None = None,
) -> dict[str, Any]:
    """Analyze a GitHub Actions runs+jobs snapshot isolated to a single workflow."""
    started = time.perf_counter()
    raw_runs: list[dict[str, Any]] = list(snapshot.get("runs", []))
    jobs_by_run: dict[str, list[dict[str, Any]]] = dict(snapshot.get("jobs_by_run", {}))

    selected_wf, runs, other_workflows = _select_workflow_runs(
        raw_runs, jobs_by_run, workflow_filter or snapshot.get("workflow")
    )

    run_wall_s: list[float] = []
    run_queue_s: list[float] = []
    cancelled_runs = 0
    cancelled_minutes = 0.0
    total_billable_minutes = 0.0
    conclusions: dict[str, int] = defaultdict(int)

    # Flake detection trackers (3 independent signals!)
    sha_run_outcomes: dict[str, list[tuple[int, str, float]]] = defaultdict(list)
    job_sha_outcomes: dict[tuple[str, str], list[tuple[int, str, float]]] = defaultdict(list)
    rerun_to_green_runs: list[dict[str, Any]] = []
    flaky_jobs: dict[str, dict[str, Any]] = {}
    flaky_commits: set[str] = set()
    flaky_wasted_minutes = 0.0

    # Per-job duration and phase accumulators (latest attempt per run)
    job_durations: dict[str, list[float]] = defaultdict(list)
    job_queue_waits: dict[str, list[float]] = defaultdict(list)
    job_phase_totals: dict[str, dict[str, list[float]]] = defaultdict(
        lambda: defaultdict(list)
    )
    step_durations_by_job: dict[str, dict[str, list[float]]] = defaultdict(
        lambda: defaultdict(list)
    )

    # Per-run shard candidates: run_id -> group_base -> (is_explicit, list[(idx, dur_s)])
    run_shard_candidates: dict[str, dict[str, list[tuple[int, bool, float]]]] = defaultdict(
        lambda: defaultdict(list)
    )
    detailed_runs_count = 0

    for run in runs:
        rid = str(run.get("id", ""))
        conc = str(run.get("conclusion") or run.get("status") or "unknown").lower()
        run_attempt = int(run.get("run_attempt") or 1)
        sha = str(run.get("head_sha") or rid)
        conclusions[conc] += 1

        wall = _duration_s(run.get("created_at"), run.get("updated_at"))
        exec_wall = _duration_s(run.get("run_started_at") or run.get("created_at"), run.get("updated_at"))
        queue = _duration_s(run.get("created_at"), run.get("run_started_at"))

        if queue is not None:
            run_queue_s.append(queue)
        if conc == "success" and exec_wall is not None:
            run_wall_s.append(exec_wall)

        jobs = jobs_by_run.get(rid, [])
        if rid in jobs_by_run:
            detailed_runs_count += 1

        # Group jobs in this run by name to detect multi-attempt (`filter=all`) reruns!
        jobs_by_name_in_run: dict[str, list[dict[str, Any]]] = defaultdict(list)
        run_billable_s = 0.0
        for job in jobs:
            jname = str(job.get("name") or "unnamed")
            jobs_by_name_in_run[jname].append(job)
            jdur = _duration_s(job.get("started_at"), job.get("completed_at"))
            if jdur is not None:
                run_billable_s += jdur

        # Keep every attempt for flake accounting, but only the latest for timing.
        for jname, jlist in jobs_by_name_in_run.items():
            # Sort attempts ascending
            jlist_sorted = sorted(jlist, key=lambda x: int(x.get("run_attempt") or 1))
            for j in jlist_sorted:
                jc = str(j.get("conclusion") or "").lower()
                jd = _duration_s(j.get("started_at"), j.get("completed_at")) or 0.0
                ja = int(j.get("run_attempt") or 1)
                if jc in {"success", "failure"}:
                    job_sha_outcomes[(sha, jname)].append((ja, jc, jd))

            # Use the latest attempt of this job for p50/p95 duration & shard analysis
            latest_j = jlist_sorted[-1]
            jconc = str(latest_j.get("conclusion") or latest_j.get("status") or "unknown").lower()
            jdur = _duration_s(latest_j.get("started_at"), latest_j.get("completed_at"))
            jqueue = _duration_s(latest_j.get("created_at"), latest_j.get("started_at"))
            if jdur is not None:
                if jconc in {"success", "failure"}:
                    job_durations[jname].append(jdur)
                shard_info = extract_shard_group(jname)
                if shard_info and jconc == "success":
                    base, idx, is_exp = shard_info
                    run_shard_candidates[rid][base].append((idx, is_exp, jdur))
            if jqueue is not None:
                job_queue_waits[jname].append(jqueue)

            phases: dict[str, float] = defaultdict(float)
            for step in latest_j.get("steps") or []:
                sname = str(step.get("name") or "")
                sdur = _duration_s(step.get("started_at"), step.get("completed_at"))
                if sdur is None:
                    continue
                phase = classify_step_phase(sname)
                phases[phase] += sdur
                step_durations_by_job[jname][sname].append(sdur)
            if phases:
                for ph in ("setup", "build", "test", "teardown", "other"):
                    job_phase_totals[jname][ph].append(phases.get(ph, 0.0))

        # Signal 2: run_attempt > 1 with conclusion == success (even if jobs weren't fetched with filter=all!)
        if run_attempt > 1 and conc == "success":
            rerun_to_green_runs.append(
                {"run_id": rid, "head_sha": sha, "attempts": run_attempt}
            )

        if run_billable_s == 0.0 and wall is not None:
            run_billable_s = wall
        total_billable_minutes += run_billable_s / 60.0

        if conc == "cancelled":
            cancelled_runs += 1
            cancelled_minutes += run_billable_s / 60.0

        if sha and conc in {"success", "failure"}:
            sha_run_outcomes[sha].append((run_attempt, conc, run_billable_s))

    # Count each job once per SHA, whether it recovered on another attempt
    # of the same run or in a separate run of the same commit.
    for (sha, jname), events in job_sha_outcomes.items():
        has_fail = any(c == "failure" for _, c, _ in events)
        has_pass = any(c == "success" for _, c, _ in events)
        if has_fail and has_pass:
            flaky_commits.add(sha)
            wasted_s = sum(d for _, c, d in events if c == "failure")
            flaky_wasted_minutes += wasted_s / 60.0
            entry = flaky_jobs.setdefault(
                jname, {"job": jname, "flaky_commits": 0, "wasted_minutes": 0.0}
            )
            entry["flaky_commits"] += 1
            entry["wasted_minutes"] = round(entry["wasted_minutes"] + wasted_s / 60.0, 2)

    # Only attribute a rerun to the workflow if job details did not explain it.
    for rerun in rerun_to_green_runs:
        sha = rerun["head_sha"]
        if sha not in flaky_commits:
            flaky_commits.add(sha)
            wf_label = selected_wf or "workflow"
            entry = flaky_jobs.setdefault(
                wf_label, {"job": wf_label, "flaky_commits": 0, "wasted_minutes": 0.0}
            )
            entry["flaky_commits"] += 1

    for sha, events in sha_run_outcomes.items():
        if sha in flaky_commits:
            continue
        has_fail = any(c == "failure" for _, c, _ in events)
        has_pass = any(c == "success" for _, c, _ in events)
        if has_fail and has_pass:
            flaky_commits.add(sha)
            wasted_s = sum(d for _, c, d in events if c == "failure")
            flaky_wasted_minutes += wasted_s / 60.0
            wf_label = selected_wf or "workflow"
            entry = flaky_jobs.setdefault(
                wf_label, {"job": wf_label, "flaky_commits": 0, "wasted_minutes": 0.0}
            )
            entry["flaky_commits"] += 1
            entry["wasted_minutes"] = round(entry["wasted_minutes"] + wasted_s / 60.0, 2)

    # Build per-job summary table
    job_stats: dict[str, dict[str, Any]] = {}
    for jname, durs in sorted(job_durations.items()):
        p50 = _percentile(durs, 50)
        p95 = _percentile(durs, 95)
        q_p50 = _percentile(job_queue_waits.get(jname, []), 50)
        phase_p50 = {
            ph: round(_percentile(job_phase_totals[jname].get(ph, []), 50), 1)
            for ph in ("setup", "build", "test", "teardown", "other")
        }
        phase_sum = sum(phase_p50.values())
        setup_pct = round((phase_p50["setup"] / phase_sum) * 100.0, 1) if phase_sum > 0 else 0.0
        test_pct = round((phase_p50["test"] / phase_sum) * 100.0, 1) if phase_sum > 0 else 0.0
        job_stats[jname] = {
            "samples": len(durs),
            "p50_s": round(p50, 1),
            "p95_s": round(p95, 1),
            "queue_p50_s": round(q_p50, 1),
            "phases_p50_s": phase_p50,
            "setup_pct": setup_pct,
            "test_pct": test_pct,
        }

    # Strict shard imbalance analysis (validates contiguous 0..k-1 / 1..k for bare ints!)
    shard_groups_agg: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rid, groups in run_shard_candidates.items():
        for base, items in groups.items():
            indices = [idx for idx, _, _ in items]
            is_exp = any(exp for _, exp, _ in items)
            if not _is_valid_shard_indices(indices, is_exp):
                continue
            durs = [d for _, _, d in items]
            slowest = max(durs)
            fastest = min(durs)
            mean_d = sum(durs) / len(durs)
            ratio = (slowest / fastest) if fastest > 0.5 else (slowest / 0.5 if slowest > 0 else 1.0)
            shard_groups_agg[base].append(
                {
                    "run_id": rid,
                    "shard_count": len(items),
                    "slowest_s": slowest,
                    "fastest_s": fastest,
                    "mean_s": mean_d,
                    "ratio": ratio,
                    "straggler_waste_s": max(0.0, slowest - mean_d),
                }
            )

    shard_imbalance: list[dict[str, Any]] = []
    for base, samples in sorted(shard_groups_agg.items()):
        med_ratio = round(_percentile([s["ratio"] for s in samples], 50), 2)
        med_slow = round(_percentile([s["slowest_s"] for s in samples], 50), 1)
        med_fast = round(_percentile([s["fastest_s"] for s in samples], 50), 1)
        med_waste_s = round(_percentile([s["straggler_waste_s"] for s in samples], 50), 1)
        shard_imbalance.append(
            {
                "group": base,
                "shard_count": max(s["shard_count"] for s in samples),
                "runs_measured": len(samples),
                "slowest_p50_s": med_slow,
                "fastest_p50_s": med_fast,
                "max_min_ratio": med_ratio,
                "imbalanced": med_ratio > 1.25,
                "measured_straggler_delta_s": med_waste_s,
            }
        )
    shard_imbalance.sort(key=lambda x: x["measured_straggler_delta_s"], reverse=True)

    unique_shas = {str(r.get("head_sha") or r.get("id") or "") for r in runs if r.get("head_sha") or r.get("id")}
    flake_rate_pct = (
        round((len(flaky_commits) / len(unique_shas)) * 100.0, 1) if unique_shas else 0.0
    )

    # Critical path isolated to selected workflow DAG
    dag = _load_local_dag(repo_root, workflow_filter=selected_wf)
    cp_p50 = _compute_dag_critical_path(dag, job_stats, metric="p50_s")
    cp_p95 = _compute_dag_critical_path(dag, job_stats, metric="p95_s")
    if cp_p50["source"] == "none":
        cp_p50 = _compute_observed_critical_path(runs, jobs_by_run)
        cp_p95 = cp_p50

    all_setup_s = sum(s["phases_p50_s"]["setup"] for s in job_stats.values())
    all_build_s = sum(s["phases_p50_s"]["build"] for s in job_stats.values())
    all_test_s = sum(s["phases_p50_s"]["test"] for s in job_stats.values())
    all_teardown_s = sum(s["phases_p50_s"]["teardown"] for s in job_stats.values())
    all_other_s = sum(s["phases_p50_s"]["other"] for s in job_stats.values())
    phase_grand = all_setup_s + all_build_s + all_test_s + all_teardown_s + all_other_s
    overall_phases = {
        "setup_pct": round((all_setup_s / phase_grand) * 100.0, 1) if phase_grand else 0.0,
        "build_pct": round((all_build_s / phase_grand) * 100.0, 1) if phase_grand else 0.0,
        "test_pct": round((all_test_s / phase_grand) * 100.0, 1) if phase_grand else 0.0,
        "teardown_pct": round((all_teardown_s / phase_grand) * 100.0, 1) if phase_grand else 0.0,
    }

    opportunities = _build_impact_ranked_opportunities(
        repo_root=repo_root,
        ci_audit=ci_audit,
        workflow_filter=selected_wf,
        runs_count=max(1, len(runs)),
        wall_p50_s=_percentile(run_wall_s, 50),
        cancelled_minutes=cancelled_minutes,
        flaky_jobs=list(flaky_jobs.values()),
        shard_imbalance=shard_imbalance,
        job_stats=job_stats,
        step_durations_by_job=step_durations_by_job,
    )

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return {
        "repo": snapshot.get("repo"),
        "workflow": selected_wf,
        "other_workflows_in_snapshot": other_workflows,
        "runs_analyzed": len(runs),
        "jobs_runs_detailed": detailed_runs_count,
        "conclusions": dict(sorted(conclusions.items())),
        "wall_time": {
            "p50_s": round(_percentile(run_wall_s, 50), 1),
            "p95_s": round(_percentile(run_wall_s, 95), 1),
            "mean_s": round(sum(run_wall_s) / len(run_wall_s), 1) if run_wall_s else 0.0,
        },
        "queue_wait": {
            "p50_s": round(_percentile(run_queue_s, 50), 1),
            "p95_s": round(_percentile(run_queue_s, 95), 1),
        },
        "critical_path_p50": cp_p50,
        "critical_path_p95": cp_p95,
        "phase_breakdown": overall_phases,
        "billable_minutes_total": round(total_billable_minutes, 1),
        "cancelled_waste": {
            "cancelled_runs": cancelled_runs,
            "wasted_minutes": round(cancelled_minutes, 1),
        },
        "flakiness": {
            "flaky_commits": len(flaky_commits),
            "rerun_to_green_runs": len(rerun_to_green_runs),
            "unique_commits": len(unique_shas),
            "flake_rate_pct": flake_rate_pct,
            "wasted_minutes": round(flaky_wasted_minutes, 1),
            "jobs": sorted(flaky_jobs.values(), key=lambda x: (-x["flaky_commits"], -x["wasted_minutes"])),
        },
        "shard_imbalance": shard_imbalance,
        "jobs": job_stats,
        "impact_ranked_findings": opportunities,
        "elapsed_ms": elapsed_ms,
    }


def _lookup_job_stat(job_id: str, job_stats: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    target = _normalize_job_key(job_id)
    for name, st in job_stats.items():
        if _normalize_job_key(name) == target:
            return st
    for name, st in job_stats.items():
        if target and target in _normalize_job_key(name):
            return st
    return None


def _build_impact_ranked_opportunities(
    *,
    repo_root: Path | None,
    ci_audit: dict[str, Any] | None = None,
    workflow_filter: str | None = None,
    runs_count: int,
    wall_p50_s: float = 0.0,
    cancelled_minutes: float,
    flaky_jobs: list[dict[str, Any]],
    shard_imbalance: list[dict[str, Any]],
    job_stats: dict[str, dict[str, Any]],
    step_durations_by_job: dict[str, dict[str, list[float]]],
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []

    # 1. MEASURED shard imbalance (exact slowest - mean delta from API timestamps)
    for sh in shard_imbalance:
        if sh["imbalanced"] and sh["measured_straggler_delta_s"] >= 5.0:
            items.append(
                {
                    "source": "live-telemetry",
                    "basis": "measured",
                    "rule": "shard-imbalance",
                    "severity": "high" if sh["max_min_ratio"] >= 1.5 else "medium",
                    "target": sh["group"],
                    "est_minutes_saved_per_pr": round(sh["measured_straggler_delta_s"] / 60.0, 2),
                    "evidence": (
                        f"Measured shard skew {sh['max_min_ratio']}x "
                        f"(slowest {_fmt_dur(sh['slowest_p50_s'])} vs fastest {_fmt_dur(sh['fastest_p50_s'])} across {sh['shard_count']} shards)."
                    ),
                    "fix": "Generate `.ci/durations.json` (`python scripts/ci_history.py --generate-durations`) and enable LPT sharding (`pytest-split --algorithm=least_duration` / Playwright `--shard` / `nextest --partition hash`).",
                }
            )

    # 2. MEASURED flaky jobs/runs
    for fj in flaky_jobs:
        per_pr = round(fj["wasted_minutes"] / max(1, runs_count), 2)
        items.append(
            {
                "source": "live-telemetry",
                "basis": "measured",
                "rule": "flaky-job-reruns",
                "severity": "high" if fj["flaky_commits"] >= 2 else "medium",
                "target": fj["job"],
                "est_minutes_saved_per_pr": per_pr,
                "evidence": (
                    f"Measured {fj['flaky_commits']} rerun-to-green / flaky commit(s) on `{fj['job']}`"
                    + (f" ({fj['wasted_minutes']}m failed-attempt compute wasted)." if fj["wasted_minutes"] > 0 else " (run_attempt > 1; fetch with filter=all for exact failed minutes).")
                ),
                "fix": "Isolate shared state/races, replace fixed sleeps with web-first waits, and prove 2x parallel/shuffled stability instead of rerunning.",
            }
        )

    # 3. MEASURED setup-dominated jobs (reports exact measured setup time — no fabricated multiplier)
    for jname, st in job_stats.items():
        setup_s = st["phases_p50_s"]["setup"]
        if st["setup_pct"] >= 45.0 and setup_s >= 60.0:
            items.append(
                {
                    "source": "live-telemetry",
                    "basis": "measured",
                    "rule": "setup-dominated-job",
                    "severity": "medium",
                    "target": jname,
                    "est_minutes_saved_per_pr": round(setup_s / 60.0, 2),
                    "evidence": f"Measured {_fmt_dur(setup_s)} ({st['setup_pct']}%) in setup/install vs {_fmt_dur(st['phases_p50_s']['test'])} ({st['test_pct']}%) running tests (upper bound = full setup time).",
                    "fix": "Cache package managers by lockfile hash (`uv`, `pnpm`, `rust-cache`, `sccache`), build once and pass artifacts, or pre-bake heavy toolchains into a CI image.",
                }
            )

    # 4. Static audit_ci.py findings — explicitly marked `heuristic_estimate` unless backed by exact step/dep duration!
    if repo_root is not None and repo_root.is_dir():
        # The combined command already applied its rule filters, file scope and baseline.
        if ci_audit is None:
            ci_audit = audit_ci.audit_repo(repo_root)
        for f in ci_audit.get("findings", []):
            if workflow_filter and Path(f["file"]).name.lower() != Path(workflow_filter).name.lower():
                continue
            rule = f["rule"]
            job_id = f["job"]
            basis = "heuristic_estimate"
            est_m = 0.0
            jst = _lookup_job_stat(job_id, job_stats) if job_id != "(workflow)" else None

            if rule in {"missing-concurrency", "missing-cancel-in-progress"} and cancelled_minutes > 0:
                basis = "measured"
                est_m = round(cancelled_minutes / max(1, runs_count), 2)
            elif rule == "serial-needs-build-blocks-core":
                m = re.search(r"waits on [^\`]*`([^`]+)`", f["message"])
                dep_st = _lookup_job_stat(m.group(1), job_stats) if m else None
                if dep_st:
                    basis = "measured"
                    est_m = round(dep_st["p50_s"] / 60.0, 2)
                else:
                    est_m = 2.0
            elif rule == "playwright-in-non-web-job":
                pw_s = 0.0
                for jn, smap in step_durations_by_job.items():
                    if _normalize_job_key(jn) == _normalize_job_key(job_id):
                        for sname, sdurs in smap.items():
                            if "playwright" in sname.lower() or "browser" in sname.lower():
                                pw_s += _percentile(sdurs, 50)
                if pw_s > 0:
                    basis = "measured"
                    est_m = round(pw_s / 60.0, 2)
                else:
                    est_m = 1.5
            elif rule == "unsharded-playwright":
                est_m = round(((jst["phases_p50_s"]["test"] or jst["p50_s"]) * 0.65) / 60.0, 2) if jst else 2.5
            elif rule in {"pip-without-uv-or-cache", "missing-node-cache", "missing-java-cache", "missing-dotnet-cache", "missing-ruby-cache", "missing-php-cache", "missing-uv-cache", "missing-rust-cache", "missing-go-cache"}:
                est_m = round((jst["phases_p50_s"]["setup"] * 0.5) / 60.0, 2) if (jst and jst["phases_p50_s"]["setup"] > 0) else 1.0
            elif rule == "missing-paths-filter":
                est_m = round((wall_p50_s * 0.4) / 60.0, 2) if wall_p50_s > 0 else 2.0
            elif rule == "upload-artifact-missing-retention":
                est_m = 0.0  # Retention affects storage, not the run duration.
            else:
                est_m = 0.5 if f["severity"] == "high" else (0.25 if f["severity"] == "medium" else 0.1)

            items.append(
                {
                    "source": "static+telemetry" if basis == "measured" else "static-heuristic",
                    "basis": basis,
                    "rule": rule,
                    "severity": f["severity"],
                    "target": f"{f['file']}:{f['line']} ({job_id})",
                    "est_minutes_saved_per_pr": round(est_m, 2),
                    "evidence": f["message"],
                    "fix": f["fix"],
                }
            )

    # Sort: measured telemetry first (by impact), then heuristic estimates
    items.sort(key=lambda x: (0 if x["basis"] == "measured" else 1, -x["est_minutes_saved_per_pr"], x["rule"]))
    return items


# ---------------------------------------------------------------------------
# Automated `.ci/durations.json` generator (JUnit XML -> LPT durations + shard sim)
# ---------------------------------------------------------------------------

def _testcase_to_nodeid(classname: str, name: str) -> str:
    cls = (classname or "").strip()
    tname = (name or "").strip()
    if not cls:
        return tname
    if "/" in cls or cls.endswith((".py", ".ts", ".tsx", ".js", ".jsx")):
        return f"{cls}::{tname}" if tname else cls
    parts = cls.split(".")
    # Pytest's default JUnit format omits file and joins nested classes with dots.
    # Only infer a class chain after a conventional pytest module name.
    for i in range(len(parts) - 1, -1, -1):
        part = parts[i]
        if part.startswith("test_") or part.endswith("_test"):
            if len(parts) - i > 2:
                return "::".join(["/".join(parts[:i + 1]) + ".py", *parts[i + 1:], tname])
            break
        if not part.startswith("Test") or not part.isidentifier():
            break
    if parts and parts[-1][:1].isupper() and len(parts) >= 2:
        mod_path = "/".join(parts[:-1]) + ".py"
        return f"{mod_path}::{parts[-1]}::{tname}"
    if any(p.startswith("test_") or p.endswith("_test") for p in parts):
        mod_path = "/".join(parts) + ".py"
        return f"{mod_path}::{tname}"
    return f"{cls}::{tname}"


def parse_junit_xml_text(xml_text: str | bytes) -> dict[str, float]:
    """Parse a JUnit XML document and return {nodeid: duration_seconds}."""
    durations: dict[str, float] = {}
    # Let ElementTree read the XML declaration or byte order mark before decoding.
    try:
        root = ET.fromstring(xml_text)
    except (ET.ParseError, LookupError, ValueError):
        if isinstance(xml_text, str):
            return durations
        # Expat cannot decode some multibyte encodings supported by Python.
        declaration = re.match(
            br"""<\?xml\s+[^>]*?\bencoding\s*=\s*["']([A-Za-z][\w.-]*)["']""",
            xml_text.removeprefix(b"\xef\xbb\xbf"),
        )
        encoding = declaration.group(1).decode("ascii") if declaration else "utf-8-sig"
        try:
            root = ET.fromstring(xml_text.decode(encoding, errors="replace"))
        except (ET.ParseError, LookupError, ValueError):
            print("Warning: skipping unreadable JUnit XML report", file=sys.stderr)
            return durations

    # ElementTree expands both default and prefixed namespaces to {uri}tag.
    namespace = root.tag[:root.tag.rfind("}") + 1]
    tags = {"testcase", namespace + "testcase"}
    for tc in root.iter():
        if tc.tag not in tags:
            continue
        name = tc.attrib.get("name", "")
        classname = tc.attrib.get("classname", "")
        file_attr = tc.attrib.get("file", "")
        raw_time = tc.attrib.get("time", "0")
        try:
            dur = float(raw_time)
            if not math.isfinite(dur) or dur < 0:
                dur = 0.0
        except ValueError:
            dur = 0.0
        if file_attr:
            path = file_attr.replace("\\", "/")
            nodeid = f"{path}::{name}" if name else file_attr
            # Pytest xunit1 includes the file even for methods. Keep the class
            # path so same-named methods don't collapse into one duration.
            if path.endswith(".py") and name:
                module = path[:-3].replace("/", ".")
                if classname.startswith(module + "."):
                    classes = classname[len(module) + 1:].split(".")
                    if all(part.isidentifier() for part in classes):
                        nodeid = "::".join([path, *classes, name])
        else:
            nodeid = _testcase_to_nodeid(classname, name)
        if not nodeid:
            continue
        durations[nodeid] = max(durations.get(nodeid, 0.0), round(dur, 4))
    return durations


def simulate_lpt_shards(durations: dict[str, float], shards: int) -> dict[str, Any]:
    """Greedy Longest-Processing-Time-First bin packing simulation across N shards."""
    k = max(1, shards)
    loads = [0.0] * k
    counts = [0] * k
    for _, dur in sorted(durations.items(), key=lambda kv: kv[1], reverse=True):
        idx = min(range(k), key=lambda i: loads[i])
        loads[idx] += dur
        counts[idx] += 1
    slowest = max(loads) if loads else 0.0
    fastest = min(loads) if loads else 0.0
    if fastest > 0:
        ratio = round(slowest / fastest, 2)
    else:
        # No finite ratio exists when only some shards have work.
        ratio = None if slowest > 0 else 1.0
    return {
        "shards": k,
        "shard_totals_s": [round(x, 2) for x in loads],
        "shard_test_counts": counts,
        "slowest_s": round(slowest, 2),
        "fastest_s": round(fastest, 2),
        "max_min_ratio": ratio,
        "balanced": ratio is not None and ratio <= 1.25,
    }


def generate_durations_from_paths(
    paths: list[Path],
    *,
    output: Path,
    shards: int = 4,
) -> dict[str, Any]:
    """Collect all JUnit XML files under given files/dirs and write `.ci/durations.json`."""
    xml_files: list[Path] = []
    for p in paths:
        if p.is_file():
            xml_files.append(p)
        elif p.is_dir():
            xml_files.extend(sorted(p.rglob("*.xml")))

    merged: dict[str, float] = {}
    parsed_files = 0
    for xf in xml_files:
        parsed = parse_junit_xml_text(xf.read_bytes())
        if parsed:
            parsed_files += 1
            for k, v in parsed.items():
                merged[k] = max(merged.get(k, 0.0), v)

    ordered = dict(sorted(merged.items(), key=lambda kv: (-kv[1], kv[0])))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(ordered, indent=2) + "\n", encoding="utf-8")

    sim = simulate_lpt_shards(ordered, shards)
    return {
        "output": str(output),
        "xml_files_parsed": parsed_files,
        "tests_recorded": len(ordered),
        "total_duration_s": round(sum(ordered.values()), 2),
        "shard_simulation": sim,
    }


def generate_durations_from_main(
    repo: str,
    *,
    branch: str = "main",
    workflow: str | None = None,
    output: Path,
    shards: int = 4,
) -> dict[str, Any]:
    """Download JUnit XML artifacts from the latest green run on `main` and write durations.json."""
    ep = (
        f"repos/{repo}/actions/workflows/{workflow}/runs?branch={branch}&status=success&per_page=5"
        if workflow
        else f"repos/{repo}/actions/runs?branch={branch}&status=success&per_page=5"
    )
    runs_data = _gh_api_get(ep)
    runs = runs_data.get("workflow_runs", [])
    if not runs:
        raise RuntimeError(f"No successful runs found on {repo}@{branch}.")

    merged: dict[str, float] = {}
    artifacts_used: list[str] = []
    chosen_run_id: int | None = None

    for run in runs:
        rid = run.get("id")
        if rid is None:
            continue
        arts_data = _gh_api_get(f"repos/{repo}/actions/runs/{rid}/artifacts?per_page=100")
        arts = arts_data.get("artifacts", [])
        junit_arts = [
            a for a in arts
            if not a.get("expired")
            and re.search(r"(?:junit|test[-_]?result|xml|report|duration)", str(a.get("name", "")), re.I)
        ]
        if not junit_arts:
            continue
        chosen_run_id = int(rid)
        for art in junit_arts:
            dl_url = art.get("archive_download_url")
            if not dl_url:
                continue
            raw_zip = _gh_api_get(dl_url, binary=True)
            with zipfile.ZipFile(io.BytesIO(raw_zip)) as zf:
                for member in zf.namelist():
                    if not member.lower().endswith(".xml"):
                        continue
                    parsed = parse_junit_xml_text(zf.read(member))
                    for k, v in parsed.items():
                        merged[k] = max(merged.get(k, 0.0), v)
            artifacts_used.append(str(art.get("name")))
        if merged:
            break

    if not merged:
        raise RuntimeError(
            f"No JUnit XML testcases found in recent green artifacts on {repo}@{branch}. "
            "Upload `junit.xml` (e.g., `pytest --junitxml=junit.xml`) or pass `--junit <path>`."
        )

    ordered = dict(sorted(merged.items(), key=lambda kv: (-kv[1], kv[0])))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(ordered, indent=2) + "\n", encoding="utf-8")
    sim = simulate_lpt_shards(ordered, shards)
    return {
        "repo": repo,
        "branch": branch,
        "run_id": chosen_run_id,
        "artifacts_used": artifacts_used,
        "output": str(output),
        "tests_recorded": len(ordered),
        "total_duration_s": round(sum(ordered.values()), 2),
        "shard_simulation": sim,
    }


# ---------------------------------------------------------------------------
# Before vs After Proof Comparison
# ---------------------------------------------------------------------------

def compare_reports(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Compare two `ci_history.py --json` analysis payloads for Before -> After proof."""
    b_p50 = float(before.get("wall_time", {}).get("p50_s", 0.0))
    a_p50 = float(after.get("wall_time", {}).get("p50_s", 0.0))
    b_p95 = float(before.get("wall_time", {}).get("p95_s", 0.0))
    a_p95 = float(after.get("wall_time", {}).get("p95_s", 0.0))
    b_cp = float(before.get("critical_path_p50", {}).get("total_s", 0.0))
    a_cp = float(after.get("critical_path_p50", {}).get("total_s", 0.0))
    b_q = float(before.get("queue_wait", {}).get("p50_s", 0.0))
    a_q = float(after.get("queue_wait", {}).get("p50_s", 0.0))
    b_flake = float(before.get("flakiness", {}).get("flake_rate_pct", 0.0))
    a_flake = float(after.get("flakiness", {}).get("flake_rate_pct", 0.0))
    b_cancel = float(before.get("cancelled_waste", {}).get("wasted_minutes", 0.0))
    a_cancel = float(after.get("cancelled_waste", {}).get("wasted_minutes", 0.0))
    b_ratio = max((s.get("max_min_ratio", 1.0) for s in before.get("shard_imbalance", [])), default=1.0)
    a_ratio = max((s.get("max_min_ratio", 1.0) for s in after.get("shard_imbalance", [])), default=1.0)

    speedup_p50 = round(b_p50 / a_p50, 2) if a_p50 > 0 else 0.0
    speedup_cp = round(b_cp / a_cp, 2) if a_cp > 0 else 0.0
    delta_p50_s = round(a_p50 - b_p50, 1)

    return {
        "wall_p50": {"before_s": b_p50, "after_s": a_p50, "delta_s": delta_p50_s, "speedup_x": speedup_p50},
        "wall_p95": {"before_s": b_p95, "after_s": a_p95, "delta_s": round(a_p95 - b_p95, 1)},
        "critical_path_p50": {"before_s": b_cp, "after_s": a_cp, "delta_s": round(a_cp - b_cp, 1), "speedup_x": speedup_cp},
        "queue_p50": {"before_s": b_q, "after_s": a_q, "delta_s": round(a_q - b_q, 1)},
        "worst_shard_ratio": {"before": b_ratio, "after": a_ratio},
        "flake_rate_pct": {"before": b_flake, "after": a_flake},
        "cancelled_waste_m": {"before": b_cancel, "after": a_cancel},
    }


def format_comparison(diff: dict[str, Any]) -> str:
    w50 = diff["wall_p50"]
    w95 = diff["wall_p95"]
    cp = diff["critical_path_p50"]
    q = diff["queue_p50"]
    sh = diff["worst_shard_ratio"]
    fl = diff["flake_rate_pct"]
    cn = diff["cancelled_waste_m"]
    lines = [
        "Greenlight CI Before -> After Proof",
        "",
        "| Metric | Before | After | Delta |",
        "| :--- | ---: | ---: | ---: |",
        f"| Push-to-green p50 | {_fmt_dur(w50['before_s'])} | **{_fmt_dur(w50['after_s'])}** | {w50['speedup_x']}x ({w50['delta_s']:+.1f}s) |",
        f"| Push-to-green p95 | {_fmt_dur(w95['before_s'])} | **{_fmt_dur(w95['after_s'])}** | {w95['delta_s']:+.1f}s |",
        f"| Critical path p50 | {_fmt_dur(cp['before_s'])} | **{_fmt_dur(cp['after_s'])}** | {cp['speedup_x']}x ({cp['delta_s']:+.1f}s) |",
        f"| Queue wait p50 | {_fmt_dur(q['before_s'])} | **{_fmt_dur(q['after_s'])}** | {q['delta_s']:+.1f}s |",
        f"| Worst shard max/min | {sh['before']:.2f}x | **{sh['after']:.2f}x** | {sh['after'] - sh['before']:+.2f}x |",
        f"| Flake rate | {fl['before']}% | **{fl['after']}%** | {fl['after'] - fl['before']:+.1f}pp |",
        f"| Cancelled waste | {cn['before']}m | **{cn['after']}m** | {cn['after'] - cn['before']:+.1f}m |",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Text report formatter & CLI
# ---------------------------------------------------------------------------

def format_report(data: dict[str, Any], *, top: int = 10) -> str:
    lines: list[str] = []
    repo_label = data.get("repo") or "(local snapshot)"
    wf_label = f" | workflow: {data['workflow']}" if data.get("workflow") else ""
    lines.append(
        f"Greenlight CI History | {repo_label}{wf_label} | {data['runs_analyzed']} runs ({data['jobs_runs_detailed']} detailed) | {data['elapsed_ms']}ms"
    )
    if data.get("other_workflows_in_snapshot"):
        others = ", ".join(data["other_workflows_in_snapshot"][:6])
        lines.append(f"Other workflows in snapshot (pass --workflow to inspect): {others}")

    wt = data["wall_time"]
    qw = data["queue_wait"]
    pb = data["phase_breakdown"]
    fl = data["flakiness"]
    cw = data["cancelled_waste"]
    lines.append(
        f"Wall Time:   p50 {_fmt_dur(wt['p50_s'])} | p95 {_fmt_dur(wt['p95_s'])} | Queue p50 {_fmt_dur(qw['p50_s'])} (p95 {_fmt_dur(qw['p95_s'])})"
    )
    lines.append(
        f"Phases:      setup {pb['setup_pct']}% | build {pb['build_pct']}% | test {pb['test_pct']}% | teardown {pb['teardown_pct']}%"
    )
    lines.append(
        f"Waste:       billable {data['billable_minutes_total']}m | cancelled {cw['wasted_minutes']}m ({cw['cancelled_runs']} runs) | "
        f"flakes {fl['flake_rate_pct']}% ({fl['flaky_commits']}/{fl['unique_commits']} commits, {fl['rerun_to_green_runs']} reruns-to-green, {fl['wasted_minutes']}m wasted)"
    )

    cp50 = data["critical_path_p50"]
    cp95 = data["critical_path_p95"]
    if cp50["chain"]:
        chain_str = " -> ".join(
            f"{node['job']} ({_fmt_dur(node['duration_s'])})" for node in cp50["chain"]
        )
        lines.append("")
        lines.append(
            f"Critical Path ({cp50['source']}): p50 {_fmt_dur(cp50['total_s'])} | p95 {_fmt_dur(cp95['total_s'])}"
        )
        lines.append(f"  {chain_str}")

    if data["shard_imbalance"]:
        lines.append("")
        lines.append("Shard Balance:")
        for sh in data["shard_imbalance"]:
            flag = "IMBALANCED" if sh["imbalanced"] else "OK"
            lines.append(
                f"  [{flag}] {sh['group']} ({sh['shard_count']} shards): "
                f"slowest {_fmt_dur(sh['slowest_p50_s'])} vs fastest {_fmt_dur(sh['fastest_p50_s'])} "
                f"({sh['max_min_ratio']}x, measured straggler delta {_fmt_dur(sh['measured_straggler_delta_s'])})"
            )

    if data["jobs"]:
        lines.append("")
        lines.append("Slowest Jobs (p50 / p95 | setup% vs test%):")
        ranked_jobs = sorted(
            data["jobs"].items(), key=lambda kv: kv[1]["p50_s"], reverse=True
        )
        for jname, st in ranked_jobs[:8]:
            lines.append(
                f"  - {jname}: p50 {_fmt_dur(st['p50_s'])} / p95 {_fmt_dur(st['p95_s'])} "
                f"(queue {_fmt_dur(st['queue_p50_s'])}, setup {st['setup_pct']}%, test {st['test_pct']}%)"
            )

    opps = data["impact_ranked_findings"]
    if opps:
        lines.append("")
        lines.append("Prioritized Optimizations (measured telemetry first, then heuristic estimates):")
        for idx, item in enumerate(opps[:top], start=1):
            tag = "MEASURED" if item["basis"] == "measured" else "HEURISTIC EST."
            lines.append(
                f"  {idx}. [{tag} {item['est_minutes_saved_per_pr']:.2f}m/PR] [{item['severity'].upper()}] [{item['rule']}] {item['target']}"
            )
            lines.append(f"     Evidence: {item['evidence']}")
            lines.append(f"     Fix:      {item['fix']}")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Measure real GitHub Actions CI telemetry, critical path, shard skew, flakiness, and generate JUnit durations.json."
    )
    greenlight_config.add_version_option(parser)
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target repository directory for local workflow DAG & static enrichment (default: .).",
    )
    parser.add_argument("--repo", help="GitHub repo `owner/name` (auto-detected from git remote if omitted).")
    parser.add_argument("--workflow", help="Filter to a single workflow filename (e.g. ci.yml).")
    parser.add_argument("--branch", help="Filter runs to a branch (e.g. main).")
    parser.add_argument("--limit", type=int, default=20, help="Number of recent runs to fetch (default: 20).")
    parser.add_argument("--from-json", help="Analyze an offline snapshot JSON file instead of querying GitHub.")
    parser.add_argument("--save-snapshot", help="Save the raw fetched runs+jobs snapshot to a JSON file.")
    parser.add_argument(
        "--compare",
        nargs=2,
        metavar=("BEFORE_JSON", "AFTER_JSON"),
        help="Compare two `ci_history.py --json` reports and emit a Before -> After proof table.",
    )
    parser.add_argument(
        "--generate-durations",
        action="store_true",
        help="Generate `.ci/durations.json` from local JUnit XML files or latest green `main` artifacts.",
    )
    parser.add_argument(
        "--junit",
        nargs="*",
        help="Local JUnit XML file(s) or directory(ies) for `--generate-durations`.",
    )
    parser.add_argument(
        "--output",
        default=".ci/durations.json",
        help="Output path for `--generate-durations` (default: .ci/durations.json).",
    )
    parser.add_argument(
        "--shards",
        type=int,
        default=4,
        help="Shard count for LPT balance simulation in `--generate-durations` (default: 4).",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    parser.add_argument("--top", type=int, default=10, help="Max ranked findings shown in text mode.")
    args = parser.parse_args(argv)

    if args.compare:
        b_path, a_path = Path(args.compare[0]), Path(args.compare[1])
        if not b_path.is_file() or not a_path.is_file():
            print("error: both --compare files must exist.", file=sys.stderr)
            return 2
        before_data = json.loads(b_path.read_text(encoding="utf-8"))
        after_data = json.loads(a_path.read_text(encoding="utf-8"))
        diff = compare_reports(before_data, after_data)
        if args.json:
            print(json.dumps(diff, indent=2))
        else:
            print(format_comparison(diff))
        return 0

    root = Path(args.path).resolve() if Path(args.path).is_dir() else None

    if args.generate_durations:
        out_path = Path(args.output)
        try:
            if args.junit:
                res = generate_durations_from_paths(
                    [Path(p) for p in args.junit], output=out_path, shards=args.shards
                )
            else:
                repo = args.repo or (detect_github_repo(root) if root else None)
                if not repo:
                    print(
                        "error: pass `--junit <path>` or `--repo owner/name` to generate durations.json.",
                        file=sys.stderr,
                    )
                    return 2
                res = generate_durations_from_main(
                    repo,
                    branch=args.branch or "main",
                    workflow=args.workflow,
                    output=out_path,
                    shards=args.shards,
                )
        except Exception as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1

        if args.json:
            print(json.dumps(res, indent=2))
        else:
            sim = res["shard_simulation"]
            ratio = sim["max_min_ratio"]
            ratio_text = "N/A" if ratio is None else f"{ratio}x"
            print(
                f"Generated {res['output']} ({res['tests_recorded']} tests, total {_fmt_dur(res['total_duration_s'])})"
            )
            print(
                f"LPT {sim['shards']}-shard simulation: slowest {_fmt_dur(sim['slowest_s'])} vs "
                f"fastest {_fmt_dur(sim['fastest_s'])} (ratio {ratio_text} — {'BALANCED' if sim['balanced'] else 'SKEWED'})"
            )
        return 0

    if args.from_json:
        snap_path = Path(args.from_json)
        if not snap_path.is_file():
            print(f"error: snapshot file not found: {snap_path}", file=sys.stderr)
            return 2
        snapshot = json.loads(snap_path.read_text(encoding="utf-8"))
    else:
        repo = args.repo or (detect_github_repo(root) if root else None)
        if not repo:
            print(
                "error: could not detect GitHub repo from git remote; pass `--repo owner/name` or `--from-json <file>`.",
                file=sys.stderr,
            )
            return 2
        try:
            snapshot = fetch_github_runs(
                repo,
                workflow=args.workflow,
                branch=args.branch,
                limit=max(1, args.limit),
            )
        except Exception as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        if args.save_snapshot:
            Path(args.save_snapshot).write_text(
                json.dumps(snapshot, indent=2), encoding="utf-8"
            )

    analysis = analyze_history(snapshot, repo_root=root, workflow_filter=args.workflow)
    if args.json:
        print(json.dumps(analysis, indent=2))
    else:
        print(format_report(analysis, top=max(1, args.top)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
