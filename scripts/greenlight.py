#!/usr/bin/env python3
"""Unified zero-dependency audit entrypoint and calibrated scorecard for Greenlight.

Runs stack detection, CI bottleneck audit (GitHub Actions, GitLab CI, Dockerfiles),
static test-suite audit, and optional live GitHub Actions telemetry (`--with-history`)
in a single pass, emitting a calibrated 0-100 scorecard with per-rule diminishing
returns, estimated minutes saved per PR, Vitest isolate partition stats, and exact
next commands.

Usage:
    python scripts/greenlight.py [path|owner/repo|https://github.com/owner/repo] [--format {text,json,sarif,markdown,github} | --json] [--output PATH] [--summary] [--strict] [--top N]
    python scripts/greenlight.py [path|owner/repo] --with-history [--repo owner/name] [--limit 20]
    python scripts/greenlight.py [path|owner/repo] --history-json snapshot.json
    python scripts/greenlight.py init [path] [--hooks [--block] [--log]] [--config] [--ci] [--all] [--dry-run] [--force]
"""

from __future__ import annotations

import argparse
import html
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
from collections import defaultdict
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import audit_ci  # noqa: E402
import audit_tests  # noqa: E402
import ci_history  # noqa: E402
import detect_stack  # noqa: E402
import greenlight_config  # noqa: E402


# Per-rule diminishing-returns scoring weights: (first_occurrence_pts, max_rule_cap_pts, est_min_saved_per_pr)
_CI_RULE_WEIGHTS: dict[str, tuple[float, float, float]] = {
    "serial-needs-build-blocks-core": (14.0, 24.0, 3.0),
    "gitlab-serial-stage-blocks-core": (14.0, 24.0, 3.0),
    "playwright-in-non-web-job": (12.0, 20.0, 1.5),
    "ci-masked-failure": (15.0, 25.0, 0.0),
    "dockerfile-copy-before-deps": (12.0, 18.0, 2.0),
    "missing-concurrency": (10.0, 18.0, 1.5),
    "missing-cancel-in-progress": (10.0, 18.0, 1.5),
    "gitlab-missing-interruptible": (10.0, 16.0, 1.5),
    "go-test-count-1": (12.0, 20.0, 1.5),
    "cargo-incremental-with-sccache": (12.0, 20.0, 2.0),
    "missing-rust-cache": (10.0, 18.0, 2.5),
    "duplicate-rust-cache": (5.0, 10.0, 0.8),
    "asymmetric-os-xdist": (10.0, 18.0, 2.5),
    "serial-coverage-pytest": (6.0, 12.0, 1.5),
    "pip-without-uv-or-cache": (10.0, 18.0, 1.2),
    "postgres-without-tmpfs": (6.0, 12.0, 1.5),
    "unsharded-playwright": (7.0, 12.0, 3.0),
    "missing-paths-filter": (5.0, 10.0, 2.0),
    "missing-node-cache": (6.0, 12.0, 0.8),
    "missing-java-cache": (6.0, 12.0, 1.0),
    "missing-dotnet-cache": (6.0, 12.0, 1.0),
    "missing-ruby-cache": (6.0, 12.0, 1.0),
    "missing-php-cache": (6.0, 12.0, 1.0),
    "missing-uv-cache": (5.0, 10.0, 0.8),
    "uv-cache-prunes-wheels": (4.0, 8.0, 1.0),
    "missing-go-cache": (6.0, 12.0, 1.0),
    "go-cache-disabled": (6.0, 12.0, 1.0),
    "gitlab-missing-cache": (6.0, 12.0, 1.0),
    "azure-missing-cache": (6.0, 12.0, 1.0),
    "bitbucket-missing-cache": (6.0, 12.0, 1.0),
    "circleci-missing-cache": (6.0, 12.0, 1.0),
    "matrix-missing-fail-fast-false": (5.0, 10.0, 0.5),
    "vitest-low-heap-cap": (6.0, 12.0, 1.0),
    "merge-group-cancel-in-progress": (6.0, 10.0, 0.5),
    "merge-group-paths-filter-guard": (6.0, 10.0, 0.5),
    "dockerfile-missing-dockerignore": (5.0, 8.0, 0.6),
    "dockerfile-apt-lists-not-cleaned": (5.0, 8.0, 0.6),
    "dockerfile-apk-without-no-cache": (5.0, 8.0, 0.6),
    "missing-timeout-minutes": (2.0, 5.0, 0.1),
    "gitlab-missing-timeout": (2.0, 5.0, 0.1),
    "azure-missing-timeout": (2.0, 5.0, 0.1),
    "bitbucket-missing-max-time": (2.0, 5.0, 0.1),
    "circleci-missing-no-output-timeout": (2.0, 5.0, 0.1),
    "dockerfile-floating-base-image": (2.0, 5.0, 0.1),
    "circleci-floating-docker-image": (2.0, 5.0, 0.1),
    "missing-bun-cache": (2.0, 4.0, 0.3),
    "outdated-eol-action": (2.0, 5.0, 0.1),
    "dockerfile-missing-cache-mount": (2.0, 4.0, 0.5),
    "dockerfile-apt-no-install-recommends": (2.0, 4.0, 0.5),
    "dockerfile-pip-without-no-cache-dir": (2.0, 4.0, 0.4),
    "checkout-full-history-in-pr": (2.0, 5.0, 0.4),
    "upload-artifact-missing-retention": (2.0, 5.0, 0.0),  # Storage, not CI runtime.
}

_SEVERITY_DEFAULTS: dict[str, tuple[float, float, float]] = {
    "high": (10.0, 20.0, 1.2),
    "medium": (5.0, 12.0, 0.6),
    "low": (2.0, 5.0, 0.2),
    "info": (1.0, 4.0, 0.0),
}

_GITHUB_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}\Z")
_GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}\Z")

_SPARSE_CHECKOUT_PATTERNS: tuple[str, ...] = (
    "/.github/**",
    "/.gitlab-ci.yml",
    "/.gitlab-ci.yaml",
    "/azure-pipelines.yml",
    "/azure-pipelines.yaml",
    "/.azure-pipelines.yml",
    "/.azure-pipelines.yaml",
    "/bitbucket-pipelines.yml",
    "/.circleci/**",
    "**/*Dockerfile*",
    "**/Dockerfile*",
    "**/docker-compose*.yml",
    "**/docker-compose*.yaml",
    "**/compose*.yml",
    "**/compose*.yaml",
    "/.dockerignore",
    "**/package.json",
    "/pnpm-lock.yaml",
    "/pnpm-workspace.yaml",
    "/bun.lock*",
    "/yarn.lock",
    "/turbo.json",
    "/nx.json",
    "/.greenlight.toml",
    "**/pyproject.toml",
    "/uv.lock",
    "/requirements*.txt",
    "/pytest.ini",
    "/setup.cfg",
    "/tox.ini",
    "**/Cargo.toml",
    "**/go.mod",
    "/pom.xml",
    "/build.gradle*",
    "**/vitest.config.*",
    "**/vite.config.*",
    "**/playwright.config.*",
    "**/jest.config.*",
    "**/.config/nextest.toml",
    "**/nextest.toml",
    "**/conftest.py",
    "**/*test*.py",
    "**/*.test.*",
    "**/*.spec.*",
    "**/*_test.go",
    "**/*Test.java",
    "**/*Test.kt",
    "**/*Test.cs",
    "**/*Tests.cs",
    *(f"**/*{suffix}" for suffix in audit_tests.CPP_TEST_SUFFIXES),
    "**/*_test.rs",
    "**/*Test.php",
    "**/*_test.dart",
    "**/*_test.exs",
    "**/*_spec.rb",
    "**/*_test.rb",
    "**/test_*.rb",
    "**/*Spec.scala",
    "**/*Test.scala",
    "**/*Suite.scala",
    "**/*Test.swift",
    "**/*Tests.swift",
    "**/tests/**",
)

_OLD_GIT_ERROR_MARKERS: tuple[str, ...] = (
    "unknown option",
    "unrecognized",
    "invalid option",
    "usage: git clone",
    "filtering not recognized",
    "does not support filtering",
    "filter-spec",
    "not a git command",
    "--filter",
    "--sparse",
    "--no-cone",
)


def parse_github_repo_spec(raw: str) -> str | None:
    """Parse a GitHub HTTPS URL or compact `owner/repo` slug into `owner/repo`."""
    text = raw.strip()
    if not text or "\\" in text:
        return None

    if text.lower().startswith(("https://", "http://")):
        parsed = urllib.parse.urlparse(text)
        if (
            parsed.scheme.lower() != "https"
            or parsed.netloc.lower() != "github.com"
            or parsed.params
            or parsed.query
            or parsed.fragment
        ):
            return None
        path = parsed.path
        if not path.startswith("/"):
            return None
        parts = path[1:].rstrip("/").split("/")
    else:
        if text[0] in {".", "/", "\\", "~"} or ":" in text:
            return None
        parts = text.split("/")

    if len(parts) != 2:
        return None
    owner, repo = parts
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not owner or not repo or repo in {".", ".."}:
        return None
    if not _GITHUB_OWNER_RE.match(owner) or not _GITHUB_REPO_RE.match(repo):
        return None
    return f"{owner}/{repo}"


def _rmtree_safe(path: Path) -> None:
    """Remove a directory tree, clearing read-only attributes (e.g. Windows .git packfiles)."""
    if not path.exists() and not path.is_symlink():
        return

    def _clear_readonly_and_retry(func: Any, failed_path: str, _exc: Any) -> None:
        try:
            mode = stat.S_IWRITE if os.name == "nt" else stat.S_IRWXU
            os.chmod(failed_path, mode)
        except OSError:
            pass
        func(failed_path)

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_clear_readonly_and_retry)
    else:
        shutil.rmtree(path, onerror=_clear_readonly_and_retry)


def _single_line_git_error(proc: subprocess.CompletedProcess[str]) -> str:
    raw = (proc.stderr or proc.stdout or "").strip()
    if not raw:
        return f"git exited with status {proc.returncode}"
    lines = [" ".join(line.split()) for line in raw.splitlines() if line.strip()]
    for line in reversed(lines):
        if line.lower().startswith(("fatal:", "error:")):
            return line
    return " | ".join(lines[:2])


def _is_unsupported_sparse_or_filter_error(output: str) -> bool:
    lower = output.lower()
    return any(marker in lower for marker in _OLD_GIT_ERROR_MARKERS)


def _run_git(
    args: list[str],
    *,
    env: dict[str, str],
    timeout: int,
    repo_slug: str,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            args,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(
            "git executable not found on PATH; cannot clone remote repository."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"git clone timed out after {timeout}s for {repo_slug}."
        ) from exc


def clone_remote_repo(repo_slug: str, dest: Path, *, timeout: int = 45) -> None:
    """Shallow-clone a public GitHub repository into `dest` using sparse checkout when supported."""
    url = f"https://github.com/{repo_slug}.git"
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    deadline = time.monotonic() + max(1, timeout)

    def _remaining() -> int:
        rem = math.ceil(deadline - time.monotonic())
        if rem <= 0:
            raise RuntimeError(f"git clone timed out after {timeout}s for {repo_slug}.")
        return rem

    clone_proc = _run_git(
        [
            "git",
            "clone",
            "--depth",
            "1",
            "--filter=blob:none",
            "--sparse",
            "--",
            url,
            str(dest),
        ],
        env=env,
        timeout=_remaining(),
        repo_slug=repo_slug,
    )

    need_fallback = False
    if clone_proc.returncode == 0:
        sparse_proc = _run_git(
            [
                "git",
                "-C",
                str(dest),
                "sparse-checkout",
                "set",
                "--no-cone",
                *_SPARSE_CHECKOUT_PATTERNS,
            ],
            env=env,
            timeout=_remaining(),
            repo_slug=repo_slug,
        )
        if sparse_proc.returncode == 0:
            return
        combined = f"{sparse_proc.stderr or ''}\n{sparse_proc.stdout or ''}"
        if _is_unsupported_sparse_or_filter_error(combined):
            need_fallback = True
        else:
            raise RuntimeError(
                f"failed to sparse-checkout {repo_slug}: {_single_line_git_error(sparse_proc)}"
            )
    else:
        combined = f"{clone_proc.stderr or ''}\n{clone_proc.stdout or ''}"
        if _is_unsupported_sparse_or_filter_error(combined):
            need_fallback = True
        else:
            raise RuntimeError(
                f"failed to clone {repo_slug}: {_single_line_git_error(clone_proc)}"
            )

    if need_fallback:
        _rmtree_safe(dest)
        fallback_proc = _run_git(
            ["git", "clone", "--depth", "1", "--", url, str(dest)],
            env=env,
            timeout=_remaining(),
            repo_slug=repo_slug,
        )
        if fallback_proc.returncode != 0:
            raise RuntimeError(
                f"failed to clone {repo_slug}: {_single_line_git_error(fallback_proc)}"
            )


def _diminishing_rule_penalty(base: float, cap: float, count: int) -> float:
    if count <= 0:
        return 0.0
    if count == 1:
        return min(cap, base)
    return min(cap, base + base * 0.35 * math.log2(count))


def _grade_for_score(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def compute_scorecard(
    ci_data: dict[str, Any],
    test_data: dict[str, Any],
    history_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ci_counts = {"high": 0, "medium": 0, "low": 0}
    ci_by_rule_sev: dict[tuple[str, str], int] = defaultdict(int)
    for f in ci_data.get("findings", []):
        sev = f.get("severity", "low")
        rule = f.get("rule", "unknown")
        ci_counts[sev] = ci_counts.get(sev, 0) + 1
        ci_by_rule_sev[(rule, sev)] += 1

    ci_penalty = 0.0
    est_ci_minutes_saved = 0.0
    for (rule, sev), count in ci_by_rule_sev.items():
        if rule in _CI_RULE_WEIGHTS:
            base, cap, est_m = _CI_RULE_WEIGHTS[rule]
            # Respect downgraded severity (e.g., cached pip -> low)
            if sev == "low" and base > 3.0:
                base, cap, est_m = 2.0, 5.0, 0.4
        else:
            base, cap, est_m = _SEVERITY_DEFAULTS.get(sev, (2.0, 5.0, 0.2))
        ci_penalty += _diminishing_rule_penalty(base, cap, count)
        est_ci_minutes_saved += est_m * (1.0 + 0.25 * math.log2(count))

    test_counts = dict(
        test_data.get("counts_by_severity", {"high": 0, "medium": 0, "info": 0})
    )
    test_by_rule_sev: dict[tuple[str, str], int] = defaultdict(int)
    for f in test_data.get("findings", []):
        sev = f.get("severity", "info")
        rule = f.get("rule", "unknown")
        test_by_rule_sev[(rule, sev)] += 1

    test_penalty = 0.0
    for (rule, sev), count in test_by_rule_sev.items():
        if sev == "high":
            base, cap = 8.0, 20.0
        elif sev == "medium":
            base, cap = 4.0, 10.0
        else:
            base, cap = 1.0, 4.0
        test_penalty += _diminishing_rule_penalty(base, cap, count)

    # If live CI telemetry is attached, add penalty for measured shard skew & flakiness
    live_penalty = 0.0
    if history_data:
        imbalanced = [s for s in history_data.get("shard_imbalance", []) if s.get("imbalanced")]
        if imbalanced:
            live_penalty += min(12.0, 6.0 * len(imbalanced))
        flake_pct = float(history_data.get("flakiness", {}).get("flake_rate_pct", 0.0))
        if flake_pct >= 5.0:
            live_penalty += min(15.0, round(flake_pct * 0.5, 1))
        opps = history_data.get("impact_ranked_findings", [])
        if opps:
            est_ci_minutes_saved = sum(float(o.get("est_minutes_saved_per_pr", 0.0)) for o in opps[:8])

    ci_score = max(0, round(100.0 - ci_penalty - live_penalty))
    test_score = max(0, round(100.0 - test_penalty))
    score = max(0, round(100.0 - ci_penalty - test_penalty - live_penalty))
    grade = _grade_for_score(score)

    return {
        "score": score,
        "grade": grade,
        "ci_score": ci_score,
        "test_score": test_score,
        "est_minutes_saved_per_pr": round(est_ci_minutes_saved, 1),
        "vitest_browser_mode": bool(test_data.get("vitest_browser_mode")),
        "ci_findings": ci_data.get("finding_count", 0),
        "ci_counts_by_severity": ci_counts,
        "test_findings": test_data.get("finding_count", 0),
        "test_counts_by_severity": test_counts,
        "strict_fail": bool(
            ci_data.get("finding_count", 0) > 0
            or test_counts.get("high", 0) > 0
        ),
    }


def run_audit(
    target: Path,
    *,
    ignore_rules: set[str] | None = None,
    only_rules: set[str] | None = None,
    baseline: greenlight_config.Baseline | None = None,
    include_files: set[str] | None = None,
    changed_since: str | None = None,
    with_history: bool = False,
    history_json: Path | None = None,
    repo: str | None = None,
    workflow: str | None = None,
    limit: int = 20,
    display_target: str | None = None,
) -> dict[str, Any]:
    started = time.perf_counter()
    root = target.resolve()

    stack_data = detect_stack.detect_repo(root)
    ci_data = audit_ci.audit_repo(root, ignore_rules=ignore_rules, only_rules=only_rules,
                                  include_files=include_files, baseline=baseline)
    test_data = audit_tests.audit_tests(root, ignore_rules=ignore_rules, only_rules=only_rules,
                                        include_files=include_files, baseline=baseline)

    history_data: dict[str, Any] | None = None
    history_error: str | None = None
    if history_json is not None:
        snap = json.loads(history_json.read_text(encoding="utf-8"))
        history_data = ci_history.analyze_history(
            snap, repo_root=root, workflow_filter=workflow, ci_audit=ci_data
        )
    elif with_history:
        gh_repo = repo or ci_history.detect_github_repo(root)
        if gh_repo:
            try:
                snap = ci_history.fetch_github_runs(
                    gh_repo, workflow=workflow, limit=max(1, limit)
                )
                history_data = ci_history.analyze_history(
                    snap, repo_root=root, workflow_filter=workflow, ci_audit=ci_data
                )
            except Exception as exc:
                history_error = str(exc)
        else:
            history_error = "Could not detect GitHub repo from git remote; pass --repo owner/name."

    scorecard = compute_scorecard(ci_data, test_data, history_data=history_data)

    root_label = display_target if display_target is not None else str(root)
    if display_target is not None:
        for section in (stack_data, ci_data, test_data):
            if isinstance(section, dict) and "root" in section:
                section["root"] = display_target
        if isinstance(history_data, dict) and "root" in history_data:
            history_data["root"] = display_target

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    result: dict[str, Any] = {
        "root": root_label,
        "elapsed_ms": elapsed_ms,
        "scorecard": scorecard,
        "stack": stack_data,
        "ci": ci_data,
        "tests": test_data,
    }
    if baseline is not None:
        for field in ("suppressed_findings", "stale_baseline_entries"):
            result[field] = ci_data[field] + test_data[field]
    if changed_since is not None:
        result["changed_since"] = changed_since
    if history_data is not None:
        result["ci_history"] = history_data
    if history_error is not None:
        result["ci_history_error"] = history_error
    return result


def format_summary(data: dict[str, Any]) -> str:
    sc = data["scorecard"]
    return (
        f"Greenlight Audit | Grade {sc['grade']} ({sc['score']}/100) | "
        f"CI {sc['ci_findings']} | Tests {sc['test_findings']} | {data['elapsed_ms']}ms"
        + (f" | {greenlight_config.baseline_summary(data)}" if "suppressed_findings" in data else "")
        + (f" | Changed since: {data['changed_since']}" if "changed_since" in data else "")
    )


def format_report(data: dict[str, Any], *, top: int = 10) -> str:
    sc = data["scorecard"]
    stack = data["stack"]
    ci = data["ci"]
    tests = data["tests"]

    lines: list[str] = []
    lines.append(
        f"Greenlight Audit | Grade {sc['grade']} ({sc['score']}/100 | CI {sc['ci_score']}, Tests {sc['test_score']}) | {data['elapsed_ms']}ms"
    )
    lines.append(f"Target: {data['root']}")
    if "suppressed_findings" in data:
        lines.append(greenlight_config.baseline_summary(data))
    if "changed_since" in data:
        lines.append(f"Changed since: {data['changed_since']}")
    lines.append("")

    detected_stacks = ", ".join(stack["stacks"].keys()) or "none"
    runners = ", ".join(stack["runners"].keys())
    dbs = ", ".join(stack["db_and_containers"].keys())
    meta_parts = [f"stacks: {detected_stacks}"]
    if runners:
        meta_parts.append(f"runners: {runners}")
    if dbs:
        meta_parts.append(f"db: {dbs}")
    meta_parts.append(f"workflows: {len(ci['workflows_scanned'])}")
    if ci.get("dockerfiles_scanned"):
        meta_parts.append(f"dockerfiles: {len(ci['dockerfiles_scanned'])}")
    meta_parts.append(f"test files: {tests['files_scanned']}")
    lines.append("Detected:  " + " | ".join(meta_parts))

    ci_c = sc["ci_counts_by_severity"]
    t_c = sc["test_counts_by_severity"]
    est_part = (
        f" | Heuristic est. savings: ~{sc['est_minutes_saved_per_pr']}m/PR"
        if sc.get("est_minutes_saved_per_pr", 0) > 0 and "ci_history" not in data
        else ""
    )
    lines.append(
        f"Summary:   CI {sc['ci_findings']} (high: {ci_c['high']}, medium: {ci_c['medium']}, low: {ci_c['low']}) | "
        f"Tests {sc['test_findings']} (high: {t_c.get('high', 0)}, medium: {t_c.get('medium', 0)}, info: {t_c.get('info', 0)}){est_part}"
    )

    vp = tests["vitest_partition"]
    if vp["total_js_ts_files"] > 0:
        iso_pct = round(100.0 - vp["dom_shared_pct"], 1)
        if tests.get("vitest_browser_mode") or vp.get("vitest_browser_mode"):
            lines.append(
                f"Vitest:    dom-shared {vp['dom_shared_count']}/{vp['total_js_ts_files']} ({vp['dom_shared_pct']}%) | "
                f"dom-isolated {vp['dom_isolated_count']} ({iso_pct}%) — "
                "Vitest Browser Mode detected — isolate:false gains are typically smaller (~1.1-1.3x) than jsdom/happy-dom (2x-7x); check vite optimizeDeps caching first"
            )
        else:
            lines.append(
                f"Vitest:    dom-shared {vp['dom_shared_count']}/{vp['total_js_ts_files']} ({vp['dom_shared_pct']}%) isolate:false candidates | "
                f"dom-isolated {vp['dom_isolated_count']} ({iso_pct}%)"
            )

    if "ci_history" in data:
        h = data["ci_history"]
        wt = h["wall_time"]
        cp = h["critical_path_p50"]
        fl = h["flakiness"]
        lines.append(
            f"Live CI:   p50 {ci_history._fmt_dur(wt['p50_s'])} | p95 {ci_history._fmt_dur(wt['p95_s'])} | "
            f"critical path {ci_history._fmt_dur(cp['total_s'])} | flakes {fl['flake_rate_pct']}%"
        )
    elif "ci_history_error" in data:
        lines.append(f"Live CI:   unavailable ({data['ci_history_error']})")

    ci_findings = ci["findings"]
    test_findings = tests["findings"]

    if not ci_findings and not test_findings:
        lines.append("")
        lines.append("PASS: 0 static CI or test-suite bottlenecks detected.")
    else:
        if "ci_history" in data and data["ci_history"].get("impact_ranked_findings"):
            opps = data["ci_history"]["impact_ranked_findings"]
            lines.append("")
            lines.append(f"Top Prioritized CI Optimizations ({len(opps)}, measured telemetry first):")
            for idx, item in enumerate(opps[:top], start=1):
                tag = "MEASURED" if item.get("basis") == "measured" else "HEURISTIC EST."
                lines.append(
                    f"  {idx}. [{tag} {item['est_minutes_saved_per_pr']:.2f}m/PR] [{item['severity'].upper()}] [{item['rule']}] {item['target']}"
                )
                lines.append(f"     Fix: {item['fix']}")
        elif ci_findings:
            lines.append("")
            lines.append(f"CI Findings ({len(ci_findings)}):")
            for f in ci_findings[:top]:
                lines.append(
                    f"  [{f['severity'].upper()}] [{f['rule']}] {f['file']}:{f['line']} (job: {f['job']})"
                )
                lines.append(f"    Fix: {f['fix']}")
            if len(ci_findings) > top:
                lines.append(
                    f"  ... +{len(ci_findings) - top} more CI findings (run audit_ci.py or --json for full list)"
                )

        if test_findings:
            lines.append("")
            lines.append(f"Test Findings ({len(test_findings)}):")
            for f in test_findings[:top]:
                lines.append(
                    f"  [{f['severity'].upper()}] [{f['rule']}] {f['file']}:{f['line']}"
                )
                lines.append(f"    Fix: {f['fix']}")
            if len(test_findings) > top:
                lines.append(
                    f"  ... +{len(test_findings) - top} more test findings (run audit_tests.py or --json for full list)"
                )

    if stack["baseline_commands"]:
        lines.append("")
        lines.append("Next - Baseline & Affected-Only Commands:")
        for st_name, cmd_map in stack["baseline_commands"].items():
            lines.append(f"  - {st_name}: {cmd_map['baseline']}")
            if "affected_pr" in cmd_map:
                lines.append(f"    affected PR: {cmd_map['affected_pr']}")

    if stack["references_to_load"]:
        lines.append("")
        lines.append("Playbooks to Load:")
        for ref in stack["references_to_load"]:
            lines.append(f"  - {ref}")

    return "\n".join(lines)


def format_markdown(data: dict[str, Any], *, top: int = 10) -> str:
    """Render a scorecard and per-section findings for GitHub Markdown."""

    def cell(value: str) -> str:
        # Keep paths and fixes on one row, including expressions containing ||.
        text = html.escape(" ".join(value.splitlines()), quote=False)
        return re.sub(r"([\\|$`*~\[\]])", r"\\\1", text)

    sc = data["scorecard"]
    lines = [
        f"## Greenlight audit — Grade {sc['grade']}",
        "",
        f"Overall {sc['score']}/100 · CI {sc['ci_score']}/100 · Tests {sc['test_score']}/100",
        "",
        f"CI findings: {sc['ci_findings']} · Test findings: {sc['test_findings']}",
    ]
    if "suppressed_findings" in data:
        lines.extend(["", greenlight_config.baseline_summary(data)])
    if "changed_since" in data:
        lines.extend(["", f"Changed since: {cell(data['changed_since'])}"])
    if not sc["ci_findings"] and not sc["test_findings"]:
        lines.extend(["", "No CI or test findings."])

    for section, label in (("ci", "CI"), ("tests", "Test")):
        findings = data[section]["findings"]
        if not findings:
            continue
        lines.extend([
            "", f"### {label} findings", "",
            "| Severity | Rule | Location | Fix |",
            "| --- | --- | --- | --- |",
        ])
        for finding in findings[:top]:
            location = f"{finding['file']}:{finding['line']}"
            cells = (finding["severity"].upper(), finding["rule"], location, finding["fix"])
            lines.append("| " + " | ".join(map(cell, cells)) + " |")
        if len(findings) > top:
            lines.extend(["", f"Showing {top} of {len(findings)} findings."])

    return "\n".join(lines)


def format_sarif(data: dict[str, Any]) -> str:
    """Render existing CI and test findings as SARIF 2.1.0."""
    levels = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for section in ("ci", "tests"):
        for finding in data[section]["findings"]:
            rule_id = finding["rule"]
            if rule_id not in rules:
                rules[rule_id] = {"id": rule_id, "name": rule_id}
            # The auditors already supply repository-relative POSIX paths.
            uri = urllib.parse.quote(finding["file"], safe="/")
            results.append({
                "ruleId": rule_id,
                "level": levels[finding["severity"]],
                "message": {"text": f"{finding['message']}\nFix: {finding['fix']}"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": max(1, finding["line"])},
                    },
                }],
            })

    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Greenlight", "rules": list(rules.values())}},
            "columnKind": "unicodeCodePoints",
            # Let the consumer supply the repository root; do not leak host paths.
            "originalUriBaseIds": {
                "%SRCROOT%": {"description": {"text": "Repository root"}},
            },
            "results": results,
        }],
    }, indent=2)


def format_github_annotations(data: dict[str, Any]) -> str:
    """Render existing CI and test findings as GitHub Actions workflow commands."""
    levels = {"high": "error", "medium": "warning", "low": "notice", "info": "notice"}

    def escape_data(value: str) -> str:
        return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")

    def escape_property(value: str) -> str:
        return (
            escape_data(value)
            .replace(":", "%3A")
            .replace(",", "%2C")
        )

    lines: list[str] = []
    for section in ("ci", "tests"):
        for finding in data[section]["findings"]:
            level = levels.get(finding["severity"], "notice")
            file_prop = escape_property(str(finding["file"]))
            line_prop = max(1, int(finding["line"]))
            title_prop = escape_property(str(finding["rule"]))
            message = str(finding["message"])
            fix = str(finding.get("fix") or "")
            body = f"{message} Fix: {fix}" if fix else message
            lines.append(
                f"::{level} file={file_prop},line={line_prop},title={title_prop}::{escape_data(body)}"
            )
    return "\n".join(lines)


_GUARDRAIL_MATCHER = "Edit|MultiEdit|Write|Bash"
_GUARDRAIL_HOOK_CMD_RE = re.compile(
    r"(?:guardrail_hook\.py|greenlight_ci\.guardrail_hook|greenlight-guardrail|\bgreenlight(?:-ci)?\s+guardrail\b)",
    re.I,
)


def _resolve_guardrail_command(root: Path) -> str:
    """Return a cross-platform guardrail hook command with zero machine-specific paths."""
    if (root / "scripts" / "guardrail_hook.py").is_file():
        return "python -B scripts/guardrail_hook.py"
    return "greenlight-ci guardrail"


def _is_greenlight_hook_command(command: str) -> bool:
    return bool(_GUARDRAIL_HOOK_CMD_RE.search(command))


def _is_symlink_or_junction(path: Path) -> bool:
    return path.is_symlink() or getattr(path, "is_junction", lambda: False)()


def _ensure_no_symlink_in_relpath(root: Path, rel: Path) -> None:
    cur = root
    for part in rel.parts:
        cur = cur / part
        if _is_symlink_or_junction(cur):
            raise ValueError(f"refusing to read or write symlink: {cur}")


def _merge_claude_settings(
    settings_path: Path,
    hook_command: str,
    *,
    block: bool = False,
    log: bool = False,
    force: bool = False,
) -> tuple[str, str, str]:
    """Build merged .claude/settings.json content without clobbering existing keys or hooks.

    Returns (action, new_text, detail) where action is 'create', 'update', or 'unchanged'.
    """
    existed = settings_path.exists()
    original_text = ""
    if existed:
        if not settings_path.is_file():
            raise ValueError(f"expected a regular file at {settings_path}")
        original_text = settings_path.read_text(encoding="utf-8")
        try:
            data = json.loads(original_text)
        except ValueError as exc:
            raise ValueError(f"malformed JSON in {settings_path}: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError(f"malformed JSON in {settings_path}: top-level value must be a JSON object")
    else:
        data = {}

    hooks = data.get("hooks")
    if hooks is None:
        hooks = {}
        data["hooks"] = hooks
    elif not isinstance(hooks, dict):
        raise ValueError(f"malformed JSON in {settings_path}: 'hooks' must be a JSON object")

    events_added: list[str] = []
    events_updated: list[str] = []
    for event_name in ("PreToolUse", "PostToolUse"):
        event_entries = hooks.get(event_name)
        if event_entries is None:
            event_entries = []
            hooks[event_name] = event_entries
        elif not isinstance(event_entries, list):
            raise ValueError(
                f"malformed JSON in {settings_path}: 'hooks.{event_name}' must be a JSON list"
            )

        found_existing = False
        for entry in event_entries:
            if not isinstance(entry, dict):
                continue
            inner_hooks = entry.get("hooks")
            if not isinstance(inner_hooks, list):
                continue
            for item in inner_hooks:
                if (
                    isinstance(item, dict)
                    and item.get("type") == "command"
                    and isinstance(item.get("command"), str)
                    and _is_greenlight_hook_command(item["command"])
                ):
                    found_existing = True
                    if force and item["command"] != hook_command:
                        item["command"] = hook_command
                        events_updated.append(event_name)

        if not found_existing:
            event_entries.append(
                {
                    "matcher": _GUARDRAIL_MATCHER,
                    "hooks": [
                        {
                            "type": "command",
                            "command": hook_command,
                        }
                    ],
                }
            )
            events_added.append(event_name)

    env_updates: list[str] = []
    if block or log:
        env_map = data.get("env")
        if env_map is None:
            env_map = {}
            data["env"] = env_map
        elif not isinstance(env_map, dict):
            raise ValueError(f"malformed JSON in {settings_path}: 'env' must be a JSON object")
        if block and env_map.get("GREENLIGHT_GUARDRAIL_BLOCK") != "1":
            env_map["GREENLIGHT_GUARDRAIL_BLOCK"] = "1"
            env_updates.append("GREENLIGHT_GUARDRAIL_BLOCK=1")
        if log and env_map.get("GREENLIGHT_GUARDRAIL_LOG") != "1":
            env_map["GREENLIGHT_GUARDRAIL_LOG"] = "1"
            env_updates.append("GREENLIGHT_GUARDRAIL_LOG=1")

    new_text = json.dumps(data, indent=2) + "\n"

    changed = (not existed) or bool(events_added or events_updated or env_updates)
    if not existed:
        action = "create"
    elif changed and new_text != original_text:
        action = "update"
    else:
        action = "unchanged"
        new_text = original_text

    details: list[str] = []
    if events_added:
        details.append("added " + " + ".join(events_added))
    if events_updated:
        details.append("updated " + " + ".join(events_updated))
    if env_updates:
        details.append(", ".join(env_updates))
    if not details:
        details.append("PreToolUse + PostToolUse guardrail hooks already configured")
    return action, new_text, "; ".join(details)


def _render_starter_config(stack_data: dict[str, Any]) -> str:
    """Render a starter .greenlight.toml using detected repository stack metadata."""
    def _clean_comment(value: str) -> str:
        return " ".join(str(value).splitlines()).strip()

    stacks = ", ".join(stack_data.get("stacks", {}).keys()) or "none"
    runners = ", ".join(stack_data.get("runners", {}).keys())
    dbs = ", ".join(stack_data.get("db_and_containers", {}).keys())
    wf_count = len(stack_data.get("ci_workflows", []))

    meta = [f"stacks: {stacks}"]
    if runners:
        meta.append(f"runners: {runners}")
    if dbs:
        meta.append(f"db: {dbs}")
    meta.append(f"workflows: {wf_count}")

    lines = [
        "# Greenlight repository configuration (https://github.com/JaviCKP/greenlight)",
        f"# Detected: {_clean_comment(' | '.join(meta))}",
    ]
    baseline_cmds = stack_data.get("baseline_commands", {})
    if isinstance(baseline_cmds, dict) and baseline_cmds:
        for stack_name, cmd_map in baseline_cmds.items():
            if not isinstance(cmd_map, dict):
                continue
            base_cmd = cmd_map.get("baseline")
            if base_cmd:
                lines.append(f"# Baseline ({_clean_comment(stack_name)}): {_clean_comment(base_cmd)}")
            affected_cmd = cmd_map.get("affected_pr")
            if affected_cmd:
                lines.append(f"# Affected PR ({_clean_comment(stack_name)}): {_clean_comment(affected_cmd)}")

    lines.extend([
        "#",
        "# Ignore specific rule IDs repo-wide (list rules with: greenlight --list-rules)",
        "ignore_rules = []",
        "",
        "# Adopt strict mode incrementally with an audit baseline:",
        "#   greenlight . --write-baseline .greenlight-audit-baseline.json",
        '# baseline = ".greenlight-audit-baseline.json"',
        "",
    ])
    return "\n".join(lines)


def _render_ci_workflow() -> str:
    """Render a Grade-A .github/workflows/greenlight.yml using JaviCKP/greenlight@v3."""
    return (
        "name: Greenlight\n"
        "\n"
        "on:\n"
        "  pull_request:\n"
        "  push:\n"
        "    branches: [main]\n"
        "\n"
        "permissions:\n"
        "  contents: read\n"
        "\n"
        "concurrency:\n"
        "  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}\n"
        "  cancel-in-progress: ${{ github.event_name == 'pull_request' }}\n"
        "\n"
        "jobs:\n"
        "  greenlight:\n"
        "    name: Greenlight CI & Test Audit\n"
        "    runs-on: ubuntu-latest\n"
        "    timeout-minutes: 10\n"
        "    steps:\n"
        "      - uses: actions/checkout@v7\n"
        "      - uses: JaviCKP/greenlight@v3\n"
        "        with:\n"
        "          changed-since: ${{ github.event_name == 'pull_request' && format('origin/{0}', github.base_ref) || '' }}\n"
        "          format: github\n"
        '          strict: "true"\n'
    )


def run_init(
    target: Path,
    *,
    hooks: bool = False,
    block: bool = False,
    log: bool = False,
    config: bool = False,
    ci: bool = False,
    dry_run: bool = False,
    force: bool = False,
) -> list[dict[str, str]]:
    """Plan and optionally apply Greenlight repository setup files."""
    root = target.resolve()
    planned: list[tuple[Path, str, str | None, str]] = []

    if hooks:
        rel = Path(".claude") / "settings.json"
        _ensure_no_symlink_in_relpath(root, rel)
        settings_path = root / rel
        hook_cmd = _resolve_guardrail_command(root)
        action, new_text, detail = _merge_claude_settings(
            settings_path,
            hook_cmd,
            block=block,
            log=log,
            force=force,
        )
        planned.append((settings_path, action, new_text if action in {"create", "update"} else None, detail))

    if config:
        rel = Path(".greenlight.toml")
        _ensure_no_symlink_in_relpath(root, rel)
        config_path = root / rel
        if config_path.exists() and not config_path.is_file():
            raise ValueError(f"expected a regular file at {config_path}")
        stack_data = detect_stack.detect_repo(root)
        stacks_label = ", ".join(stack_data.get("stacks", {}).keys()) or "generic"
        if config_path.exists() and not force:
            planned.append((config_path, "skip", None, "already exists (use --force to overwrite)"))
        else:
            new_text = _render_starter_config(stack_data)
            existed = config_path.exists()
            if existed and config_path.read_text(encoding="utf-8") == new_text:
                planned.append((config_path, "unchanged", None, f"up to date (detected: {stacks_label})"))
            else:
                action = "update" if existed else "create"
                planned.append((config_path, action, new_text, f"starter config (detected: {stacks_label})"))

    if ci:
        rel = Path(".github") / "workflows" / "greenlight.yml"
        _ensure_no_symlink_in_relpath(root, rel)
        workflow_path = root / rel
        if workflow_path.exists() and not workflow_path.is_file():
            raise ValueError(f"expected a regular file at {workflow_path}")
        if workflow_path.exists() and not force:
            planned.append((workflow_path, "skip", None, "already exists (use --force to overwrite)"))
        else:
            new_text = _render_ci_workflow()
            existed = workflow_path.exists()
            if existed and workflow_path.read_text(encoding="utf-8") == new_text:
                planned.append((workflow_path, "unchanged", None, "up to date (JaviCKP/greenlight@v3)"))
            else:
                action = "update" if existed else "create"
                planned.append((workflow_path, action, new_text, "JaviCKP/greenlight@v3 (--changed-since + --format github)"))

    if not dry_run:
        for file_path, action, content, _detail in planned:
            if content is None or action not in {"create", "update"}:
                continue
            file_path.parent.mkdir(parents=True, exist_ok=True)
            with file_path.open("w", encoding="utf-8", newline="\n") as fh:
                fh.write(content)

    return [
        {
            "path": file_path.relative_to(root).as_posix(),
            "action": action,
            "detail": detail,
        }
        for file_path, action, _content, detail in planned
    ]


def _main_init(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="greenlight init",
        description="Auto-configure Claude Code guardrail hooks, .greenlight.toml, and GitHub Actions CI.",
    )
    greenlight_config.add_version_option(parser)
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target repository directory (default: current directory).",
    )
    parser.add_argument(
        "--hooks",
        action="store_true",
        help="Wire PreToolUse and PostToolUse guardrail hooks into .claude/settings.json.",
    )
    parser.add_argument(
        "--block",
        action="store_true",
        help="Set GREENLIGHT_GUARDRAIL_BLOCK=1 in .claude/settings.json env for hard blocking.",
    )
    parser.add_argument(
        "--log",
        action="store_true",
        help="Set GREENLIGHT_GUARDRAIL_LOG=1 in .claude/settings.json env for JSONL audit logs.",
    )
    parser.add_argument(
        "--config",
        action="store_true",
        help="Generate a starter .greenlight.toml using detected repository stack metadata.",
    )
    parser.add_argument(
        "--ci",
        action="store_true",
        help="Generate .github/workflows/greenlight.yml using JaviCKP/greenlight@v3.",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Configure hooks, .greenlight.toml, and GitHub Actions workflow.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned file changes without writing anything to disk.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing generated files and refresh Greenlight hook commands.",
    )
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.is_dir():
        print(f"error: target directory not found: {target}", file=sys.stderr)
        return 2

    if args.all:
        do_hooks = do_config = do_ci = True
    elif args.hooks or args.config or args.ci:
        do_hooks = args.hooks or args.block or args.log
        do_config = args.config
        do_ci = args.ci
    elif args.block or args.log:
        do_hooks = True
        do_config = False
        do_ci = False
    else:
        do_hooks = do_config = do_ci = True

    try:
        actions = run_init(
            target,
            hooks=do_hooks,
            block=args.block,
            log=args.log,
            config=do_config,
            ci=do_ci,
            dry_run=args.dry_run,
            force=args.force,
        )
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    header_mode = " (dry-run)" if args.dry_run else ""
    print(f"Greenlight init{header_mode} for {target.resolve()}")
    prefix = "[dry-run] " if args.dry_run else ""
    for item in actions:
        print(f"  {prefix}{item['action']:9s} {item['path']} ({item['detail']})")
    return 0


def main(argv: list[str] | None = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    if raw_argv and raw_argv[0] == "init":
        return _main_init(raw_argv[1:])
    if raw_argv and raw_argv[0] == "guardrail":
        import guardrail_hook  # noqa: E402

        return guardrail_hook.main(argv=raw_argv[1:] or None)

    parser = argparse.ArgumentParser(
        description="Run Greenlight's unified stack, CI, test-suite, and optional live CI history audit in one command.",
        epilog="Subcommands: `greenlight init [path] [--all|--hooks|--config|--ci] [--dry-run] [--force]` (use `./init` or `-- init` to audit a folder named `init`).",
    )
    greenlight_config.add_version_option(parser)
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target repository directory, GitHub owner/repo slug, or https://github.com/owner/repo URL (default: current directory).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif", "markdown", "github"),
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--json",
        dest="format",
        action="store_const",
        const="json",
        help="Alias for --format json.",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="List rule IDs, severities and descriptions by category (ci/tests), then exit 0.",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Print one text summary line; other output formats are unchanged.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any CI finding or high-severity test finding is reported.",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        metavar="N",
        help="Exit with code 1 if the score after rule filtering is below N (0..100).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("high", "medium", "low"),
        help="Exit with code 1 for CI or test findings at or above this severity. "
             "Overrides --strict when supplied; info findings remain advisory.",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="Max findings shown per section in text or Markdown (default: 10).",
    )
    parser.add_argument(
        "--with-history",
        action="store_true",
        help="Also pull recent GitHub Actions runs/jobs via `ci_history.py` and rank findings by minutes saved/PR.",
    )
    parser.add_argument(
        "--history-json",
        help="Merge an offline `ci_history.py` raw snapshot JSON file into the audit.",
    )
    parser.add_argument("--repo", help="GitHub repo `owner/name` for `--with-history`.")
    parser.add_argument("--workflow", help="Filter `--with-history` to a workflow filename.")
    parser.add_argument("--limit", type=int, default=20, help="Runs limit for `--with-history` (default: 20).")
    greenlight_config.add_ignore_options(parser)
    greenlight_config.add_changed_since_option(parser)
    parser.add_argument("-o", "--output", metavar="PATH", help="Write the report to PATH (UTF-8) instead of stdout.")
    args = parser.parse_args(raw_argv)
    if args.list_rules:
        catalog = {
            category: [
                {"rule": rule, "severity": sev, "description": desc}
                for rule, (sev, desc) in sorted(module.RULE_CATALOG.items())
            ]
            for category, module in (("ci", audit_ci), ("tests", audit_tests))
        }
        if args.format == "json":
            report = json.dumps(catalog, indent=2)
        else:
            lines = []
            for category, rows in catalog.items():
                lines.append(f"[{category}]")
                for row in rows:
                    lines.append(f"  {row['rule']:40s} {row['severity']:8s} {row['description']}")
            report = "\n".join(lines)
        if args.output is None:
            print(report)
        else:
            out_path = Path(args.output)
            try:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                with out_path.open("w", encoding="utf-8", newline="\n") as output_file:
                    output_file.write(report.rstrip("\n") + "\n")
            except OSError as exc:
                print(f"error: cannot write report to {args.output}: {exc}", file=sys.stderr)
                return 2
        return 0
    if args.changed_since is not None and (args.with_history or args.history_json):
        print("error: --changed-since cannot be combined with repository-wide CI history", file=sys.stderr)
        return 2
    if args.min_score is not None and not 0 <= args.min_score <= 100:
        print("error: --min-score must be in the range 0..100", file=sys.stderr)
        return 2

    target = Path(args.path)
    only_rules = greenlight_config.only_rules(args)
    hist_path = Path(args.history_json) if args.history_json else None

    try:
        is_local_dir = target.is_dir()
    except OSError:
        is_local_dir = False

    if args.changed_since is not None and not is_local_dir:
        print("error: --changed-since requires a local Git repository directory", file=sys.stderr)
        return 2
    if is_local_dir:
        if hist_path is not None and not hist_path.is_file():
            print(f"error: history snapshot file not found: {hist_path}", file=sys.stderr)
            return 2

        options = greenlight_config.audit_options(target, args)
        if options is None:
            return 2
        try:
            include_files = (greenlight_config.changed_files(target, args.changed_since)
                             if args.changed_since is not None else None)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        data = run_audit(
            target,
            ignore_rules=options[0], only_rules=only_rules, baseline=options[1],
            include_files=include_files,
            changed_since=args.changed_since,
            with_history=args.with_history,
            history_json=hist_path,
            repo=args.repo,
            workflow=args.workflow,
            limit=args.limit,
        )
    else:
        repo_slug = parse_github_repo_spec(args.path)
        if repo_slug is None:
            print(f"error: target directory not found: {target}", file=sys.stderr)
            return 2

        if hist_path is not None and not hist_path.is_file():
            print(f"error: history snapshot file not found: {hist_path}", file=sys.stderr)
            return 2

        tmp_dir = Path(tempfile.mkdtemp(prefix="greenlight-"))
        try:
            try:
                clone_remote_repo(repo_slug, tmp_dir)
            except RuntimeError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2

            options = greenlight_config.audit_options(tmp_dir, args)
            if options is None:
                return 2
            data = run_audit(
                tmp_dir,
                ignore_rules=options[0], only_rules=only_rules, baseline=options[1],
                with_history=args.with_history,
                history_json=hist_path,
                repo=args.repo or repo_slug,
                workflow=args.workflow,
                limit=args.limit,
                display_target=f"https://github.com/{repo_slug}",
            )
        finally:
            for _attempt in range(3):
                try:
                    _rmtree_safe(tmp_dir)
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                shutil.rmtree(tmp_dir, ignore_errors=True)
    if args.write_baseline is not None:
        return greenlight_config.write_baseline(args.write_baseline, ci=data["ci"], tests=data["tests"])
    if args.format == "json":
        report = json.dumps(data, indent=2)
    elif args.format == "sarif":
        report = format_sarif(data)
    elif args.format == "markdown":
        report = format_markdown(data, top=max(1, args.top))
    elif args.format == "github":
        report = format_github_annotations(data)
    elif args.summary:
        report = format_summary(data)
    else:
        report = format_report(data, top=max(1, args.top))

    if args.output is None:
        if report or args.format != "github":
            print(report)
    else:
        out_path = Path(args.output)
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with out_path.open("w", encoding="utf-8", newline="\n") as output_file:
                output_file.write(report.rstrip("\n") + "\n" if report or args.format != "github" else "")
        except OSError as exc:
            print(f"error: cannot write report to {args.output}: {exc}", file=sys.stderr)
            return 2

    if args.min_score is not None and data["scorecard"]["score"] < args.min_score:
        return 1
    if args.fail_on is not None:
        severity_rank = {"low": 1, "medium": 2, "high": 3}
        threshold = severity_rank[args.fail_on]
        if any(
            severity_rank.get(finding.get("severity"), 0) >= threshold
            for section in ("ci", "tests")
            for finding in data[section].get("findings", [])
        ):
            return 1
    elif args.strict and data["scorecard"]["strict_fail"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
