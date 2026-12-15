#!/usr/bin/env python3
"""Unified zero-dependency audit entrypoint and scorecard for Greenlight.

Runs stack detection, GitHub Actions CI bottleneck audit, and static test-suite
audit in a single sub-second pass, emitting a transparent 0-100 scorecard,
prioritized findings, Vitest isolate partition stats, and exact next commands.

Usage:
    python scripts/greenlight.py [path] [--json] [--strict] [--top N]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import audit_ci  # noqa: E402
import audit_tests  # noqa: E402
import detect_stack  # noqa: E402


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
    ci_data: dict[str, Any], test_data: dict[str, Any]
) -> dict[str, Any]:
    ci_counts = {"high": 0, "medium": 0, "low": 0}
    for f in ci_data.get("findings", []):
        sev = f.get("severity", "low")
        ci_counts[sev] = ci_counts.get(sev, 0) + 1

    test_counts = dict(
        test_data.get("counts_by_severity", {"high": 0, "medium": 0, "info": 0})
    )

    ci_penalty = (
        ci_counts["high"] * 12
        + ci_counts["medium"] * 5
        + ci_counts["low"] * 2
    )
    test_penalty = (
        test_counts.get("high", 0) * 8
        + test_counts.get("medium", 0) * 3
        + min(test_counts.get("info", 0), 5)
    )
    score = max(0, 100 - ci_penalty - test_penalty)
    grade = _grade_for_score(score)

    return {
        "score": score,
        "grade": grade,
        "ci_findings": ci_data.get("finding_count", 0),
        "ci_counts_by_severity": ci_counts,
        "test_findings": test_data.get("finding_count", 0),
        "test_counts_by_severity": test_counts,
        "strict_fail": bool(
            ci_data.get("finding_count", 0) > 0
            or test_counts.get("high", 0) > 0
        ),
    }


def run_audit(target: Path) -> dict[str, Any]:
    started = time.perf_counter()
    root = target.resolve()

    stack_data = detect_stack.detect_repo(root)
    ci_data = audit_ci.audit_repo(root)
    test_data = audit_tests.audit_tests(root)
    scorecard = compute_scorecard(ci_data, test_data)

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return {
        "root": str(root),
        "elapsed_ms": elapsed_ms,
        "scorecard": scorecard,
        "stack": stack_data,
        "ci": ci_data,
        "tests": test_data,
    }


def format_report(data: dict[str, Any], *, top: int = 10) -> str:
    sc = data["scorecard"]
    stack = data["stack"]
    ci = data["ci"]
    tests = data["tests"]

    lines: list[str] = []
    lines.append(
        f"Greenlight Audit | Grade {sc['grade']} ({sc['score']}/100) | {data['elapsed_ms']}ms"
    )
    lines.append(f"Target: {data['root']}")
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
    meta_parts.append(f"test files: {tests['files_scanned']}")
    lines.append("Detected:  " + " | ".join(meta_parts))

    ci_c = sc["ci_counts_by_severity"]
    t_c = sc["test_counts_by_severity"]
    lines.append(
        f"Summary:   CI {sc['ci_findings']} (high: {ci_c['high']}, medium: {ci_c['medium']}, low: {ci_c['low']}) | "
        f"Tests {sc['test_findings']} (high: {t_c.get('high', 0)}, medium: {t_c.get('medium', 0)}, info: {t_c.get('info', 0)})"
    )

    vp = tests["vitest_partition"]
    if vp["total_js_ts_files"] > 0:
        iso_pct = round(100.0 - vp["dom_shared_pct"], 1)
        lines.append(
            f"Vitest:    dom-shared {vp['dom_shared_count']}/{vp['total_js_ts_files']} ({vp['dom_shared_pct']}%) isolate:false candidates | "
            f"dom-isolated {vp['dom_isolated_count']} ({iso_pct}%)"
        )

    ci_findings = ci["findings"]
    test_findings = tests["findings"]

    if not ci_findings and not test_findings:
        lines.append("")
        lines.append("PASS: 0 static CI or test-suite bottlenecks detected.")
    else:
        if ci_findings:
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
        lines.append("Next - Baseline Profilers:")
        for st_name, cmd_map in stack["baseline_commands"].items():
            lines.append(f"  - {st_name}: {cmd_map['baseline']}")

    if stack["references_to_load"]:
        lines.append("")
        lines.append("Playbooks to Load:")
        for ref in stack["references_to_load"]:
            lines.append(f"  - {ref}")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Greenlight's unified stack, CI, and test-suite audit in one command."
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
        help="Emit full machine-readable JSON output.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any CI finding or high-severity test finding is reported.",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="Max findings shown per section in text mode (default: 10).",
    )
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.is_dir():
        print(f"error: target directory not found: {target}", file=sys.stderr)
        return 2

    data = run_audit(target)
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print(format_report(data, top=max(1, args.top)))

    if args.strict and data["scorecard"]["strict_fail"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
