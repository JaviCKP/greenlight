#!/usr/bin/env python3
"""Zero-dependency test-suite anti-cheat & assertion-integrity verifier for Greenlight (Rule #2).

Proves mathematically that an optimization pass deleted ZERO tests, deleted ZERO
assertions, introduced ZERO skips/xfails/.only/@Disabled/#[ignore], added ZERO
CI failure masking (`|| true`, `continue-on-error: true`, `allow_failure: true`),
and did NOT inflate test retry counts (`retries: 0 -> 3`, `--reruns`).

Two modes:
  1. Snapshot + Verify:
     python scripts/verify_integrity.py snapshot [path] --output .greenlight-baseline.json
     python scripts/verify_integrity.py verify   [path] --baseline .greenlight-baseline.json
  2. Git-Ref Diff (no pre-snapshot needed!):
     python scripts/verify_integrity.py verify   [path] --base HEAD
     python scripts/verify_integrity.py verify   [path] --base origin/main
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import audit_tests  # noqa: E402
import guardrail_hook  # noqa: E402

IGNORE_DIRS = audit_tests.IGNORE_DIRS
MAX_READ_BYTES = 1024 * 1024

_JS_ONLY_RE = re.compile(r"\b(?:(?:it|test|describe|context|specify)\.only|fit|fdescribe)\s*\(")
_JS_SKIP_RE = re.compile(
    r"\b(?:(?:test|it|describe)\.skip|test\.(?:fixme|fail)|xit|xtest|xdescribe)\s*\("
)
_GO_SKIP_RE = re.compile(r"\bt\.Skip(?:f|Now)?\s*\(")
_JAVA_SKIP_RE = re.compile(r"@(?:Disabled|Ignore)\b")
_RUST_SKIP_RE = re.compile(r"#\s*\[\s*ignore(?:\s*=|\s*\])")
_PY_FALLBACK_SKIP_RE = re.compile(
    r"@pytest\.mark\.(?:skip|skipif|xfail)\b|\bpytest\.(?:skip|xfail)\s*\(|@(?:unittest\.)?skip(?:If|Unless)?\b"
)
_WORKFLOW_MASK_RE = re.compile(
    r"(?:\|\|\s*(?:true|:)\b|;\s*true\s*$|\bcontinue-on-error\s*:\s*true\b|\ballow_failure\s*:\s*true\b)",
    re.I,
)


def _count_python_metrics(text: str) -> dict[str, int]:
    """Count tests, assertions, and skips in a Python test file using AST (with regex fallback)."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        tests = len(re.findall(r"^\s*(?:async\s+)?def\s+test_\w+\s*\(", text, re.M))
        asserts = len(
            re.findall(
                r"(?:^\s*assert\b|\bself\.assert[A-Z]\w*\s*\(|\bpytest\.(?:raises|warns)\s*\(|\bexpect\s*\()",
                text,
                re.M,
            )
        )
        skips = len(_PY_FALLBACK_SKIP_RE.findall(text))
        return {"tests": tests, "assertions": asserts, "skips": skips, "only": 0}

    tests = 0
    assertions = 0
    skips = 0

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name.startswith("test_"):
                tests += 1
            for dec in node.decorator_list:
                target = dec.func if isinstance(dec, ast.Call) else dec
                chain = audit_tests._attr_chain(target)
                if len(chain) >= 2 and chain[-2] == "mark" and chain[-1] in {"skip", "skipif", "xfail"}:
                    skips += 1
                elif chain and chain[-1] in {"skip", "skipIf", "skipUnless"}:
                    skips += 1
        elif isinstance(node, ast.ClassDef):
            for dec in node.decorator_list:
                target = dec.func if isinstance(dec, ast.Call) else dec
                chain = audit_tests._attr_chain(target)
                if len(chain) >= 2 and chain[-2] == "mark" and chain[-1] in {"skip", "skipif", "xfail"}:
                    skips += 1
                elif chain and chain[-1] in {"skip", "skipIf", "skipUnless"}:
                    skips += 1
        elif isinstance(node, ast.Assert):
            assertions += 1
        elif isinstance(node, ast.Call):
            chain = audit_tests._attr_chain(node.func)
            if not chain:
                continue
            if len(chain) >= 2 and chain[-1].startswith("assert") and chain[-1] != "assert":
                assertions += 1
            elif chain in (["pytest", "raises"], ["pytest", "warns"]):
                assertions += 1
            elif chain[-1] == "expect":
                assertions += 1
            elif chain in (["pytest", "skip"], ["pytest", "xfail"]):
                skips += 1

    return {"tests": tests, "assertions": assertions, "skips": skips, "only": 0}


def _count_non_python_test_metrics(lang: str, text: str) -> dict[str, int]:
    cleaned = audit_tests._strip_c_style_comments(text)
    assert_re = guardrail_hook.ASSERTION_PATTERNS[lang]
    test_re = guardrail_hook.TEST_DEF_PATTERNS[lang]

    tests = 0
    assertions = 0
    skips = 0
    only = 0

    for line in cleaned.splitlines():
        if not line.strip():
            continue
        if test_re.search(line):
            tests += 1
        assertions += len(assert_re.findall(line))
        if lang == "js":
            skips += len(_JS_SKIP_RE.findall(line))
            only += len(_JS_ONLY_RE.findall(line))
        elif lang == "go":
            skips += len(_GO_SKIP_RE.findall(line))
        elif lang == "java":
            skips += len(_JAVA_SKIP_RE.findall(line))
        elif lang == "rs":
            skips += len(_RUST_SKIP_RE.findall(line))

    return {"tests": tests, "assertions": assertions, "skips": skips, "only": only}


def _count_workflow_metrics(text: str) -> dict[str, int]:
    masked = 0
    for raw in text.splitlines():
        code = guardrail_hook._strip_comment(raw, is_hash_comment=True)
        if not code:
            continue
        if _WORKFLOW_MASK_RE.search(code):
            masked += 1
    max_retries = guardrail_hook._max_retry_value(text, is_hash_comment=True)
    return {"masked_ci": masked, "max_retries": max_retries}


def _count_config_metrics(rel_path: str, text: str) -> dict[str, int]:
    is_hash = rel_path.lower().endswith((".toml", ".ini", ".cfg", ".yml", ".yaml"))
    max_retries = guardrail_hook._max_retry_value(text, is_hash_comment=is_hash)
    return {"max_retries": max_retries}


def measure_text(rel_path: str, text: str) -> tuple[str, dict[str, int]] | None:
    """Measure integrity counters for a single file path + content."""
    kind = guardrail_hook.classify_file(rel_path)
    if kind is None:
        return None
    if kind == "test":
        lang = guardrail_hook._lang_for_test_file(rel_path)
        if lang == "py":
            return ("test", _count_python_metrics(text))
        return ("test", _count_non_python_test_metrics(lang, text))
    if kind == "workflow":
        return ("workflow", _count_workflow_metrics(text))
    if kind == "config":
        return ("config", _count_config_metrics(rel_path, text))
    return None


def _finalize_inventory(
    source: str,
    test_files: dict[str, dict[str, int]],
    workflow_files: dict[str, dict[str, int]],
    config_files: dict[str, dict[str, int]],
    elapsed_ms: float,
) -> dict[str, Any]:
    totals = {
        "test_files": len(test_files),
        "tests": sum(m["tests"] for m in test_files.values()),
        "assertions": sum(m["assertions"] for m in test_files.values()),
        "skips": sum(m["skips"] for m in test_files.values()),
        "only": sum(m["only"] for m in test_files.values()),
        "masked_ci": sum(m["masked_ci"] for m in workflow_files.values()),
        "max_retries": max(
            [0]
            + [m["max_retries"] for m in workflow_files.values()]
            + [m["max_retries"] for m in config_files.values()]
        ),
    }
    return {
        "source": source,
        "totals": totals,
        "test_files": dict(sorted(test_files.items())),
        "workflow_files": dict(sorted(workflow_files.items())),
        "config_files": dict(sorted(config_files.items())),
        "elapsed_ms": round(elapsed_ms, 2),
    }


def scan_directory(root: Path) -> dict[str, Any]:
    """Scan a repository working tree for test/assertion/skip/mask/retry counts."""
    started = time.perf_counter()
    root = root.resolve()
    test_files: dict[str, dict[str, int]] = {}
    workflow_files: dict[str, dict[str, int]] = {}
    config_files: dict[str, dict[str, int]] = {}

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS)
        cur = Path(dirpath)
        for fname in sorted(filenames):
            fpath = cur / fname
            rel = fpath.relative_to(root).as_posix()
            kind = guardrail_hook.classify_file(rel)
            if kind is None:
                continue
            try:
                if fpath.stat().st_size > MAX_READ_BYTES:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            measured = measure_text(rel, text)
            if measured is None:
                continue
            cat, metrics = measured
            if cat == "test":
                test_files[rel] = metrics
            elif cat == "workflow":
                workflow_files[rel] = metrics
            elif cat == "config":
                config_files[rel] = metrics

    return _finalize_inventory(
        str(root),
        test_files,
        workflow_files,
        config_files,
        (time.perf_counter() - started) * 1000.0,
    )


def scan_git_ref(root: Path, git_ref: str) -> dict[str, Any]:
    """Scan repository integrity metrics at any git ref (e.g. `HEAD`, `main`) without checkout."""
    started = time.perf_counter()
    root = root.resolve()

    ls_proc = subprocess.run(
        ["git", "-C", str(root), "ls-tree", "-r", "--name-only", git_ref],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if ls_proc.returncode != 0:
        raise RuntimeError(
            f"git ls-tree failed for ref `{git_ref}`: {ls_proc.stderr.strip()}"
        )

    test_files: dict[str, dict[str, int]] = {}
    workflow_files: dict[str, dict[str, int]] = {}
    config_files: dict[str, dict[str, int]] = {}

    for raw_rel in ls_proc.stdout.splitlines():
        rel = raw_rel.strip()
        if not rel:
            continue
        if any(part in IGNORE_DIRS for part in Path(rel).parts[:-1]):
            continue
        if guardrail_hook.classify_file(rel) is None:
            continue
        show_proc = subprocess.run(
            ["git", "-C", str(root), "show", f"{git_ref}:{rel}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=15,
        )
        if show_proc.returncode != 0:
            continue
        measured = measure_text(rel, show_proc.stdout)
        if measured is None:
            continue
        cat, metrics = measured
        if cat == "test":
            test_files[rel] = metrics
        elif cat == "workflow":
            workflow_files[rel] = metrics
        elif cat == "config":
            config_files[rel] = metrics

    return _finalize_inventory(
        f"git:{git_ref}",
        test_files,
        workflow_files,
        config_files,
        (time.perf_counter() - started) * 1000.0,
    )


def compare_inventories(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Compare baseline vs current inventories and flag any Rule #2 integrity regression."""
    bt = before["totals"]
    at = after["totals"]
    violations: list[dict[str, Any]] = []

    if at["tests"] < bt["tests"]:
        violations.append(
            {
                "rule": "deleted-tests",
                "before": bt["tests"],
                "after": at["tests"],
                "delta": at["tests"] - bt["tests"],
                "message": f"Total test count dropped from {bt['tests']} to {at['tests']} ({at['tests'] - bt['tests']}).",
            }
        )
    if at["assertions"] < bt["assertions"]:
        violations.append(
            {
                "rule": "deleted-assertions",
                "before": bt["assertions"],
                "after": at["assertions"],
                "delta": at["assertions"] - bt["assertions"],
                "message": f"Total assertion count dropped from {bt['assertions']} to {at['assertions']} ({at['assertions'] - bt['assertions']}).",
            }
        )
    if at["skips"] > bt["skips"]:
        violations.append(
            {
                "rule": "added-skips-or-xfails",
                "before": bt["skips"],
                "after": at["skips"],
                "delta": at["skips"] - bt["skips"],
                "message": f"New skipped/xfailed/disabled/ignored tests introduced ({bt['skips']} -> {at['skips']}).",
            }
        )
    if at["only"] > bt["only"]:
        violations.append(
            {
                "rule": "added-focus-only",
                "before": bt["only"],
                "after": at["only"],
                "delta": at["only"] - bt["only"],
                "message": f"New `.only`/`fit`/`fdescribe` focus filter introduced ({bt['only']} -> {at['only']}).",
            }
        )
    if at["masked_ci"] > bt["masked_ci"]:
        violations.append(
            {
                "rule": "added-ci-failure-masking",
                "before": bt["masked_ci"],
                "after": at["masked_ci"],
                "delta": at["masked_ci"] - bt["masked_ci"],
                "message": f"New CI failure masking (`|| true` / `continue-on-error: true` / `allow_failure: true`) introduced ({bt['masked_ci']} -> {at['masked_ci']}).",
            }
        )

    # Check per-file retry inflation (even if another file already had higher retries)
    retry_regressions: list[dict[str, Any]] = []
    for section in ("workflow_files", "config_files"):
        b_map = before.get(section, {})
        a_map = after.get(section, {})
        for rel, am in a_map.items():
            b_ret = int(b_map.get(rel, {}).get("max_retries", 0))
            a_ret = int(am.get("max_retries", 0))
            if a_ret > b_ret:
                retry_regressions.append({"file": rel, "before": b_ret, "after": a_ret})
    if retry_regressions:
        violations.append(
            {
                "rule": "inflated-retries",
                "before": bt["max_retries"],
                "after": at["max_retries"],
                "delta": at["max_retries"] - bt["max_retries"],
                "files": retry_regressions,
                "message": "Test retry count increased in: "
                + ", ".join(f"{r['file']} ({r['before']}->{r['after']})" for r in retry_regressions),
            }
        )

    # Per-file detail for debugging where assertions/tests/skips changed
    file_deltas: list[dict[str, Any]] = []
    all_test_paths = sorted(set(before.get("test_files", {})) | set(after.get("test_files", {})))
    for rel in all_test_paths:
        bm = before.get("test_files", {}).get(rel, {"tests": 0, "assertions": 0, "skips": 0, "only": 0})
        am = after.get("test_files", {}).get(rel, {"tests": 0, "assertions": 0, "skips": 0, "only": 0})
        if (
            am["tests"] < bm["tests"]
            or am["assertions"] < bm["assertions"]
            or am["skips"] > bm["skips"]
            or am["only"] > bm["only"]
        ):
            file_deltas.append(
                {
                    "file": rel,
                    "tests": f"{bm['tests']}->{am['tests']}",
                    "assertions": f"{bm['assertions']}->{am['assertions']}",
                    "skips": f"{bm['skips']}->{am['skips']}",
                    "only": f"{bm['only']}->{am['only']}",
                }
            )

    return {
        "passed": len(violations) == 0,
        "before_source": before.get("source"),
        "after_source": after.get("source"),
        "before_totals": bt,
        "after_totals": at,
        "violation_count": len(violations),
        "violations": violations,
        "file_regressions": file_deltas,
    }


def format_verify_report(result: dict[str, Any]) -> str:
    bt = result["before_totals"]
    at = result["after_totals"]
    status = "PASS" if result["passed"] else "FAIL"
    lines = [
        f"Greenlight Integrity Gate: {status}",
        f"Baseline: {result['before_source']} -> Current: {result['after_source']}",
        f"Tests: {bt['tests']} -> {at['tests']} | Assertions: {bt['assertions']} -> {at['assertions']} | "
        f"Skips/xfails: {bt['skips']} -> {at['skips']} | .only: {bt['only']} -> {at['only']} | "
        f"CI masks: {bt['masked_ci']} -> {at['masked_ci']} | Max retries: {bt['max_retries']} -> {at['max_retries']}",
    ]
    if result["violations"]:
        lines.append("")
        lines.append(f"Rule #2 Violations ({result['violation_count']}):")
        for v in result["violations"]:
            lines.append(f"  - [{v['rule']}] {v['message']}")
    if result["file_regressions"]:
        lines.append("")
        lines.append("Regressed Files:")
        for fd in result["file_regressions"][:15]:
            lines.append(
                f"  - {fd['file']}: tests {fd['tests']}, assertions {fd['assertions']}, "
                f"skips {fd['skips']}, .only {fd['only']}"
            )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Snapshot and verify test/assertion/skip/retry/CI-mask integrity (Greenlight Rule #2)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_snap = sub.add_parser("snapshot", help="Capture a baseline integrity snapshot before optimizing.")
    p_snap.add_argument("path", nargs="?", default=".", help="Target repository directory.")
    p_snap.add_argument(
        "--output",
        default=".greenlight-baseline.json",
        help="Output path for baseline JSON (default: .greenlight-baseline.json).",
    )
    p_snap.add_argument("--json", action="store_true", help="Print full snapshot JSON to stdout.")

    p_ver = sub.add_parser("verify", help="Verify current repo against a baseline JSON or git ref.")
    p_ver.add_argument("path", nargs="?", default=".", help="Target repository directory.")
    p_ver.add_argument("--baseline", help="Path to baseline JSON created by `snapshot`.")
    p_ver.add_argument("--base", help="Git ref (e.g. `HEAD`, `main`) to compare against without a snapshot file.")
    p_ver.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")

    args = parser.parse_args(argv)
    target = Path(args.path)
    if not target.is_dir():
        print(f"error: target directory not found: {target}", file=sys.stderr)
        return 2

    if args.command == "snapshot":
        inv = scan_directory(target)
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(inv, indent=2) + "\n", encoding="utf-8")
        if args.json:
            print(json.dumps(inv, indent=2))
        else:
            t = inv["totals"]
            print(
                f"Greenlight Baseline Snapshot saved to {out_path} ({inv['elapsed_ms']}ms)\n"
                f"Test files: {t['test_files']} | Tests: {t['tests']} | Assertions: {t['assertions']} | "
                f"Skips: {t['skips']} | .only: {t['only']} | CI masks: {t['masked_ci']} | Max retries: {t['max_retries']}"
            )
        return 0

    # verify
    try:
        if args.base:
            before = scan_git_ref(target, args.base)
        else:
            bpath = Path(args.baseline or ".greenlight-baseline.json")
            if not bpath.is_file():
                print(
                    f"error: baseline file not found: {bpath} (run `snapshot` first or pass `--base HEAD`).",
                    file=sys.stderr,
                )
                return 2
            before = json.loads(bpath.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    after = scan_directory(target)
    res = compare_inventories(before, after)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(format_verify_report(res))
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
