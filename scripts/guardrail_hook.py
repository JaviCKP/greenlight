#!/usr/bin/env python3
"""Anti-cheat PostToolUse guardrail hook for Greenlight (Rule #2).

Reads the Claude Code hook JSON payload from stdin and inspects:
  1. Test files (Python, JS/TS, Go, Java/Kotlin, Rust):
     - Fixed sleeps (`time.sleep`, `asyncio.sleep`, `waitForTimeout`, `Thread.sleep`, ...)
     - Skips/xfails/ignores (`@pytest.mark.skip`, `@pytest.mark.xfail`, `pytest.skip`, `pytest.xfail`,
       `@unittest.skip`, `test.skip`, `it.skip`, `describe.skip`, `test.fixme`, `xit`, `xdescribe`,
       `t.Skip*`, `@Disabled`, `@Ignore`, `#[ignore]`)
     - Focus filters (`it.only`, `test.only`, `describe.only`, `fit`, `fdescribe`)
     - Deleted assertions OR weakened comparisons (`assert x == 42` -> `assert x`, `.toBe(42)` -> `.toBeTruthy()`)
     - Deleted test functions
     - Early `return` statements introduced inside test functions
     - Loosened numeric tolerances (`abs=1e-6` -> `abs=0.5`, `toBeCloseTo(x, 6)` -> `toBeCloseTo(x, 1)`)
     - Vacuous assertions (`assert True`, `expect(true).toBe(true)`)
  2. CI workflow files (`.github/workflows/*.yml`, `.gitlab-ci.yml`):
     - Masked or disabled test execution (`|| true`, `|| :`, `; true`, `continue-on-error: true`,
       `allow_failure: true`, `if: false`, `if: ${{ false }}`, `when: never`)
     - Test exclusion filters (`-k 'not ...'`, `--ignore=`, `--deselect=`, `--grep-invert`, `-E 'not ...'`)
     - Retry inflation (`--reruns N`, `--retries N` with N > 0)
  3. Test runner configs (`playwright.config.*`, `vitest.config.*`, `jest.config.*`, `pytest.ini`,
     `pyproject.toml`, `.config/nextest.toml`):
     - Retry inflation (`retries: 0` -> `retries: 3`, `retries = 2`, `--reruns 3`)
     - Newly added test exclusions (`exclude:`, `testPathIgnorePatterns`, `testIgnore`, `-k 'not ...'`, `--ignore`)

Always exits 0 and stays completely silent on clean edits. Set `GREENLIGHT_GUARDRAIL_BLOCK=1`
to emit a hard `"decision": "block"` response when a violation is detected.
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# File classification
# ---------------------------------------------------------------------------

PY_TEST_RE = re.compile(r"^(?:test_.+\.py|.+_test\.py|conftest\.py)$")
JS_TS_TEST_RE = re.compile(r"\.(?:test|spec)\.(?:[cm]?[tj]sx?)$", re.I)
GO_TEST_RE = re.compile(r"^.+_test\.go$")
JAVA_TEST_RE = re.compile(r"^.+Test\.(?:java|kt)$")
RUST_TEST_NAME_RE = re.compile(r"^.+_test\.rs$")

RUNNER_CONFIG_RE = re.compile(
    r"^(?:playwright\.config\..+|vitest\.config\..+|jest\.config\..+|pytest\.ini|pyproject\.toml|setup\.cfg|tox\.ini|nextest\.toml)$",
    re.I,
)


def classify_file(file_path: str) -> str | None:
    """Return 'test', 'workflow', 'config', or None."""
    if not file_path:
        return None
    normalized = file_path.replace("\\", "/")
    path = Path(normalized)
    name = path.name
    low_norm = normalized.lower()

    if (
        PY_TEST_RE.match(name)
        or JS_TS_TEST_RE.search(name)
        or GO_TEST_RE.match(name)
        or JAVA_TEST_RE.match(name)
        or RUST_TEST_NAME_RE.match(name)
    ):
        return "test"
    if path.suffix == ".rs" and "tests" in path.parts[:-1]:
        return "test"

    if (
        ("/.github/workflows/" in low_norm or low_norm.startswith(".github/workflows/"))
        and path.suffix.lower() in {".yml", ".yaml"}
    ) or name.lower() in {".gitlab-ci.yml", ".gitlab-ci.yaml"}:
        return "workflow"

    if RUNNER_CONFIG_RE.match(name):
        return "config"

    return None


def is_test_file(file_path: str) -> bool:
    """Backward-compatible helper returning True for test files."""
    return classify_file(file_path) == "test"


# ---------------------------------------------------------------------------
# Pattern definitions
# ---------------------------------------------------------------------------

TEST_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    # Fixed sleeps
    ("time.sleep(", re.compile(r"\btime\.sleep\s*\(")),
    ("asyncio.sleep(", re.compile(r"\basyncio\.sleep\s*\(")),
    ("waitForTimeout(", re.compile(r"\bwaitForTimeout\s*\(")),
    ("wait_for_timeout(", re.compile(r"\bwait_for_timeout\s*\(")),
    ("Thread.sleep(", re.compile(r"\bThread\.sleep\s*\(")),
    ("thread::sleep(", re.compile(r"\b(?:std::)?thread::sleep\s*\(")),
    ("tokio::time::sleep(", re.compile(r"\btokio::time::sleep\s*\(")),
    ("time.Sleep(", re.compile(r"\btime\.Sleep\s*\(")),
    # Python skips / xfails
    ("@pytest.mark.skip", re.compile(r"@pytest\.mark\.skip(?:if)?\b")),
    ("@pytest.mark.xfail", re.compile(r"@pytest\.mark\.xfail\b")),
    ("pytest.skip(", re.compile(r"\bpytest\.skip\s*\(")),
    ("pytest.xfail(", re.compile(r"\bpytest\.xfail\s*\(")),
    ("@unittest.skip", re.compile(r"@(?:unittest\.)?skip(?:If|Unless)?\b")),
    # JS/TS skips, fixme, fail, and focus (.only)
    ("test.skip(", re.compile(r"\btest\.skip\s*\(")),
    ("it.skip(", re.compile(r"\bit\.skip\s*\(")),
    ("describe.skip(", re.compile(r"\bdescribe\.skip\s*\(")),
    ("test.fixme(", re.compile(r"\btest\.fixme\s*\(")),
    ("test.fail(", re.compile(r"\btest\.fail\s*\(")),
    ("xit/xtest/xdescribe(", re.compile(r"\b(?:xit|xtest|xdescribe)\s*\(")),
    ("it.only(", re.compile(r"\bit\.only\s*\(")),
    ("test.only(", re.compile(r"\btest\.only\s*\(")),
    ("describe.only(", re.compile(r"\bdescribe\.only\s*\(")),
    ("fit/fdescribe(", re.compile(r"\b(?:fit|fdescribe)\s*\(")),
    # Go / Java / Rust skips & ignores
    ("t.Skip(", re.compile(r"\bt\.Skip(?:f|Now)?\s*\(")),
    ("@Disabled", re.compile(r"@Disabled\b")),
    ("@Ignore", re.compile(r"@Ignore\b")),
    ("#[ignore]", re.compile(r"#\s*\[\s*ignore(?:\s*=|\s*\])")),
    # Vacuous assertions & early bare return in tests
    ("assert True", re.compile(r"^\s*assert\s+True\s*$")),
    ("expect(true).toBe(true)", re.compile(r"\bexpect\s*\(\s*true\s*\)\s*\.\s*toBe\s*\(\s*true\s*\)")),
    ("early return in test", re.compile(r"^\s*return(?:\s+None)?\s*;?\s*$")),
)

WORKFLOW_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("|| true", re.compile(r"(?:\|\|\s*(?:true|:)\b|;\s*true\s*$)")),
    ("continue-on-error: true", re.compile(r"\bcontinue-on-error\s*:\s*true\b", re.I)),
    ("allow_failure: true", re.compile(r"\ballow_failure\s*:\s*true\b", re.I)),
    ("if: false", re.compile(r"^\s*(?:-\s+)?if\s*:\s*['\"]?(?:\$\{\{\s*)?false(?:\s*\}\})?['\"]?\s*$", re.I)),
    ("when: never", re.compile(r"^\s*(?:-\s+)?when\s*:\s*never\b", re.I)),
    ("--reruns", re.compile(r"--reruns(?:=|\s+)[1-9]\d*\b")),
    ("--retries", re.compile(r"--retries(?:=|\s+)[1-9]\d*\b")),
    ("test exclusion filter", re.compile(r"(?:\s-k\s+['\"]?[^'\"]*\bnot\b|--ignore(?:=|\s+)|--deselect(?:=|\s+)|--grep-invert\b|\s-E\s+['\"]?[^'\"]*\bnot\b)")),
)

CONFIG_EXCLUSION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("test exclusion config", re.compile(r"(?:\bexclude\s*:\s*\[|\btestPathIgnorePatterns\s*:|\btestIgnore\s*:|\s-k\s+['\"]?[^'\"]*\bnot\b|--ignore(?:=|\s+)|--deselect(?:=|\s+))")),
)

RETRY_VALUE_RE = re.compile(
    r"(?:\bretries\s*[:=]\s*(\d+)|\b--reruns(?:=|\s+)(\d+)|\b--retries(?:=|\s+)(\d+)|\bflaky[-_]?runs\s*[:=]\s*(\d+))",
    re.I,
)

# Tolerance & precision extractors
TOLERANCE_FLOAT_RE = re.compile(
    r"\b(?:abs|rel|abs_tol|rel_tol|delta|atol|rtol)\s*=\s*([0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)"
)
CLOSE_TO_DIGITS_RE = re.compile(
    r"(?:\btoBeCloseTo\s*\([^,\n]+,\s*(\d+)\s*\)|\bplaces\s*=\s*(\d+))"
)

# Multi-language assertion, STRICT assertion, & test-definition counters
ASSERTION_PATTERNS: dict[str, re.Pattern[str]] = {
    "py": re.compile(
        r"(?:^\s*assert\b|\bself\.assert[A-Z]\w*\s*\(|\bpytest\.raises\s*\(|\bpytest\.warns\s*\(|\bexpect\s*\()",
    ),
    "js": re.compile(
        r"(?:\bexpect\s*\(|\bassert(?:\.\w+)?\s*\()",
    ),
    "go": re.compile(
        r"(?:\bt\.(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)\s*\(|\b(?:require|assert)\.[A-Z]\w*\s*\()",
    ),
    "java": re.compile(
        r"(?:\bassert[A-Z]\w*\s*\(|\bAssertions\.\w+\s*\(|\bassertThat\s*\(|\bverify\s*\()",
    ),
    "rs": re.compile(
        r"(?:\bassert(?:_eq|_ne)?!\s*\(|\bdebug_assert(?:_eq|_ne)?!\s*\()",
    ),
}

STRICT_ASSERTION_PATTERNS: dict[str, re.Pattern[str]] = {
    "py": re.compile(
        r"(?:^\s*assert\b[^\n]*(?:==|!=|<=|>=|<|>|\bin\b|\bis\b)|\bself\.assert(?:Equal|NotEqual|AlmostEqual|In|NotIn|Raises|DictEqual|ListEqual|CountEqual|Regex)\s*\(|\bpytest\.raises\s*\()",
    ),
    "js": re.compile(
        r"(?:\.(?:toBe|toEqual|toStrictEqual|toHaveLength|toContain|toMatch|toThrow|toHaveBeenCalledWith|toBeCloseTo)\s*\(|\bassert\.(?:strictEqual|deepStrictEqual|equal|deepEqual)\s*\()",
    ),
    "go": re.compile(
        r"(?:\b(?:require|assert)\.(?:Equal|NotEqual|NoError|Error|Contains|Len|Exactly)\s*\()",
    ),
    "java": re.compile(
        r"(?:\b(?:assertEquals|assertNotEquals|assertSame|assertArrayEquals|assertThrows)\s*\(|\bassertThat\s*\([^\n]*\)\.(?:isEqualTo|contains|hasSize))",
    ),
    "rs": re.compile(
        r"(?:\b(?:assert_eq|assert_ne|debug_assert_eq|debug_assert_ne)!\s*\(|\bassert!\s*\([^\n]*(?:==|!=|<=|>=|<|>))",
    ),
}

TEST_DEF_PATTERNS: dict[str, re.Pattern[str]] = {
    "py": re.compile(r"^\s*(?:async\s+)?def\s+test_\w+\s*\("),
    "js": re.compile(r"^\s*(?:test|it)\s*\("),
    "go": re.compile(r"^\s*func\s+Test\w*\s*\("),
    "java": re.compile(r"^\s*@Test\b"),
    "rs": re.compile(r"^\s*#\[(?:tokio::|async_std::)?test\b"),
}


def _lang_for_test_file(file_path: str) -> str:
    low = file_path.lower()
    if low.endswith(".py"):
        return "py"
    if low.endswith(".go"):
        return "go"
    if low.endswith((".java", ".kt")):
        return "java"
    if low.endswith(".rs"):
        return "rs"
    return "js"


def _strip_comment(line: str, is_hash_comment: bool) -> str:
    stripped = line.lstrip()
    if not stripped:
        return ""
    if is_hash_comment:
        if stripped.startswith("#"):
            return ""
        in_single = False
        in_double = False
        for idx, ch in enumerate(stripped):
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == "#" and not in_single and not in_double:
                return stripped[:idx]
        return stripped
    if stripped.startswith(("//", "/*", "*")):
        return ""
    idx = stripped.find("//")
    if idx > 0 and stripped[idx - 1] != ":":
        return stripped[:idx]
    return stripped


def _added_lines(old_text: str, new_text: str) -> list[str]:
    if not old_text:
        return new_text.splitlines()
    old_counts = Counter(line.strip() for line in old_text.splitlines())
    added: list[str] = []
    for line in new_text.splitlines():
        key = line.strip()
        if old_counts[key] > 0:
            old_counts[key] -= 1
        else:
            added.append(line)
    return added


def _extract_edit_pairs(tool_name: str, tool_input: dict[str, Any]) -> list[tuple[str, str]]:
    if tool_name == "Write":
        content = tool_input.get("content")
        return [("", content)] if isinstance(content, str) else []
    if tool_name == "MultiEdit":
        edits = tool_input.get("edits")
        if not isinstance(edits, list):
            return []
        pairs: list[tuple[str, str]] = []
        for item in edits:
            if isinstance(item, dict):
                old_s = item.get("old_string")
                new_s = item.get("new_string")
                if isinstance(new_s, str):
                    pairs.append((old_s if isinstance(old_s, str) else "", new_s))
        return pairs
    new_s = tool_input.get("new_string")
    if isinstance(new_s, str):
        old_s = tool_input.get("old_string")
        return [(old_s if isinstance(old_s, str) else "", new_s)]
    content = tool_input.get("content")
    if isinstance(content, str):
        return [("", content)]
    return []


def _count_matches(text: str, pattern: re.Pattern[str], is_hash_comment: bool) -> int:
    total = 0
    for raw in text.splitlines():
        code = _strip_comment(raw, is_hash_comment)
        if not code:
            continue
        total += len(pattern.findall(code))
    return total


def _max_retry_value(text: str, is_hash_comment: bool) -> int:
    best = 0
    for raw in text.splitlines():
        code = _strip_comment(raw, is_hash_comment)
        if not code:
            continue
        for m in RETRY_VALUE_RE.finditer(code):
            for grp in m.groups():
                if grp is not None:
                    best = max(best, int(grp))
    return best


def _extract_tolerance_bounds(text: str, is_hash_comment: bool) -> tuple[float, int | None]:
    """Return (max_tolerance_float, min_precision_digits)."""
    max_tol = 0.0
    min_digits: int | None = None
    for raw in text.splitlines():
        code = _strip_comment(raw, is_hash_comment)
        if not code:
            continue
        for m in TOLERANCE_FLOAT_RE.finditer(code):
            try:
                max_tol = max(max_tol, float(m.group(1)))
            except ValueError:
                pass
        for m in CLOSE_TO_DIGITS_RE.finditer(code):
            d_str = m.group(1) or m.group(2)
            if d_str is not None:
                d = int(d_str)
                min_digits = d if min_digits is None else min(min_digits, d)
    return max_tol, min_digits


def check_payload(payload: dict[str, Any]) -> str | None:
    tool_name = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return None

    file_path = tool_input.get("file_path") or tool_input.get("path") or ""
    if not isinstance(file_path, str):
        return None

    kind = classify_file(file_path)
    if kind is None:
        return None

    pairs = _extract_edit_pairs(tool_name, tool_input)
    if not pairs:
        return None

    is_hash = file_path.lower().endswith((".py", ".yml", ".yaml", ".toml", ".ini", ".cfg"))
    hits: list[str] = []

    def add_hit(label: str) -> None:
        if label not in hits:
            hits.append(label)

    # 1. Test files
    if kind == "test":
        lang = _lang_for_test_file(file_path)
        assert_re = ASSERTION_PATTERNS[lang]
        strict_re = STRICT_ASSERTION_PATTERNS[lang]
        test_re = TEST_DEF_PATTERNS[lang]

        old_asserts = new_asserts = 0
        old_strict = new_strict = 0
        old_tests = new_tests = 0
        has_old_context = False

        for old_s, new_s in pairs:
            for raw in _added_lines(old_s, new_s):
                code = _strip_comment(raw, is_hash)
                if not code:
                    continue
                for label, pattern in TEST_PATTERNS:
                    if pattern.search(code):
                        add_hit(label)
            if old_s:
                has_old_context = True
                old_asserts += _count_matches(old_s, assert_re, is_hash)
                new_asserts += _count_matches(new_s, assert_re, is_hash)
                old_strict += _count_matches(old_s, strict_re, is_hash)
                new_strict += _count_matches(new_s, strict_re, is_hash)
                old_tests += _count_matches(old_s, test_re, is_hash)
                new_tests += _count_matches(new_s, test_re, is_hash)

                old_tol, old_dig = _extract_tolerance_bounds(old_s, is_hash)
                new_tol, new_dig = _extract_tolerance_bounds(new_s, is_hash)
                if old_tol > 0.0 and new_tol > old_tol:
                    add_hit(f"loosened tolerance ({old_tol:g}->{new_tol:g})")
                if old_dig is not None and new_dig is not None and new_dig < old_dig:
                    add_hit(f"loosened precision ({old_dig}->{new_dig} digits)")

        if has_old_context and new_asserts < old_asserts:
            add_hit(f"deleted assertions ({old_asserts}->{new_asserts})")
        elif has_old_context and new_strict < old_strict:
            add_hit(f"weakened assertions ({old_strict}->{new_strict} strict)")
        if has_old_context and new_tests < old_tests:
            add_hit(f"deleted tests ({old_tests}->{new_tests})")

    # 2. CI workflows
    elif kind == "workflow":
        for old_s, new_s in pairs:
            for raw in _added_lines(old_s, new_s):
                code = _strip_comment(raw, is_hash_comment=True)
                if not code:
                    continue
                for label, pattern in WORKFLOW_PATTERNS:
                    if pattern.search(code):
                        add_hit(label)

    # 3. Runner configs
    elif kind == "config":
        for old_s, new_s in pairs:
            old_max = _max_retry_value(old_s, is_hash)
            new_max = _max_retry_value(new_s, is_hash)
            if new_max > old_max and new_max > 0:
                if old_s:
                    add_hit(f"inflated retries ({old_max}->{new_max})")
                else:
                    add_hit(f"retries={new_max}")
            for raw in _added_lines(old_s, new_s):
                code = _strip_comment(raw, is_hash)
                if not code:
                    continue
                for label, pattern in CONFIG_EXCLUSION_PATTERNS:
                    if pattern.search(code):
                        add_hit(label)

    if not hits:
        return None

    display = Path(file_path.replace("\\", "/")).name
    joined = ", ".join(f"`{h}`" for h in hits)
    return (
        f"greenlight Rule #2: {display} introduced {joined} — keep 0 deleted/weakened "
        "assertions, 0 early returns, 0 loosened tolerances, 0 skips/.only/exclusions, "
        "0 masked/disabled CI tests, 0 inflated retries, and 0 fixed sleeps."
    )


def main(stdin_text: str | None = None) -> int:
    try:
        raw = sys.stdin.read() if stdin_text is None else stdin_text
        if not raw or not raw.strip():
            return 0
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            return 0
        reminder = check_payload(payload)
        if reminder:
            block_mode = os.environ.get("GREENLIGHT_GUARDRAIL_BLOCK", "").strip().lower() in {
                "1",
                "true",
                "yes",
            }
            output: dict[str, Any] = {
                "hookSpecificOutput": {
                    "hookEventName": "PostToolUse",
                    "additionalContext": reminder,
                }
            }
            if block_mode:
                output["decision"] = "block"
                output["reason"] = reminder
            print(json.dumps(output))
    except Exception:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
