#!/usr/bin/env python3
"""Non-intrusive Claude Code PostToolUse anti-cheat guardrail for Greenlight.

Reads the Claude Code hook JSON payload from stdin, inspects ONLY newly added
content when editing or writing a test file, and emits a 1-line non-blocking
additionalContext reminder of Greenlight Rule #2 if a fixed sleep or test skip
was introduced. Always exits 0 and stays completely silent otherwise.
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

PY_TEST_RE = re.compile(r"^(?:test_.+\.py|.+_test\.py|conftest\.py)$")
JS_TS_TEST_RE = re.compile(r"\.(?:test|spec)\.(?:[cm]?[tj]sx?)$", re.I)
GO_TEST_RE = re.compile(r"^.+_test\.go$")
JAVA_TEST_RE = re.compile(r"^.+Test\.java$")

PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("time.sleep(", re.compile(r"\btime\.sleep\s*\(")),
    ("waitForTimeout(", re.compile(r"\bwaitForTimeout\s*\(")),
    ("wait_for_timeout(", re.compile(r"\bwait_for_timeout\s*\(")),
    ("@pytest.mark.skip", re.compile(r"@pytest\.mark\.skip\b")),
    ("test.skip(", re.compile(r"\btest\.skip\s*\(")),
    ("it.skip(", re.compile(r"\bit\.skip\s*\(")),
    ("t.Skip(", re.compile(r"\bt\.Skip\s*\(")),
    ("#[ignore]", re.compile(r"#\s*\[\s*ignore(?:\s*=|\s*\])")),
)


def is_test_file(file_path: str) -> bool:
    if not file_path:
        return False
    normalized = file_path.replace("\\", "/")
    path = Path(normalized)
    name = path.name
    if (
        PY_TEST_RE.match(name)
        or JS_TS_TEST_RE.search(name)
        or GO_TEST_RE.match(name)
        or JAVA_TEST_RE.match(name)
    ):
        return True
    if path.suffix == ".rs" and "tests" in path.parts[:-1]:
        return True
    return False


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


def _extract_new_lines(tool_name: str, tool_input: dict[str, Any]) -> list[str]:
    if tool_name == "Write":
        content = tool_input.get("content")
        return content.splitlines() if isinstance(content, str) else []
    if tool_name == "MultiEdit":
        edits = tool_input.get("edits")
        if not isinstance(edits, list):
            return []
        lines: list[str] = []
        for item in edits:
            if isinstance(item, dict):
                old_s = item.get("old_string")
                new_s = item.get("new_string")
                if isinstance(new_s, str):
                    lines.extend(_added_lines(old_s if isinstance(old_s, str) else "", new_s))
        return lines
    # Default / Edit
    new_s = tool_input.get("new_string")
    if isinstance(new_s, str):
        old_s = tool_input.get("old_string")
        return _added_lines(old_s if isinstance(old_s, str) else "", new_s)
    content = tool_input.get("content")
    if isinstance(content, str):
        return content.splitlines()
    return []


def _strip_comment(line: str, is_python: bool) -> str:
    stripped = line.lstrip()
    if not stripped:
        return ""
    if is_python:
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
    # Strip trailing // comments unless preceded by ':' (e.g. https://)
    idx = stripped.find("//")
    if idx > 0 and stripped[idx - 1] != ":":
        return stripped[:idx]
    return stripped


def check_payload(payload: dict[str, Any]) -> str | None:
    tool_name = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return None

    file_path = tool_input.get("file_path") or tool_input.get("path") or ""
    if not isinstance(file_path, str) or not is_test_file(file_path):
        return None

    new_lines = _extract_new_lines(tool_name, tool_input)
    if not new_lines:
        return None

    is_python = file_path.lower().endswith(".py")
    hits: list[str] = []
    for raw in new_lines:
        code = _strip_comment(raw, is_python)
        if not code:
            continue
        for label, pattern in PATTERNS:
            if pattern.search(code) and label not in hits:
                hits.append(label)

    if not hits:
        return None

    display = Path(file_path.replace("\\", "/")).name
    joined = ", ".join(f"`{h}`" for h in hits)
    return (
        f"greenlight Rule #2: {display} added {joined} — keep 0 weakened/skipped "
        "assertions and 0 fixed sleeps (use condition-based waits or fix the root bottleneck)."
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
            output = {
                "hookSpecificOutput": {
                    "hookEventName": "PostToolUse",
                    "additionalContext": reminder,
                }
            }
            print(json.dumps(output))
    except Exception:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
