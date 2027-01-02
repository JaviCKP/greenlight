#!/usr/bin/env python3
"""Zero-dependency static test-suite speed & flakiness auditor for Greenlight.

Walks test files across Python, TypeScript/JavaScript, Go, Java, C#, C++, Rust, PHP, Dart, Elixir, and Ruby using
Python's standard library only, reporting concrete speed/flakiness antipatterns
with file:line, rule, severity, and a 1-line fix, plus a Vitest `isolate: false`
partition map for JS/TS suites.

Usage:
    python scripts/audit_tests.py [path] [--json] [--strict]
"""

from __future__ import annotations

import argparse
import ast
import io
import json
import os
import re
import sys
import time
import tokenize
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

if __package__:
    from . import greenlight_config
else:
    import greenlight_config

IGNORE_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "dist",
        "build",
        "out",
        "target",
        "__pycache__",
        ".next",
        ".nuxt",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".turbo",
        ".tox",
        ".nox",
        ".gradle",
        "vendor",
        "coverage",
        "htmlcov",
    }
)

MAX_READ_BYTES = 1024 * 1024

JS_TS_TEST_RE = re.compile(
    r"(?:(?:\.(?:test|spec)|[-_]test)\.(?:[cm]?[tj]sx?)$|^test(?:[-_].+)?\.(?:[cm]?[tj]sx?)$)",
    re.I,
)
PY_TEST_RE = re.compile(r"^(?:test_.+\.py|.+_test\.py|conftest\.py)$")
GO_TEST_RE = re.compile(r"^.+_test\.go$")
JAVA_TEST_RE = re.compile(r"^.+Test\.(?:java|kt)$")
PHP_TEST_RE = re.compile(r"^.+Test\.php$")
RUBY_TEST_RE = re.compile(r"^(?:.+_(?:spec|test)|test_.+)\.rb$")
SCALA_TEST_RE = re.compile(r"^.+?(?:Spec|Test|Suite)\.scala$")
SWIFT_TEST_RE = re.compile(r"^.+?Tests?\.swift$")

REGISTRY_IDENT_RE = re.compile(
    r"(?:registr(?:y|ies)|tools?|actions?|apps?|tables?|columns?|components?|routes?|endpoints?)",
    re.I,
)

# Regex rules for non-Python files (run on comment-stripped text)
# Only a numeric first argument is a delay. Cypress also accepts aliases and arrays.
JS_CYPRESS_WAIT_RE = re.compile(r"\bcy\.wait\s*\(\s*[0-9](?:_?[0-9])*(?:\.[0-9](?:_?[0-9])*)?\s*[,)]")
JS_FIXED_SLEEP_RE = re.compile(r"\b(?:waitForTimeout|wait_for_timeout)\s*\(|" + JS_CYPRESS_WAIT_RE.pattern)
# Promise-wrapped and timers/promises fixed sleeps. Only a positive numeric
# literal delay counts; setTimeout(r, 0) is a macrotask yield, not a sleep.
JS_PROMISE_SLEEP_RE = re.compile(
    r"\bnew\s+Promise\s*\([^;]{0,300}?\bsetTimeout\s*\(\s*[\w$]+\s*,\s*[1-9][\d_]*\s*[,)]",
    re.S,
)
JS_TIMERS_PROMISES_IMPORT_RE = re.compile(
    r"(?:from\s*['\"](?:node:)?timers/promises['\"]|require\s*\(\s*['\"](?:node:)?timers/promises['\"]\s*\))"
)
JS_FAKE_TIMERS_RE = re.compile(
    r"\b(?:vi|jest|sinon)\.useFakeTimers\s*\(|\buseFakeTimers\s*\(|\bmock\.timers\.enable\s*\("
)
JS_BROWSER_LAUNCH_RE = re.compile(r"\b(?:chromium|firefox|webkit)\.launch\s*\(")
JS_VITEST_MOCK_RE = re.compile(
    r"\b(?:vi\.(?:mock|doMock|resetModules|stubEnv|stubGlobal)|jest\.mock)\s*\("
)
VITEST_CONFIG_FILE_RE = re.compile(
    r"^(?:vitest|vite)\.(?:config|workspace)\.(?:[cm]?[tj]s)$", re.I
)
VITEST_BROWSER_PKG_RE = re.compile(
    r"@vitest/browser(?:-[a-z0-9-]+)?\b", re.I
)
VITEST_BROWSER_ENABLED_RE = re.compile(
    r"\bbrowser\s*:\s*\{(?:[^{}]|\{[^{}]*\})*\benabled\s*:\s*true\b",
    re.S,
)
JS_SKIP_RE = re.compile(
    r"\b(?:(?:test|it|describe|t)\.(?:skip|todo)|test\.(?:fixme|fail)|xit|xtest|xdescribe)\s*\("
)
JS_ONLY_RE = re.compile(r"\b(?:test|it|describe)\.only\s*\(")
# Shared with verify_integrity.py and guardrail_hook.py: the focus/skip markers that are
# not a `.only(` / `.skip(` call. An options object only counts in a test/it/describe/suite
# call on the same line (`test('x', { only: true }, fn)`), never as plain data; `fit(` /
# `fdescribe(` only count as Jasmine/Jest focus (see js_focus_names).
JS_TEST_CALL_RE = re.compile(r"\b(?:test|it|describe|suite)\s*\(")
JS_OPTIONS_ONLY_RE = re.compile(r"\{[^{}\n]*\bonly\s*:\s*true\b")
JS_OPTIONS_SKIP_RE = re.compile(r"\{[^{}\n]*\b(?:skip|todo)\s*:\s*(?:true\b|['\"`][^'\"`\n]+['\"`])")
JS_FOCUS_FN_RE = re.compile(r"(?<![.$\w])(fit|fdescribe)\s*\(")
JS_NODE_TEST_IMPORT_RE = re.compile(r"""\bfrom\s*['"]node:test['"]|\brequire\s*\(\s*['"]node:test['"]\s*\)""")
# A word every JS focus/skip marker contains (here and in verify_integrity.py): lines
# without one are not blanked.
JS_MARKER_HINT_RE = re.compile(r"\b(?:wait|waitForTimeout|wait_for_timeout|only|skip|todo|fixme|fail|fit|fdescribe|xit|xtest|xdescribe|pause|debugger)\b")
# The characters str.splitlines() breaks on: kept when string contents are blanked, so
# line numbers stay the same.
_LINE_BREAKS = frozenset("\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029")
JS_BRITTLE_COUNT_RE = re.compile(
    r"\bexpect\s*\(\s*([^)\n]+?)\.length\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*(\d+)\s*\)"
    r"|\bexpect\s*\(\s*([^)\n]+?)\s*\)\s*\.\s*toHaveLength\s*\(\s*(\d+)\s*\)"
    r"|\bassert\.(?:strictEqual|equal)\s*\(\s*([^,\n]+?)\.length\s*,\s*(\d+)\s*\)"
)

GO_PARALLEL_RE = re.compile(r"\bt\.Parallel\s*\(")
GO_SETENV_RE = re.compile(r"\bt\.Setenv\s*\(")
GO_SKIP_RE = re.compile(r"\bt\.Skip(?:f|Now)?\s*\(")
GO_SLEEP_RE = re.compile(r"\btime\.Sleep\s*\(")

JAVA_SLEEP_RE = re.compile(r"\bThread\.sleep\s*\(")
JAVA_DIRTIES_RE = re.compile(r"@DirtiesContext\b")
JAVA_SKIP_RE = re.compile(r"@(?:Disabled|Ignore)\b")

# Skip is a named argument inside a test attribute. Ignore may share a
# bracket pair with Test. An ordinary assignment or method call doesn't count.
CSHARP_SKIP_RE = re.compile(
    r"\[\s*(?:\w+\.)*(?:Fact|Theory)(?:Attribute)?(?=\s*\([^\[\]]*\bSkip\s*=(?!=))"
    r"|\[(?:[^\[\]]*,)?\s*(?:\w+\.)*Ignore(?:Attribute)?(?=\s*[\](,])"
    r"|\bAssert\.(?:Skip|Ignore)\s*\("
)
CSHARP_SLEEP_RE = re.compile(r"\b(?:Thread\.Sleep|Task\.Delay)\s*\(")

CPP_TEST_SUFFIXES = ("_test.cc", "_test.cpp", "_unittest.cc", "_unittest.cpp", "Test.cpp")
CPP_RAW_STRING_RE = re.compile(r'R"([^()\s\\]{0,16})\(')
CPP_SKIP_RE = re.compile(
    r"\b(?:TEST(?:_F|_P)?|TYPED_TEST)\s*\(\s*(?:\w+\s*,\s*)?DISABLED_"
    r"|\bGTEST_SKIP\s*\("
)
CPP_SLEEP_RE = re.compile(r"\b(?:std::this_thread::sleep_for|u?sleep)\s*\(")

RUST_IGNORE_RE = re.compile(r"#\s*\[\s*ignore(?:\s*=|\s*\])")
RUST_SLEEP_RE = re.compile(r"\b(?:(?:std::)?thread::sleep|tokio::time::sleep)\s*\(")

# PHPUnit skips/incompletes and Pest ->skip()/->todo() chains. Pest ->only() is a
# focus filter, counted separately like JS .only.
PHP_SKIP_RE = re.compile(
    r"(?:->|::)markTest(?:Skipped|Incomplete)\s*\(|->(?:skip|todo)\s*\("
)
PHP_ONLY_RE = re.compile(r"->only\s*\(")
# Global sleep()/usleep() only: not $sleep(), $x->sleep(), or Foo::sleep().
PHP_SLEEP_RE = re.compile(r"(?<![\w$>:-])\\?(?:sleep|usleep)\s*\(")
PHP_HEREDOC_RE = re.compile(r"<<<[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1[^\n]*\n")

# RSpec xit/xdescribe/xcontext and skip/pending; fit/fdescribe/fcontext and
# `focus: true` metadata are focus filters, counted separately like JS .only.
RUBY_SKIP_RE = re.compile(r"\b(?:xit|xdescribe|xcontext)\b|(?<![\w.])(?:skip|pending)(?=\s|\(|$)", re.M)
RUBY_ONLY_RE = re.compile(r"\b(?:fit|fdescribe|fcontext)\b|\bfocus:\s*true\b")
# Kernel.sleep and bare sleep, with or without parentheses: not obj.sleep.
RUBY_SLEEP_RE = re.compile(r"(?<![\w.])(?:Kernel\.)?sleep\s*\(|(?<![\w.])sleep\s+\d")

# ScalaTest ignore(...) / "x" ignore { } / .ignore and MUnit @Ignore / .ignore tag.
SCALA_SKIP_RE = re.compile(r"\bignore\s*\(|\bignore\s+in\b|\bignore\s*\{|\.ignore\b|@Ignore\b")
SCALA_SLEEP_RE = re.compile(r"\bThread\.sleep\s*\(")

# XCTest XCTSkip / XCTSkipUnless and Swift Testing @Test(.disabled(...)).
SWIFT_SKIP_RE = re.compile(r"\bXCTSkip(?:Unless|If)?\s*\(|@Test\s*\([^)]*\.disabled\b")
SWIFT_SLEEP_RE = re.compile(r"\b(?:Thread|Task)\.sleep\s*\(|(?<![\w.])usleep\s*\(")

# Interactive stops left from debugging: a headless run waits there until its timeout.
# Matched on code without comments and strings, here and in guardrail_hook.py.
DEBUG_TRAP_RE = {
    "py": re.compile(r"(?<!\w)(?:breakpoint|(?:pdb|ipdb|pudb)\.set_trace|page\.pause)(?=[ \t]*\()"),
    "js": re.compile(r"\bpage\.pause(?=\s*\()|(?<![\w$])debugger(?=[ \t]*(?:[;}]|$))", re.M),
}
# What can stand before a `debugger` statement on its line. Anything else makes it a
# property, or a part of a regular expression such as /debugger;/.
JS_BEFORE_STATEMENT_RE = re.compile(r"(?:^|[;{}):]|\belse|\bdo)\s*$")

# Fallback regexes for Python files with syntax errors
PY_FALLBACK_SLEEP_RE = re.compile(
    r"\b(?:time\.sleep|asyncio\.sleep|wait_for_timeout)\s*\("
)
PY_FALLBACK_SUBPROC_RE = re.compile(
    r"\bsubprocess\.Popen\s*\(|\bsubprocess\.run\s*\(\s*[\[(]\s*sys\.executable\b"
)
PY_FALLBACK_BROWSER_RE = re.compile(r"\b(?:chromium|firefox|webkit)\.launch\s*\(")
PY_FALLBACK_SKIP_RE = re.compile(
    r"@pytest\.mark\.(?:skip|skipif|xfail)\b|\bpytest\.(?:skip|xfail)\s*\("
    r"|@(?:unittest\.)?(?:skip|skipIf|skipUnless|expectedFailure)\b"
    r"|\.skipTest\s*\(|\braise\s+(?:\w+\.)*SkipTest\b"
)

# Shared with the edit hook. Keep these language-specific: assert(true) in
# Python, for example, checks a variable rather than the boolean literal.
VACUOUS_ASSERTION_RE = {
    "py": re.compile(r"(?m)^[ \t]*assert[ \t]+True[ \t]*(?=$|[,;])|\bself\.assertTrue\s*\(\s*True\s*\)"),
    "js": re.compile(
        r"\bexpect\s*\(\s*true\s*\)\s*\.\s*(?:to(?:Be|Equal)\s*\(\s*true\s*\)|toBeTruthy\s*\(\s*\))"
        r"|\bassert(?:\.ok)?\s*\(\s*true\s*\)"
    ),
    "go": re.compile(r"\b(?:assert|require)\.True\s*\(\s*t\s*,\s*true\s*\)"),
    "rs": re.compile(r"\b(?:debug_)?assert!\s*\(\s*true\s*\)"),
    "java": re.compile(r"\bassertTrue\s*\(\s*true\s*\)"),
    "cs": re.compile(r"\bAssert\.(?:Is)?True\s*\(\s*true\s*\)"),
    "cpp": re.compile(r"\b(?:EXPECT|ASSERT)_TRUE\s*\(\s*true\s*\)"),
    "php": re.compile(r"(?:->|::)assertTrue\s*\(\s*true\s*\)|\bexpect\s*\(\s*true\s*\)\s*->toBeTrue\s*\(\s*\)"),
}


@dataclass
class Finding:
    rule: str
    severity: str
    file: str
    line: int
    message: str
    fix: str


def _vacuous_assertion(rel_path: str, line: int) -> Finding:
    return Finding(
        "vacuous-assertion", "medium", rel_path, line,
        "This assertion checks a literal true value and always passes.",
        "Assert the result of the operation or an observable side effect.",
    )


def _rust_integration_file(path: Path, root: Path | None) -> bool:
    if root is None:
        return "tests" in path.parts[:-1]
    try:
        relative = path.relative_to(root)
    except ValueError:
        return "tests" in path.parts[:-1]
    if "tests" in relative.parts[:-1]:
        return True
    # Auditing tests/ or tests/cart.rs makes tests/ itself the display root.
    # Do not cross a crate or repository boundary just because it lives under tests/.
    if root.name != "tests":
        return False
    return not any(
        (root / parent / "Cargo.toml").exists() or (root / parent / ".git").exists()
        for parent in relative.parents
    )


def classify_test_file(path: Path, root: Path | None = None) -> str | None:
    """Return stack tag ('python', 'js_ts', 'go', 'java', 'csharp', 'cpp', 'rust', 'php', 'dart', 'elixir', 'ruby', 'scala', 'swift') for test files."""
    name = path.name
    if PY_TEST_RE.match(name):
        return "python"
    if JS_TS_TEST_RE.search(name):
        return "js_ts"
    if GO_TEST_RE.match(name):
        return "go"
    if JAVA_TEST_RE.match(name):
        return "java"
    if name.endswith(("Test.cs", "Tests.cs")):
        return "csharp"
    if name.endswith(CPP_TEST_SUFFIXES):
        return "cpp"
    if name.endswith("_test.dart"):
        return "dart"
    if name.endswith("_test.exs"):
        return "elixir"
    if PHP_TEST_RE.match(name):
        return "php"
    if RUBY_TEST_RE.match(name):
        return "ruby"
    if SCALA_TEST_RE.match(name):
        return "scala"
    if SWIFT_TEST_RE.match(name):
        return "swift"
    if path.suffix == ".rs" and _rust_integration_file(path, root):
        return "rust"
    return None


def _safe_read(path: Path) -> str:
    try:
        if path.stat().st_size > MAX_READ_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""

_RUST_CFG_TEST_RE = re.compile(
    r"#\s*\[\s*cfg\s*\(\s*(?:test\b|all\s*\([^)]*\btest\b)"
)
_RUST_RAW_STR_RE = re.compile(r'b?r(#*)"')
_RUST_CHAR_LIT_RE = re.compile(
    r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\])'"
)
_RUST_ITEM_RE = re.compile(
    r"(?:\s|#\s*\[[^\]]*\]|\b(?:pub(?:\s*\([^)]*\))?|async|unsafe|const|extern(?:\s+\w+)?)\b)*"
    r"\b(?:mod|fn)\b[^;{]*"
)


def _mask_rust(text: str, *, fallback_on_unclosed_raw: bool = False) -> str:
    """Blank Rust comments, strings, raw strings and char/byte literals.

    Newlines and length are preserved, so offsets and line numbers in the
    masked text match the original. Lifetimes ('a, 'static) stay as code.
    Block comments nest, as they do in Rust.
    """
    out = list(text)
    i, n = 0, len(text)

    def blank(a: int, b: int) -> None:
        for j in range(a, min(b, n)):
            if out[j] not in _LINE_BREAKS:
                out[j] = " "

    while i < n:
        ch = text[i]
        two = text[i:i + 2]
        if two == "//":
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(i, j); i = j
        elif two == "/*":
            depth, j = 1, i + 2
            while j < n and depth:
                if text[j:j + 2] == "/*":
                    depth += 1; j += 2
                elif text[j:j + 2] == "*/":
                    depth -= 1; j += 2
                else:
                    j += 1
            blank(i, j); i = j
        elif ch == '"' or (ch == "b" and text[i + 1:i + 2] == '"'
                           and not (i and (text[i - 1].isalnum() or text[i - 1] == "_"))):
            j = i + 2 if ch == "b" else i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                elif text[j] == '"':
                    j += 1; break
                else:
                    j += 1
            blank(i, j); i = j
        elif ch in ("r", "b") and not (i and (text[i - 1].isalnum() or text[i - 1] == "_")) and (m := _RUST_RAW_STR_RE.match(text, i)):
            hashes = m.group(1)
            end = text.find('"' + hashes, m.end())
            if end < 0 and fallback_on_unclosed_raw:
                # Preserve the previous best-effort scan for incomplete Rust snippets.
                return _strip_c_style_comments(text, blank_strings=True)
            j = n if end < 0 else end + 1 + len(hashes)
            blank(i, j); i = j
        elif ch == "'" or (ch == "b" and text[i + 1:i + 2] == "'"):
            # Char/byte literal ('{', '\\n', b'x') vs lifetime ('a, 'static):
            # a literal closes with a quote after one char or an escape.
            start = i + 1 if ch == "b" else i
            m2 = _RUST_CHAR_LIT_RE.match(text, start)
            if m2:
                blank(i, m2.end()); i = m2.end()
            else:
                i += 1
        else:
            i += 1
    return "".join(out)


def extract_rust_cfg_test_spans(text: str) -> list[tuple[int, str]]:
    """(1-based start line, span text) for each #[cfg(test)] mod/fn block.

    Compound #[cfg(all(test, ...))] counts. The span runs from the attribute
    to the brace-balanced end of the item it annotates; a `mod x;` without a
    body has no span. Spans nested inside another span are not repeated.
    """
    if "cfg" not in text or "test" not in text:
        return []
    masked = _mask_rust(text)
    spans: list[tuple[int, str]] = []
    covered_until = -1
    for m in _RUST_CFG_TEST_RE.finditer(masked):
        if m.start() < covered_until:
            continue
        # End of the attribute, then the item: skip further attributes and
        # visibility/async/unsafe qualifiers up to mod/fn and its body brace.
        depth, j = 0, m.start()
        while j < len(masked):
            if masked[j] == "[":
                depth += 1
            elif masked[j] == "]":
                depth -= 1
                if depth == 0:
                    j += 1; break
            j += 1
        item = _RUST_ITEM_RE.match(masked, j)
        if not item or item.end() >= len(masked) or masked[item.end()] != "{":
            continue
        depth, k = 0, item.end()
        while k < len(masked):
            if masked[k] == "{":
                depth += 1
            elif masked[k] == "}":
                depth -= 1
                if depth == 0:
                    k += 1; break
            k += 1
        covered_until = k
        spans.append((text.count("\n", 0, m.start()) + 1, text[m.start():k]))
    return spans


def rust_cfg_test_masked(text: str) -> str | None:
    """The file with everything outside #[cfg(test)] spans blanked.

    Line numbers match the original. None when there is no span.
    """
    spans = extract_rust_cfg_test_spans(text)
    if not spans:
        return None
    keep = [False] * len(text)
    # Re-derive offsets: spans come in order, search each from the last end.
    pos = 0
    for _, span in spans:
        start = text.find(span, pos)
        if start < 0:
            continue
        for j in range(start, start + len(span)):
            keep[j] = True
        pos = start + len(span)
    return "".join(
        ch if keep[i] or ch in _LINE_BREAKS else " " for i, ch in enumerate(text)
    )


def _strip_c_style_comments(
    text: str, *, blank_strings: bool = False, cpp: bool = False, php: bool = False, dart: bool = False, ruby: bool = False,
    jvm_suffix: str = "",
) -> str:
    """Replace // and /* */ comments with spaces while preserving newlines and string literals.

    With ``blank_strings``, the contents of string literals become spaces too (the quotes and
    every line break stay), so a pattern can no longer match inside a string or a test name.
    With ``jvm_suffix``, mask text blocks but keep Kotlin template expressions as code.
    With ``php``, ``#`` comments (but not ``#[Attribute]``), multi-line quoted strings, and
    heredoc/nowdoc bodies are handled the PHP way. With ``ruby``, ``#`` comments and
    ``=begin``/``=end`` blocks are stripped and ``//`` is not a comment.
    """
    out: list[str] = []
    n = len(text)
    i = 0
    in_str: str | None = None
    # A Kotlin string template temporarily returns to code. Inner braces
    # resume code; the closing template brace resumes the string delimiter.
    templates: list[str | None] = []

    def keep(c: str) -> str:
        return " " if blank_strings and c not in _LINE_BREAKS else c

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if in_str is not None:
            if jvm_suffix == ".kt" and in_str.startswith('"') and ch == "$" and nxt == "{":
                templates.append(in_str)
                in_str = None
                out.append("${")
                i += 2
                continue
            if in_str == '"""' and text.startswith(in_str, i):
                out.append(in_str)
                in_str = None
                i += 3
                continue
            if ch == "\\" and i + 1 < n and not (jvm_suffix == ".kt" and in_str == '"""'):
                out.append(keep(ch))
                out.append(keep(text[i + 1]))
                i += 2
                continue
            if ch == in_str:
                out.append(ch)
                in_str = None
            elif ch == "\n" and in_str not in ("`", '"""') and not php and not ruby:
                out.append(ch)
                in_str = None
            else:
                out.append(keep(ch))
            i += 1
            continue

        if jvm_suffix and text.startswith('"""', i):
            in_str = '"""'
            out.append(in_str)
            i += 3
            continue
        if templates:
            if ch == "{":
                templates.append(None)
            elif ch == "}":
                in_str = templates.pop()

        if dart and (ch in "'\"" or (ch == "r" and nxt in {"'", '"'})):
            # Dart raw strings ignore backslash escapes. Triple quotes span lines.
            raw = ch == "r"
            if raw:
                out.append(ch)
                i += 1
            quote = text[i]
            delimiter = quote * 3 if text.startswith(quote * 3, i) else quote
            out.append(delimiter)
            i += len(delimiter)
            while i < n and not text.startswith(delimiter, i):
                if not raw and text[i] == "\\" and i + 1 < n:
                    out.append(keep(text[i]))
                    i += 1
                out.append(keep(text[i]))
                i += 1
            if i < n:
                out.append(delimiter)
                i += len(delimiter)
            continue

        if cpp and ch == "'" and i and text[i - 1].isdigit() and nxt.isdigit():
            # Decimal digit separator, e.g. 1'000.
            out.append(ch)
            i += 1
            continue

        if cpp and ch == "R" and nxt == '"':
            # C++ raw strings can contain both unescaped quotes and newlines.
            raw = CPP_RAW_STRING_RE.match(text, i)
            if raw:
                terminator = ")" + raw[1] + '"'
                end = text.find(terminator, raw.end())
                if end != -1:
                    end += len(terminator)
                    out.extend(keep(c) for c in text[i:end])
                    i = end
                    continue

        if php and ch == "<":
            heredoc = PHP_HEREDOC_RE.match(text, i)
            if heredoc:
                label = heredoc[2]
                end_match = re.search(
                    rf"(?m)^[ \t]*{re.escape(label)}\b[^\n]*(?:\n|$)", text[heredoc.end():]
                )
                end = heredoc.end() + end_match.end() if end_match else n
                out.extend(keep(c) for c in text[i:end])
                i = end
                continue

        if ch in {"'", '"', "`"}:
            in_str = ch
            out.append(ch)
            i += 1
            continue

        if ruby and (i == 0 or text[i - 1] == "\n") and text.startswith("=begin", i):
            end_match = re.search(r"(?m)^=end\b[^\n]*(?:\n|$)", text[i:])
            end = i + end_match.end() if end_match else n
            out.extend("\n" if c in _LINE_BREAKS else " " for c in text[i:end])
            i = end
            continue

        if (php and ch == "#" and nxt != "[") or (ruby and ch == "#"):
            out.append(" ")
            i += 1
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue

        if not ruby and ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue

        if not ruby and ch == "/" and nxt == "*":
            out.append("  ")
            depth = 1
            i += 2
            while i < n and depth:
                if dart and text.startswith("/*", i):
                    depth += 1
                    out.append("  ")
                    i += 2
                    continue
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    depth -= 1
                    continue
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def js_focus_names(text: str, *, precleaned: bool = False) -> frozenset[str]:
    """Which of `fit` / `fdescribe` are Jasmine/Jest focus in this file.

    None in a file that imports `node:test` (which has neither), and not one the file
    defines itself (`const fit = ...`, `function fit(...)`). ``precleaned``: ``text``
    already went through _strip_c_style_comments.
    """
    code = text if precleaned else _strip_c_style_comments(text)
    if JS_NODE_TEST_IMPORT_RE.search(code):
        return frozenset()
    return frozenset(
        name for name in ("fit", "fdescribe")
        if not re.search(rf"\b(?:const|let|var|function)\s+{name}\b", code)
    )


def js_marker_code(line: str) -> str:
    """One line with its string contents blanked, to look for focus/skip markers in.

    Line by line, so a quote the scanner misreads (a backtick in a regex literal) blanks
    the rest of that line only, never the rest of the file.
    """
    return _strip_c_style_comments(line, blank_strings=True) if JS_MARKER_HINT_RE.search(line) else line


def js_focus_calls(code_line: str, names: frozenset[str]) -> int:
    """`fit(` / `fdescribe(` calls on a line (strings blanked) that are focus in its file."""
    return sum(1 for m in JS_FOCUS_FN_RE.finditer(code_line) if m.group(1) in names)


def js_option_markers(code_line: str, pattern: re.Pattern[str]) -> int:
    """Options objects matching ``pattern`` after a test/it/describe/suite call on this line."""
    call = JS_TEST_CALL_RE.search(code_line)
    return len(pattern.findall(code_line, call.end())) if call else 0


def js_promise_sleep_offsets(text: str) -> list[int]:
    """Offsets of promise/timers-promises fixed sleeps in JS/TS test code.

    Covers `new Promise(r => setTimeout(r, N))` and `timers/promises`
    `setTimeout(N)` (direct, aliased, or namespaced), positive literal
    delays only. Files that activate fake timers are exempt, and matches
    inside comments or strings never count.
    """
    code = _strip_c_style_comments(text, blank_strings=True)
    if JS_FAKE_TIMERS_RE.search(code):
        return []
    cleaned = _strip_c_style_comments(text)
    offsets = [m.start() for m in JS_PROMISE_SLEEP_RE.finditer(code)]

    if JS_TIMERS_PROMISES_IMPORT_RE.search(cleaned):
        names = {"setTimeout"}
        for m in re.finditer(
            r"\{([^}]*)\}\s*from\s*['\"](?:node:)?timers/promises['\"]", cleaned
        ):
            for part in m.group(1).split(","):
                alias = re.match(r"\s*setTimeout\s+as\s+([\w$]+)\s*$", part)
                if alias:
                    names.add(alias.group(1))
        for name in names:
            for m in re.finditer(
                rf"(?<![\w$.]){re.escape(name)}\s*\(\s*[1-9][\d_]*\s*[,)]", code
            ):
                # The Promise form already counted its setTimeout(r, N).
                if not any(abs(m.start() - o) < 400 and o <= m.start() for o in offsets):
                    offsets.append(m.start())
        for m in re.finditer(
            r"\b[\w$]+(?:\.promises)?\.setTimeout\s*\(\s*[1-9][\d_]*\s*[,)]", code
        ):
            offsets.append(m.start())
    return sorted(offsets)


def _attr_chain(node: ast.AST) -> list[str]:
    parts: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    parts.reverse()
    return parts


def _is_sys_executable(node: ast.AST) -> bool:
    return _attr_chain(node) == ["sys", "executable"]


def _is_int_ge(node: ast.AST, threshold: int) -> int | None:
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
        and node.value >= threshold
    ):
        return node.value
    return None


def _extract_len_target(node: ast.AST) -> str | None:
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "len"
        and len(node.args) == 1
    ):
        try:
            return ast.unparse(node.args[0])
        except Exception:
            return None
    return None


def _decorator_has_autouse(dec: ast.AST) -> bool:
    if not isinstance(dec, ast.Call):
        return False
    chain = _attr_chain(dec.func)
    if not chain or chain[-1] != "fixture":
        return False
    for kw in dec.keywords:
        if (
            kw.arg == "autouse"
            and isinstance(kw.value, ast.Constant)
            and kw.value.value is True
        ):
            return True
    return False


def _decorator_skip_kind(dec: ast.AST) -> str | None:
    target = dec.func if isinstance(dec, ast.Call) else dec
    chain = _attr_chain(target)
    if len(chain) >= 2 and chain[-2] == "mark" and chain[-1] in {"skip", "skipif", "xfail"}:
        return f"@pytest.mark.{chain[-1]}"
    if chain and chain[:-1] in ([], ["unittest"]) and chain[-1] in {"skip", "skipIf", "skipUnless", "expectedFailure"}:
        return "@" + ".".join(chain)
    return None


_NETWORKIDLE_MESSAGE = "Playwright networkidle waits can stall on background requests."
_NETWORKIDLE_FIX = "Use expect(locator).toBeVisible() or expect(locator).to_be_visible() instead."
_NAVIGATION = {"goto", "reload", "go_back", "go_forward", "wait_for_url", "set_content"}


def _waits_for_networkidle(node: ast.Call) -> bool:
    method = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
    if method == "wait_for_load_state":
        values = node.args[:1] + [kw.value for kw in node.keywords if kw.arg == "state"]
    elif method in _NAVIGATION:
        values = [kw.value for kw in node.keywords if kw.arg == "wait_until"]
    else:
        return False
    return any(isinstance(v, ast.Constant) and v.value == "networkidle" for v in values)


def _networkidle_finding(path: str, line: int) -> Finding:
    return Finding("playwright-networkidle", "medium", path, line,
                   _NETWORKIDLE_MESSAGE, _NETWORKIDLE_FIX)


class _PythonTestVisitor(ast.NodeVisitor):
    def __init__(self, rel_path: str, is_conftest: bool, lines: list[str]) -> None:
        self.rel_path = rel_path
        self.is_conftest = is_conftest
        self.lines = lines
        self.findings: list[Finding] = []
        self._loop_depth = 0
        self._in_autouse_fixture = False
        self._imported_popen = False
        self._imported_sleep_names: set[str] = set()
        self._has_clear_cache = "clear_cache" in "\n".join(lines)

    def _add(
        self, rule: str, severity: str, line: int, message: str, fix: str
    ) -> None:
        self.findings.append(
            Finding(
                rule=rule,
                severity=severity,
                file=self.rel_path,
                line=line,
                message=message,
                fix=fix,
            )
        )

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            bound = alias.asname or alias.name
            if mod == "subprocess" and alias.name == "Popen":
                self._imported_popen = True
            if mod in {"time", "asyncio"} and alias.name == "sleep":
                self._imported_sleep_names.add(bound)
        self.generic_visit(node)

    def _check_decorators(
        self, decorators: list[ast.expr]
    ) -> bool:
        has_autouse = False
        for dec in decorators:
            if _decorator_has_autouse(dec):
                has_autouse = True
            skip_kind = _decorator_skip_kind(dec)
            if skip_kind:
                self._add(
                    "skipped-test",
                    "info",
                    dec.lineno,
                    f"Test marked with `{skip_kind}`.",
                    "Audit whether this skip/xfail hides a slow or flaky test; fix the root cause or isolate with an explicit marker.",
                )
        return has_autouse

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._check_decorators(node.decorator_list)
        self.generic_visit(node)

    def _visit_func(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        has_autouse = self._check_decorators(node.decorator_list)
        prev_autouse = self._in_autouse_fixture
        if has_autouse:
            self._in_autouse_fixture = True
        self.generic_visit(node)
        self._in_autouse_fixture = prev_autouse

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_func(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_func(node)

    def visit_For(self, node: ast.For) -> None:
        self._loop_depth += 1
        self.generic_visit(node)
        self._loop_depth -= 1

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self._loop_depth += 1
        self.generic_visit(node)
        self._loop_depth -= 1

    def visit_While(self, node: ast.While) -> None:
        self._loop_depth += 1
        self.generic_visit(node)
        self._loop_depth -= 1

    def _visit_comp(self, node: ast.AST) -> None:
        self._loop_depth += 1
        self.generic_visit(node)
        self._loop_depth -= 1

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comp(node)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comp(node)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comp(node)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comp(node)

    def visit_Assert(self, node: ast.Assert) -> None:
        test = node.test
        if isinstance(test, ast.Constant) and test.value is True:
            self.findings.append(_vacuous_assertion(self.rel_path, node.lineno))
        if (
            isinstance(test, ast.Compare)
            and len(test.ops) == 1
            and isinstance(test.ops[0], ast.Eq)
            and len(test.comparators) == 1
        ):
            left, right = test.left, test.comparators[0]
            self._check_magic_count(node.lineno, left, right)
            self._check_magic_count(node.lineno, right, left)
        self.generic_visit(node)

    def _check_magic_count(
        self, lineno: int, len_side: ast.AST, count_side: ast.AST
    ) -> None:
        count = _is_int_ge(count_side, 5)
        if count is None:
            return
        expr = _extract_len_target(len_side)
        if expr and REGISTRY_IDENT_RE.search(expr):
            self._add(
                "brittle-magic-count",
                "medium",
                lineno,
                f"Hardcoded count `len({expr}) == {count}` breaks on benign additions.",
                "Replace exact count with structural invariants (contract checks, uniqueness, required subset `CORE <= actual`) unless KEEP_STRICT.",
            )

    def _near_autouse(self, lineno: int) -> bool:
        start = max(0, lineno - 16)
        end = min(len(self.lines), lineno + 3)
        window = "\n".join(self.lines[start:end])
        return "autouse=True" in window or "autouse = True" in window

    def visit_Call(self, node: ast.Call) -> None:
        chain = _attr_chain(node.func)
        if (chain == ["self", "assertTrue"] and node.args
                and isinstance(node.args[0], ast.Constant) and node.args[0].value is True):
            self.findings.append(_vacuous_assertion(self.rel_path, node.lineno))

        if _waits_for_networkidle(node):
            self.findings.append(_networkidle_finding(self.rel_path, node.lineno))

        # 1. Fixed sleeps
        if chain in (["time", "sleep"], ["asyncio", "sleep"]) or (
            len(chain) == 1 and chain[0] in self._imported_sleep_names
        ):
            label = ".".join(chain)
            self._add(
                "fixed-sleep",
                "high",
                node.lineno,
                f"Fixed sleep `{label}(...)` adds wall time and race flakiness.",
                "Replace with condition-based polling, event waits, or an injected clock.",
            )
        elif chain and chain[-1] == "wait_for_timeout":
            self._add(
                "fixed-sleep",
                "high",
                node.lineno,
                "Playwright `wait_for_timeout(...)` hard-waits every run.",
                "Use web-first assertions (`expect(locator).to_be_visible()`) or `wait_for_response()`.",
            )

        if (
            (isinstance(node.func, ast.Name) and node.func.id == "breakpoint")
            or chain in (["pdb", "set_trace"], ["ipdb", "set_trace"], ["pudb", "set_trace"])
            or chain[-2:] == ["page", "pause"]
        ):
            self.findings.append(_debug_trap(self.rel_path, node.lineno, ".".join(chain[-2:])))

        # 2. Cold subprocess & per-test browser launch (skip conftest.py session/worker setup)
        if not self.is_conftest:
            if chain == ["subprocess", "Popen"] or (
                self._imported_popen and chain == ["Popen"]
            ):
                self._add(
                    "cold-subprocess",
                    "high",
                    node.lineno,
                    "Test spawns a cold subprocess via `subprocess.Popen(...)`.",
                    "Run server/CLI in-process (thread/ASGI client) or share one worker-scoped process; keep an opt-in escape hatch for process tests.",
                )
            elif chain == ["subprocess", "run"] and node.args:
                first_arg = node.args[0]
                if (
                    isinstance(first_arg, (ast.List, ast.Tuple))
                    and first_arg.elts
                    and _is_sys_executable(first_arg.elts[0])
                ):
                    self._add(
                        "cold-subprocess",
                        "high",
                        node.lineno,
                        "Test boots a fresh Python interpreter via `subprocess.run([sys.executable, ...])`.",
                        "Invoke the target module/entrypoint in-process or reuse a single worker process instead of paying interpreter cold-start per test.",
                    )

            if (
                len(chain) >= 2
                and chain[-1] == "launch"
                and chain[-2] in {"chromium", "firefox", "webkit"}
            ):
                self._add(
                    "per-test-browser-launch",
                    "high",
                    node.lineno,
                    f"Test launches `{chain[-2]}.launch(...)` outside conftest session/worker setup.",
                    "Share one browser instance per worker in `conftest.py` and isolate each test with a fresh `BrowserContext` (~20ms).",
                )

        # 3. Fixture / disk I/O storms
        if (
            self.is_conftest
            and len(chain) >= 2
            and chain[-2] == "tmp_path_factory"
            and chain[-1] == "mktemp"
            and (self._in_autouse_fixture or self._near_autouse(node.lineno))
        ):
            self._add(
                "autouse-mktemp",
                "high",
                node.lineno,
                "`tmp_path_factory.mktemp(...)` called inside an `autouse=True` fixture in `conftest.py`.",
                "Create temp directories lazily on demand or scope them to worker/session to avoid per-test filesystem storms.",
            )

        if (
            self.is_conftest
            and not self._has_clear_cache
            and chain
            and chain[-1] == "call_command"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and node.args[0].value == "flush"
        ):
            self._add(
                "django-flush-without-cache-clear",
                "medium",
                node.lineno,
                "`call_command('flush', ...)` in `conftest.py` without clearing Django ORM caches (`clear_cache()`).",
                "Call `ContentType.objects.clear_cache()` and drop cached baseline ID watermarks after full flush so shard tests do not hit stale-PK `IntegrityError`s.",
            )

        if (
            self._loop_depth > 0
            and len(chain) >= 2
            and chain[-2] == "yaml"
            and chain[-1] == "safe_load"
        ):
            self._add(
                "uncached-yaml-load",
                "medium",
                node.lineno,
                "`yaml.safe_load(...)` executed inside a loop in a test file.",
                "Load and cache YAML fixtures once at module/session scope (`@functools.lru_cache` or module fixture).",
            )

        # 4. Brittle magic counts via unittest self.assertEqual(len(...), N)
        if len(chain) >= 2 and chain[-1] == "assertEqual" and len(node.args) >= 2:
            self._check_magic_count(node.lineno, node.args[0], node.args[1])
            self._check_magic_count(node.lineno, node.args[1], node.args[0])

        # 5. Runtime skips and expected failures
        if chain in (["pytest", "skip"], ["pytest", "xfail"]) or (len(chain) >= 2 and chain[-1] == "skipTest"):
            self._add(
                "skipped-test",
                "info",
                node.lineno,
                f"Test calls `{'.'.join(chain)}(...)`.",
                "Audit whether this skip hides a slow or flaky test; fix the underlying bottleneck rather than silently weakening coverage.",
            )

        self.generic_visit(node)

    def visit_Raise(self, node: ast.Raise) -> None:
        exc = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
        if exc is not None and _attr_chain(exc)[-1:] == ["SkipTest"]:
            self._add(
                "skipped-test",
                "info",
                node.lineno,
                "Test raises `SkipTest`.",
                "Audit whether this skip hides a slow or flaky test.",
            )
        self.generic_visit(node)


def _python_code(text: str) -> str:
    """Blank comments and strings without moving lines, even in incomplete edits."""
    lines = text.split("\n")
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type not in (tokenize.STRING, tokenize.COMMENT):
                continue
            (start, left), (end, right) = token.start, token.end
            for row in range(start, end + 1):
                line = lines[row - 1]
                lo = left if row == start else 0
                hi = right if row == end else len(line)
                # Keep a value after return so the hook won't flag a bare return.
                value = '""' if token.type == tokenize.STRING and row == start else ""
                lines[row - 1] = line[:lo] + value.ljust(hi - lo) + line[hi:]
    except (tokenize.TokenError, IndentationError) as error:
        # Keep the tokens read before the syntax error. An unfinished string runs to the end.
        if isinstance(error, tokenize.TokenError) and "string" in error.args[0]:
            row = error.args[1][0]
            opening = re.search(r"\"{3}|'{3}", lines[row - 1])
            if opening:
                lines[row - 1:] = [lines[row - 1][:opening.start()] + '""'] + [""] * (len(lines) - row)
    return "\n".join(lines)


def vacuous_assertions(text: str, lang: str, *, cleaned: bool = False) -> list[tuple[int, str]]:
    """Return line numbers and calls, blanking strings and comments before matching."""
    pattern = VACUOUS_ASSERTION_RE.get(lang)
    if not pattern or ("True" if lang == "py" else "true") not in text:
        return []
    if not cleaned:
        text = _python_code(text) if lang == "py" else _strip_c_style_comments(
            text, blank_strings=True, cpp=lang == "cpp", php=lang == "php"
        )
    matches = []
    line, offset = 1, 0
    for match in pattern.finditer(text):
        line += text.count("\n", offset, match.start())
        offset = match.start()
        matches.append((line, " ".join(match.group().split())))
    return matches


def _audit_vacuous(rel_path: str, text: str, lang: str, *, cleaned: bool = False) -> list[Finding]:
    return [_vacuous_assertion(rel_path, line) for line, _ in vacuous_assertions(text, lang, cleaned=cleaned)]


def debug_traps(code: str, lang: str) -> list[tuple[int, str]]:
    """Line numbers and names of the interactive stops in code whose comments and strings are blanked."""
    traps = []
    line, offset = 1, 0
    for match in DEBUG_TRAP_RE[lang].finditer(code):
        name, start = match.group(), match.start()
        line += code.count("\n", offset, start)
        offset = start
        if name in ("breakpoint", "debugger"):
            before = code[max(0, start - 200):start]
            # `editor. breakpoint()` and `obj.debugger` are names of something else.
            if before.rstrip().endswith(".") or re.search(r"\bdef\s+$", before):
                continue
            if lang == "js" and not JS_BEFORE_STATEMENT_RE.search(before.rpartition("\n")[2]):
                continue
        traps.append((line, name))
    return traps


def _debug_trap(rel_path: str, line: int, call: str) -> Finding:
    return Finding(
        rule="debug-trap-in-test",
        severity="high",
        file=rel_path,
        line=line,
        message=f"Debugging stop `{call}` can hang a headless run until its timeout.",
        fix="Remove it. To debug locally, use `pytest --pdb` or `npx playwright test --debug`, which change no file.",
    )


def _audit_python_file(rel_path: str, path: Path, text: str) -> list[Finding]:
    is_conftest = path.name == "conftest.py"
    lines = text.splitlines()
    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError:
        return _audit_python_fallback(rel_path, is_conftest, lines)

    visitor = _PythonTestVisitor(rel_path, is_conftest, lines)
    visitor.visit(tree)
    return visitor.findings


def _audit_python_fallback(
    rel_path: str, is_conftest: bool, lines: list[str]
) -> list[Finding]:
    findings: list[Finding] = []
    if not lines:
        return findings
    masked_text = _python_code("\n".join(lines))
    for line, trap in debug_traps(masked_text, "py"):
        findings.append(_debug_trap(rel_path, line, trap))
    masked = masked_text.split("\n")
    for idx, raw in enumerate(masked, start=1):
        # An incomplete edit elsewhere can invalidate the module. Parse intact
        # statements separately, ignoring comments and multiline string bodies.
        if "networkidle" in lines[idx - 1] and "(" in raw:
            try:
                statement = ast.parse(lines[idx - 1].strip())
            except SyntaxError:
                pass
            else:
                for call in ast.walk(statement):
                    if isinstance(call, ast.Call) and _waits_for_networkidle(call):
                        findings.append(_networkidle_finding(rel_path, idx))
        stripped = raw.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        code = stripped.split("#", 1)[0]
        if VACUOUS_ASSERTION_RE["py"].search(code):
            findings.append(_vacuous_assertion(rel_path, idx))
        if PY_FALLBACK_SLEEP_RE.search(code):
            findings.append(
                Finding(
                    rule="fixed-sleep",
                    severity="high",
                    file=rel_path,
                    line=idx,
                    message="Fixed sleep call detected.",
                    fix="Replace with condition-based polling, web-first assertions, or an injected clock.",
                )
            )
        if not is_conftest and PY_FALLBACK_SUBPROC_RE.search(code):
            findings.append(
                Finding(
                    rule="cold-subprocess",
                    severity="high",
                    file=rel_path,
                    line=idx,
                    message="Cold subprocess invocation detected in test file.",
                    fix="Run in-process or reuse a worker-scoped process.",
                )
            )
        if not is_conftest and PY_FALLBACK_BROWSER_RE.search(code):
            findings.append(
                Finding(
                    rule="per-test-browser-launch",
                    severity="high",
                    file=rel_path,
                    line=idx,
                    message="Browser launch detected outside conftest setup.",
                    fix="Share one browser per worker and use fresh BrowserContexts.",
                )
            )
        if PY_FALLBACK_SKIP_RE.search(code):
            findings.append(
                Finding(
                    rule="skipped-test",
                    severity="info",
                    file=rel_path,
                    line=idx,
                    message="Skipped/xfail test detected.",
                    fix="Audit whether this skip hides a slow or flaky test.",
                )
            )
    return findings


_JS_WAIT_TOKEN = re.compile(
    r"\b(waitForLoadState|goto|reload|goBack|goForward|waitForURL|setContent)\s*\("
    r"|[()]|\bwaitUntil\s*:"
)
_JS_IDLE_VALUE = re.compile(r"""\s*(['"`])networkidle\1\s*(?=[,})])""")


def _js_networkidle_lines(cleaned: str) -> list[int]:
    # Locate calls in masked code, then inspect only the argument value
    # in the original comment-stripped source at the same offset.
    code = _strip_c_style_comments(cleaned, blank_strings=True)
    hits: list[int] = []
    calls: list[tuple[str | None, int]] = []
    line = 1
    previous = 0
    for token in _JS_WAIT_TOKEN.finditer(code):
        line += code.count("\n", previous, token.start())
        previous = token.start()
        if token[0] == ")":
            if calls:
                calls.pop()
        elif token[0].endswith("("):
            calls.append((token[1], line))
            if token[1] == "waitForLoadState" and _JS_IDLE_VALUE.match(cleaned, token.end()):
                hits.append(line)
        elif calls and calls[-1][0] not in (None, "waitForLoadState"):
            if _JS_IDLE_VALUE.match(cleaned, token.end()):
                hits.append(calls[-1][1])
    return hits


def _audit_js_ts_file(
    rel_path: str, text: str
) -> tuple[list[Finding], bool]:
    """Return (findings, uses_module_mocks)."""
    cleaned = _strip_c_style_comments(text)
    uses_mocks = bool(JS_VITEST_MOCK_RE.search(cleaned))
    findings = _audit_vacuous(rel_path, text, "js")
    if "networkidle" in cleaned:
        findings.extend(_networkidle_finding(rel_path, n) for n in _js_networkidle_lines(cleaned))
    focus_names = js_focus_names(cleaned, precleaned=True)
    # A template literal can contain a whole example test. Keep the line-based
    # fallback for a stray backtick in a regex, which could hide later calls.
    template_code = _strip_c_style_comments(text, blank_strings=True) if cleaned.count("`") >= 2 else ""
    marker_lines = template_code.splitlines() if template_code.count("`") % 2 == 0 else []
    code_lines = marker_lines or [js_marker_code(line) for line in cleaned.splitlines()]
    for trap_line, trap in debug_traps("\n".join(code_lines), "js"):
        findings.append(_debug_trap(rel_path, trap_line, trap))

    for idx, line in enumerate(cleaned.splitlines(), start=1):
        if not line.strip():
            continue
        code = code_lines[idx - 1]
        if JS_FIXED_SLEEP_RE.search(code):
            findings.append(
                Finding(
                    rule="fixed-sleep",
                    severity="high",
                    file=rel_path,
                    line=idx,
                    message="Fixed wait (`waitForTimeout` / `wait_for_timeout` / numeric `cy.wait`) detected.",
                    fix="Use Playwright web-first assertions (`await expect(locator).toBeVisible()`) or wait for a network/DOM event.",
                )
            )
        if JS_BROWSER_LAUNCH_RE.search(line):
            findings.append(
                Finding(
                    rule="per-test-browser-launch",
                    severity="high",
                    file=rel_path,
                    line=idx,
                    message="Direct browser `.launch(...)` inside a test file.",
                    fix="Use Playwright's built-in worker-scoped `browser`/`context` fixtures instead of launching a new browser per test.",
                )
            )
        for m in JS_BRITTLE_COUNT_RE.finditer(line):
            if m.group(1) is not None:
                expr, count = m.group(1), int(m.group(2))
            elif m.group(3) is not None:
                expr, count = m.group(3), int(m.group(4))
            else:
                expr, count = m.group(5), int(m.group(6))
            if count >= 5 and expr and REGISTRY_IDENT_RE.search(expr):
                findings.append(
                    Finding(
                        rule="brittle-magic-count",
                        severity="medium",
                        file=rel_path,
                        line=idx,
                        message=f"Hardcoded length check on `{expr.strip()}` == {count} breaks on benign additions.",
                        fix="Assert structural invariants (schema, uniqueness, required core items) unless KEEP_STRICT.",
                    )
                )
        if JS_SKIP_RE.search(code) or js_option_markers(code, JS_OPTIONS_SKIP_RE):
            findings.append(
                Finding(
                    rule="skipped-test",
                    severity="info",
                    file=rel_path,
                    line=idx,
                    message="Skipped, todo or expected-failure JS/TS test (`.skip`, `.todo`, `test.fixme`, `test.fail`, `xit`, `xtest`, `xdescribe` or `{ skip|todo: true }`).",
                    fix="Audit whether this skip/todo hides a slow or flaky test instead of fixing the root cause.",
                )
            )
        if JS_ONLY_RE.search(code) or js_option_markers(code, JS_OPTIONS_ONLY_RE) or js_focus_calls(code, focus_names):
            findings.append(
                Finding(
                    rule="focused-test",
                    severity="high",
                    file=rel_path,
                    line=idx,
                    message="Focused JS/TS test (`.only` / `{ only: true }`) skips sibling tests in the file.",
                    fix="Remove `.only` / `{ only: true }` so the full test suite runs in CI.",
                )
            )

    for offset in js_promise_sleep_offsets(text):
        findings.append(
            Finding(
                rule="fixed-sleep",
                severity="high",
                file=rel_path,
                line=text.count("\n", 0, offset) + 1,
                message="Fixed promise sleep (`new Promise` + `setTimeout` / `timers/promises` `setTimeout`) detected.",
                fix="Poll a condition (`vi.waitFor` / `waitFor`), await the event itself, or use fake timers (`vi.useFakeTimers()` + `vi.advanceTimersByTimeAsync(...)`).",
            )
        )

    return findings, uses_mocks


def _audit_fixed_sleeps(
    rel_path: str, text: str, pattern: re.Pattern[str], message: str, fix: str, *, rust: bool = False
) -> list[Finding]:
    # Avoid another lexical pass when the file has no potential sleep call.
    if not pattern.search(text):
        return []
    code = _mask_rust(text, fallback_on_unclosed_raw=True) if rust else _strip_c_style_comments(text, blank_strings=True)
    return [
        Finding(rule="fixed-sleep", severity="high", file=rel_path, line=idx, message=message, fix=fix)
        for idx, line in enumerate(code.splitlines(), start=1)
        if pattern.search(line)
    ]


def _audit_go_file(rel_path: str, text: str) -> list[Finding]:
    cleaned = _strip_c_style_comments(text)
    findings = _audit_fixed_sleeps(
        rel_path, text, GO_SLEEP_RE, "Fixed wait in a Go test (`time.Sleep`).",
        "Wait on a channel, use require.Eventually for a condition, or inject a controllable clock.",
    )
    findings.extend(_audit_vacuous(rel_path, text, "go"))
    has_parallel = False
    first_setenv_line: int | None = None

    for idx, line in enumerate(cleaned.splitlines(), start=1):
        if not line.strip():
            continue
        if GO_PARALLEL_RE.search(line):
            has_parallel = True
        if first_setenv_line is None and GO_SETENV_RE.search(line):
            first_setenv_line = idx
        if GO_SKIP_RE.search(line):
            findings.append(
                Finding(
                    rule="skipped-test",
                    severity="info",
                    file=rel_path,
                    line=idx,
                    message="Skipped Go test (`t.Skip(...)`).",
                    fix="Audit whether this skip hides a slow or flaky test rather than fixing it.",
                )
            )

    if has_parallel and first_setenv_line is not None:
        findings.append(
            Finding(
                rule="go-setenv-with-parallel",
                severity="high",
                file=rel_path,
                line=first_setenv_line,
                message="Go test file uses both `t.Parallel()` and `t.Setenv(...)`.",
                fix="Separate `t.Setenv` tests from `t.Parallel()` (Go panics if combined) or pass config via a struct instead of process env.",
            )
        )

    return findings


def _audit_c_family_file(rel_path: str, text: str, stack: str) -> list[Finding]:
    cleaned = _strip_c_style_comments(text, blank_strings=True, cpp=stack == "cpp")
    findings = _audit_vacuous(rel_path, cleaned, "cpp" if stack == "cpp" else "cs", cleaned=True)
    rules = (
        (
            CSHARP_SLEEP_RE, "fixed-sleep", "high", "Fixed wait in a C# test.",
            "Await the operation or use a controllable clock instead of Thread.Sleep or Task.Delay.",
        ),
        (
            CSHARP_SKIP_RE, "skipped-test", "info", "Skipped or ignored C# test.",
            "Check why this test is skipped and restore coverage when possible.",
        ),
    )
    if stack == "cpp":
        rules = (
            (
                CPP_SLEEP_RE, "fixed-sleep", "high", "Fixed wait in a GoogleTest test.",
                "Wait for a condition or inject a controllable clock instead of sleeping.",
            ),
            (
                CPP_SKIP_RE, "skipped-test", "info", "Disabled or skipped GoogleTest test.",
                "Check why this test is skipped and restore coverage when possible.",
            ),
        )
    for pattern, rule, severity, message, fix in rules:
        line, offset = 1, 0
        for match in pattern.finditer(cleaned):
            line += cleaned.count("\n", offset, match.start())
            offset = match.start()
            findings.append(Finding(rule, severity, rel_path, line, message, fix))
    return findings


def _audit_java_file(rel_path: str, text: str) -> list[Finding]:
    cleaned = _strip_c_style_comments(text, blank_strings=True, jvm_suffix=Path(rel_path).suffix)
    findings = _audit_vacuous(rel_path, text, "java")

    for idx, line in enumerate(cleaned.splitlines(), start=1):
        if not line.strip():
            continue
        if JAVA_SLEEP_RE.search(line):
            findings.append(
                Finding(
                    rule="fixed-sleep",
                    severity="high",
                    file=rel_path,
                    line=idx,
                    message="Fixed `Thread.sleep(...)` call in JVM test.",
                    fix="Use Awaitility (`await().until(...)`), latches, or an injected `Clock` instead of `Thread.sleep`.",
                )
            )
        if JAVA_DIRTIES_RE.search(line):
            findings.append(
                Finding(
                    rule="spring-dirties-context",
                    severity="high",
                    file=rel_path,
                    line=idx,
                    message="`@DirtiesContext` wipes Spring's TestContext cache and forces full context reboot.",
                    fix="Remove `@DirtiesContext`; use `@Transactional` rollback or targeted `@AfterEach` cleanup.",
                )
            )
        if skipped := JAVA_SKIP_RE.search(line):
            findings.append(
                Finding(
                    rule="skipped-test",
                    severity="info",
                    file=rel_path,
                    line=idx,
                    message=f"Disabled JUnit test (`{skipped.group()}`).",
                    fix=f"Audit whether `{skipped.group()}` hides a slow or flaky test rather than fixing it.",
                )
            )

    return findings


def _audit_rust_file(rel_path: str, text: str, *, integration: bool) -> list[Finding]:
    if not integration:
        masked = rust_cfg_test_masked(text)
        if masked is not None:
            text = masked
    cleaned = _strip_c_style_comments(text)
    findings = _audit_fixed_sleeps(
        rel_path, text, RUST_SLEEP_RE, "Fixed wait in a Rust test (`thread::sleep` or `tokio::time::sleep`).",
        "Use channels or condition-based waiting; for Tokio timer tests use a paused clock and advance it explicitly.",
        rust=True,
    )
    findings.extend(_audit_vacuous(rel_path, text, "rs"))

    for idx, line in enumerate(cleaned.splitlines(), start=1):
        if not line.strip():
            continue
        if RUST_IGNORE_RE.search(line):
            findings.append(
                Finding(
                    rule="skipped-test",
                    severity="info",
                    file=rel_path,
                    line=idx,
                    message="Ignored Rust test (`#[ignore]`).",
                    fix="Audit whether `#[ignore]` hides a slow/flaky test; isolate slow integration tests with nextest filter groups.",
                )
            )

    return findings


DART_SLEEP_RE = re.compile(r"\bFuture\s*(?:<[^>]*>\s*)?\.\s*delayed\s*\(")
_DART_CALL_TOKEN = re.compile(
    r"\b(?:testWidgets|test|group)\s*\(|[(){}\[\]]|\bskip\s*:\s*(?:true\b|r?['\"])"
)


def dart_skip_offsets(cleaned: str) -> list[int]:
    """Only count skip arguments directly inside a test or group call."""
    calls: list[bool] = []
    offsets = []
    for token in _DART_CALL_TOKEN.finditer(cleaned):
        value = token[0]
        if value in ")}]":
            if calls:
                calls.pop()
        elif value.startswith("skip"):
            if calls and calls[-1]:
                offsets.append(token.start())
        else:
            calls.append(value.endswith("(") and value != "(")
    return offsets


def _audit_dart_file(rel_path: str, text: str) -> list[Finding]:
    cleaned = _strip_c_style_comments(text, blank_strings=True, dart=True)
    findings = []
    for offset in dart_skip_offsets(cleaned):
        findings.append(Finding(
            "skipped-test", "info", rel_path, cleaned.count("\n", 0, offset) + 1,
            "Skipped Dart test or group.", "Check the skip reason and restore coverage when possible.",
        ))
    for match in DART_SLEEP_RE.finditer(cleaned):
        findings.append(Finding(
            "fixed-sleep", "high", rel_path, cleaned.count("\n", 0, match.start()) + 1,
            "Fixed wait in a Dart test (`Future.delayed`).",
            "Wait for a condition or advance the test clock instead of sleeping.",
        ))
    return findings


EXUNIT_SKIP_RE = re.compile(r"@(?:module)?tag\s+(?::skip\b|skip\s*:)")
EXUNIT_SLEEP_RE = re.compile(r"(?:\bProcess|:timer)\.sleep\s*\(")


def _elixir_code(text: str) -> str:
    # Keep the quotes around test names and preserve line numbers.
    return re.sub(
        r""""(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|#.*""",
        lambda m: "" if m[0].startswith("#") else m[0][0] * 2,
        text,
    )


def _audit_elixir_file(rel_path: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    for line, code in enumerate(_elixir_code(text).splitlines(), 1):
        for match in EXUNIT_SLEEP_RE.finditer(code):
            findings.append(Finding(
                "fixed-sleep", "high", rel_path, line,
                f"Fixed wait in an ExUnit test (`{match.group()}`).",
                "Wait for a message with `assert_receive` or poll for the expected condition.",
            ))
        if EXUNIT_SKIP_RE.search(code):
            findings.append(Finding(
                "skipped-test", "info", rel_path, line,
                "ExUnit skip tag disables a test or module.",
                "Check why the test is skipped and restore coverage when possible.",
            ))
    return findings


def _audit_php_file(rel_path: str, text: str) -> list[Finding]:
    cleaned = _strip_c_style_comments(text, blank_strings=True, php=True)
    findings = _audit_vacuous(rel_path, cleaned, "php", cleaned=True)
    rules = (
        (
            PHP_SLEEP_RE, "fixed-sleep", "high",
            "Fixed wait in a PHP test (`sleep()`/`usleep()`).",
            "Wait for a condition or inject a controllable clock instead of sleeping.",
        ),
        (
            PHP_SKIP_RE, "skipped-test", "info",
            "Skipped or incomplete PHP test (`markTestSkipped`/`markTestIncomplete`/`->skip()`/`->todo()`).",
            "Check why this test is skipped and restore coverage when possible.",
        ),
        (
            PHP_ONLY_RE, "focused-test", "info",
            "Focused Pest test (`->only()`) skips sibling tests in the file.",
            "Remove `->only()` so the full test suite runs in CI.",
        ),
    )
    for pattern, rule, severity, message, fix in rules:
        line, offset = 1, 0
        for match in pattern.finditer(cleaned):
            line += cleaned.count("\n", offset, match.start())
            offset = match.start()
            findings.append(Finding(rule, severity, rel_path, line, message, fix))
    return findings


def _audit_ruby_file(rel_path: str, text: str) -> list[Finding]:
    cleaned = _strip_c_style_comments(text, blank_strings=True, ruby=True)
    findings: list[Finding] = []
    rules = (
        (
            RUBY_SLEEP_RE, "fixed-sleep", "high",
            "Fixed wait in a Ruby test (`sleep`).",
            "Wait for a condition or inject a controllable clock instead of sleeping.",
        ),
        (
            RUBY_SKIP_RE, "skipped-test", "info",
            "Skipped or pending Ruby test (`xit`/`xdescribe`/`xcontext`/`skip`/`pending`).",
            "Check why this test is skipped and restore coverage when possible.",
        ),
        (
            RUBY_ONLY_RE, "focused-test", "info",
            "Focused RSpec example (`fit`/`fdescribe`/`fcontext`/`focus: true`) skips sibling tests in the file.",
            "Remove the focus filter so the full test suite runs in CI.",
        ),
    )
    for pattern, rule, severity, message, fix in rules:
        line, offset = 1, 0
        for match in pattern.finditer(cleaned):
            line += cleaned.count("\n", offset, match.start())
            offset = match.start()
            findings.append(Finding(rule, severity, rel_path, line, message, fix))
    return findings


def _audit_scala_file(rel_path: str, text: str) -> list[Finding]:
    cleaned = _strip_c_style_comments(text, blank_strings=True)
    findings: list[Finding] = []
    rules = (
        (
            SCALA_SLEEP_RE, "fixed-sleep", "high",
            "Fixed `Thread.sleep(...)` call in a Scala test.",
            "Use latches, eventually-blocks, or an injected clock instead of `Thread.sleep`.",
        ),
        (
            SCALA_SKIP_RE, "skipped-test", "info",
            "Ignored Scala test (`ignore(...)` / `ignore in` / `.ignore` / `@Ignore`).",
            "Check why this test is ignored and restore coverage when possible.",
        ),
    )
    for pattern, rule, severity, message, fix in rules:
        line, offset = 1, 0
        for match in pattern.finditer(cleaned):
            line += cleaned.count("\n", offset, match.start())
            offset = match.start()
            findings.append(Finding(rule, severity, rel_path, line, message, fix))
    return findings


def _audit_swift_file(rel_path: str, text: str) -> list[Finding]:
    cleaned = _strip_c_style_comments(text, blank_strings=True)
    findings: list[Finding] = []
    rules = (
        (
            SWIFT_SLEEP_RE, "fixed-sleep", "high",
            "Fixed wait in a Swift test (`Thread.sleep` / `Task.sleep` / `usleep`).",
            "Wait for a condition (expectations, confirmation) or inject a clock instead of sleeping.",
        ),
        (
            SWIFT_SKIP_RE, "skipped-test", "info",
            "Skipped Swift test (`XCTSkip` / `@Test(.disabled)`).",
            "Check why this test is skipped and restore coverage when possible.",
        ),
    )
    for pattern, rule, severity, message, fix in rules:
        line, offset = 1, 0
        for match in pattern.finditer(cleaned):
            line += cleaned.count("\n", offset, match.start())
            offset = match.start()
            findings.append(Finding(rule, severity, rel_path, line, message, fix))
    return findings


def _collect_test_files(target: Path, include_files: set[str] | None = None) -> tuple[Path, list[tuple[Path, str]]]:
    if target.is_file():
        root = target.parent.resolve()
        stack = classify_test_file(target.resolve(), root)
        if stack is None and target.suffix == ".rs" and extract_rust_cfg_test_spans(_safe_read(target)):
            stack = "rust"
        if stack is None or (include_files is not None and target.name not in include_files):
            return root, []
        return root, [(target.resolve(), stack)]

    root = target.resolve()
    collected: list[tuple[Path, str]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS)
        current = Path(dirpath)
        for fname in sorted(filenames):
            fpath = current / fname
            if include_files is not None and fpath.relative_to(root).as_posix() not in include_files:
                continue
            stack = classify_test_file(fpath, root)
            if stack is None and fname.endswith(".rs"):
                if extract_rust_cfg_test_spans(_safe_read(fpath)):
                    stack = "rust"
            if stack is not None:
                collected.append((fpath, stack))
    return root, collected


def detect_vitest_browser_mode(root: Path) -> bool:
    """Detect Vitest Browser Mode (`@vitest/browser*` or `browser: { enabled: true }`)."""
    if not root.is_dir():
        return False
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS)
        current = Path(dirpath)
        for fname in sorted(filenames):
            if fname == "package.json":
                raw = _safe_read(current / fname)
                if not raw:
                    continue
                try:
                    pkg = json.loads(raw)
                except (ValueError, TypeError):
                    continue
                if isinstance(pkg, dict):
                    for sec in (
                        "dependencies",
                        "devDependencies",
                        "optionalDependencies",
                        "peerDependencies",
                    ):
                        deps = pkg.get(sec)
                        if isinstance(deps, dict):
                            for dep_name in deps:
                                low = str(dep_name).lower()
                                if low == "@vitest/browser" or low.startswith(
                                    "@vitest/browser-"
                                ):
                                    return True
            elif VITEST_CONFIG_FILE_RE.match(fname):
                raw = _safe_read(current / fname)
                if not raw:
                    continue
                cleaned = _strip_c_style_comments(raw)
                if VITEST_BROWSER_PKG_RE.search(cleaned) or VITEST_BROWSER_ENABLED_RE.search(cleaned):
                    return True
    return False


def audit_tests(target: Path, *, ignore_rules: set[str] | None = None,
                only_rules: set[str] | None = None,
                include_files: set[str] | None = None,
                baseline: greenlight_config.Baseline | None = None) -> dict[str, Any]:
    started = time.perf_counter()
    root, test_files = _collect_test_files(target, include_files)
    vitest_browser_mode = detect_vitest_browser_mode(root)

    scanned_by_stack = {"python": 0, "js_ts": 0, "go": 0, "java": 0, "csharp": 0, "cpp": 0, "rust": 0, "php": 0, "dart": 0, "elixir": 0, "ruby": 0, "scala": 0, "swift": 0}
    findings: list[Finding] = []
    dom_isolated: list[str] = []
    dom_shared: list[str] = []

    for fpath, stack in test_files:
        scanned_by_stack[stack] += 1
        rel = fpath.relative_to(root).as_posix()
        text = _safe_read(fpath)
        if not text:
            if stack == "js_ts":
                dom_shared.append(rel)
            continue

        if stack == "python":
            findings.extend(_audit_python_file(rel, fpath, text))
        elif stack == "js_ts":
            js_findings, uses_mocks = _audit_js_ts_file(rel, text)
            findings.extend(js_findings)
            if uses_mocks:
                dom_isolated.append(rel)
            else:
                dom_shared.append(rel)
        elif stack == "go":
            findings.extend(_audit_go_file(rel, text))
        elif stack == "java":
            findings.extend(_audit_java_file(rel, text))
        elif stack in {"csharp", "cpp"}:
            findings.extend(_audit_c_family_file(rel, text, stack))
        elif stack == "rust":
            findings.extend(_audit_rust_file(rel, text, integration=_rust_integration_file(fpath, root)))
        elif stack == "dart":
            findings.extend(_audit_dart_file(rel, text))
        elif stack == "elixir":
            findings.extend(_audit_elixir_file(rel, text))
        elif stack == "php":
            findings.extend(_audit_php_file(rel, text))
        elif stack == "scala":
            findings.extend(_audit_scala_file(rel, text))
        elif stack == "swift":
            findings.extend(_audit_swift_file(rel, text))
        elif stack == "ruby":
            findings.extend(_audit_ruby_file(rel, text))

    severity_rank = {"high": 0, "medium": 1, "info": 2}
    if only_rules is not None:
        findings = [finding for finding in findings if finding.rule in only_rules]
    if ignore_rules:
        findings = [finding for finding in findings if finding.rule not in ignore_rules]
    findings.sort(
        key=lambda f: (severity_rank.get(f.severity, 9), f.file, f.line, f.rule)
    )

    stats = greenlight_config.apply_baseline("tests", findings, baseline, include_files, ignore_rules, only_rules)
    counts = {"high": 0, "medium": 0, "info": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    total_js = len(dom_isolated) + len(dom_shared)
    shared_pct = round((len(dom_shared) / total_js) * 100.0, 1) if total_js else 0.0
    est_isolate_speedup = (
        ("1.1x-1.3x" if vitest_browser_mode else "2x-7x")
        if len(dom_shared) > 0
        else None
    )

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return {
        "root": str(root),
        "files_scanned": len(test_files),
        "scanned_by_stack": scanned_by_stack,
        **stats,
        "finding_count": len(findings),
        "counts_by_severity": counts,
        "findings": [asdict(f) for f in findings],
        "vitest_browser_mode": vitest_browser_mode,
        "vitest_partition": {
            "total_js_ts_files": total_js,
            "dom_isolated_count": len(dom_isolated),
            "dom_shared_count": len(dom_shared),
            "dom_shared_pct": shared_pct,
            "vitest_browser_mode": vitest_browser_mode,
            "est_isolate_speedup": est_isolate_speedup,
            "dom_isolated_files": dom_isolated,
            "dom_shared_files": dom_shared,
        },
        "elapsed_ms": elapsed_ms,
    }


def format_report(data: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"Greenlight Test Suite Audit ({data['elapsed_ms']}ms)")
    lines.append(f"Target: {data['root']}")
    if "suppressed_findings" in data:
        lines.append(greenlight_config.baseline_summary(data))
    if "changed_since" in data:
        lines.append(f"Changed since: {data['changed_since']}")

    total_files = data["files_scanned"]
    if total_files == 0:
        lines.append("No test files found.")
        return "\n".join(lines)

    by_stack = ", ".join(
        f"{k}: {v}" for k, v in data["scanned_by_stack"].items() if v > 0
    )
    lines.append(f"Test files scanned: {total_files} ({by_stack})")

    vp = data["vitest_partition"]
    if vp["total_js_ts_files"] > 0:
        lines.append("")
        lines.append(
            f"Vitest `isolate: false` Partition Map ({vp['total_js_ts_files']} JS/TS test files):"
        )
        iso_pct = round(100.0 - vp["dom_shared_pct"], 1)
        lines.append(
            f"  - dom-shared   (isolate: false candidates): {vp['dom_shared_count']} files ({vp['dom_shared_pct']}%) — no vi.mock/vi.doMock/vi.resetModules/vi.stubEnv/vi.stubGlobal/jest.mock"
        )
        lines.append(
            f"  - dom-isolated (keep isolate: true):        {vp['dom_isolated_count']} files ({iso_pct}%) — uses module mocks"
        )
        if vp["dom_shared_count"] > 0:
            if data.get("vitest_browser_mode") or vp.get("vitest_browser_mode"):
                lines.append(
                    "  -> Vitest Browser Mode detected — isolate:false gains are typically smaller (~1.1-1.3x) than jsdom/happy-dom (2x-7x); check vite optimizeDeps caching first."
                )
            else:
                lines.append(
                    "  -> Split via Vitest `test.projects` and prove with `--sequence.shuffle.files` x2."
                )

    findings = data["findings"]
    counts = data["counts_by_severity"]
    lines.append("")
    if not findings:
        lines.append("PASS: 0 test speed/flakiness antipatterns found.")
        return "\n".join(lines)

    lines.append(
        f"Findings: {len(findings)} (high: {counts['high']}, medium: {counts['medium']}, info: {counts['info']})"
    )
    lines.append("")
    for f in findings:
        lines.append(
            f"[{f['severity'].upper()}] [{f['rule']}] {f['file']}:{f['line']}"
        )
        lines.append(f"  Issue: {f['message']}")
        lines.append(f"  Fix:   {f['fix']}")
    return "\n".join(lines)



RULE_CATALOG: dict[str, tuple[str, str]] = {
    "autouse-mktemp": ('high', 'tmp_path_factory.mktemp called inside an autouse=True fixture in conftest.py.'),
    "brittle-magic-count": ('medium', 'Test asserts a hard-coded count that breaks on unrelated additions.'),
    "cold-subprocess": ('high', 'Test launches a cold subprocess instead of reusing an in-process call.'),
    "debug-trap-in-test": ('high', 'Interactive debugging stop (breakpoint, set_trace, page.pause, debugger) left in a test.'),
    "django-flush-without-cache-clear": ('medium', 'Django flush in conftest.py without clearing ORM caches via clear_cache().'),
    "playwright-networkidle": ("medium", _NETWORKIDLE_MESSAGE),
    "fixed-sleep": ('high', 'Test uses a fixed sleep instead of event/condition synchronization.'),
    "focused-test": ('high', 'Focused test marker (.only / fit / fdescribe) left in the suite.'),
    "go-setenv-with-parallel": ('high', 't.Setenv used in a parallel Go test.'),
    "per-test-browser-launch": ('high', 'Browser launched per test instead of reused across the suite.'),
    "skipped-test": ('info', 'Skipped or xfailed test left in the suite.'),
    "spring-dirties-context": ('high', '@DirtiesContext reloads the Spring context between tests.'),
    "uncached-yaml-load": ('medium', 'yaml.safe_load executed inside a loop in a test file.'),
    "vacuous-assertion": ('medium', 'Assertion checks a literal true value and always passes.'),
}

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Static test-suite scanner for speed, flakiness, and brittle-test antipatterns."
    )
    greenlight_config.add_version_option(parser)
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target repository directory or single test file (default: current directory).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="List static test-audit rule IDs, severities and descriptions, then exit 0.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any high-severity findings are reported.",
    )
    greenlight_config.add_ignore_options(parser)
    greenlight_config.add_changed_since_option(parser)
    args = parser.parse_args(argv)
    if args.list_rules:
        rows = [
            {"rule": rule, "severity": sev, "description": desc}
            for rule, (sev, desc) in sorted(RULE_CATALOG.items())
        ]
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            for row in rows:
                print(f"{row['rule']:40s} {row['severity']:8s} {row['description']}")
        return 0

    target = Path(args.path)
    if not target.exists():
        print(f"error: target path not found: {target}", file=sys.stderr)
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
    data = audit_tests(target, ignore_rules=options[0], only_rules=greenlight_config.only_rules(args),
                       include_files=include_files, baseline=options[1])
    if args.write_baseline is not None:
        return greenlight_config.write_baseline(args.write_baseline, tests=data)
    if args.changed_since is not None:
        data["changed_since"] = args.changed_since
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print(format_report(data))

    if args.strict and data["counts_by_severity"]["high"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
