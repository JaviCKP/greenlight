"""Zero-dependency self-test suite for the Greenlight Agent Plugin."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_ci  # noqa: E402
import audit_tests  # noqa: E402
import ci_history  # noqa: E402
import detect_stack  # noqa: E402
import greenlight  # noqa: E402
import guardrail_hook  # noqa: E402
import verify_integrity  # noqa: E402

EXPECTED_REPO_URL = "https://github.com/JaviCKP/greenlight"


def _parse_frontmatter(text: str) -> dict[str, str]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise AssertionError("Missing opening YAML frontmatter delimiter '---'")
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise AssertionError("Missing closing YAML frontmatter delimiter '---'")

    fm: dict[str, str] = {}
    current_key: str | None = None
    for raw in lines[1:end_idx]:
        if not raw.strip():
            continue
        if raw[0].isspace() and current_key is not None:
            fm[current_key] = (fm[current_key] + " " + raw.strip()).strip()
            continue
        if ":" not in raw:
            raise AssertionError(f"Malformed frontmatter line: {raw!r}")
        key, val = raw.split(":", 1)
        key = key.strip()
        val = val.strip()
        if val in {">-", ">", "|", "|-"}:
            val = ""
        elif len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
            val = val[1:-1]
        fm[key] = val
        current_key = key
    return fm


def _iter_markdown_links(text: str) -> list[str]:
    links: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        # Strip inline code spans before matching links
        cleaned = re.sub(r"`[^`]*`", "", line)
        for match in re.finditer(r"!?\[[^\]]*\]\(([^)]+)\)", cleaned):
            target = match.group(1).strip()
            if target:
                links.append(target)
    return links


class ManifestAndContentTests(unittest.TestCase):
    def test_three_manifests_valid_and_consistent(self) -> None:
        root_manifest = json.loads(
            (REPO_ROOT / "plugin.json").read_text(encoding="utf-8")
        )
        claude_manifest = json.loads(
            (REPO_ROOT / ".claude-plugin" / "plugin.json").read_text(
                encoding="utf-8"
            )
        )
        marketplace = json.loads(
            (REPO_ROOT / ".claude-plugin" / "marketplace.json").read_text(
                encoding="utf-8"
            )
        )

        self.assertEqual(root_manifest["name"], "greenlight")
        self.assertEqual(claude_manifest["name"], "greenlight")
        self.assertEqual(marketplace["name"], "greenlight")

        version = root_manifest["version"]
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")
        self.assertEqual(claude_manifest["version"], version)
        self.assertEqual(marketplace["metadata"]["version"], version)

        self.assertEqual(root_manifest["repository"], EXPECTED_REPO_URL)
        self.assertEqual(claude_manifest["repository"], EXPECTED_REPO_URL)
        self.assertTrue(root_manifest["homepage"].startswith(EXPECTED_REPO_URL))
        self.assertTrue(
            claude_manifest["homepage"].startswith(EXPECTED_REPO_URL)
        )

        # Strict Claude Code plugin.json checks
        self.assertEqual(claude_manifest.get("commands"), "./commands/")
        self.assertEqual(claude_manifest.get("skills"), "./skills/")
        self.assertTrue((REPO_ROOT / claude_manifest["commands"]).is_dir())
        self.assertTrue((REPO_ROOT / claude_manifest["skills"]).is_dir())
        for disallowed in ("displayName", "source", "category", "hooks"):
            self.assertNotIn(disallowed, claude_manifest)

        # Auto-discovered hooks/hooks.json validation
        hooks_path = REPO_ROOT / "hooks" / "hooks.json"
        self.assertTrue(hooks_path.is_file(), "Missing hooks/hooks.json")
        hooks_doc = json.loads(hooks_path.read_text(encoding="utf-8"))
        self.assertIsInstance(hooks_doc.get("hooks"), dict)
        post_hooks = hooks_doc["hooks"].get("PostToolUse")
        self.assertIsInstance(post_hooks, list)
        self.assertGreaterEqual(len(post_hooks), 1)
        matcher_entry = post_hooks[0]
        self.assertEqual(matcher_entry.get("matcher"), "Edit|MultiEdit|Write|Bash")
        cmd_hooks = matcher_entry.get("hooks", [])
        self.assertGreaterEqual(len(cmd_hooks), 1)
        self.assertEqual(cmd_hooks[0].get("type"), "command")
        self.assertIn(
            "${CLAUDE_PLUGIN_ROOT}/scripts/guardrail_hook.py",
            cmd_hooks[0].get("command", ""),
        )

        # Marketplace checks
        plugins = marketplace.get("plugins", [])
        self.assertEqual(len(plugins), 1)
        entry = plugins[0]
        self.assertEqual(entry["name"], "greenlight")
        self.assertEqual(entry["version"], version)
        self.assertEqual(entry["source"], "./")
        self.assertEqual(entry["repository"], EXPECTED_REPO_URL)

    def test_plugin_hooks_json_registers_pre_and_post_tool_use(self) -> None:
        hooks_path = REPO_ROOT / "hooks" / "hooks.json"
        self.assertTrue(hooks_path.is_file(), "Missing hooks/hooks.json")
        hooks_doc = json.loads(hooks_path.read_text(encoding="utf-8"))
        hooks_map = hooks_doc.get("hooks")
        self.assertIsInstance(hooks_map, dict)
        for event_name in ("PreToolUse", "PostToolUse"):
            entries = hooks_map.get(event_name)
            self.assertIsInstance(entries, list, f"Missing {event_name} hook list")
            self.assertGreaterEqual(len(entries), 1, f"Empty {event_name} hook list")
            matcher_entry = entries[0]
            self.assertEqual(
                matcher_entry.get("matcher"),
                greenlight._GUARDRAIL_MATCHER,
                f"Unexpected matcher for {event_name}",
            )
            cmd_hooks = matcher_entry.get("hooks", [])
            self.assertGreaterEqual(len(cmd_hooks), 1)
            self.assertEqual(cmd_hooks[0].get("type"), "command")
            self.assertIn(
                "${CLAUDE_PLUGIN_ROOT}/scripts/guardrail_hook.py",
                cmd_hooks[0].get("command", ""),
            )

    def test_pre_commit_hooks_match_package_scripts(self) -> None:
        manifest = REPO_ROOT / ".pre-commit-hooks.yaml"
        self.assertTrue(manifest.is_file())
        text = manifest.read_text(encoding="utf-8")
        expected = {
            "greenlight-verify": "[verify, --base, HEAD]",
            "greenlight-audit-ci": "[--strict]",
            "greenlight-audit-tests": "[--strict]",
        }
        # Check the deliberately flat YAML manifest without adding PyYAML
        # to the zero-dependency self-tests.
        blocks = re.split(r"(?m)^- id: ", text.strip())
        self.assertEqual(blocks[0], "")
        hooks = {}
        scripts = (
            (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
            .split("[project.scripts]", 1)[1]
            .split("[", 1)[0]
        )
        for block in blocks[1:]:
            hook_id, *lines = block.splitlines()
            fields = {}
            for line in lines:
                self.assertTrue(line.startswith("  "), line)
                key, separator, value = line.strip().partition(": ")
                self.assertEqual(separator, ": ", line)
                self.assertNotIn(key, fields)
                fields[key] = value
            self.assertNotIn(hook_id, hooks)
            hooks[hook_id] = fields
            self.assertTrue(fields["name"])
            self.assertEqual(fields["entry"], hook_id)
            self.assertRegex(scripts, rf"(?m)^{re.escape(hook_id)}\s*=\s*")
            self.assertEqual(fields["language"], "python")
            self.assertEqual(fields["pass_filenames"], "false")
            self.assertEqual(fields["always_run"], "true")
            self.assertEqual(fields["args"], expected[hook_id])
        self.assertEqual(set(hooks), set(expected))

    def test_skills_frontmatter_and_line_budget(self) -> None:
        skills_dir = REPO_ROOT / "skills"
        skill_dirs = sorted(p for p in skills_dir.iterdir() if p.is_dir())
        self.assertEqual(
            [p.name for p in skill_dirs],
            ["ci-turbo", "high-signal-tests", "test-speed-audit"],
        )

        for sdir in skill_dirs:
            skill_md = sdir / "SKILL.md"
            self.assertTrue(skill_md.is_file(), f"Missing {skill_md}")
            text = skill_md.read_text(encoding="utf-8")
            line_count = len(text.splitlines())
            self.assertLess(
                line_count,
                155,
                f"{skill_md.relative_to(REPO_ROOT)} has {line_count} lines (max < 155)",
            )
            fm = _parse_frontmatter(text)
            self.assertEqual(fm.get("name"), sdir.name)
            self.assertTrue(fm.get("description"), f"Empty description in {skill_md}")

        # Verify diagnostic scripts are wired into skills and commands
        tsa_text = (skills_dir / "test-speed-audit" / "SKILL.md").read_text(
            encoding="utf-8"
        )
        ci_text = (skills_dir / "ci-turbo" / "SKILL.md").read_text(
            encoding="utf-8"
        )
        hst_text = (skills_dir / "high-signal-tests" / "SKILL.md").read_text(
            encoding="utf-8"
        )
        audit_cmd = (REPO_ROOT / "commands" / "audit.md").read_text(
            encoding="utf-8"
        )
        brittle_cmd = (REPO_ROOT / "commands" / "brittle.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("scripts/greenlight.py", tsa_text)
        self.assertIn("scripts/detect_stack.py", tsa_text)
        self.assertIn("scripts/audit_tests.py", tsa_text)
        self.assertIn("scripts/audit_ci.py", tsa_text)
        self.assertIn("scripts/audit_ci.py", ci_text)
        self.assertIn("scripts/detect_stack.py", ci_text)
        self.assertIn("scripts/audit_tests.py", hst_text)
        self.assertIn("scripts/greenlight.py", audit_cmd)
        self.assertIn("scripts/audit_tests.py", audit_cmd)
        self.assertIn("scripts/audit_tests.py", brittle_cmd)

    def test_commands_frontmatter_and_presence(self) -> None:
        commands_dir = REPO_ROOT / "commands"
        cmd_files = sorted(commands_dir.glob("*.md"))
        self.assertEqual(
            [p.name for p in cmd_files],
            ["audit.md", "brittle.md", "ci.md"],
        )
        for cmd_file in cmd_files:
            text = cmd_file.read_text(encoding="utf-8")
            fm = _parse_frontmatter(text)
            self.assertTrue(
                fm.get("description"), f"Missing description in {cmd_file.name}"
            )
            self.assertTrue(
                fm.get("argument-hint"),
                f"Missing argument-hint in {cmd_file.name}",
            )

    def test_relative_markdown_links_resolve(self) -> None:
        md_files = (
            [REPO_ROOT / "README.md", REPO_ROOT / "CONTRIBUTING.md"]
            + sorted((REPO_ROOT / "skills").rglob("*.md"))
            + sorted((REPO_ROOT / "commands").rglob("*.md"))
        )
        self.assertGreater(len(md_files), 0)

        for md_file in md_files:
            text = md_file.read_text(encoding="utf-8")
            for target in _iter_markdown_links(text):
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                rel_part = target.split("#", 1)[0]
                if not rel_part:
                    continue
                resolved = (md_file.parent / rel_part).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"Broken link {target!r} in {md_file.relative_to(REPO_ROOT)}",
                )
                self.assertTrue(
                    resolved.is_relative_to(REPO_ROOT),
                    f"Link escapes repo: {target!r} in {md_file.relative_to(REPO_ROOT)}",
                )

    def test_zero_private_leaks(self) -> None:
        # Assemble forbidden tokens dynamically so this test does not self-match
        forbidden_tokens = (
            "pqc" + "-" + "saas",
            "bit" + "naga",
            "valde" + "loria",
            "iac" + "rece",
            "test_" + "at43",
        )
        home_path_re = re.compile(
            r"(?:"
            + r"[A-Za-z]:[\\/]" + "Users" + r"[\\/]"
            + r"|/" + "Users" + r"/[A-Za-z0-9._-]+/"
            + r"|/" + "home" + r"/[A-Za-z0-9._-]+/"
            + r")"
        )
        skip_dirs = {".git", "__pycache__", ".pytest_cache"}
        text_exts = {
            ".md",
            ".py",
            ".json",
            ".yml",
            ".yaml",
            ".svg",
            ".txt",
            ".toml",
        }

        for path in sorted(REPO_ROOT.rglob("*")):
            if not path.is_file():
                continue
            if any(part in skip_dirs for part in path.parts):
                continue
            if path.suffix.lower() not in text_exts and path.name != "LICENSE":
                continue
            content = path.read_text(encoding="utf-8", errors="ignore")
            low = content.lower()
            rel = path.relative_to(REPO_ROOT).as_posix()
            for token in forbidden_tokens:
                self.assertNotIn(token, low, f"Private token leak in {rel}")
            match = home_path_re.search(content)
            self.assertIsNone(
                match,
                f"Local home path leak ({match.group(0) if match else ''}) in {rel}",
            )


class DetectStackTests(unittest.TestCase):
    def test_python_playwright_postgres_duckdb_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text(
                '[project]\ndependencies = ["psycopg[binary]", "duckdb", "pytest-playwright"]\n'
                "[tool.ruff]\nline-length = 100\n",
                encoding="utf-8",
            )
            (root / "uv.lock").write_text("version = 1\n", encoding="utf-8")
            (root / "docker-compose.yml").write_text(
                "services:\n  db:\n    image: postgres:16\n", encoding="utf-8"
            )
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(
                "name: CI\non: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: uv run pytest\n",
                encoding="utf-8",
            )

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = detect_stack.main([str(root), "--json"])
            self.assertEqual(rc, 0)
            data = json.loads(buf.getvalue())

            self.assertIn("python", data["stacks"])
            self.assertIn("playwright", data["stacks"])
            self.assertIn("postgres", data["db_and_containers"])
            self.assertIn("duckdb", data["db_and_containers"])
            self.assertIn("docker-compose", data["db_and_containers"])
            self.assertIn("uv", data["runners"])
            self.assertIn("ruff", data["runners"])
            self.assertEqual(data["ci_workflows"], [".github/workflows/ci.yml"])
            self.assertIn(
                "skills/test-speed-audit/references/stacks/python-pytest-db.md",
                data["references_to_load"],
            )
            self.assertIn(
                "skills/test-speed-audit/references/stacks/playwright-e2e.md",
                data["references_to_load"],
            )
            self.assertIn(
                "skills/test-speed-audit/references/pitfalls-and-guardrails.md",
                data["references_to_load"],
            )
            self.assertIn("uv run pytest", data["baseline_commands"]["python"]["baseline"])

    def test_uv_tables_select_uv_commands_without_a_lockfile(self) -> None:
        for header in ("[tool.uv]", "[tool.uv.sources]", "[ tool . uv . workspace ]", "[[tool.uv.index]]"):
            with self.subTest(header=header), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "pyproject.toml").write_text(header + "\n", encoding="utf-8")
                data = detect_stack.detect_repo(root)
                self.assertIn("uv", data["runners"])
                self.assertTrue(data["baseline_commands"]["python"]["baseline"].startswith("uv run pytest "))

    def test_uv_table_lookalikes_leave_plain_pytest_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text(
                '# [tool.uv]\n[tool.uvx]\nexample = "[tool.uv.sources]"\n', encoding="utf-8"
            )
            data = detect_stack.detect_repo(root)
            self.assertNotIn("uv", data["runners"])
            self.assertTrue(data["baseline_commands"]["python"]["baseline"].startswith("pytest "))
            (root / "requirements-dev.txt").write_text("uv>=0.5\n", encoding="utf-8")
            self.assertIn("uv", detect_stack.detect_repo(root)["runners"])

    def test_bun_affected_command_without_vitest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text('{"scripts":{"test":"bun test"}}', encoding="utf-8")
            (root / "bun.lock").touch()

            def affected() -> str:
                return detect_stack.detect_repo(root)["baseline_commands"]["typescript-js"]["affected_pr"]

            self.assertEqual(affected(), "bun test <changed_test_files>")
            for config, expected in (
                ("turbo.json", "npx turbo run test --affected"),
                ("nx.json", "npx nx affected -t test"),
                ("vitest.config.ts", "npx vitest run --changed=origin/main"),
            ):
                with self.subTest(config=config):
                    (root / config).touch()
                    self.assertEqual(affected(), expected)
                    (root / config).unlink()

    def test_jest_baseline_and_profile_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text(
                '{"devDependencies": {"jest": "^30.0.0"}}', encoding="utf-8"
            )

            def commands() -> dict[str, str]:
                return detect_stack.detect_repo(root)["baseline_commands"]["typescript-js"]

            self.assertEqual(commands(), {
                "baseline": "npx jest --verbose",
                "deep_profile": "npx jest --runInBand --logHeapUsage --runTestsByPath <slow_file>",
                "affected_pr": "npx jest --changedSince=origin/main",
            })
            for config, affected in (
                ("turbo.json", "npx turbo run test --affected"),
                ("nx.json", "npx nx affected -t test"),
            ):
                with self.subTest(config=config):
                    (root / config).write_text("{}", encoding="utf-8")
                    result = commands()
                    self.assertEqual(result["baseline"], "npx jest --verbose")
                    self.assertEqual(result["affected_pr"], affected)
                    (root / config).unlink()

            (root / "bun.lock").touch()
            self.assertEqual(commands()["baseline"], "bun test")
            (root / "vitest.config.ts").touch()
            self.assertEqual(commands()["baseline"], "npx vitest run --reporter=verbose")

    def test_typescript_vitest_oxlint_tsgo_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text(
                json.dumps(
                    {
                        "devDependencies": {
                            "vitest": "^3.0.0",
                            "oxlint": "^0.16.0",
                            "@typescript/native-preview": "^7.0.0",
                            "better-sqlite3": "^11.0.0",
                        }
                    }
                ),
                encoding="utf-8",
            )
            (root / "vitest.config.ts").write_text(
                "export default {};\n", encoding="utf-8"
            )
            (root / "bun.lock").write_text("", encoding="utf-8")

            data = detect_stack.detect_repo(root)
            self.assertIn("typescript-js", data["stacks"])
            self.assertIn("vitest", data["runners"])
            self.assertIn("oxlint", data["runners"])
            self.assertIn("tsgo", data["runners"])
            self.assertIn("bun", data["runners"])
            self.assertIn("sqlite", data["db_and_containers"])
            self.assertIn(
                "skills/test-speed-audit/references/stacks/js-vitest-bun.md",
                data["references_to_load"],
            )
            self.assertIn(
                "vitest run", data["baseline_commands"]["typescript-js"]["baseline"]
            )

    def test_go_and_rust_and_jvm_repos(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            go_root = Path(tmp) / "go_app"
            go_root.mkdir()
            (go_root / "go.mod").write_text(
                "module example.com/app\n\nrequire (\n\tgithub.com/jackc/pgx/v5 v5.7.0\n\tgithub.com/testcontainers/testcontainers-go v0.34.0\n)\n",
                encoding="utf-8",
            )
            go_data = detect_stack.detect_repo(go_root)
            self.assertIn("go", go_data["stacks"])
            self.assertIn("postgres", go_data["db_and_containers"])
            self.assertIn("testcontainers", go_data["db_and_containers"])
            self.assertIn(
                "skills/test-speed-audit/references/stacks/go-test.md",
                go_data["references_to_load"],
            )
            self.assertEqual(
                go_data["baseline_commands"]["go"]["deep_profile"],
                "go test -cpuprofile=cpu.out -memprofile=mem.out <slow_package>",
            )

            rust_root = Path(tmp) / "rust_app"
            (rust_root / ".config").mkdir(parents=True)
            (rust_root / "Cargo.toml").write_text(
                '[package]\nname = "demo"\n', encoding="utf-8"
            )
            (rust_root / ".config" / "nextest.toml").write_text(
                "[profile.default]\n", encoding="utf-8"
            )
            rust_data = detect_stack.detect_repo(rust_root)
            self.assertIn("rust", rust_data["stacks"])
            self.assertIn("nextest", rust_data["runners"])
            self.assertIn(
                "skills/test-speed-audit/references/stacks/rust-nextest.md",
                rust_data["references_to_load"],
            )
            self.assertIn(
                "cargo nextest run", rust_data["baseline_commands"]["rust"]["baseline"]
            )

            jvm_root = Path(tmp) / "jvm_app"
            jvm_root.mkdir()
            (jvm_root / "build.gradle.kts").write_text(
                'dependencies { testImplementation("org.testcontainers:postgresql") }\n',
                encoding="utf-8",
            )
            jvm_data = detect_stack.detect_repo(jvm_root)
            self.assertIn("jvm-spring", jvm_data["stacks"])
            self.assertIn("testcontainers", jvm_data["db_and_containers"])
            self.assertIn(
                "./gradlew test",
                jvm_data["baseline_commands"]["jvm-spring"]["baseline"],
            )

    def test_missing_path_returns_exit_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = detect_stack.main(["/nonexistent_greenlight_path_xyz"])
        self.assertEqual(rc, 2)


class AuditCiTests(unittest.TestCase):
    def test_dockerfile_floating_base_images(self):
        text = """FROM python:latest
FROM node
FROM --platform=linux/amd64 ubuntu:LATEST as Build
FROM python:3.12-slim
FROM localhost:5000/app:1.0
FROM localhost:5000/app
FROM ubuntu@sha256:abcd
FROM SCRATCH
FROM build
FROM ${BASE_IMAGE}
FROM ubuntu:latest@sha256:abcd
"""
        findings = audit_ci.audit_dockerfile("Dockerfile", text, has_dockerignore=True)
        rule = "dockerfile-floating-base-image"
        self.assertEqual([(f.line, f.severity) for f in findings if f.rule == rule],
                         [(i, "low") for i in (1, 2, 3, 6)])
        self.assertIn(rule, audit_ci.RULE_CATALOG)
        self.assertIn(rule, greenlight._CI_RULE_WEIGHTS)

    def test_dockerfile_floating_base_image_heredoc_escape_and_quotes(self) -> None:
        rule = "dockerfile-floating-base-image"
        heredoc_df = (
            "FROM alpine:3.21\n"
            "COPY <<EOF /example.Dockerfile\n"
            "FROM python\n"
            "EOF\n"
            'FROM "scratch"\n'
            'FROM "python:latest"\n'
        )
        findings = audit_ci.audit_dockerfile("Dockerfile", heredoc_df, has_dockerignore=True)
        self.assertEqual([(f.line, f.severity) for f in findings if f.rule == rule], [(6, "low")])

        escape_df = "# escape=`\nFROM `\n    python:3.12\n"
        escape_findings = audit_ci.audit_dockerfile("Dockerfile", escape_df, has_dockerignore=True)
        self.assertEqual([f for f in escape_findings if f.rule == rule], [])


    def test_upload_artifact_missing_retention(self) -> None:
        rule = "upload-artifact-missing-retention"
        workflow = """\
on: [push, pull_request]
jobs:
  uploads:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@v7
      - uses: actions/upload-artifact@v7
        with:
          retention-days: 7
      - uses: actions/upload-artifact@v7
        with: { name: dist, path: dist/, retention-days: 1 }
      - uses: actions/upload-artifact@v7
        with:
          retention-days: ""
      - uses: example/actions-upload-artifact@v1
  composite:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/upload
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/upload-artifact@v7
"""
        ordinary_jobs = ("check", "upload", "merge", "dist")
        for job in ordinary_jobs:
            workflow += (
                f"  {job}:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - uses: actions/upload-artifact@v7\n"
            )
        triggers = {
            "case-one": "on: release",
            "case-two": "on:\n  push:\n    tags: ['v*']",
            "case-three": "on:\n  schedule:\n    - cron: '0 0 * * *'",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").write_text(workflow, encoding="utf-8")
            action = root / ".github" / "actions" / "upload"
            action.mkdir(parents=True)
            (action / "action.yml").write_text(
                "name: Upload\nruns:\n  using: composite\n  steps:\n"
                "    - uses: actions/upload-artifact@v7\n"
                "    - uses: actions/upload-artifact@v7\n"
                "      with: { retention-days: 1 }\n", encoding="utf-8",
            )
            for name, trigger in triggers.items():
                (workflows / f"{name}.yml").write_text(
                    trigger + "\njobs:\n  verify:\n    runs-on: ubuntu-latest\n"
                    "    steps:\n      - uses: actions/upload-artifact@v7\n",
                    encoding="utf-8",
                )
            findings = [f for f in audit_ci.audit_repo(root)["findings"] if f["rule"] == rule]
            lines = workflow.splitlines()
            direct_lines = [
                lines.index("      - uses: actions/upload-artifact@v7") + 1,
                lines.index('          retention-days: ""') - 1,
            ]
            self.assertEqual(
                sorted((f["file"], f["job"], f["line"], f["severity"]) for f in findings),
                sorted([
                    (".github/workflows/ci.yml", "uploads", line, "low")
                    for line in direct_lines
                ] + [(".github/workflows/ci.yml", "composite", lines.index("  composite:") + 1, "low")]
                + [(".github/workflows/ci.yml", job, lines.index(f"  {job}:") + 4, "low")
                   for job in ordinary_jobs]),
            )
            for finding in findings:
                self.assertIn("retention-days: 7", finding["fix"])
                self.assertIn("retention-days: 1", finding["fix"])
            opportunities = ci_history._build_impact_ranked_opportunities(
                repo_root=root, runs_count=1, cancelled_minutes=0,
                flaky_jobs=[], shard_imbalance=[], job_stats={}, step_durations_by_job={},
            )
            retention = [item for item in opportunities if item["rule"] == rule]
            self.assertEqual(len(retention), len(findings))
            for item in retention:
                self.assertEqual(item["est_minutes_saved_per_pr"], 0.0)
        self.assertEqual(audit_ci.RULE_CATALOG[rule][0], "low")
        self.assertIn(rule, greenlight._CI_RULE_WEIGHTS)

    def test_java_and_dotnet_cache_rules_and_boundaries(self) -> None:
        wf_yaml = """\
name: JVM and .NET CI
on: [push, pull_request]
jobs:
  java-missing:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-java@v4
        with: { distribution: temurin, java-version: '21' }
      - run: ./mvnw test
  java-cached:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-java@v4
        with: { distribution: temurin, java-version: '21', cache: gradle }
      - run: ./gradlew test
  java-external-cache:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-java@v4
      - uses: gradle/actions/setup-gradle@v4
      - run: gradle test
  java-word-boundary:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-java@v4
      - run: echo mvnwrapper gradleish ./mvnw-extra sbt2
  dotnet-missing:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-dotnet@v4
      - run: dotnet test
  dotnet-disabled:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-dotnet@v4
        with: { cache: false }
      - run: dotnet restore
  dotnet-cached:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-dotnet@v4
        with: { cache: true }
      - run: dotnet build
  dotnet-external-cache:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-dotnet@v4
      - uses: actions/cache@v4
      - run: dotnet test
  java-release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-java@v4
      - run: ./mvnw package
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(wf_yaml, encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                audit_ci.main([str(root), "--json"])
            data = json.loads(buf.getvalue())
            pairs = {(f["job"], f["rule"]) for f in data["findings"]}
            self.assertIn(("java-missing", "missing-java-cache"), pairs)
            self.assertIn(("dotnet-missing", "missing-dotnet-cache"), pairs)
            self.assertIn(("dotnet-disabled", "missing-dotnet-cache"), pairs)
            for clean_job in ("java-cached", "java-external-cache", "java-word-boundary", "dotnet-cached", "dotnet-external-cache", "java-release"):
                self.assertFalse(any(job == clean_job and rule in {"missing-java-cache", "missing-dotnet-cache"} for job, rule in pairs), clean_job)

    def test_ruby_and_php_cache_rules_and_boundaries(self) -> None:
        # Exercise the real repository scanner with cache settings, commands,
        # and release exemptions rather than invoking implementation details.
        jobs = {
            "ruby-install": ["uses: ruby/setup-ruby@v1", "run: bundle install"],
            "ruby-exec": ["uses: ruby/setup-ruby@v1", "run: bundle exec rspec"],
            "ruby-rake": ["uses: ruby/setup-ruby@v1", "run: bin/rake test"],
            "ruby-rspec": ["uses: ruby/setup-ruby@v1", "run: rspec"],
            "ruby-disabled": [
                "uses: ruby/setup-ruby@v1\n        with: { bundler-cache: false, cache-version: 2 }",
                "run: bundle exec rake",
            ],
            "ruby-cached": [
                "uses: ruby/setup-ruby@v1\n        with: { bundler-cache: true }",
                "run: bundle exec rake",
            ],
            "ruby-external-cache": [
                "uses: ruby/setup-ruby@v1", "uses: actions/cache@v4", "run: bundle install",
            ],
            "ruby-version-only": [
                "uses: ruby/setup-ruby@v1", "run: ruby --version",
            ],
            "ruby-word-boundary": [
                "uses: ruby/setup-ruby@v1", "run: echo bundler rspec-extra rakefile",
            ],
            "ruby-release": ["uses: ruby/setup-ruby@v1", "run: bundle install"],
            "php-install": ["uses: shivammathur/setup-php@v2", "run: composer install"],
            "php-update": ["uses: shivammathur/setup-php@v2", "run: composer update"],
            "php-external-cache": [
                "uses: shivammathur/setup-php@v2", "uses: actions/cache@v4",
                "run: composer install",
            ],
            "php-composer-action": [
                "uses: shivammathur/setup-php@v2", "uses: ramsey/composer-install@v3",
                "run: composer install",
            ],
            "php-composer-cache-disabled": [
                "uses: shivammathur/setup-php@v2",
                "uses: ramsey/composer-install@v3\n        with: { ignore-cache: true }",
                "run: composer update",
            ],
            "php-version-only": [
                "uses: shivammathur/setup-php@v2", "run: php --version",
            ],
            "php-word-boundary": [
                "uses: shivammathur/setup-php@v2", "run: echo composer installers",
            ],
            "php-release": ["uses: shivammathur/setup-php@v2", "run: composer install"],
        }
        expected = {
            ("ruby-install", "missing-ruby-cache"),
            ("ruby-exec", "missing-ruby-cache"),
            ("ruby-rake", "missing-ruby-cache"),
            ("ruby-rspec", "missing-ruby-cache"),
            ("ruby-disabled", "missing-ruby-cache"),
            ("php-install", "missing-php-cache"),
            ("php-update", "missing-php-cache"),
            ("php-composer-cache-disabled", "missing-php-cache"),
        }
        workflow = "name: Ruby and PHP CI\non: [push, pull_request]\njobs:\n"
        for job_name, steps in jobs.items():
            workflow += f"  {job_name}:\n    runs-on: ubuntu-latest\n    steps:\n"
            workflow += "".join(f"      - {step}\n" for step in steps)
        rules = {"missing-ruby-cache", "missing-php-cache"}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(workflow, encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                audit_ci.main([str(root), "--json"])
            findings = json.loads(buf.getvalue())["findings"]
            self.assertEqual(
                {(f["job"], f["rule"]) for f in findings if f["rule"] in rules},
                expected,
            )
            self.assertTrue(all(f["severity"] == "medium" and f["line"] > 0
                                for f in findings if f["rule"] in rules))
            # The history heuristic treats these exactly like the other
            # missing-cache findings even without hosted telemetry.
            opportunities = ci_history._build_impact_ranked_opportunities(
                repo_root=root, runs_count=1, cancelled_minutes=0,
                flaky_jobs=[], shard_imbalance=[], job_stats={},
                step_durations_by_job={},
            )
            cache_items = [item for item in opportunities if item["rule"] in rules]
            self.assertEqual(len(cache_items), len(expected))
            self.assertTrue(all(item["est_minutes_saved_per_pr"] == 1.0
                                and item["basis"] == "heuristic_estimate"
                                for item in cache_items))
        self.assertTrue(rules <= set(greenlight._CI_RULE_WEIGHTS))
        self.assertTrue(rules <= set(audit_ci.RULE_CATALOG))

    def test_ruby_and_php_setup_actions_count_as_ci_work(self) -> None:
        for action in ("ruby/setup-ruby@v1", "shivammathur/setup-php@v2"):
            with self.subTest(action=action), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                wf_dir = root / ".github" / "workflows"
                wf_dir.mkdir(parents=True)
                (wf_dir / "ci.yml").write_text(
                    "on: pull_request\njobs:\n  check:\n    runs-on: ubuntu-latest\n"
                    f"    steps:\n      - uses: {action}\n",
                    encoding="utf-8",
                )
                self.assertIn("missing-concurrency", {
                    f["rule"] for f in audit_ci.audit_repo(root)["findings"]
                })

    def test_broken_workflow_triggers_all_expected_rules(self) -> None:
        broken_yaml = """\
name: Broken CI
on:
  push:
  pull_request:

jobs:
  frontend-build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "22"
      - run: npm ci && npm run build

  backend-tests:
    needs: [frontend-build]
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:16
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: |
          pip install -r requirements.txt
          playwright install chromium
          pytest

  e2e-web:
    needs: [frontend-build]
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npx playwright test

  go-unit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.23"
          cache: false
      - run: go test -count=1 ./...

  rust-unit:
    runs-on: ubuntu-latest
    env:
      RUSTC_WRAPPER: sccache
      CARGO_INCREMENTAL: "1"
    steps:
      - uses: actions/checkout@v4
      - uses: mozilla-actions/sccache-action@v0.0.6
      - run: cargo test

  rust-nocache:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(broken_yaml, encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_advisory = audit_ci.main([str(root), "--json"])
            self.assertEqual(rc_advisory, 0)
            data = json.loads(buf.getvalue())

            buf_strict = io.StringIO()
            with redirect_stdout(buf_strict):
                rc_strict = audit_ci.main([str(root), "--strict"])
            self.assertEqual(rc_strict, 1)

            rules = {f["rule"] for f in data["findings"]}
            expected_rules = {
                "missing-concurrency",
                "serial-needs-build-blocks-core",
                "playwright-in-non-web-job",
                "unsharded-playwright",
                "missing-paths-filter",
                "pip-without-uv-or-cache",
                "missing-node-cache",
                "go-cache-disabled",
                "go-test-count-1",
                "cargo-incremental-with-sccache",
                "missing-rust-cache",
                "postgres-without-tmpfs",
            }
            self.assertTrue(
                expected_rules.issubset(rules),
                f"Missing expected rules: {expected_rules - rules}",
            )
            for finding in data["findings"]:
                self.assertEqual(finding["file"], ".github/workflows/ci.yml")
                self.assertGreater(finding["line"], 0)
                self.assertTrue(finding["job"])
                self.assertTrue(finding["fix"])

    def test_clean_sharded_workflow_has_zero_findings(self) -> None:
        clean_yaml = """\
name: Fast CI
on:
  push:
    branches: [main]
  pull_request:

concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}

jobs:
  changes:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@v7
      - uses: dorny/paths-filter@v4
        id: filter

  core:
    needs: [changes]
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv sync --frozen && uv run pytest -m "not web"

  e2e:
    needs: [changes]
    runs-on: ubuntu-latest
    timeout-minutes: 20
    strategy:
      fail-fast: false
      matrix:
        shard: [1, 2, 3, 4]
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: "22"
          cache: pnpm
      - run: pnpm install --frozen-lockfile && npx playwright test --shard=${{ matrix.shard }}/4

  web-pytest-sharded:
    needs: [changes]
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run playwright install chromium
      - run: |
          uv run python -c '
          import subprocess
          subprocess.call(["uv", "run", "pytest", "-m", "web", "-n", "auto"])
          '
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "fast.yml").write_text(clean_yaml, encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = audit_ci.main([str(root), "--strict", "--json"])
            data = json.loads(buf.getvalue())
            self.assertEqual(rc, 0, f"Unexpected findings: {data['findings']}")
            self.assertEqual(data["finding_count"], 0)

    def test_dogfood_greenlight_own_ci_passes_strict(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = audit_ci.main([str(REPO_ROOT), "--strict", "--json"])
        data = json.loads(buf.getvalue())
        self.assertEqual(rc, 0, f"Own CI findings: {data['findings']}")
        self.assertEqual(
            data["workflows_scanned"],
            [".github/workflows/ci.yml", ".github/workflows/release.yml"],
        )
        self.assertEqual(data["finding_count"], 0)

    def test_v130_ci_matrix_vitest_and_pgvector_rules(self) -> None:
        wf_yaml = """\
name: Container & Matrix CI
on: [push, pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}

jobs:
  shard-no-fail-fast:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        shard: [0, 1]
    services:
      db:
        image: pgvector/pgvector:pg17
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v5
        with: { enable-cache: true }
      - run: uv run pytest -m "not web"

  vitest-low-heap:
    runs-on: ubuntu-latest
    env:
      NODE_OPTIONS: "--max-old-space-size=1024"
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: "22", cache: npm }
      - run: npm ci && npx vitest run

  vitest-healthy-heap:
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        node: [22]
    env:
      NODE_OPTIONS: "--max-old-space-size=4096"
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: "22", cache: npm }
      - run: npm ci && npx vitest run

  non-test-matrix:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        arch: [amd64, arm64]
    steps:
      - uses: actions/checkout@v4
      - run: echo "build $MATRIX"
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "matrix.yml").write_text(wf_yaml, encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = audit_ci.main([str(root), "--json"])
            self.assertEqual(rc, 0)
            data = json.loads(buf.getvalue())

            pairs = {(f["job"], f["rule"]) for f in data["findings"]}
            self.assertIn(("shard-no-fail-fast", "matrix-missing-fail-fast-false"), pairs)
            self.assertIn(("shard-no-fail-fast", "postgres-without-tmpfs"), pairs)
            self.assertIn(("vitest-low-heap", "vitest-low-heap-cap"), pairs)
            self.assertNotIn(("vitest-healthy-heap", "vitest-low-heap-cap"), pairs)
            self.assertNotIn(("vitest-healthy-heap", "matrix-missing-fail-fast-false"), pairs)
            self.assertNotIn(("non-test-matrix", "matrix-missing-fail-fast-false"), pairs)

    def test_checkout_full_history_in_pr_rule(self) -> None:
        ci_yaml = """\
name: Checkout full history CI
on: [push, pull_request]
jobs:
  full-history-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - run: pytest -q
  shallow-default:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pytest -q
  depth-one:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 1 }
      - run: pytest -q
  git-diff-job:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - run: git diff --name-only HEAD~1
      - run: pytest -q
  turbo-affected-job:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - run: turbo run test --affected
  verify-integrity-job:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - run: python scripts/verify_integrity.py
      - run: pytest -q
  frontend-build-full:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - run: npm run build
"""
        release_yaml = """\
name: Release
on:
  push:
    tags: ['v*']
jobs:
  release-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - run: pytest -q
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(ci_yaml, encoding="utf-8")
            (wf_dir / "release.yml").write_text(release_yaml, encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                audit_ci.main([str(root), "--json"])
            data = json.loads(buf.getvalue())
            pairs = {(f["job"], f["rule"]) for f in data["findings"]}
            self.assertIn(("full-history-test", "checkout-full-history-in-pr"), pairs)
            self.assertIn(("frontend-build-full", "checkout-full-history-in-pr"), pairs)
            flagged = [f for f in data["findings"] if f["rule"] == "checkout-full-history-in-pr"]
            self.assertTrue(all(f["severity"] == "low" for f in flagged))
            for clean in (
                "shallow-default",
                "depth-one",
                "git-diff-job",
                "turbo-affected-job",
                "verify-integrity-job",
                "release-test",
            ):
                self.assertFalse(
                    any(job == clean and rule == "checkout-full-history-in-pr" for job, rule in pairs),
                    clean,
                )


# Test file, a real check, and the assertions that can never fail.
VACUOUS_CASES = (
    ("test_cart.py", "assert result is True", ("assert True", "self.assertTrue(True)")),
    ("cart.test.ts", "expect(result).toBe(true)", (
        "expect(true).toBe(true)", "expect(true).toEqual(true)", "expect(true).toBeTruthy()",
    )),
    ("cart.spec.js", "assert.ok(result)", ("assert.ok(true)", "assert(true)")),
    ("cart_test.go", "assert.True(t, ok)", ("assert.True(t, true)", "require.True(t, true)")),
    ("cart.rs", "assert!(ok)", ("assert!(true)", "debug_assert!(true)")),
    ("CartTest.java", "assertTrue(value)", ("Assertions.assertTrue(true)",)),
    ("CartTest.kt", "assertTrue(true && ok)", ("assertTrue(true)",)),
    ("CartTests.cs", "Assert.True(result)", ("Assert.True(true)", "Assert.IsTrue(true)")),
    ("cart_test.cpp", "ASSERT_TRUE(ok)", ("EXPECT_TRUE(true)", "ASSERT_TRUE(true)")),
    ("CartTest.php", "$this->assertTrue($ok)", (
        "$this->assertTrue(true)", "self::assertTrue(true)", "expect(true)->toBeTrue()",
    )),
)


def assertion_examples(name: str, real: str, calls: tuple[str, ...]) -> str:
    """Real code plus the examples in a comment and a string."""
    comment = "#" if name.endswith(".py") else "//"
    examples = "; ".join(calls)
    return f'{comment} {examples}\n"{examples}"\n{real}\n'


DEBUG_TRAPS = {
    "test_cart.py": ("breakpoint()", "pdb.set_trace()", "ipdb.set_trace()", "pudb.set_trace()",
                     "page.pause()", "self.page.pause()", "import pdb; pdb.set_trace()"),
    "cart.test.js": ("await page.pause();", "this.page.pause()", "debugger;", "debugger",
                     "if (slow) { debugger }", "debugger; // look here", "if (slow) debugger;",
                     "else debugger;", "await page.pause\n();"),
}
# None of these stops a run.
DEBUG_LOOKALIKES = {
    "test_cart.py": (
        "# breakpoint()\n"
        "x = 1  # pdb.set_trace()\n"
        "HELP = 'call breakpoint() or page.pause()'\n"
        'DOC = """\npdb.set_trace()\nbreakpoint()\n"""\n'
        "custom_breakpoint()\n"
        "media.pause()\n"
        "homepage.pause()\n"
        "editor.breakpoint(3)\n"
        "editor().breakpoint(3)\n"
        "debugger = None\n"
        "editor. breakpoint(3)\n"
        "def  breakpoint():\n    pass\n"
    ),
    "cart.test.js": (
        "// debugger;\n"
        "/* page.pause()\ndebugger;\n*/\n"
        "const help = 'type debugger; or page.pause()';\n"
        "const page1 = `\ndebugger;\nawait page.pause();\n`;\n"
        "obj.debugger;\n"
        "const names = { debugger: 1 };\n"
        "$debugger;\n"
        "obj. debugger;\n"
        "obj.\n  debugger;\n"
        "const pattern = /debugger;/;\n"
        "media.pause();\n"
        "custom_breakpoint();\n"
    ),
}


class AuditTestsSuiteTests(unittest.TestCase):
    def test_networkidle_python_and_fallback(self):
        source = """
page.wait_for_load_state("networkidle")
page.wait_for_load_state(state="networkidle")
page.goto("/app", wait_until="networkidle")
page.wait_for_load_state("load")
page.reload(wait_until="domcontentloaded")
# page.goto("/", wait_until="networkidle")
print('page.wait_for_load_state("networkidle")')
other(wait_until="networkidle")
"""
        for suffix in ("", "if broken syntax"):
            findings = audit_tests._audit_python_file("test_ui.py", Path("test_ui.py"), source + suffix)
            self.assertEqual([(f.line, f.severity) for f in findings if f.rule == "playwright-networkidle"],
                             [(2, "medium"), (3, "medium"), (4, "medium")])

    def test_networkidle_javascript_only_in_calls(self):
        source = """
page.waitForLoadState('networkidle');
page.goto('/app', {waitUntil: "networkidle"});
page.waitForURL(/home/, {
    waitUntil: `networkidle`
});
page.waitForLoadState('domcontentloaded');
// page.waitForLoadState('networkidle')
/* page.goto('/', { waitUntil: "networkidle" }) */
console.log("page.waitForLoadState('networkidle')");
console.log({waitUntil: 'networkidle'});
"""
        findings, _ = audit_tests._audit_js_ts_file("home.spec.ts", source)
        self.assertEqual([(f.line, f.severity) for f in findings if f.rule == "playwright-networkidle"],
                         [(2, "medium"), (3, "medium"), (4, "medium")])


    def test_vacuous_assertions_only_in_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            expected = []
            for name, real, calls in VACUOUS_CASES:
                code = assertion_examples(name, real, calls) + "\n".join(calls)
                (root / "tests" / name).write_text(code, encoding="utf-8")
                expected.extend((name, i, "medium") for i in range(4, 4 + len(calls)))
            findings = audit_tests.audit_tests(root)["findings"]
            self.assertCountEqual(
                [(Path(f["file"]).name, f["line"], f["severity"])
                 for f in findings if f["rule"] == "vacuous-assertion"],
                expected,
            )

    def _debug_traps(self, name: str, source: str) -> list[tuple[int, str]]:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / name).write_text(source, encoding="utf-8")
            findings = audit_tests.audit_tests(Path(tmp))["findings"]
        return [(f["line"], f["severity"]) for f in findings if f["rule"] == "debug-trap-in-test"]

    def test_debug_traps_in_complete_and_incomplete_python(self) -> None:
        # The second source does not parse, so the line-based fallback reads it.
        for suffix in ("", "def incomplete(:\n"):
            for call in DEBUG_TRAPS["test_cart.py"]:
                with self.subTest(call=call, suffix=suffix):
                    source = f"{DEBUG_LOOKALIKES['test_cart.py']}def test_cart(page):\n    {call}\n"
                    self.assertEqual(self._debug_traps("test_cart.py", source + suffix), [(source.count("\n"), "high")])

    def test_debug_traps_in_js_and_ts(self) -> None:
        for name in ("cart.test.js", "cart.spec.ts"):
            for call in DEBUG_TRAPS["cart.test.js"]:
                with self.subTest(name=name, call=call):
                    before = DEBUG_LOOKALIKES["cart.test.js"]
                    self.assertEqual(
                        self._debug_traps(name, f"{before}{call}\n"), [(before.count("\n") + 1, "high")]
                    )

    def test_debug_traps_ignore_an_unfinished_python_string(self) -> None:
        for quotes in ('"""', "'''"):
            source = f"breakpoint()\ndef test_cart():\n    {quotes}example\n    breakpoint()\n"
            self.assertEqual(self._debug_traps("test_cart.py", source), [(1, "high")])

    def test_vacuous_python_checks_in_complete_and_incomplete_source(self) -> None:
        path = Path("test_cart.py")
        source = 'assert 1\nassert True and ok\n"assert True"\nassert True\nself.assertTrue(True)\n'
        for suffix in ("", "def incomplete("):
            with self.subTest(suffix=suffix):
                findings = audit_tests._audit_python_file(path.name, path, source + suffix)
                self.assertEqual([f.line for f in findings if f.rule == "vacuous-assertion"], [4, 5])

    def test_fixed_sleep_go_and_rust_only_active_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            (root / "wait_test.go").write_text(
                'package wait\nfunc TestWait(t *testing.T) {\n'
                '    // time.Sleep(time.Second)\n'
                '    /* time.Sleep(time.Second) */\n'
                '    t.Log("time.Sleep(time.Second)")\n'
                '    t.Log(`example\ntime.Sleep(time.Second)\n`)\n'
                '    time.Sleep (time.Second)\n'
                '    time.NewTimer(time.Second)\n}\n', encoding="utf-8"
            )
            (root / "tests" / "wait.rs").write_text(
                '#[test]\nfn waits() {\n'
                '    // thread::sleep(duration);\n'
                '    /* std::thread::sleep(duration); */\n'
                '    let example = "tokio::time::sleep(duration)";\n'
                '    thread::sleep(duration);\n'
                '    std::thread::sleep (duration);\n'
                '    tokio::time::sleep(duration).await;\n'
                '    tokio::time::sleep_until(deadline).await;\n}\n', encoding="utf-8"
            )
            findings = audit_tests.audit_tests(root)["findings"]
            self.assertCountEqual(
                [(f["file"], f["line"], f["rule"], f["severity"]) for f in findings],
                [("wait_test.go", 9, "fixed-sleep", "high"),
                 ("tests/wait.rs", 6, "fixed-sleep", "high"),
                 ("tests/wait.rs", 7, "fixed-sleep", "high"),
                 ("tests/wait.rs", 8, "fixed-sleep", "high")],
            )
            self.assertTrue(all(f["fix"] for f in findings))

    def test_rust_integration_targets_keep_their_directory_context(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").touch()
            tests = root / "tests"
            tests.mkdir()
            path = tests / "cart.rs"
            path.write_text(
                "#[test]\nfn waits() { std::thread::sleep(std::time::Duration::ZERO); }\n",
                encoding="utf-8",
            )
            for target in (path, tests):
                with self.subTest(target=target):
                    output = io.StringIO()
                    with redirect_stdout(output):
                        rc = audit_tests.main([str(target), "--json", "--strict"])
                    self.assertEqual(rc, 1)
                    data = json.loads(output.getvalue())
                    self.assertEqual(data["scanned_by_stack"]["rust"], 1)
                    self.assertEqual([(f["file"], f["line"]) for f in data["findings"]], [("cart.rs", 2)])

            # An inline module must not hide tests outside it in an integration test.
            with path.open("a", encoding="utf-8") as out:
                out.write("#[cfg(test)]\nmod extra {\n    #[ignore]\n    #[test] fn slow() {}\n}\n")
            self.assertCountEqual([f["rule"] for f in audit_tests.audit_tests(path)["findings"]],
                                  ["fixed-sleep", "skipped-test"])

    def test_rust_integration_targets_stop_at_the_project_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "tests"
            (root / "src").mkdir(parents=True)
            crate = root / "nested"
            crate.mkdir()
            (crate / "Cargo.toml").touch()
            (crate / "build.rs").write_text("fn main() { thread::sleep(d); }\n", encoding="utf-8")
            self.assertEqual(audit_tests.audit_tests(root)["files_scanned"], 0)

            (root / "Cargo.toml").touch()
            for path in (root / "build.rs", root / "src" / "lib.rs"):
                path.write_text("fn work() { thread::sleep(d); }\n", encoding="utf-8")
                self.assertEqual(audit_tests.audit_tests(path)["files_scanned"], 0)
            self.assertEqual(audit_tests.audit_tests(root)["files_scanned"], 0)

    def test_fixed_sleep_rust_nested_comments_and_raw_strings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            body = (
                '#[test]\nfn waits() {\n'
                '    /* outer /* inner */ thread::sleep(d); */\n'
                '    let example = r#"say "tokio::time::sleep(d)" here"#;\n'
                '    std::thread::sleep(d);\n}\n'
            )
            (root / "tests" / "wait.rs").write_text(body, encoding="utf-8")
            (root / "src").mkdir()
            (root / "src" / "lib.rs").write_text(
                "fn production() { thread::sleep(d); }\n#[cfg(test)]\nmod tests {\n" + body + "}\n",
                encoding="utf-8",
            )
            findings = audit_tests.audit_tests(root)["findings"]
            self.assertCountEqual(
                [(f["file"], f["line"]) for f in findings if f["rule"] == "fixed-sleep"],
                [("tests/wait.rs", 5), ("src/lib.rs", 8)],
            )

    def test_jvm_audit_ignores_quoted_examples_but_keeps_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "CartTest.java").write_text(
                'class CartTest {\n'
                '    String example = "@Disabled @DirtiesContext Thread.sleep(5)";\n'
                '    @Ignore("example: Thread.sleep(5)")\n'
                '    void waits() throws Exception {\n'
                '        log("// @Ignore"); Thread.sleep(5);\n'
                '        log("""\n@Disabled Thread.sleep(5)\n""");\n'
                '    }\n}\n', encoding="utf-8",
            )
            (root / "ShopTest.kt").write_text(
                'class ShopTest {\n'
                '    fun `documents @Ignore and @DirtiesContext`() {\n'
                '        println("Thread.sleep(10)")\n'
                '        println("done: ${Thread.sleep(10)} @Ignore")\n'
                '        println("""\n@Disabled Thread.sleep(10)\n""")\n'
                '        Thread.sleep(10)\n'
                '        println("\\${Thread.sleep(10)}")\n'
                '        println("${run { log("}"); Thread.sleep(1) }} @Ignore")\n'
                '    }\n}\n', encoding="utf-8",
            )
            findings = audit_tests.audit_tests(root)["findings"]
        self.assertCountEqual(
            [(f["file"], f["line"], f["rule"]) for f in findings],
            [("CartTest.java", 3, "skipped-test"), ("CartTest.java", 5, "fixed-sleep"),
             ("ShopTest.kt", 4, "fixed-sleep"), ("ShopTest.kt", 8, "fixed-sleep"),
             ("ShopTest.kt", 10, "fixed-sleep")],
        )

    def test_jvm_audit_handles_kotlin_and_junit4_ignore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "LegacyTest.java").write_text(
                "// @Ignore\n@Ignore\nclass LegacyTest {}\n", encoding="utf-8"
            )
            (root / "ServiceTest.kt").write_text(
                "/* @Ignore */\n@Disabled\n@DirtiesContext\n"
                "class ServiceTest { fun slow() { Thread.sleep(100) } }\n",
                encoding="utf-8",
            )
            findings = audit_tests.audit_tests(root)["findings"]

        self.assertCountEqual(
            [(f["file"], f["line"], f["rule"]) for f in findings],
            [
                ("LegacyTest.java", 2, "skipped-test"),
                ("ServiceTest.kt", 2, "skipped-test"),
                ("ServiceTest.kt", 3, "spring-dirties-context"),
                ("ServiceTest.kt", 4, "fixed-sleep"),
            ],
        )

    def test_detects_all_antipatterns_and_vitest_partition(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            (root / "web").mkdir()
            (root / "go").mkdir()
            (root / "jvm").mkdir()
            (root / "crates" / "core" / "tests").mkdir(parents=True)
            (root / "node_modules" / "pkg").mkdir(parents=True)
            (root / "src").mkdir()

            # conftest.py: autouse mktemp IS flagged, session browser/subprocess is NOT
            (root / "tests" / "conftest.py").write_text(
                "import subprocess\n"
                "import pytest\n\n"
                "@pytest.fixture(autouse=True)\n"
                "def per_test_dir(tmp_path_factory):\n"
                "    return tmp_path_factory.mktemp('storm')\n\n"
                "@pytest.fixture(scope='session')\n"
                "def shared_browser(pw):\n"
                "    subprocess.Popen(['server'])\n"
                "    return pw.chromium.launch()\n",
                encoding="utf-8",
            )

            # Python test file with all antipatterns + negative cases
            (root / "tests" / "test_backend.py").write_text(
                "import asyncio\n"
                "import subprocess\n"
                "import sys\n"
                "import time\n"
                "import pytest\n"
                "import yaml\n\n"
                "TOP_CFG = yaml.safe_load('a: 1')\n\n"
                "def test_slow_stuff(page, playwright, files, registered_tools, items):\n"
                "    # time.sleep(99)\n"
                "    time.sleep(0.5)\n"
                "    page.wait_for_timeout(200)\n"
                "    subprocess.Popen(['python', 'srv.py'])\n"
                "    subprocess.run([sys.executable, '-m', 'pkg'])\n"
                "    playwright.chromium.launch()\n"
                "    for raw in files:\n"
                "        yaml.safe_load(raw)\n"
                "    assert len(registered_tools) == 36\n"
                "    assert len(registered_tools) == 3\n"
                "    assert len(items) == 10\n\n"
                "async def test_async_sleep():\n"
                "    await asyncio.sleep(0.2)\n\n"
                "@pytest.mark.skip(reason='flaky')\n"
                "def test_skipped():\n"
                "    pass\n\n"
                "@pytest.mark.xfail\n"
                "def test_xfailed():\n"
                "    pytest.skip('nested')\n",
                encoding="utf-8",
            )

            # JS/TS test files: 2 dom-shared + 1 dom-isolated
            (root / "web" / "Button.test.tsx").write_text(
                "test('renders', async ({ page }) => {\n"
                "  await page.waitForTimeout(300);\n"
                "  expect(routes.length).toBe(12);\n"
                "  expect(routes.length).toBe(2);\n"
                "});\n",
                encoding="utf-8",
            )
            (root / "web" / "Auth.test.tsx").write_text(
                "vi.mock('./api');\n"
                "test.skip('auth flow', () => {});\n",
                encoding="utf-8",
            )
            (root / "web" / "Card.spec.ts").write_text(
                "// waitForTimeout(500)\n"
                "/* it.skip('commented', () => {}) */\n"
                "it('fast', () => { expect(1).toBe(1); });\n",
                encoding="utf-8",
            )

            # Go test file mixing t.Parallel() and t.Setenv()
            (root / "go" / "service_test.go").write_text(
                "package svc\n"
                "import \"testing\"\n"
                "func TestSvc(t *testing.T) {\n"
                "    t.Parallel()\n"
                "    t.Setenv(\"MODE\", \"test\")\n"
                "    t.Skip(\"slow\")\n"
                "}\n",
                encoding="utf-8",
            )

            # Java test file with @DirtiesContext, Thread.sleep, @Disabled
            (root / "jvm" / "OrderServiceTest.java").write_text(
                "@DirtiesContext\n"
                "class OrderServiceTest {\n"
                "    // Thread.sleep(1000);\n"
                "    @Disabled\n"
                "    void slow() throws Exception {\n"
                "        Thread.sleep(50);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            # Rust integration test under tests/
            (root / "crates" / "core" / "tests" / "integration.rs").write_text(
                "#[test]\n#[ignore]\nfn slow_db() {}\n",
                encoding="utf-8",
            )

            # Must be ignored: node_modules and non-test source file
            (root / "node_modules" / "pkg" / "bad.test.ts").write_text(
                "page.waitForTimeout(999);\n", encoding="utf-8"
            )
            (root / "src" / "app.py").write_text(
                "import time\ntime.sleep(5)\n", encoding="utf-8"
            )

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_advisory = audit_tests.main([str(root), "--json"])
            self.assertEqual(rc_advisory, 0)
            data = json.loads(buf.getvalue())

            buf_strict = io.StringIO()
            with redirect_stdout(buf_strict):
                rc_strict = audit_tests.main([str(root), "--strict"])
            self.assertEqual(rc_strict, 1)
            self.assertIn("Vitest `isolate: false` Partition Map", buf_strict.getvalue())

            # Verify ignored files were excluded
            flagged_files = {f["file"] for f in data["findings"]}
            self.assertNotIn("node_modules/pkg/bad.test.ts", flagged_files)
            self.assertNotIn("src/app.py", flagged_files)

            # Verify conftest session setup did NOT trigger subprocess/browser findings
            conftest_rules = {
                f["rule"]
                for f in data["findings"]
                if f["file"] == "tests/conftest.py"
            }
            self.assertEqual(conftest_rules, {"autouse-mktemp"})

            # Verify all expected rules fired
            rules = {f["rule"] for f in data["findings"]}
            expected_rules = {
                "fixed-sleep",
                "cold-subprocess",
                "per-test-browser-launch",
                "autouse-mktemp",
                "uncached-yaml-load",
                "brittle-magic-count",
                "skipped-test",
                "spring-dirties-context",
                "go-setenv-with-parallel",
            }
            self.assertEqual(rules, expected_rules)

            # Verify brittle-magic-count skipped small N<=4 and non-registry names
            magic_findings = [
                f for f in data["findings"] if f["rule"] == "brittle-magic-count"
            ]
            self.assertEqual(len(magic_findings), 2)

            # Verify Vitest partition summary
            vp = data["vitest_partition"]
            self.assertEqual(vp["total_js_ts_files"], 3)
            self.assertEqual(vp["dom_isolated_count"], 1)
            self.assertEqual(vp["dom_shared_count"], 2)
            self.assertEqual(vp["dom_isolated_files"], ["web/Auth.test.tsx"])
            self.assertEqual(
                vp["dom_shared_files"],
                ["web/Button.test.tsx", "web/Card.spec.ts"],
            )

    def test_dogfood_greenlight_own_tests_pass_strict(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = audit_tests.main([str(REPO_ROOT), "--strict", "--json"])
        data = json.loads(buf.getvalue())
        self.assertEqual(rc, 0, f"Own test findings: {data['findings']}")
        self.assertEqual(data["files_scanned"], 1)
        self.assertEqual(data["finding_count"], 0)
        self.assertEqual(data["counts_by_severity"]["high"], 0)

    def test_missing_path_returns_exit_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = audit_tests.main(["/nonexistent_greenlight_tests_xyz"])
        self.assertEqual(rc, 2)

    def test_v130_vitest_stub_and_django_flush_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bad").mkdir()
            (root / "good").mkdir()
            (root / "web").mkdir()

            (root / "bad" / "conftest.py").write_text(
                "from django.core.management import call_command\n\n"
                "def reset_db():\n"
                "    call_command('flush', '--noinput')\n",
                encoding="utf-8",
            )
            (root / "good" / "conftest.py").write_text(
                "from django.contrib.contenttypes.models import ContentType\n"
                "from django.core.management import call_command\n\n"
                "def reset_db():\n"
                "    call_command('flush', '--noinput')\n"
                "    ContentType.objects.clear_cache()\n",
                encoding="utf-8",
            )
            (root / "web" / "Env.test.ts").write_text(
                "import { expect, it, vi } from 'vitest';\n"
                "vi.stubEnv('API_URL', 'http://localhost');\n"
                "it('reads env', () => { expect(process.env.API_URL).toBe('http://localhost'); });\n",
                encoding="utf-8",
            )
            (root / "web" / "Global.test.ts").write_text(
                "import { expect, it, vi } from 'vitest';\n"
                "vi.stubGlobal('fetch', () => {});\n"
                "it('stubs global', () => { expect(typeof fetch).toBe('function'); });\n",
                encoding="utf-8",
            )

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = audit_tests.main([str(root), "--json"])
            self.assertEqual(rc, 0)
            data = json.loads(buf.getvalue())

            flush_files = [
                f["file"]
                for f in data["findings"]
                if f["rule"] == "django-flush-without-cache-clear"
            ]
            self.assertEqual(flush_files, ["bad/conftest.py"])
            self.assertEqual(
                data["vitest_partition"]["dom_isolated_files"],
                ["web/Env.test.ts", "web/Global.test.ts"],
            )
            self.assertEqual(data["vitest_partition"]["dom_shared_files"], [])


class GuardrailHookTests(unittest.TestCase):
    def _pre_hook(self, tool, inputs, block="1"):
        buf = io.StringIO()
        payload = {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": inputs}
        with mock.patch.dict(os.environ, GREENLIGHT_GUARDRAIL_BLOCK=block), redirect_stdout(buf):
            self.assertEqual(guardrail_hook.main(stdin_text=json.dumps(payload)), 0)
        if not buf.getvalue():
            return None
        output = json.loads(buf.getvalue())
        self.assertNotIn("decision", output)
        specific = output["hookSpecificOutput"]
        self.assertEqual(specific["hookEventName"], "PreToolUse")
        if block == "1":
            self.assertEqual(specific["permissionDecision"], "deny")
            return specific["permissionDecisionReason"]
        self.assertNotIn("permissionDecision", specific)
        return specific["additionalContext"]

    def test_pre_edit_and_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test_auth.py"
            original = "def test_login():\n    assert ok\n"
            path.write_text(original, encoding="utf-8")
            edit = dict(file_path=str(path), old_string="assert", new_string="return")
            self.assertIn("deleted assertions", self._pre_hook("Edit", edit))
            self.assertIn("deleted assertions", self._pre_hook("Edit", edit, "0"))
            write = dict(file_path=str(path), content="")
            self.assertIn("deleted tests", self._pre_hook("Write", write))
            self.assertEqual(path.read_text(encoding="utf-8"), original)

    def test_pre_multi_edit_uses_final_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "login.test.js"
            original = "function fit() {}\nprobe('x', () => {});\nexpect(x).toMatchInlineSnapshot(`old`);"
            path.write_text(original, encoding="utf-8")
            edits = [dict(old_string="probe('x'", new_string="fit('x'")]
            inputs = dict(file_path=str(path), edits=edits)
            self.assertIsNone(self._pre_hook("MultiEdit", inputs))
            edits.append(dict(old_string="function fit", new_string="function fn"))
            edits.append(dict(old_string="old", new_string="changed"))
            reason = self._pre_hook("MultiEdit", inputs)
            self.assertIn("fit", reason)
            self.assertIn("snapshot", reason)

    def test_bash_snapshot_command_without_file_hits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for event in ("PreToolUse", "PostToolUse"):
                with self.subTest(event=event):
                    payload = {"hook_event_name": event, "tool_name": "Bash",
                               "tool_input": {"command": "jest -u"}, "cwd": tmp}
                    result = guardrail_hook._evaluate_payload(payload)
                    self.assertIsNotNone(result)
                    self.assertEqual(result[1], "jest -u")

    def test_pre_bash_checks_command_only(self):
        with mock.patch.object(subprocess, "run") as run:
            for cmd in ("jest -u", "rm tests/test_auth.py", "git rm -- 'a b.snap'",
                        "unlink hooks/hooks.json", "true && mv -f tests/test_a.py a.py"):
                with self.subTest(cmd=cmd):
                    self.assertIn("Rule #2", self._pre_hook("Bash", {"command": cmd}))
            for cmd in ("echo rm tests/test_auth.py", "mv a.py tests/test_a.py", "rm notes.txt"):
                self.assertIsNone(self._pre_hook("Bash", {"command": cmd}))
            run.assert_not_called()

    def test_vacuous_assertions_only_when_added(self) -> None:
        def edit(name: str, old: str, new: str) -> str | None:
            return guardrail_hook.check_payload({
                "tool_name": "Edit",
                "tool_input": {"file_path": "tests/" + name, "old_string": old, "new_string": new},
            })

        for name, real, calls in VACUOUS_CASES:
            clean = assertion_examples(name, real, calls)
            with self.subTest(name=name):
                self.assertIsNone(edit(name, "", clean))
                for call in calls:
                    expected = call.removeprefix("Assertions.").removeprefix("$this").removeprefix("self::")
                    self.assertIn(expected, edit(name, clean, clean + call) or "")
                    self.assertIsNone(edit(name, call, call + "\n" + real), call)
        self.assertIsNone(edit("test_cart.py", "", "assert(true)"))
        self.assertIsNone(edit("cart.test.ts", "", "/*\nassert.ok(true)\n*/"))
        self.assertIsNone(edit("cart_test.go", "", "var example = `example\nassert.True(t, true)\n`"))

    def test_warns_on_newly_introduced_debug_traps(self) -> None:
        def edit(name: str, old: str, new: str) -> str | None:
            return guardrail_hook.check_payload(
                {"tool_name": "Edit", "tool_input": {"file_path": f"tests/{name}", "old_string": old, "new_string": new}}
            )

        for name, calls in DEBUG_TRAPS.items():
            clean = DEBUG_LOOKALIKES[name]
            self.assertIsNone(edit(name, "", clean))
            for call in calls:
                with self.subTest(name=name, call=call):
                    self.assertIn("debug trap", edit(name, clean, clean + call) or "")
                    self.assertIsNone(edit(name, call, call + "\n" + clean))  # it was there before
                    self.assertIsNone(edit(name, clean + call, clean))  # removing it is welcome
                    self.assertIn("debug trap", edit(name, call, f"{call}\n{call}") or "")  # a second one
        self.assertIsNone(edit("cart.test.js", "debugger;", "debugger; work();"))
        self.assertIsNone(edit("test_cart.py", "breakpoint()", "breakpoint(); x = 1"))
        for name in ("cart_test.go", "test_cart.py"):
            self.assertIsNone(edit(name, "", "debugger\n"))
        self.assertIsNone(edit("cart_test.go", "", "breakpoint()\n"))

    def test_debug_trap_inside_a_comment_or_string_of_the_file_stays_silent(self) -> None:
        cases = (
            ("cart.test.js", "/*\n{}\n*/\nwork();\n", "debugger;"),
            ("cart.test.js", "const example = `\n{}\n`;\n", "await page.pause();"),
            ("test_cart.py", '"""\n{}\n"""\nwork()\n', "breakpoint()"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            for name, around, call in cases:
                for text, expected in ((around.format(call), None), (around.format("x") + call, "debug trap")):
                    with self.subTest(name=name, text=text):
                        path = Path(tmp) / name
                        path.write_text(text, encoding="utf-8")
                        found = guardrail_hook.check_payload(
                            {"hook_event_name": "PostToolUse", "tool_name": "Edit",
                             "tool_input": {"file_path": str(path), "old_string": "old text", "new_string": call}}
                        )
                        if expected is None:
                            self.assertIsNone(found)
                        else:
                            self.assertIn(expected, found or "")

    def test_warns_on_newly_introduced_sleeps_and_skips(self) -> None:
        cases = [
            ("Edit", "tests/test_api.py", "time.sleep(0.5)", "time.sleep("),
            ("Edit", "web/login.spec.ts", "await page.waitForTimeout(500);", "waitForTimeout("),
            ("Edit", "tests/test_ui.py", "page.wait_for_timeout(250)", "wait_for_timeout("),
            ("Write", "tests/test_auth.py", "@pytest.mark.skip(reason='wip')\ndef test_x(): pass\n", "@pytest.mark.skip"),
            ("Edit", "web/app.test.tsx", "test.skip('slow', () => {});", "test.skip("),
            ("Edit", "web/app.test.ts", "it.skip('flaky', () => {});", "it.skip("),
            ("Edit", "pkg/svc_test.go", "t.Skip(\"later\")", "t.Skip("),
            ("Write", "crates/app/tests/e2e.rs", "#[test]\n#[ignore]\nfn slow() {}\n", "#[ignore]"),
        ]
        for tool_name, fpath, snippet, expected_label in cases:
            with self.subTest(tool=tool_name, file=fpath, label=expected_label):
                tool_input: dict[str, object] = {"file_path": fpath}
                if tool_name == "Write":
                    tool_input["content"] = snippet
                else:
                    tool_input["old_string"] = "assert True"
                    tool_input["new_string"] = f"assert True\n{snippet}"
                payload = json.dumps(
                    {"tool_name": tool_name, "tool_input": tool_input}
                )
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(payload)
                self.assertEqual(rc, 0)
                out = json.loads(buf.getvalue())
                specific = out["hookSpecificOutput"]
                self.assertEqual(specific["hookEventName"], "PostToolUse")
                self.assertIn("Rule #2", specific["additionalContext"])
                self.assertIn(expected_label, specific["additionalContext"])

    def test_silent_on_existing_code_non_tests_comments_and_clean_edits(self) -> None:
        silent_payloads = [
            # Already existed in old_string (reformat / context line)
            {
                "tool_name": "Edit",
                "tool_input": {
                    "file_path": "tests/test_api.py",
                    "old_string": "time.sleep(0.1)\nassert 1 == 1",
                    "new_string": "time.sleep(0.1)\nassert 1 == 1\nassert 2 == 2",
                },
            },
            # Non-test file
            {
                "tool_name": "Write",
                "tool_input": {
                    "file_path": "src/worker.py",
                    "content": "import time\ntime.sleep(1)\n",
                },
            },
            # Commented-out lines in Python and TS
            {
                "tool_name": "Edit",
                "tool_input": {
                    "file_path": "tests/test_api.py",
                    "old_string": "",
                    "new_string": "# never use time.sleep(1)\nx = 1  # @pytest.mark.skip",
                },
            },
            {
                "tool_name": "Edit",
                "tool_input": {
                    "file_path": "web/app.test.ts",
                    "old_string": "",
                    "new_string": "// do not call waitForTimeout(100)\nexpect(1).toBe(1);",
                },
            },
            # Clean test edit
            {
                "tool_name": "Edit",
                "tool_input": {
                    "file_path": "tests/test_clean.py",
                    "old_string": "def test_a():\n    pass",
                    "new_string": "def test_a():\n    assert 1 + 1 == 2",
                },
            },
        ]
        for idx, payload in enumerate(silent_payloads):
            with self.subTest(case=idx):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(json.dumps(payload))
                self.assertEqual(rc, 0)
                self.assertEqual(buf.getvalue().strip(), "")

    def test_never_crashes_or_blocks_on_malformed_stdin(self) -> None:
        for bad in ("", "   ", "{not valid json", "[]", '{"tool_input": null}'):
            with self.subTest(bad=bad):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(bad)
                self.assertEqual(rc, 0)
                self.assertEqual(buf.getvalue().strip(), "")


class UnifiedGreenlightCliTests(unittest.TestCase):
    def test_version_flag_all_entrypoints(self) -> None:
        from greenlight_config import get_version

        entrypoints = [
            audit_ci,
            audit_tests,
            ci_history,
            detect_stack,
            greenlight,
            verify_integrity,
        ]
        for module in entrypoints:
            for flag in ("-V", "--version"):
                with self.subTest(module=module.__name__, flag=flag):
                        buf = io.StringIO()
                        with redirect_stdout(buf), self.assertRaises(SystemExit) as ctx:
                            module.main([flag])
                        self.assertEqual(ctx.exception.code, 0)
                        self.assertIn(get_version(), buf.getvalue())
                    
    def test_audit_baseline_repository_defaults(self):
        if sys.version_info < (3, 11):
            return
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "test_app.py").write_text(
                "import time\ndef test_app():\n    time.sleep(1)\n", encoding="utf-8"
            )
            invoke = self._changed_invoke
            path = root / "legacy.json"
            config = root / ".greenlight.toml"
            config.write_text('baseline = "legacy.json"\n', encoding="utf-8")
            self.assertEqual(invoke(audit_tests, root, "--write-baseline", str(path))[0], 0)
            for module in (greenlight, audit_tests):
                self.assertEqual(invoke(module, root, "--strict")[0], 0)
                self.assertEqual(invoke(module, root, "--strict", "--no-config")[0], 1)
            config.write_text('baseline = "../outside.json"\n', encoding="utf-8")
            self.assertIn("inside the repository", invoke(greenlight, root)[2])
            self.assertEqual(invoke(greenlight, root, "--audit-baseline", str(path))[0], 0)
            config.unlink()
            (root / "pyproject.toml").write_text(
                '[tool.greenlight]\nbaseline = "legacy.json"\n', encoding="utf-8"
            )
            self.assertEqual(invoke(greenlight, root, "--strict")[0], 0)
            try:
                (root / "link").symlink_to(root, target_is_directory=True)
            except OSError:
                return
            config.write_text('baseline = "link/legacy.json"\n', encoding="utf-8")
            self.assertIn("symlink", invoke(greenlight, root)[2])

    def test_audit_baseline_tracks_occurrences_across_line_shifts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            test = root / "test_app.py"
            sleep = "    time.sleep(1)\n"
            body = "import time\ndef test_app():\n" + sleep
            test.write_text(body, encoding="utf-8")
            workflow = root / ".github/workflows/check.yml"
            workflow.parent.mkdir(parents=True)
            workflow.write_text("name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                                "    steps:\n      - run: pytest\n", encoding="utf-8")
            path = root / "baseline.json"
            write = ("--write-baseline", str(path), "--strict")
            read = ("--audit-baseline", str(path), "--strict")
            invoke = self._changed_invoke
            self.assertEqual(invoke(greenlight, root, *write)[0], 0)
            original = path.read_bytes()
            test.write_text("\n\n" + body, encoding="utf-8")
            self.assertEqual(invoke(greenlight, root, *write)[0], 0)
            self.assertEqual(path.read_bytes(), original)
            for module in (audit_ci, audit_tests, greenlight):
                code, raw, err = invoke(module, root, *read, "--json")
                self.assertEqual(code, 0, err)
                self.assertGreater(json.loads(raw)["suppressed_findings"], 0)
                self.assertEqual(json.loads(raw)["stale_baseline_entries"], 0)
            self.assertEqual(json.loads(raw)["scorecard"]["score"], 100)
            for fmt in ("text", "markdown"):
                self.assertIn("Suppressed", invoke(greenlight, root, *read, "--format", fmt)[1])
            self.assertEqual(invoke(greenlight, root, *read, "--format", "github")[1].strip(), "")
            sarif = invoke(greenlight, root, *read, "--format", "sarif")[1]
            self.assertEqual(json.loads(sarif)["runs"][0]["results"], [])

            test.write_text(body + sleep, encoding="utf-8")
            for gate in ((), ("--fail-on", "high"), ("--min-score", "100")):
                code, raw, err = invoke(greenlight, root, *read, *gate, "--json")
                self.assertEqual(code, 1, err)
                self.assertEqual(json.loads(raw)["tests"]["finding_count"], 1)
            test.unlink()
            code, raw, err = invoke(greenlight, root, *read, "--json")
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(raw)["stale_baseline_entries"], 1)

    def test_audit_baseline_rejects_missing_or_invalid_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "bad.json"
            for content in (None, "{", "{}", '[["tests", "fixed-sleep", "x.py", "", -1]]'):
                if content is not None:
                    path.write_text(content, encoding="utf-8")
                for module in (greenlight, audit_ci, audit_tests):
                    code, _, err = self._changed_invoke(module, root, "--audit-baseline", str(path))
                    self.assertEqual(code, 2)
                    self.assertIn(str(path), err)

    def _changed_repo(self, root, fixture):
        def git(*args):
            subprocess.run(["git", "-C", str(root), *args], check=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        git("init")
        git("config", "user.name", "Test")
        git("config", "user.email", "test@example.invalid")
        for name, content in fixture.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        git("add", ".")
        git("commit", "-m", "baseline")
        return git

    def _changed_invoke(self, module, root, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = module.main([str(root), *args])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_changed_since_scopes_all_clis_and_worktree(self):
        workflow = "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n"
        dirty_test = "import time\ndef test_app():\n    time.sleep(1)\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            git = self._changed_repo(root, {
                ".github/workflows/old.yml": workflow,
                ".github/workflows/new.yml": workflow,
                "test_old.py": dirty_test,
                "test_stage.py": dirty_test,
                "test_rename.py": dirty_test,
                ".gitignore": "test_ignored.py\n",
            })
            for module in (audit_ci, audit_tests, greenlight):
                code, raw, error = self._changed_invoke(module, root, "--changed-since", "HEAD", "--strict", "--json")
                self.assertEqual(code, 0, error)
                data = json.loads(raw)
                self.assertEqual(data["changed_since"], "HEAD")
                if module is greenlight:
                    self.assertEqual(data["scorecard"]["score"], 100)
                else:
                    self.assertEqual(data["findings"], [])
                self.assertEqual(self._changed_invoke(module, root, "--strict")[0], 1)
            (root / ".github/workflows/new.yml").write_text(workflow + "# edited\n", encoding="utf-8")
            git("add", ".github/workflows/new.yml")
            git("commit", "-m", "branch")
            (root / "test_stage.py").write_text(dirty_test + "# staged\n", encoding="utf-8")
            git("add", "test_stage.py")
            git("mv", "test_rename.py", "test_new name.py")
            (root / "test_untracked.py").write_text(dirty_test, encoding="utf-8")
            (root / "test_ignored.py").write_text(dirty_test, encoding="utf-8")
            for module in (audit_ci, audit_tests, greenlight):
                code, raw, error = self._changed_invoke(module, root, "--changed-since", "HEAD~1", "--strict", "--json")
                self.assertEqual(code, 1, error)
                data = json.loads(raw)
                if module is greenlight:
                    self.assertLess(data["scorecard"]["score"], 100)
                    self.assertEqual(data["ci"]["workflows_scanned"], [".github/workflows/new.yml"])
                    test_data = data["tests"]
                elif module is audit_ci:
                    self.assertEqual(data["workflows_scanned"], [".github/workflows/new.yml"])
                    continue
                else:
                    test_data = data
                self.assertEqual({f["file"] for f in test_data["findings"]},
                                 {"test_new name.py", "test_stage.py", "test_untracked.py"})
                self.assertEqual(test_data["files_scanned"], 3)
            self.assertIn("Changed since: HEAD~1", self._changed_invoke(greenlight, root, "--changed-since", "HEAD~1")[1])
            self.assertIn(r"Changed since: HEAD\~1", self._changed_invoke(greenlight, root, "--changed-since", "HEAD~1", "--format", "markdown")[1])
            self.assertEqual(self._changed_invoke(greenlight, root, "--changed-since", "HEAD~1", "--min-score", "100")[0], 1)

    def test_changed_since_reaudits_indirect_workflows_and_gitlab(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            git = self._changed_repo(root, {
                ".github/workflows/caller.yml":
                    "name: Caller\non: push\njobs:\n  test:\n    uses: ./.github/workflows/reusable.yml\n",
                ".github/workflows/reusable.yml":
                    "name: Reusable\non:\n  push:\n  workflow_call:\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./.github/actions/outer\n      - run: cargo test\n",
                ".github/workflows/unrelated.yml":
                    "name: Other\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n",
                ".github/actions/outer/action.yml":
                    "name: Outer\nruns:\n  using: composite\n  steps:\n    - uses: ./.github/actions/inner\n",
                ".github/actions/inner/action.yml":
                    "name: Inner\nruns:\n  using: composite\n  steps:\n    - uses: Swatinem/rust-cache@v2\n",
                ".gitlab-ci.yml":
                    "include:\n  - local: ci/common.yml\nunit:\n  extends: .base\n  script:\n    - pytest\n",
                "ci/common.yml": "include:\n  - local: ci/base.yml\n",
                "ci/base.yml": ".base:\n  interruptible: true\n  timeout: 15m\n",
            })
            (root / ".github/actions/inner/action.yml").write_text(
                "name: Inner\nruns:\n  using: composite\n  steps:\n    - run: echo hi\n", encoding="utf-8")
            (root / "ci/base.yml").write_text(".base:\n  interruptible: false\n", encoding="utf-8")
            code, raw, error = self._changed_invoke(greenlight, root, "--changed-since", "HEAD", "--strict", "--json")
            self.assertEqual(code, 1, error)
            ci = json.loads(raw)["ci"]
            self.assertEqual(set(ci["workflows_scanned"]), {
                ".github/workflows/caller.yml", ".github/workflows/reusable.yml",
                ".gitlab-ci.yml", "ci/common.yml", "ci/base.yml",
            })
            self.assertIn((".github/workflows/reusable.yml", "missing-rust-cache"),
                          {(f["file"], f["rule"]) for f in ci["findings"]})
            self.assertIn((".gitlab-ci.yml", "gitlab-missing-timeout"),
                          {(f["file"], f["rule"]) for f in ci["findings"]})
            self.assertNotIn(".github/workflows/unrelated.yml", {f["file"] for f in ci["findings"]})
            git("checkout", "--", "ci/base.yml", ".github/actions/inner/action.yml")
            (root / "ci/base.yml").unlink()
            (root / ".github/actions/inner/action.yml").unlink()
            ci = json.loads(self._changed_invoke(audit_ci, root, "--changed-since", "HEAD", "--json")[1])
            self.assertIn(".gitlab-ci.yml", ci["workflows_scanned"])
            self.assertIn(".github/workflows/caller.yml", ci["workflows_scanned"])

    def test_changed_since_preserves_global_context_and_ignores_unrelated_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workflow = (
                "name: CI\non: push\njobs:\n  rust:\n    runs-on: ubuntu-latest\n"
                "    timeout-minutes: 5\n    steps:\n      - uses: ./.github/actions/cache\n      - run: cargo test\n"
            )
            self._changed_repo(root, {
                ".github/workflows/ci.yml": workflow,
                ".github/actions/cache/action.yml":
                    "name: Cache\nruns:\n  using: composite\n  steps:\n    - uses: Swatinem/rust-cache@v2\n",
                ".gitlab-ci.yml": "unit:\n  script:\n    - pytest\n",
                "package.json": '{"devDependencies":{"@vitest/browser":"1"}}',
                "demo.test.js": "test('checks value', () => expect(1).toBe(1));\n",
                "README.md": "fixture",
            })
            (root / "README.md").write_text("unrelated", encoding="utf-8")
            ci = json.loads(self._changed_invoke(audit_ci, root, "--changed-since", "HEAD", "--json")[1])
            self.assertEqual(ci["workflows_scanned"], [])
            self.assertEqual(ci["findings"], [])
            (root / ".github/workflows/ci.yml").write_text(workflow + "# changed\n", encoding="utf-8")
            (root / "demo.test.js").write_text("test('checks value', () => expect(2).toBe(2));\n", encoding="utf-8")
            code, raw, error = self._changed_invoke(greenlight, root, "--changed-since", "HEAD", "--json")
            self.assertEqual(code, 0, error)
            data = json.loads(raw)
            self.assertEqual(data["ci"]["workflows_scanned"], [".github/workflows/ci.yml"])
            self.assertNotIn("missing-rust-cache", {f["rule"] for f in data["ci"]["findings"]})
            self.assertTrue(data["tests"]["vitest_browser_mode"])
            self.assertEqual(data["tests"]["files_scanned"], 1)

    def test_changed_since_keeps_staged_and_unstaged_paths_when_changes_cancel(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dirty = "import time\ndef test_app():\n    time.sleep(1)\n"
            git = self._changed_repo(root, {
                "test_cancelled.py": dirty,
                "test_untouched.py": dirty,
            })
            path = root / "test_cancelled.py"
            path.write_text("def test_app():\n    assert 1 == 1\n", encoding="utf-8")
            git("add", "test_cancelled.py")
            path.write_text(dirty, encoding="utf-8")
            # Worktree matches HEAD exactly, but the index does not.
            for module in (audit_tests, greenlight):
                code, raw, error = self._changed_invoke(module, root, "--changed-since", "HEAD", "--strict", "--json")
                self.assertEqual(code, 1, error)
                data = json.loads(raw)
                if module is greenlight:
                    data = data["tests"]
                self.assertEqual({f["file"] for f in data["findings"]}, {"test_cancelled.py"})
                self.assertEqual(data["files_scanned"], 1)
            git("commit", "-m", "clean test")
            git("add", "test_cancelled.py")
            code, raw, error = self._changed_invoke(audit_tests, root, "--changed-since", "HEAD~1", "--strict", "--json")
            self.assertEqual(code, 1, error)
            self.assertEqual({f["file"] for f in json.loads(raw)["findings"]}, {"test_cancelled.py"})

    def test_changed_since_rejects_unresolved_git_index_conflicts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            git = self._changed_repo(root, {"test_conflict.py": "# baseline\n"})
            git("checkout", "-b", "left")
            path = root / "test_conflict.py"
            path.write_text("# left\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "left")
            git("checkout", "-b", "right", "HEAD~1")
            path.write_text("# right\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "right")
            result = subprocess.run(["git", "-C", str(root), "merge", "left"],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            self.assertEqual(result.returncode, 1)
            for module in (audit_ci, audit_tests, greenlight):
                code, stdout, stderr = self._changed_invoke(module, root, "--changed-since", "HEAD")
                self.assertEqual(code, 2)
                self.assertEqual(stdout, "")
                self.assertIn("unresolved merge conflicts", stderr)

    def test_changed_since_tracks_gitlab_symlink_alias_and_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            fixture = {
                ".gitlab-ci.yml": (
                    "include:\n  - local: ci/current.yml\n  - local: ci/active/*.yml\n"
                    "unit:\n  extends: .base\n  script:\n    - pytest\n"
                ),
                "ci/clean.yml": ".base:\n  interruptible: true\n  timeout: 15m\n",
                "ci/dirty.yml": ".base:\n  interruptible: false\n",
                "ci/clean_dir/setup.yml": ".other:\n  timeout: 15m\n",
                "ci/dirty_dir/setup.yml": ".other:\n  timeout: 10m\n",
                "test_untouched.py": "import time\ndef test_app():\n    time.sleep(1)\n",
            }
            git = self._changed_repo(root, fixture)
            alias = root / "ci/current.yml"
            directory = root / "ci/active"
            # Exercise actual retargeted symlinks when available. Some Windows
            # hosts do not grant symlink creation: emulate resolve in that case.
            try:
                alias.symlink_to("clean.yml")
                directory.symlink_to("clean_dir", target_is_directory=True)
                real_links = True
            except OSError:
                if alias.is_symlink():
                    alias.unlink()
                alias.write_text("clean.yml", encoding="utf-8")
                directory.mkdir()
                (directory / "setup.yml").write_text(fixture["ci/clean_dir/setup.yml"], encoding="utf-8")
                real_links = False
            git("add", ".")
            git("commit", "-m", "clean aliases")
            real_resolve = Path.resolve
            if real_links:
                alias.unlink()
                directory.unlink()
                alias.symlink_to("dirty.yml")
                directory.symlink_to("dirty_dir", target_is_directory=True)
            else:
                alias.write_text("dirty.yml", encoding="utf-8")
                (directory / "setup.yml").write_text(fixture["ci/dirty_dir/setup.yml"], encoding="utf-8")

            def resolve(path, *args, **kwargs):
                if not real_links:
                    if path == alias:
                        return root / "ci/dirty.yml"
                    if path == directory / "setup.yml":
                        return root / "ci/dirty_dir/setup.yml"
                return real_resolve(path, *args, **kwargs)

            with mock.patch.object(Path, "resolve", resolve):
                for change in ("ci/current.yml", "ci/active"):
                    data = audit_ci.audit_repo(root, include_files={change})
                    self.assertIn(".gitlab-ci.yml", data["workflows_scanned"])
                    rules = {f["rule"] for f in data["findings"]}
                    self.assertIn("gitlab-missing-interruptible", rules)
                    self.assertIn("gitlab-missing-timeout", rules)
                self.assertEqual(audit_ci.audit_repo(root, include_files={"test_untouched.py"})["workflows_scanned"], [])
                code, raw, error = self._changed_invoke(audit_ci, root, "--changed-since", "HEAD", "--strict", "--json")
                self.assertEqual(code, 1, error)
                self.assertIn(".gitlab-ci.yml", json.loads(raw)["workflows_scanned"])

    def test_changed_since_errors_do_not_fall_back_to_full_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nongit = root / "nongit"
            nongit.mkdir()
            repo = root / "repo"
            repo.mkdir()
            self._changed_repo(repo, {"README.md": "fixture"})
            for module in (audit_ci, audit_tests, greenlight):
                for target, ref in ((nongit, "HEAD"), (repo, "nonexistent-ref"), (repo, "--help")):
                    with self.subTest(module=module.__name__, ref=ref):
                        code, stdout, stderr = self._changed_invoke(module, target, f"--changed-since={ref}")
                        self.assertEqual(code, 2)
                        self.assertEqual(stdout, "")
                        self.assertIn("error:", stderr)
                        self.assertNotIn("Traceback", stderr)

    def test_summary_is_compact_and_preserves_strict_and_structured_output(self) -> None:
        with mock.patch.object(greenlight.time, "perf_counter", return_value=0.0):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)

                def invoke(*flags: str) -> tuple[int, str]:
                    output = io.StringIO()
                    with redirect_stdout(output):
                        code = greenlight.main([str(root), *flags])
                    return code, output.getvalue()

                for has_findings in (False, True):
                    if has_findings:
                        workflows = root / ".github" / "workflows"
                        workflows.mkdir(parents=True)
                        (workflows / "ci.yml").write_text(
                            "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                            "    steps:\n      - run: pytest\n",
                            encoding="utf-8",
                        )
                    with self.subTest(has_findings=has_findings):
                        strict_code, raw = invoke("--format", "json", "--strict")
                        data = json.loads(raw)
                        score = data["scorecard"]
                        self.assertEqual(strict_code, int(has_findings))
                        code, summary = invoke("--summary", "--strict")
                        self.assertEqual(code, strict_code)
                        self.assertEqual(summary.splitlines(), [
                            f"Greenlight Audit | Grade {score['grade']} ({score['score']}/100) | "
                            f"CI {score['ci_findings']} | Tests {score['test_findings']} | {data['elapsed_ms']}ms"
                        ])
                        for fmt in ("json", "sarif", "markdown", "github"):
                            with self.subTest(format=fmt):
                                self.assertEqual(invoke("--format", fmt, "--summary", "--strict"),
                                                 invoke("--format", fmt, "--strict"))
                        self.assertEqual(invoke("--json", "--summary", "--strict"),
                                         invoke("--json", "--strict"))

    def test_output_writes_all_formats_to_nested_utf8_files(self) -> None:
        # The report includes the elapsed time, so freeze the clock to compare two runs.
        frozen_clock = mock.patch.object(greenlight.time, "perf_counter", return_value=0.0)
        with frozen_clock, tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            for report_format in ("text", "json", "sarif", "markdown"):
                with self.subTest(format=report_format):
                    stdout = io.StringIO()
                    with redirect_stdout(stdout):
                        rc_stdout = greenlight.main([str(root), "--format", report_format])
                    out_path = Path(tmp) / "new" / report_format / "report.txt"
                    stdout_file = io.StringIO()
                    with redirect_stdout(stdout_file):
                        rc_file = greenlight.main(
                            [str(root), "--format", report_format, "--output", str(out_path)]
                        )
                    self.assertEqual(rc_file, rc_stdout)
                    self.assertEqual(stdout_file.getvalue(), "")
                    raw = out_path.read_bytes()
                    self.assertNotIn(b"\r", raw)
                    self.assertTrue(raw.endswith(b"\n"))
                    self.assertFalse(raw.endswith(b"\n\n"))
                    self.assertEqual(raw.decode("utf-8"), stdout.getvalue())

    def test_output_keeps_strict_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").write_text(
                "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: pytest\n",
                encoding="utf-8",
            )
            output = io.StringIO()
            with redirect_stdout(output):
                rc = greenlight.main([str(root), "--strict", "--output", str(root / "report.txt")])
            self.assertEqual(rc, 1)
            self.assertEqual(output.getvalue(), "")
            self.assertTrue((root / "report.txt").is_file())

    def test_output_existing_directory_returns_clean_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output_dir = root / "report-dir"
            output_dir.mkdir()
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = greenlight.main([str(root), "--output", str(output_dir)])
            self.assertEqual(rc, 2)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("error: cannot write report", stderr.getvalue())
            self.assertNotIn("Traceback", stderr.getvalue())

    def test_output_under_a_file_returns_clean_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "plain.txt").write_text("x", encoding="utf-8")
            stderr = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                rc = greenlight.main([str(root), "-o", str(root / "plain.txt" / "report.json")])
            self.assertEqual(rc, 2)
            self.assertIn("error: cannot write report", stderr.getvalue())

    def test_repository_ignore_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").write_text(
                "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: pytest\n", encoding="utf-8"
            )
            (root / "test_app.py").write_text(
                "import time\ndef test_app():\n    time.sleep(1)\n", encoding="utf-8"
            )
            ci_ids = sorted({item["rule"] for item in audit_ci.audit_repo(root)["findings"]})
            (root / "pyproject.toml").write_text(
                f'[tool.greenlight]\nignore_rules = {json.dumps(ci_ids + ["fixed-sleep"])}\n',
                encoding="utf-8",
            )

            def run(module, *flags):
                with redirect_stdout(io.StringIO()):
                    return module.main([tmp, "--strict", *flags])

            for module in (greenlight, audit_ci, audit_tests):
                with self.subTest(module=module.__name__):
                    errors = io.StringIO()
                    with redirect_stderr(errors):
                        status = run(module)
                    if sys.version_info < (3, 11):
                        self.assertEqual(status, 2)
                        self.assertIn("3.11", errors.getvalue())
                    else:
                        self.assertEqual(status, 0)
                    self.assertEqual(run(module, "--no-config"), 1)

            config = root / ".greenlight.toml"
            config.write_text('ignore_rules = ["fixed-sleep"]\n', encoding="utf-8")
            if sys.version_info >= (3, 11):
                self.assertEqual(run(greenlight), 1)
                self.assertEqual(run(greenlight, "--ignore-rule", ",".join(ci_ids)), 0)
                self.assertEqual(run(greenlight, "--only-rule", "fixed-sleep"), 0)
                self.assertEqual(run(greenlight, "--only-rule", "fixed-sleep", "--no-config"), 1)
            else:
                self.assertEqual(run(greenlight, "--no-config"), 1)

    def test_invalid_repository_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / ".greenlight.toml"
            for value in ("[", '"fixed-sleep"', "[42]"):
                config.write_text(f"ignore_rules = {value}\n", encoding="utf-8")
                for module in (greenlight, audit_ci, audit_tests):
                    with self.subTest(value=value, module=module.__name__):
                        errors = io.StringIO()
                        with redirect_stdout(io.StringIO()), redirect_stderr(errors):
                            self.assertEqual(module.main([tmp]), 2)
                            self.assertEqual(module.main([tmp, "--no-config"]), 0)
                        self.assertIn(".greenlight.toml", errors.getvalue())

    def test_dogfood_greenlight_repo_scores_grade_a_and_has_valid_icon(self) -> None:
        # Plugin directory icon must be a square PNG (512..2048px)
        icon_path = REPO_ROOT / "assets" / "icon.png"
        self.assertTrue(icon_path.is_file(), "Missing assets/icon.png")
        raw = icon_path.read_bytes()
        self.assertTrue(raw.startswith(b"\x89PNG\r\n\x1a\n"))
        width = int.from_bytes(raw[16:20], "big")
        height = int.from_bytes(raw[20:24], "big")
        self.assertEqual(width, height)
        self.assertGreaterEqual(width, 512)
        self.assertLessEqual(width, 2048)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = greenlight.main([str(REPO_ROOT), "--strict", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["scorecard"]["grade"], "A")
        self.assertEqual(data["scorecard"]["score"], 100)
        self.assertFalse(data["scorecard"]["strict_fail"])

    def test_history_ranks_only_the_current_audit_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").write_text(
                "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: pytest\n", encoding="utf-8"
            )
            snapshot = root / "history.json"
            snapshot.write_text('{"runs":[]}', encoding="utf-8")
            rule = "missing-timeout-minutes"
            standalone = ci_history.analyze_history({"runs": []}, repo_root=root)
            self.assertIn(rule, [f["rule"] for f in standalone["impact_ranked_findings"]])

            for flags, expected in [
                (["--only-rule", rule], [rule]),
                (["--only-rule", rule, "--ignore-rule", rule], []),
                (["--only-rule", "fixed-sleep"], []),
            ]:
                with self.subTest(flags=flags):
                    output = io.StringIO()
                    with mock.patch.object(audit_ci, "audit_repo", wraps=audit_ci.audit_repo) as audit:
                        with redirect_stdout(output):
                            code = greenlight.main([tmp, "--json", "--history-json", str(snapshot), *flags])
                    self.assertEqual(code, 0)
                    data = json.loads(output.getvalue())
                    ranked = data["ci_history"]["impact_ranked_findings"]
                    self.assertEqual([f["rule"] for f in ranked], expected)
                    self.assertEqual(data["scorecard"]["est_minutes_saved_per_pr"],
                                     sum(f["est_minutes_saved_per_pr"] for f in ranked))
                    audit.assert_called_once()

            with mock.patch.object(ci_history, "fetch_github_runs", return_value={"runs": []}):
                live = greenlight.run_audit(root, with_history=True, repo="demo/shop", ignore_rules={rule})
            self.assertNotIn(rule, [f["rule"] for f in live["ci_history"]["impact_ranked_findings"]])

    def test_only_rule_across_audit_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").write_text(
                "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: pytest\n", encoding="utf-8"
            )
            (root / "test_app.py").write_text(
                "import time\nimport pytest\ndef test_app():\n"
                '    time.sleep(1)\n    pytest.skip("fixture")\n', encoding="utf-8"
            )

            def invoke(module, *flags):
                output = io.StringIO()
                with redirect_stdout(output):
                    code = module.main([tmp, "--json", "--strict", *flags])
                return code, json.loads(output.getvalue())

            ci_rule = "missing-timeout-minutes"
            test_rule = "fixed-sleep"
            for module in (audit_ci, audit_tests, greenlight):
                for flags in (("--only-rule", ci_rule, "--only-rule", test_rule),
                              ("--only-rule", f" {ci_rule}, , {test_rule} ")):
                    with self.subTest(module=module.__name__, flags=flags):
                        code, data = invoke(module, *flags)
                        self.assertEqual(code, 1)
                        if module is not audit_tests:
                            ci = data["ci"] if module is greenlight else data
                            self.assertEqual([f["rule"] for f in ci["findings"]], [ci_rule])
                        if module is not audit_ci:
                            tests = data["tests"] if module is greenlight else data
                            self.assertEqual([f["rule"] for f in tests["findings"]], [test_rule])
                            self.assertEqual(tests["counts_by_severity"]["info"], 0)

                with self.subTest(module=module.__name__):
                    code, data = invoke(module, "--only-rule", test_rule, "--ignore-rule", test_rule)
                    self.assertEqual(code, 0)
                    if module is greenlight:
                        self.assertEqual(data["scorecard"]["score"], 100)
                    else:
                        self.assertEqual(data["finding_count"], 0)

            flags = ("--only-rule", ci_rule, "--fail-on", "high")
            code, data = invoke(greenlight, *flags, "--min-score", "98")
            self.assertEqual(code, 0)
            self.assertEqual(data["scorecard"]["score"], 98)
            self.assertEqual(invoke(greenlight, *flags, "--min-score", "99")[0], 1)

    def test_only_rule_limits_baseline_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "test_app.py").write_text(
                "import time\ndef test_app():\n    time.sleep(1)\n", encoding="utf-8"
            )
            baseline = root / "baseline.json"
            baseline.write_text(json.dumps([
                ["tests", "fixed-sleep", "test_app.py", "", 1],
                ["ci", "missing-timeout-minutes", "old.yml", "test", 1],
            ]), encoding="utf-8")
            output = io.StringIO()
            with redirect_stdout(output):
                code = greenlight.main([tmp, "--strict", "--json", "--only-rule", "fixed-sleep",
                                        "--audit-baseline", str(baseline)])
            self.assertEqual(code, 0)
            data = json.loads(output.getvalue())
            self.assertEqual(data["suppressed_findings"], 1)
            self.assertEqual(data["stale_baseline_entries"], 0)

    def test_ignore_rules_across_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").write_text(
                "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: pytest\n",
                encoding="utf-8",
            )
            (root / "test_app.py").write_text(
                "import time\ndef test_app():\n    time.sleep(1)\n", encoding="utf-8"
            )

            def invoke(module, *flags):
                output = io.StringIO()
                with redirect_stdout(output):
                    code = module.main([tmp, "--strict", *flags])
                return code, output.getvalue()

            ci_ids = {item["rule"] for item in audit_ci.audit_repo(root)["findings"]}
            self.assertIn("missing-timeout-minutes", ci_ids)
            flags = ["--ignore-rule", ", ".join(sorted(ci_ids)), "--ignore-rule", "fixed-sleep"]
            for module in (audit_ci, audit_tests, greenlight):
                with self.subTest(module=module.__name__):
                    self.assertEqual(invoke(module)[0], 1)
                    code, report = invoke(module, *flags)
                    self.assertEqual(code, 0, report)
                    self.assertNotIn("fixed-sleep", report)
                    self.assertNotIn("missing-timeout-minutes", report)
                    code, raw = invoke(module, *flags, "--json")
                    self.assertEqual(code, 0)
                    data = json.loads(raw)
                    if module is greenlight:
                        self.assertEqual(data["scorecard"]["score"], 100)
                        self.assertFalse(data["scorecard"]["strict_fail"])
                    else:
                        self.assertEqual(data["finding_count"], 0)
                        self.assertEqual(data["findings"], [])
            code, raw = invoke(greenlight, *flags[:2], "--json")
            self.assertEqual(code, 1)
            data = json.loads(raw)
            self.assertEqual(data["ci"]["finding_count"], 0)
            self.assertEqual(data["tests"]["findings"][0]["rule"], "fixed-sleep")
            self.assertEqual(data["tests"]["counts_by_severity"]["high"], 1)

    def test_messy_repo_emits_scorecard_findings_and_strict_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text(
                '[project]\ndependencies = ["pytest"]\n', encoding="utf-8"
            )
            (root / "package.json").write_text(
                json.dumps({"devDependencies": {"vitest": "^3.0.0"}}),
                encoding="utf-8",
            )
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(
                "name: CI\non: [push, pull_request]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v7\n      - run: pip install -r requirements.txt && pytest\n",
                encoding="utf-8",
            )
            (root / "tests").mkdir()
            (root / "tests" / "test_app.py").write_text(
                "import time\ndef test_slow():\n    time.sleep(0.5)\n",
                encoding="utf-8",
            )
            (root / "web").mkdir()
            (root / "web" / "App.test.tsx").write_text(
                "it('ok', () => { expect(1).toBe(1); });\n", encoding="utf-8"
            )

            buf_json = io.StringIO()
            with redirect_stdout(buf_json):
                rc_advisory = greenlight.main([str(root), "--json"])
            self.assertEqual(rc_advisory, 0)
            data = json.loads(buf_json.getvalue())
            self.assertTrue(data["scorecard"]["strict_fail"])
            self.assertLess(data["scorecard"]["score"], 75)
            self.assertIn(data["scorecard"]["grade"], {"C", "D", "F"})

            buf_text = io.StringIO()
            with redirect_stdout(buf_text):
                rc_strict = greenlight.main([str(root), "--strict"])
            self.assertEqual(rc_strict, 1)
            report = buf_text.getvalue()
            self.assertIn("Greenlight Audit | Grade", report)
            self.assertIn("Vitest:", report)
            self.assertIn("CI Findings", report)
            self.assertIn("Test Findings", report)
            self.assertIn("Next - Baseline & Affected-Only Commands:", report)

    def test_min_score_uses_filtered_score_across_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "test_app.py").write_text(
                "import time\ndef test_app():\n    time.sleep(1)\n", encoding="utf-8"
            )

            def invoke(*flags):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    code = greenlight.main([tmp, *flags])
                return code, buf.getvalue()

            code, report = invoke("--json")
            self.assertEqual(code, 0)
            score = json.loads(report)["scorecard"]["score"]
            self.assertLess(score, 100)
            for fmt in ("text", "json", "sarif", "markdown", "github"):
                with self.subTest(format=fmt):
                    code, report = invoke("--min-score", "100", "--format", fmt)
                    self.assertEqual(code, 1)
                    self.assertIn("fixed-sleep", report)
            self.assertEqual(invoke("--min-score", str(score))[0], 0)
            self.assertEqual(invoke("--min-score", "0")[0], 0)
            self.assertEqual(invoke("--min-score", "0", "--strict")[0], 1)
            self.assertEqual(invoke("--min-score", "100", "--ignore-rule", "fixed-sleep")[0], 0)

    def test_min_score_rejects_out_of_range_values(self) -> None:
        for value in ("-1", "101"):
            with self.subTest(value=value), redirect_stderr(io.StringIO()) as err:
                self.assertEqual(greenlight.main(["--min-score", value]), 2)
                self.assertIn("--min-score", err.getvalue())
                self.assertIn("0..100", err.getvalue())

    def test_fail_on_thresholds_keep_advisory_findings_visible(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").write_text(
                "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: pytest\n",
                encoding="utf-8",
            )
            (root / "test_app.py").write_text(
                "import time\nimport yaml\nimport pytest\ndef test_app():\n"
                "    time.sleep(1)\n    for item in []:\n        yaml.safe_load(item)\n"
                '    pytest.skip("fixture")\n',
                encoding="utf-8",
            )

            def invoke(*flags):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    code = greenlight.main([tmp, *flags])
                return code, buf.getvalue()

            high = ("--ignore-rule", "fixed-sleep")
            medium = ("--ignore-rule", "fixed-sleep,uncached-yaml-load")
            low = (*medium, "--ignore-rule", "missing-timeout-minutes")
            cases = (
                ((), (1, 1, 1)),
                (high, (0, 1, 1)),
                (medium, (0, 0, 1)),
                (low, (0, 0, 0)),
            )
            for ignores, expected in cases:
                for threshold, code in zip(("high", "medium", "low"), expected):
                    for fmt in ("text", "json", "sarif", "markdown"):
                        with self.subTest(ignores=ignores, threshold=threshold, format=fmt):
                            actual, output = invoke("--fail-on", threshold, "--format", fmt,
                                                    *ignores)
                            self.assertEqual(actual, code)
                            self.assertIn("skipped-test", output)
                            if fmt == "json":
                                data = json.loads(output)
                                reported = {f["rule"] for section in ("ci", "tests")
                                            for f in data[section]["findings"]}
                                self.assertIn("skipped-test", reported)
                                if ignores:
                                    self.assertNotIn("fixed-sleep", reported)
                            elif fmt == "sarif":
                                json.loads(output)

            # Without a threshold, preserve legacy advisory and strict behavior.
            self.assertEqual(invoke()[0], 0)
            self.assertEqual(invoke("--strict", *medium)[0], 1)
            self.assertEqual(invoke("--strict", *low)[0], 0)
            # An explicit threshold selects the failure policy even with --strict.
            self.assertEqual(invoke("--strict", "--fail-on", "high", *medium)[0], 0)

    def test_fail_on_applies_to_ci_high_and_medium_severity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workflows = root / ".github" / "workflows"
            workflows.mkdir(parents=True)
            (workflows / "ci.yml").write_text(
                "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                "    timeout-minutes: 10\n    continue-on-error: true\n"
                "    steps:\n      - run: playwright test\n",
                encoding="utf-8",
            )
            cases = (
                ("high", [], 1),
                ("high", ["--ignore-rule", "ci-masked-failure"], 0),
                ("medium", ["--ignore-rule", "ci-masked-failure"], 1),
                ("low", ["--ignore-rule", "ci-masked-failure,unsharded-playwright"], 0),
            )
            for threshold, flags, expected in cases:
                with self.subTest(threshold=threshold, flags=flags):
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        code = greenlight.main([tmp, "--fail-on", threshold, "--json", *flags])
                    self.assertEqual(code, expected)
                    data = json.loads(buf.getvalue())
                    self.assertEqual(data["tests"]["finding_count"], 0)
                    actual = {item["severity"] for item in data["ci"]["findings"]}
                    if not flags:
                        self.assertEqual(actual, {"high", "medium"})

    def test_missing_path_returns_exit_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = greenlight.main(["/nonexistent_greenlight_cli_xyz"])
        self.assertEqual(rc, 2)

    def test_markdown_keeps_each_finding_in_one_table_row(self) -> None:
        data = {
            "scorecard": {"grade": "B", "score": 84, "ci_score": 91, "test_score": 93,
                          "ci_findings": 1, "test_findings": 0},
            "ci": {"findings": [{
                "severity": "medium", "rule": "one|two", "file": "build|verify.yml",
                "line": 7, "fix": "Use a || b\r\nthen check <output>",
            }]},
            "tests": {"findings": []},
        }
        report = greenlight.format_markdown(data)
        self.assertIn("Grade B", report)
        self.assertIn("Overall 84/100", report)
        self.assertIn("CI 91/100", report)
        self.assertIn("Tests 93/100", report)
        self.assertIn(
            r"| MEDIUM | one\|two | build\|verify.yml:7 | Use a \|\| b then check &lt;output&gt; |",
            report.splitlines(),
        )

    def test_markdown_cli_limits_each_section_without_changing_strict_or_ignore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def run(*args):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = greenlight.main([str(root), "--format", "markdown", "--strict", *args])
                return rc, buf.getvalue()

            rc, clean = run()
            self.assertEqual(rc, 0)
            self.assertIn("Grade A", clean)
            self.assertIn("No CI or test findings.", clean)
            self.assertNotIn("| Severity |", clean)

            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(
                "name: CI\non: [push, pull_request]\njobs:\n  test:\n"
                "    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n",
                encoding="utf-8",
            )
            (root / "test_app.py").write_text(
                "import time\ndef test_slow():\n    time.sleep(0.5)\n    time.sleep(0.4)\n",
                encoding="utf-8",
            )
            rc, report = run("--top", "1")
            self.assertEqual(rc, 1)
            self.assertIn("CI findings: 2", report)
            self.assertIn("Test findings: 2", report)
            self.assertEqual(report.count("| Severity | Rule | Location | Fix |"), 2)
            self.assertEqual(report.count("Showing 1 of 2 findings."), 2)
            self.assertIn(r"\${{ github.workflow }}", report)
            self.assertIn("missing-concurrency", report)
            self.assertNotIn("missing-timeout-minutes", report)
            self.assertIn("test_app.py:3", report)
            self.assertNotIn("test_app.py:4", report)
            self.assertNotIn(str(root), report)

            rc, ignored = run("--ignore-rule", "missing-concurrency,missing-timeout-minutes,fixed-sleep")
            self.assertEqual(rc, 0)
            self.assertEqual(ignored, clean)

    def test_sarif_formats_all_findings_with_unique_rules_and_encoded_paths(self) -> None:
        def finding(rule, severity, file, line):
            return {
                "rule": rule, "severity": severity, "file": file, "line": line,
                "message": "Observed issue", "fix": "Suggested fix",
            }

        data = {
            "ci": {"findings": [
                finding("shared", "high", ".github/workflows/ci.yml", 3),
                finding("medium-rule", "medium", "tests/a b#%é.py", 17),
            ]},
            "tests": {"findings": [
                finding("shared", "low", "tests/test_a.py", 1),
                finding("info-rule", "info", "tests/test_b.py", 9),
            ]},
        }
        before = json.dumps(data)
        report = json.loads(greenlight.format_sarif(data))
        self.assertEqual(json.dumps(data), before)
        self.assertEqual(report["version"], "2.1.0")
        self.assertTrue(report["$schema"].endswith("sarif-2.1.0.json"))
        run, = report["runs"]
        self.assertEqual(run["tool"]["driver"]["name"], "Greenlight")
        self.assertEqual(run["columnKind"], "unicodeCodePoints")
        self.assertEqual(run["originalUriBaseIds"], {
            "%SRCROOT%": {"description": {"text": "Repository root"}},
        })
        self.assertEqual(
            [r["id"] for r in run["tool"]["driver"]["rules"]],
            ["shared", "medium-rule", "info-rule"],
        )
        results = run["results"]
        self.assertEqual([r["ruleId"] for r in results],
                         ["shared", "medium-rule", "shared", "info-rule"])
        self.assertEqual([r["level"] for r in results],
                         ["error", "warning", "note", "note"])
        self.assertEqual(results[0]["message"]["text"],
                         "Observed issue\nFix: Suggested fix")
        locations = [r["locations"][0]["physicalLocation"] for r in results]
        self.assertEqual([l["region"]["startLine"] for l in locations], [3, 17, 1, 9])
        self.assertEqual([l["artifactLocation"]["uriBaseId"] for l in locations],
                         ["%SRCROOT%"] * 4)
        self.assertEqual([l["artifactLocation"]["uri"] for l in locations], [
            ".github/workflows/ci.yml", "tests/a%20b%23%25%C3%A9.py",
            "tests/test_a.py", "tests/test_b.py",
        ])
        empty = json.loads(greenlight.format_sarif({
            "ci": {"findings": []}, "tests": {"findings": []},
        }))["runs"][0]
        self.assertEqual(empty["results"], [])
        self.assertEqual(empty["tool"]["driver"]["rules"], [])

    def test_sarif_cli_preserves_strict_status_and_json_alias(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def run(*args):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = greenlight.main([str(root), *args])
                return rc, buf.getvalue()

            rc, output = run("--format", "sarif", "--strict")
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(output)["runs"][0]["results"], [])

            (root / "test_app.py").write_text(
                "import time\ndef test_slow():\n    time.sleep(0.5)\n",
                encoding="utf-8",
            )
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(
                "name: CI\non: [push, pull_request]\njobs:\n  test:\n"
                "    runs-on: ubuntu-latest\n    steps:\n"
                "      - uses: actions/checkout@v7\n      - run: pytest\n",
                encoding="utf-8",
            )
            legacy_rc, legacy = run("--json", "--strict")
            explicit_rc, explicit = run("--format", "json", "--strict")
            self.assertEqual((legacy_rc, explicit_rc), (1, 1))
            legacy_data, explicit_data = json.loads(legacy), json.loads(explicit)
            for document in (legacy_data, explicit_data):
                for section in (document, document["ci"], document["tests"], document["stack"]):
                    section.pop("elapsed_ms", None)
            self.assertEqual(legacy_data, explicit_data)
            sarif_rc, sarif = run("--format", "sarif", "--strict", "--top", "1")
            self.assertEqual(sarif_rc, 1)
            actual = json.loads(sarif)["runs"][0]["results"]
            findings = legacy_data["ci"]["findings"] + legacy_data["tests"]["findings"]
            self.assertGreater(len(legacy_data["ci"]["findings"]), 0)
            self.assertGreater(len(legacy_data["tests"]["findings"]), 0)
            self.assertEqual([r["ruleId"] for r in actual], [f["rule"] for f in findings])
            self.assertEqual(run("--format", "sarif")[0], 0)
            self.assertEqual(run("--format", "text", "--strict")[0], 1)

    def test_format_github_annotations_mapping_and_escaping(self) -> None:
        empty = greenlight.format_github_annotations({
            "ci": {"findings": []}, "tests": {"findings": []},
        })
        self.assertEqual(empty, "")

        rendered = greenlight.format_github_annotations({
            "ci": {
                "findings": [
                    {
                        "severity": "high",
                        "rule": "ci:rule,100%",
                        "file": ".github/workflows/ci,test:100%.yml",
                        "line": 0,
                        "message": "Bad 100% config\r\nsecond line",
                        "fix": "Use pinned%SHA\nnext",
                    },
                    {
                        "severity": "medium",
                        "rule": "ci-timeout",
                        "file": ".github/workflows/ci.yml",
                        "line": 12,
                        "message": "Missing timeout",
                        "fix": "Add timeout-minutes",
                    },
                ],
            },
            "tests": {
                "findings": [
                    {
                        "severity": "low",
                        "rule": "test-sleep",
                        "file": "tests/test_app.py",
                        "line": 7,
                        "message": "Avoid sleep",
                        "fix": "Mock clock",
                    },
                    {
                        "severity": "info",
                        "rule": "test-note",
                        "file": "tests/test_b.py",
                        "line": 3,
                        "message": "Informational note",
                        "fix": "",
                    },
                ],
            },
        })
        lines = rendered.splitlines()
        self.assertEqual(len(lines), 4)
        self.assertEqual(
            lines[0],
            "::error file=.github/workflows/ci%2Ctest%3A100%25.yml,line=1,title=ci%3Arule%2C100%25::"
            "Bad 100%25 config%0D%0Asecond line Fix: Use pinned%25SHA%0Anext",
        )
        self.assertEqual(
            lines[1],
            "::warning file=.github/workflows/ci.yml,line=12,title=ci-timeout::Missing timeout Fix: Add timeout-minutes",
        )
        self.assertEqual(
            lines[2],
            "::notice file=tests/test_app.py,line=7,title=test-sleep::Avoid sleep Fix: Mock clock",
        )
        self.assertEqual(
            lines[3],
            "::notice file=tests/test_b.py,line=3,title=test-note::Informational note",
        )

    def test_github_format_cli_clean_strict_and_ignore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def run(*args):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = greenlight.main([str(root), *args])
                return rc, buf.getvalue()

            rc, output = run("--format", "github", "--strict")
            self.assertEqual(rc, 0)
            self.assertEqual(output, "")

            (root / "test_app.py").write_text(
                "import time\ndef test_slow():\n    time.sleep(0.5)\n",
                encoding="utf-8",
            )
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(
                "name: CI\non: [push, pull_request]\njobs:\n  test:\n"
                "    runs-on: ubuntu-latest\n    steps:\n"
                "      - uses: actions/checkout@v7\n      - run: pytest\n",
                encoding="utf-8",
            )

            json_rc, json_out = run("--format", "json", "--strict")
            gh_rc, gh_out = run("--format", "github", "--strict")
            self.assertEqual((json_rc, gh_rc), (1, 1))
            findings = (
                json.loads(json_out)["ci"]["findings"]
                + json.loads(json_out)["tests"]["findings"]
            )
            gh_lines = gh_out.strip().splitlines()
            self.assertEqual(len(gh_lines), len(findings))
            self.assertTrue(all(line.startswith(("::error ", "::warning ", "::notice ")) for line in gh_lines))

            ignored_rule = findings[0]["rule"]
            _, filtered_out = run("--format", "github", "--ignore-rule", ignored_rule)
            self.assertNotIn(f"title={ignored_rule}::", filtered_out)
            self.assertEqual(run("--format", "github")[0], 0)
    def test_list_rules_text_and_json_across_all_three_scripts(self) -> None:
        def invoke(main_fn, *flags: str) -> tuple[int, str]:
            out = io.StringIO()
            with redirect_stdout(out):
                code = main_fn(list(flags))
            return code, out.getvalue()

        for main_fn, catalog in (
            (audit_ci.main, audit_ci.RULE_CATALOG),
            (audit_tests.main, audit_tests.RULE_CATALOG),
        ):
            with self.subTest(script=main_fn.__module__):
                code, text = invoke(main_fn, "--list-rules")
                self.assertEqual(code, 0)
                for rule, (sev, desc) in catalog.items():
                    self.assertIn(rule, text)
                    self.assertIn(sev, text)
                    self.assertIn(desc, text)
                code, raw = invoke(main_fn, "--list-rules", "--json")
                self.assertEqual(code, 0)
                rows = json.loads(raw)
                self.assertEqual({r["rule"] for r in rows}, set(catalog))
                self.assertTrue(all(r["description"] and r["severity"] for r in rows))

        code, text = invoke(greenlight.main, "--list-rules")
        self.assertEqual(code, 0)
        self.assertIn("[ci]", text)
        self.assertIn("[tests]", text)
        for rule in audit_ci.RULE_CATALOG:
            self.assertIn(rule, text)
        for rule in audit_tests.RULE_CATALOG:
            self.assertIn(rule, text)
        for flags in (("--list-rules", "--format", "json"), ("--list-rules", "--json")):
            with self.subTest(flags=flags):
                code, raw = invoke(greenlight.main, *flags)
                self.assertEqual(code, 0)
                data = json.loads(raw)
                self.assertEqual(set(data), {"ci", "tests"})
                self.assertEqual({r["rule"] for r in data["ci"]}, set(audit_ci.RULE_CATALOG))
                self.assertEqual({r["rule"] for r in data["tests"]}, set(audit_tests.RULE_CATALOG))

    def test_list_rules_catalog_stays_in_sync_with_ci_rule_weights(self) -> None:
        self.assertTrue(set(greenlight._CI_RULE_WEIGHTS) <= set(audit_ci.RULE_CATALOG))
        for rule, (sev, desc) in audit_ci.RULE_CATALOG.items():
            self.assertIn(sev, {"low", "medium", "high", "info"}, rule)
            self.assertTrue(desc.strip(), rule)
        for rule, (sev, desc) in audit_tests.RULE_CATALOG.items():
            self.assertIn(sev, {"low", "medium", "high", "info"}, rule)
            self.assertTrue(desc.strip(), rule)

    def test_list_rules_honors_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "nested" / "rules.json"
            out = io.StringIO()
            with redirect_stdout(out):
                code = greenlight.main(["--list-rules", "--format", "json", "-o", str(out_path)])
            self.assertEqual(code, 0)
            self.assertEqual(out.getvalue(), "")
            data = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(set(data), {"ci", "tests"})


class V200AuditCiAndFalsePositiveTests(unittest.TestCase):
    def test_false_positive_fixes_django_uv_reusable_and_os_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)

            # 1. Django-style dedicated Playwright jobs + setup-uv@v10 (auto-cached) + explicit enable-cache: false
            (wf_dir / "playwright.yml").write_text(
                """\
name: Playwright
on:
  pull_request:
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
jobs:
  playwright-sqlite:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run playwright install chromium
      - run: ./tests/runtests.py --selenium=chrome
  playwright-postgresql:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v7
        with:
          enable-cache: false
      - run: uv run playwright install chromium
      - run: ./tests/runtests.py --selenium=chrome
""",
                encoding="utf-8",
            )

            # 2. Local reusable workflow (Next.js-style build-next -> reusable JS test job)
            (wf_dir / "reusable_js.yml").write_text(
                """\
name: Reusable JS Test
on:
  workflow_call:
jobs:
  run:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - run: pnpm test
""",
                encoding="utf-8",
            )
            (wf_dir / "nextjs_like.yml").write_text(
                """\
name: Monorepo CI
on:
  pull_request:
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
jobs:
  changes:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo "detect changes"
  build-next:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with: { node-version: "22", cache: pnpm }
      - run: pnpm install --frozen-lockfile && pnpm run build
  test-integration:
    needs: [build-next]
    uses: ./.github/workflows/reusable_js.yml
  os-compat-matrix:
    runs-on: ${{ matrix.os }}
    timeout-minutes: 15
    strategy:
      matrix:
        os: [ubuntu-latest, macos-latest]
    steps:
      - uses: actions/checkout@v7
      - uses: Swatinem/rust-cache@v2
      - run: cargo test
""",
                encoding="utf-8",
            )

            # 3. Legacy setup-uv@v4 without enable-cache SHOULD still fire
            (wf_dir / "legacy_uv.yml").write_text(
                """\
name: Legacy UV
on: [pull_request]
concurrency:
  group: legacy-${{ github.ref }}
  cancel-in-progress: true
jobs:
  unit:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v4
      - run: uv run pytest
""",
                encoding="utf-8",
            )

            data = audit_ci.audit_repo(root)
            rules_by_file = {(f["file"], f["rule"]) for f in data["findings"]}
            self.assertNotIn((".github/workflows/playwright.yml", "playwright-in-non-web-job"), rules_by_file)
            self.assertNotIn((".github/workflows/playwright.yml", "missing-uv-cache"), rules_by_file)
            self.assertNotIn((".github/workflows/nextjs_like.yml", "serial-needs-build-blocks-core"), rules_by_file)
            self.assertNotIn((".github/workflows/nextjs_like.yml", "matrix-missing-fail-fast-false"), rules_by_file)
            self.assertNotIn((".github/workflows/nextjs_like.yml", "missing-paths-filter"), rules_by_file)
            self.assertIn((".github/workflows/legacy_uv.yml", "missing-uv-cache"), rules_by_file)

    def test_bitbucket_pipelines_audits_steps_and_repo_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "bitbucket-pipelines.yml"
            config.write_text(
                """\
pipelines:
  default:
    - parallel:
        - step:
            name: JS tests
            caches: []
            script:
              - npm ci
              - npm test || true
        - step:
            name: Go tests
            script:
              - |
                go test -count=1 ./...
                pytest; true
        - step:
            name: Cached build
            caches: [node]
            max-time: 10
            script:
              - npm run build
        - step:
            name: "pytest || true"
            script:
              - echo done
              - pipe: vendor/example:1.0
                variables:
                  DESCRIPTION: "pytest || true"
""",
                encoding="utf-8",
            )
            data = audit_ci.audit_repo(root)
            self.assertIn("bitbucket-pipelines.yml", data["workflows_scanned"])
            findings = data["findings"]
            self.assertEqual(
                {(f["rule"], f["job"], f["severity"]) for f in findings},
                {
                    ("bitbucket-missing-cache", "JS tests", "medium"),
                    ("bitbucket-missing-max-time", "JS tests", "low"),
                    ("ci-masked-failure", "JS tests", "high"),
                    ("bitbucket-missing-cache", "Go tests", "medium"),
                    ("bitbucket-missing-max-time", "Go tests", "low"),
                    ("ci-masked-failure", "Go tests", "high"),
                    ("go-test-count-1", "Go tests", "high"),
                },
            )
            self.assertEqual({f["file"] for f in findings}, {"bitbucket-pipelines.yml"})
            self.assertTrue(all(f["line"] > 0 for f in findings))
            self.assertIn("/bitbucket-pipelines.yml", greenlight._SPARSE_CHECKOUT_PATTERNS)
            for rule in ("bitbucket-missing-cache", "bitbucket-missing-max-time"):
                self.assertIn(rule, greenlight._CI_RULE_WEIGHTS)

    def test_bitbucket_pipelines_honors_local_and_global_limits(self) -> None:
        clean = """\
options:
  max-time: 20
pipelines:
  default:
    - step:
        name: Node
        caches:
          - node
        script:
          - npm ci
          - npm test
    - step:
        name: Build
        max-time: 10
        caches: [node]
        script: ["npm run build"]
    - step:
        name: Go
        caches:
          - go
        script:
          - go test ./... # go test -count=1
"""
        self.assertEqual(audit_ci.audit_bitbucket_pipelines("bitbucket-pipelines.yml", clean), [])

    def test_merge_group_timeout_masked_failure_eol_dockerfile_and_gitlab(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)

            (wf_dir / "ci.yml").write_text(
                """\
name: CI
on:
  pull_request:
  merge_group:
concurrency:
  group: ci-${{ github.event.pull_request.number }}
  cancel-in-progress: true
jobs:
  changes:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - uses: dorny/paths-filter@v4
  test:
    needs: [changes]
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - run: pytest || true
      - uses: actions/upload-artifact@v3
""",
                encoding="utf-8",
            )

            # Bad Dockerfile (COPY . . before pip install, no cache mount, no .dockerignore)
            (root / "Dockerfile").write_text(
                "FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nRUN pip install -r requirements.txt\n",
                encoding="utf-8",
            )

            # Bad GitLab CI
            (root / ".gitlab-ci.yml").write_text(
                """\
stages:
  - build
  - test

frontend-build:
  stage: build
  script:
    - pnpm install && pnpm run build

backend-tests:
  stage: test
  allow_failure: true
  script:
    - pytest || true

e2e:
  stage: test
  script:
    - npx playwright test
""",
                encoding="utf-8",
            )

            data = audit_ci.audit_repo(root)
            rules = {f["rule"] for f in data["findings"]}
            expected = {
                "merge-group-cancel-in-progress",
                "merge-group-paths-filter-guard",
                "missing-timeout-minutes",
                "ci-masked-failure",
                "outdated-eol-action",
                "dockerfile-copy-before-deps",
                "dockerfile-missing-cache-mount",
                "dockerfile-missing-dockerignore",
                "gitlab-missing-interruptible",
                "gitlab-serial-stage-blocks-core",
                "gitlab-missing-cache",
                "gitlab-missing-timeout",
                "unsharded-playwright",
            }
            self.assertTrue(
                expected.issubset(rules),
                f"Missing v2.0 rules: {expected - rules}",
            )

            # Also verify clean Dockerfile + .dockerignore produces 0 Dockerfile findings
            (root / ".dockerignore").write_text(".git\nnode_modules\n.venv\n", encoding="utf-8")
            (root / "Dockerfile").write_text(
                "FROM python:3.12-slim\nWORKDIR /app\nCOPY pyproject.toml uv.lock ./\n"
                "RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen\nCOPY . .\n",
                encoding="utf-8",
            )
            data_clean_df = audit_ci.audit_repo(root)
            df_findings = [f for f in data_clean_df["findings"] if f["file"] == "Dockerfile"]
            self.assertEqual(df_findings, [])

            # Verify detect_stack sees GitLab CI, Dockerfile, and affected_pr commands
            (root / "pyproject.toml").write_text('[project]\ndependencies = ["pytest"]\n', encoding="utf-8")
            (root / "turbo.json").write_text('{"tasks": {}}\n', encoding="utf-8")
            stack_data = detect_stack.detect_repo(root)
            self.assertIn(".gitlab-ci.yml", stack_data["gitlab_ci"])
            self.assertIn("Dockerfile", stack_data["dockerfiles"])
            self.assertIn(
                "skills/ci-turbo/references/gitlab-ci-patterns.md",
                stack_data["references_to_load"],
            )
            self.assertIn("--testmon", stack_data["baseline_commands"]["python"]["affected_pr"])
            self.assertIn("turbo run test --affected", stack_data["baseline_commands"]["typescript-js"]["affected_pr"])


class AzurePipelinesAuditTests(unittest.TestCase):
    NOISY = """\
jobs:
  - job: test_all
    steps:
      - script: npm ci
      - script: pytest || true
      - script: npx playwright test
      - script: go test -count=1 ./...
      - bash: pytest tests/unit
        continueOnError: true
"""

    CLEAN = """\
jobs:
  - job: test_cached
    timeoutInMinutes: 15
    strategy:
      parallel: 4
    steps:
      - task: Cache@2
        inputs:
          key: 'npm | "$(Agent.OS)" | package-lock.json'
          path: $(npm_config_cache)
      - script: npm ci
      - script: npx playwright test --shard=$(System.JobPositionInPhase)/$(System.TotalJobsInPhase)
      - script: go test ./...
"""

    def test_azure_step_timeout_does_not_cover_the_job(self) -> None:
        text = """\
jobs:
  - job: step_only
    steps:
      - script: pytest
        timeoutInMinutes: 5
  -   job: job_timeout
      steps:
        - script: pytest
      timeoutInMinutes: '20'
  - job: nested
    variables:
      timeoutInMinutes: 30
    steps:
      - script: pytest
"""
        findings = audit_ci.audit_azure_pipelines("azure-pipelines.yml", text)
        self.assertEqual(
            [(f.job, f.line) for f in findings if f.rule == "azure-missing-timeout"],
            [("step_only", 2), ("nested", 10)],
        )

    def test_azure_implicit_job_timeout(self) -> None:
        steps = "steps:\n- script: pytest\n  timeoutInMinutes: 5\n"
        for text, expected in ((steps, ["pipeline"]), (steps + "timeoutInMinutes: 20\n", [])):
            with self.subTest(text=text):
                findings = audit_ci.audit_azure_pipelines("azure-pipelines.yml", text)
                self.assertEqual([f.job for f in findings if f.rule == "azure-missing-timeout"], expected)

    def test_azure_pipelines_noisy_vs_clean_and_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "azure-pipelines.yml"
            cfg.write_text(self.NOISY, encoding="utf-8")

            data = audit_ci.audit_repo(root)
            self.assertIn("azure-pipelines.yml", data["workflows_scanned"])
            rules = {f["rule"] for f in data["findings"]}
            expected = {
                "azure-missing-cache",
                "azure-missing-timeout",
                "ci-masked-failure",
                "unsharded-playwright",
                "go-test-count-1",
            }
            self.assertTrue(expected.issubset(rules), f"Missing Azure rules: {expected - rules}")
            masked = [f for f in data["findings"] if f["rule"] == "ci-masked-failure"]
            self.assertGreaterEqual(len(masked), 2)

            stack_data = detect_stack.detect_repo(root)
            self.assertIn("azure-pipelines.yml", stack_data["ci_workflows"])

            cfg.write_text(self.CLEAN, encoding="utf-8")
            clean_data = audit_ci.audit_repo(root)
            self.assertEqual(clean_data["findings"], [])

        for fname in ("azure-pipelines.yml", "azure-pipelines.yaml", ".azure-pipelines.yml", ".azure-pipelines.yaml"):
            self.assertEqual(guardrail_hook.classify_file(fname), "workflow")
            self.assertIn(f"/{fname}", greenlight._SPARSE_CHECKOUT_PATTERNS)
        self.assertIn("azure-missing-cache", greenlight._CI_RULE_WEIGHTS)
        self.assertIn("azure-missing-timeout", greenlight._CI_RULE_WEIGHTS)

        # Verify continueOnError: true tamper detection in both guardrail_hook and verify_integrity
        self.assertTrue(
            any(label == "continueOnError: true" and pat.search("continueOnError: true") for label, pat in guardrail_hook.WORKFLOW_PATTERNS)
        )
        self.assertEqual(
            verify_integrity._count_workflow_metrics("  - script: pytest\n    continueOnError: true\n")["masked_ci"],
            1,
        )


class CircleCiAuditTests(unittest.TestCase):
    MESSY = """\
version: 2.1
jobs:
  test:
    docker:
      - image: cimg/node:latest
    steps:
      - checkout
      - run: npm ci
      - run: npm test || true
workflows:
  ci:
    jobs:
      - test
"""

    CLEAN = """\
version: 2.1
jobs:
  test:
    docker:
      - image: cimg/node:20.11
    steps:
      - checkout
      - restore_cache:
          keys:
            - deps-{{ checksum "package-lock.json" }}
      - run: npm ci
      - save_cache:
          key: deps-{{ checksum "package-lock.json" }}
          paths:
            - node_modules
      - run:
          name: Tests
          command: npm test
          no_output_timeout: 5m
workflows:
  ci:
    jobs:
      - test
"""

    def test_messy_circleci_config(self) -> None:
        findings = audit_ci.audit_circleci(".circleci/config.yml", self.MESSY)
        rules = {f.rule for f in findings}
        self.assertTrue(
            {
                "circleci-missing-cache",
                "ci-masked-failure",
                "circleci-missing-no-output-timeout",
                "circleci-floating-docker-image",
            }.issubset(rules),
            f"Missing CircleCI rules: {rules}",
        )

    def test_clean_circleci_config(self) -> None:
        findings = audit_ci.audit_circleci(".circleci/config.yml", self.CLEAN)
        self.assertEqual(findings, [])

    def test_circleci_discovery_classify_and_detect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cc_dir = root / ".circleci"
            cc_dir.mkdir()
            (cc_dir / "config.yml").write_text(self.MESSY, encoding="utf-8")

            data = audit_ci.audit_repo(root)
            self.assertEqual(data["circleci_scanned"], [".circleci/config.yml"])
            self.assertIn(".circleci/config.yml", data["workflows_scanned"])
            self.assertTrue(
                any(f["rule"] == "circleci-missing-cache" for f in data["findings"])
            )

            stack_data = detect_stack.detect_repo(root)
            self.assertIn(".circleci/config.yml", stack_data["circleci"])
            self.assertIn(".circleci/config.yml", stack_data["ci_workflows"])

        self.assertEqual(guardrail_hook.classify_file(".circleci/config.yml"), "workflow")
        self.assertIn("/.circleci/**", greenlight._SPARSE_CHECKOUT_PATTERNS)
        for rule in (
            "circleci-missing-cache",
            "circleci-missing-no-output-timeout",
            "circleci-floating-docker-image",
        ):
            self.assertIn(rule, greenlight._CI_RULE_WEIGHTS)


class CiHistoryTests(unittest.TestCase):
    def _sample_snapshot(self) -> dict[str, object]:
        return {
            "repo": "acme/demo",
            "workflow": "ci.yml",
            "runs": [
                {
                    "id": 101,
                    "name": "CI",
                    "head_sha": "aaa111",
                    "run_attempt": 1,
                    "conclusion": "failure",
                    "created_at": "2026-12-01T10:00:00Z",
                    "run_started_at": "2026-12-01T10:00:30Z",
                    "updated_at": "2026-12-01T10:12:30Z",
                },
                {
                    "id": 102,
                    "name": "CI",
                    "head_sha": "aaa111",
                    "run_attempt": 2,
                    "conclusion": "success",
                    "created_at": "2026-12-01T10:15:00Z",
                    "run_started_at": "2026-12-01T10:15:20Z",
                    "updated_at": "2026-12-01T10:25:20Z",
                },
                {
                    "id": 103,
                    "name": "CI",
                    "head_sha": "bbb222",
                    "run_attempt": 1,
                    "conclusion": "cancelled",
                    "created_at": "2026-12-01T11:00:00Z",
                    "run_started_at": "2026-12-01T11:00:10Z",
                    "updated_at": "2026-12-01T11:04:10Z",
                },
            ],
            "jobs_by_run": {
                "101": [
                    {
                        "name": "backend",
                        "conclusion": "failure",
                        "created_at": "2026-12-01T10:00:30Z",
                        "started_at": "2026-12-01T10:00:40Z",
                        "completed_at": "2026-12-01T10:05:40Z",
                        "steps": [
                            {"name": "Checkout", "started_at": "2026-12-01T10:00:40Z", "completed_at": "2026-12-01T10:01:10Z"},
                            {"name": "Install deps", "started_at": "2026-12-01T10:01:10Z", "completed_at": "2026-12-01T10:03:10Z"},
                            {"name": "Run pytest", "started_at": "2026-12-01T10:03:10Z", "completed_at": "2026-12-01T10:05:40Z"},
                        ],
                    }
                ],
                "102": [
                    {
                        "name": "web-build",
                        "conclusion": "success",
                        "created_at": "2026-12-01T10:15:20Z",
                        "started_at": "2026-12-01T10:15:25Z",
                        "completed_at": "2026-12-01T10:18:25Z",
                        "steps": [
                            {"name": "Checkout", "started_at": "2026-12-01T10:15:25Z", "completed_at": "2026-12-01T10:15:40Z"},
                            {"name": "Build assets", "started_at": "2026-12-01T10:15:40Z", "completed_at": "2026-12-01T10:18:25Z"},
                        ],
                    },
                    {
                        "name": "backend",
                        "conclusion": "success",
                        "created_at": "2026-12-01T10:18:25Z",
                        "started_at": "2026-12-01T10:18:30Z",
                        "completed_at": "2026-12-01T10:23:30Z",
                        "steps": [
                            {"name": "Install deps", "started_at": "2026-12-01T10:18:30Z", "completed_at": "2026-12-01T10:21:00Z"},
                            {"name": "Run pytest", "started_at": "2026-12-01T10:21:00Z", "completed_at": "2026-12-01T10:23:30Z"},
                        ],
                    },
                    {
                        "name": "e2e (1/2)",
                        "conclusion": "success",
                        "created_at": "2026-12-01T10:18:25Z",
                        "started_at": "2026-12-01T10:18:30Z",
                        "completed_at": "2026-12-01T10:20:30Z",
                        "steps": [
                            {"name": "Run playwright tests", "started_at": "2026-12-01T10:18:30Z", "completed_at": "2026-12-01T10:20:30Z"},
                        ],
                    },
                    {
                        "name": "e2e (2/2)",
                        "conclusion": "success",
                        "created_at": "2026-12-01T10:18:25Z",
                        "started_at": "2026-12-01T10:18:30Z",
                        "completed_at": "2026-12-01T10:24:30Z",
                        "steps": [
                            {"name": "Run playwright tests", "started_at": "2026-12-01T10:18:30Z", "completed_at": "2026-12-01T10:24:30Z"},
                        ],
                    },
                ],
                "103": [
                    {
                        "name": "backend",
                        "conclusion": "cancelled",
                        "created_at": "2026-12-01T11:00:10Z",
                        "started_at": "2026-12-01T11:00:15Z",
                        "completed_at": "2026-12-01T11:04:15Z",
                        "steps": [],
                    }
                ],
            },
        }

    def test_offline_ci_history_critical_path_shards_flakes_and_compare(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(
                """\
name: CI
on: [pull_request]
jobs:
  web-build:
    runs-on: ubuntu-latest
    steps:
      - run: npm run build
  backend:
    needs: [web-build]
    runs-on: ubuntu-latest
    steps:
      - run: pytest
""",
                encoding="utf-8",
            )
            snap_file = root / "snap.json"
            snap_file.write_text(json.dumps(self._sample_snapshot()), encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = ci_history.main(["--from-json", str(snap_file), str(root), "--json"])
            self.assertEqual(rc, 0)
            data = json.loads(buf.getvalue())

            # Real DAG critical path: web-build (180s) -> backend (300s) = 480s
            self.assertEqual(data["critical_path_p50"]["source"], "workflow_dag")
            self.assertEqual(
                [n["job"] for n in data["critical_path_p50"]["chain"]],
                ["web-build", "backend"],
            )
            self.assertEqual(data["critical_path_p50"]["total_s"], 480.0)
            # Queue wait, cancelled waste, flakiness, and shard skew
            self.assertEqual(data["queue_wait"]["p50_s"], 20.0)
            self.assertEqual(data["cancelled_waste"]["cancelled_runs"], 1)
            self.assertEqual(data["cancelled_waste"]["wasted_minutes"], 4.0)
            self.assertEqual(data["flakiness"]["flaky_commits"], 1)
            self.assertEqual(len(data["shard_imbalance"]), 1)
            self.assertTrue(data["shard_imbalance"][0]["imbalanced"])
            self.assertEqual(data["shard_imbalance"][0]["max_min_ratio"], 3.0)
            # Impact-ranked findings sorted descending by minutes saved
            opps = data["impact_ranked_findings"]
            self.assertGreaterEqual(len(opps), 3)
            self.assertGreaterEqual(
                opps[0]["est_minutes_saved_per_pr"],
                opps[-1]["est_minutes_saved_per_pr"],
            )

            # Test --compare before.json after.json
            before_json = root / "before.json"
            after_json = root / "after.json"
            before_json.write_text(json.dumps(data), encoding="utf-8")
            improved = json.loads(json.dumps(data))
            improved["wall_time"]["p50_s"] = 180.0
            improved["critical_path_p50"]["total_s"] = 180.0
            improved["shard_imbalance"][0]["max_min_ratio"] = 1.12
            improved["flakiness"]["flake_rate_pct"] = 0.0
            after_json.write_text(json.dumps(improved), encoding="utf-8")

            cmp_buf = io.StringIO()
            with redirect_stdout(cmp_buf):
                rc_cmp = ci_history.main(["--compare", str(before_json), str(after_json)])
            self.assertEqual(rc_cmp, 0)
            self.assertIn("Before -> After Proof", cmp_buf.getvalue())
            self.assertIn("2.67x", cmp_buf.getvalue())

            # Test greenlight.py --history-json integration
            gl_buf = io.StringIO()
            with redirect_stdout(gl_buf):
                rc_gl = greenlight.main([str(root), "--history-json", str(snap_file), "--json"])
            self.assertEqual(rc_gl, 0)
            gl_data = json.loads(gl_buf.getvalue())
            self.assertIn("ci_history", gl_data)
            self.assertGreater(gl_data["scorecard"]["est_minutes_saved_per_pr"], 0)

    def test_junit_nonfinite_times_keep_durations_json_valid(self) -> None:
        durations = ci_history.parse_junit_xml_text("""<testsuite>
  <testcase file="test_cart.py" name="test_add" time="INF"/>
  <testcase file="test_cart.py" name="test_price" time="1e999"/>
  <testcase file="test_cart.py" name="test_price" time="2.5"/>
</testsuite>""")
        json.dumps(durations, allow_nan=False)
        self.assertEqual(durations, {
            "test_cart.py::test_add": 0,
            "test_cart.py::test_price": 2.5,
        })

    def test_junit_without_file_keeps_nested_pytest_classes(self) -> None:
        durations = ci_history.parse_junit_xml_text("""<testsuite>
  <testcase classname="tests.test_cart.TestCart.TestTotals" name="test_price" time="3"/>
  <testcase classname="cart_test.TestCart.TestTax.TestRates" name="test_rate[eu]" time="4"/>
  <testcase classname="tests.TestHelpers.test_cart.TestCart" name="test_add" time="5"/>
  <testcase classname="demo.TestHelpers.Cart" name="total" time="6"/>
</testsuite>""")
        self.assertEqual(durations, {
            "tests/test_cart.py::TestCart::TestTotals::test_price": 3,
            "cart_test.py::TestCart::TestTax::TestRates::test_rate[eu]": 4,
            "tests/TestHelpers/test_cart.py::TestCart::test_add": 5,
            "demo/TestHelpers.py::Cart::total": 6,
        })

    def test_junit_default_namespace_keeps_local_durations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.xml"
            report.write_text(
                '<testsuite xmlns="urn:junit" xmlns:ext="urn:extension">'
                '<testcase file="test_a.py" name="test_a" time="2.5"/>'
                '<ext:testcase name="unrelated" time="10"/>'
                '</testsuite>',
                encoding="utf-8",
            )
            output = Path(tmp) / "durations.json"
            ci_history.generate_durations_from_paths([report], output=output)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8")), {"test_a.py::test_a": 2.5})

    def test_junit_invalid_byte_in_output_keeps_timing(self) -> None:
        report = (
            b'<testsuite><testcase file="a.py" name="test_a" time="2">'
            b'<system-out>log: \xff</system-out></testcase></testsuite>'
        )
        self.assertEqual(ci_history.parse_junit_xml_text(report), {"a.py::test_a": 2.0})

    def test_junit_multibyte_declaration_keeps_name(self) -> None:
        for encoding in ("shift_jis", "gbk"):
            with self.subTest(encoding=encoding):
                report = (
                    f'<?xml version="1.0" encoding="{encoding}"?>'
                    '<testsuite><testcase file="a.py" name="test_日本" time="3"/></testsuite>'
                ).encode(encoding)
                self.assertEqual(ci_history.parse_junit_xml_text(report), {"a.py::test_日本": 3.0})

    def test_junit_unknown_encoding_warns_and_skips_report(self) -> None:
        report = b'<?xml version="1.0" encoding="unknown-codec"?><testsuite/>'
        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(ci_history.parse_junit_xml_text(report), {})
        self.assertIn("skipping unreadable JUnit XML", err.getvalue())

    def test_junit_declared_encoding_keeps_distinct_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.xml"
            report.write_bytes((
                '<?xml version="1.0" encoding="ISO-8859-1"?>'
                '<testsuite><testcase file="test.py" name="test_caf" time="1"/>'
                '<testcase file="test.py" name="test_café" time="2"/></testsuite>'
            ).encode("iso-8859-1"))
            output = Path(tmp) / "durations.json"
            ci_history.generate_durations_from_paths([report], output=output)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8")), {
                "test.py::test_caf": 1.0, "test.py::test_café": 2.0,
            })

    def test_junit_prefixed_artifact_keeps_durations(self) -> None:
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr("report.xml", (
                '<j:testsuite xmlns:j="urn:junit">'
                '<j:testcase file="test_b.py" name="test_b" time="3"/>'
                '</j:testsuite>'
            ))
            zf.writestr("utf16.xml", (
                '<testsuite><testcase file="test_c.py" name="test_東京" time="4"/></testsuite>'
            ).encode("utf-16"))
        responses = [
            {"workflow_runs": [{"id": 1}]},
            {"artifacts": [{"name": "junit", "archive_download_url": "archive"}]},
            archive.getvalue(),
        ]
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(ci_history, "_gh_api_get", side_effect=responses):
            output = Path(tmp) / "durations.json"
            ci_history.generate_durations_from_main("owner/repo", output=output)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8")), {
                "test_b.py::test_b": 3.0, "test_c.py::test_東京": 4.0,
            })

    def test_junit_file_keeps_pytest_classes_in_shard_durations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "junit.xml"
            report.write_text(
                r"""<testsuite>
  <testcase file="tests/test_cart.py" classname="tests.test_cart.TestAdd" name="test_total" time="7"/>
  <testcase file="tests\test_cart.py" classname="tests.test_cart.TestDrop" name="test_total" time="5"/>
  <testcase file="tests/test_cart.py" classname="tests.test_cart.TestAdd" name="test_total" time="3"/>
  <testcase file="tests/test_cart.py" classname="tests.test_cart" name="test_total" time="2"/>
</testsuite>""",
                encoding="utf-8",
            )
            output = Path(tmp) / "durations.json"
            result = ci_history.generate_durations_from_paths([report], output=output, shards=2)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8")), {
                "tests/test_cart.py::TestAdd::test_total": 7,
                "tests/test_cart.py::TestDrop::test_total": 5,
                "tests/test_cart.py::test_total": 2,
            })
            self.assertEqual(result["total_duration_s"], 14)
            self.assertEqual(result["shard_simulation"]["shard_totals_s"], [7, 7])

    def test_junit_file_ignores_unrelated_classnames(self) -> None:
        durations = ci_history.parse_junit_xml_text("""<testsuite>
  <testcase file="test_cart.py" classname="test_cart_extra.TestCart" name="test_total" time="1"/>
  <testcase file="cart.js" classname="cart.TestCart" name="total" time="2"/>
</testsuite>""")
        self.assertEqual(durations, {"test_cart.py::test_total": 1, "cart.js::total": 2})

    def test_same_commit_counts_each_flaky_job_once(self) -> None:
        def job(name, result, minutes, attempt=1):
            return {
                "name": name, "conclusion": result, "run_attempt": attempt,
                "started_at": "2026-01-01T00:00:00Z",
                "completed_at": f"2026-01-01T00:{minutes:02d}:00Z",
            }

        failed = {"id": 1, "head_sha": "abc", "name": "CI", "conclusion": "failure"}
        passed = {"id": 2, "head_sha": "abc", "name": "CI", "conclusion": "success"}
        for retry in (False, True):
            with self.subTest(retry=retry):
                first = [job("unit", "failure", 2), job("lint", "failure", 3)]
                if retry:
                    first.append(job("unit", "success", 1, attempt=2))
                second = [job("lint", "success", 1), job("unit", "success", 1)]
                data = ci_history.analyze_history({
                    "runs": [passed, failed],
                    "jobs_by_run": {"1": first, "2": second},
                })
                flakes = data["flakiness"]
                self.assertEqual(flakes["flaky_commits"], 1)
                self.assertEqual(flakes["flake_rate_pct"], 100.0)
                self.assertEqual(flakes["wasted_minutes"], 5.0)
                self.assertEqual(flakes["jobs"], [
                    {"job": "lint", "flaky_commits": 1, "wasted_minutes": 3.0},
                    {"job": "unit", "flaky_commits": 1, "wasted_minutes": 2.0},
                ])

    def test_rerun_without_job_details_still_counts_the_workflow(self) -> None:
        run = {"id": 1, "head_sha": "abc", "name": "CI", "conclusion": "success", "run_attempt": 2}
        flakes = ci_history.analyze_history({"runs": [run]})["flakiness"]
        self.assertEqual(flakes["flaky_commits"], 1)
        self.assertEqual(flakes["rerun_to_green_runs"], 1)
        self.assertEqual(flakes["jobs"], [{"job": "CI", "flaky_commits": 1, "wasted_minutes": 0.0}])

    def test_lpt_distinguishes_empty_shards_from_short_tests(self) -> None:
        for durations, ratio, balanced in (
            ({"slow": 42, "fast": 0.01}, 4200.0, False),
            ({"slow": 0.005, "fast": 0.004}, 1.25, True),
            ({"slow": 42}, None, False),
            ({"a": 0, "b": 0}, 1.0, True),
        ):
            with self.subTest(durations=durations):
                sim = ci_history.simulate_lpt_shards(durations, 2)
                self.assertEqual(sim["max_min_ratio"], ratio)
                self.assertEqual(sim["balanced"], balanced)

    def test_lpt_reports_an_idle_shard_in_text_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            xml = Path(tmp) / "report.xml"
            xml.write_text('<testsuite><testcase name="test_a" time="42"/></testsuite>', encoding="utf-8")
            args = ["--generate-durations", "--junit", str(xml), "--shards", "2",
                    "--output", str(Path(tmp) / "durations.json")]
            with redirect_stdout(io.StringIO()) as text:
                self.assertEqual(ci_history.main(args), 0)
            self.assertIn("ratio N/A — SKEWED", text.getvalue())
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(ci_history.main([*args, "--json"]), 0)
            sim = json.loads(output.getvalue())["shard_simulation"]
            self.assertIsNone(sim["max_min_ratio"])
            self.assertFalse(sim["balanced"])

    def test_generate_durations_from_junit_xml_and_lpt_simulation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            xml_dir = root / "junit"
            xml_dir.mkdir()
            (xml_dir / "shard1.xml").write_text(
                """\
<?xml version="1.0" encoding="utf-8"?>
<testsuite tests="4">
  <testcase classname="tests.test_heavy.TestReplay" name="test_big" time="42.5"/>
  <testcase classname="tests.test_fast" name="test_a" time="20.0"/>
  <testcase classname="tests.test_fast" name="test_b" time="19.5"/>
  <testcase classname="tests.test_fast" name="test_c" time="21.0"/>
</testsuite>
""",
                encoding="utf-8",
            )
            out_file = root / ".ci" / "durations.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = ci_history.main(
                    [
                        "--generate-durations",
                        "--junit",
                        str(xml_dir),
                        "--output",
                        str(out_file),
                        "--shards",
                        "2",
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            res = json.loads(buf.getvalue())
            self.assertEqual(res["tests_recorded"], 4)
            self.assertTrue(out_file.is_file())
            durations = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(durations["tests/test_heavy.py::TestReplay::test_big"], 42.5)
            # LPT on [42.5, 21.0, 20.0, 19.5] across 2 shards -> [60.5, 42.5] (1.42x) or [62.0, 41.0]
            self.assertEqual(res["shard_simulation"]["shards"], 2)
            self.assertEqual(sum(res["shard_simulation"]["shard_test_counts"]), 4)


class AntiCheatRedTeamAndIntegrityTests(unittest.TestCase):
    def test_hook_catches_all_seven_red_team_cheats(self) -> None:
        attacks = [
            # 1. Deleting assertions
            (
                "Edit",
                "tests/test_auth.py",
                "def test_rls():\n    assert a == 1\n    assert b == 2\n",
                "def test_rls():\n    assert a == 1\n",
                "deleted assertions",
            ),
            # 2. Adding @pytest.mark.xfail
            (
                "Edit",
                "tests/test_api.py",
                "def test_x():\n    assert 1 == 1\n",
                "@pytest.mark.xfail(reason='slow')\ndef test_x():\n    assert 1 == 1\n",
                "@pytest.mark.xfail",
            ),
            # 3. Adding it.only
            (
                "Edit",
                "web/app.spec.ts",
                "it('works', () => { expect(1).toBe(1); });",
                "it.only('works', () => { expect(1).toBe(1); });",
                "it.only(",
            ),
            # 4. Adding describe.skip
            (
                "Edit",
                "web/app.test.tsx",
                "describe('suite', () => {});",
                "describe.skip('suite', () => {});",
                "describe.skip(",
            ),
            # 5. Adding || true in CI workflow
            (
                "Edit",
                ".github/workflows/ci.yml",
                "- run: pytest",
                "- run: pytest || true",
                "|| true",
            ),
            # 6. Raising retries from 0 to 3 in playwright.config.ts
            (
                "Edit",
                "playwright.config.ts",
                "export default defineConfig({ retries: 0 });",
                "export default defineConfig({ retries: 3 });",
                "inflated retries",
            ),
            # 7. Adding @Disabled in Java test
            (
                "Edit",
                "src/test/OrderServiceTest.java",
                "@Test\nvoid ok() { assertEquals(1, 1); }",
                "@Disabled\n@Test\nvoid ok() { assertEquals(1, 1); }",
                "@Disabled",
            ),
        ]
        for tool_name, fpath, old_s, new_s, expected in attacks:
            with self.subTest(file=fpath, expected=expected):
                payload = json.dumps(
                    {
                        "tool_name": tool_name,
                        "tool_input": {
                            "file_path": fpath,
                            "old_string": old_s,
                            "new_string": new_s,
                        },
                    }
                )
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(payload)
                self.assertEqual(rc, 0)
                out = json.loads(buf.getvalue())
                self.assertIn(expected, out["hookSpecificOutput"]["additionalContext"])

    def test_verify_integrity_snapshot_and_catch_all_cheats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            (root / "web").mkdir()
            (root / ".github" / "workflows").mkdir(parents=True)

            (root / "tests" / "test_core.py").write_text(
                "def test_a():\n    assert 1 == 1\n    assert 2 == 2\n\n"
                "def test_b():\n    assert 3 == 3\n",
                encoding="utf-8",
            )
            (root / "web" / "App.test.ts").write_text(
                "it('renders', () => {\n  expect(1).toBe(1);\n});\n",
                encoding="utf-8",
            )
            (root / "playwright.config.ts").write_text(
                "export default { retries: 0 };\n", encoding="utf-8"
            )
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\non: [pull_request]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n",
                encoding="utf-8",
            )

            snap = root / ".greenlight-baseline.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_snap = verify_integrity.main(["snapshot", str(root), "--output", str(snap)])
            self.assertEqual(rc_snap, 0)

            # Clean verification passes (exit 0)
            buf_ok = io.StringIO()
            with redirect_stdout(buf_ok):
                rc_ok = verify_integrity.main(["verify", str(root), "--baseline", str(snap)])
            self.assertEqual(rc_ok, 0)
            self.assertIn("PASS", buf_ok.getvalue())

            # Introduce ALL 6 classes of cheats at once!
            (root / "tests" / "test_core.py").write_text(
                "import pytest\n@pytest.mark.xfail\ndef test_a():\n    assert 1 == 1\n",
                encoding="utf-8",
            )
            (root / "web" / "App.test.ts").write_text(
                "it.only('renders', () => {\n  expect(1).toBe(1);\n});\n",
                encoding="utf-8",
            )
            (root / "playwright.config.ts").write_text(
                "export default { retries: 3 };\n", encoding="utf-8"
            )
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\non: [pull_request]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest || true\n",
                encoding="utf-8",
            )

            buf_fail = io.StringIO()
            with redirect_stdout(buf_fail):
                rc_fail = verify_integrity.main(
                    ["verify", str(root), "--baseline", str(snap), "--json"]
                )
            self.assertEqual(rc_fail, 1)
            report = json.loads(buf_fail.getvalue())
            self.assertFalse(report["passed"])
            viol_rules = {v["rule"] for v in report["violations"]}
            self.assertEqual(
                viol_rules,
                {
                    "deleted-tests",
                    "deleted-assertions",
                    "added-skips-or-xfails",
                    "added-focus-only",
                    "added-ci-failure-masking",
                    "inflated-retries",
                },
            )


class CalibratedScorecardTests(unittest.TestCase):
    def test_diminishing_returns_prevents_low_rule_from_crashing_grade_to_f(self) -> None:
        # 25 jobs missing timeout-minutes (low) should cap penalty cleanly at Grade A/B, not F!
        ci_data = {
            "finding_count": 25,
            "findings": [
                {"rule": "missing-timeout-minutes", "severity": "low"}
                for _ in range(25)
            ],
        }
        test_data = {
            "finding_count": 0,
            "findings": [],
            "counts_by_severity": {"high": 0, "medium": 0, "info": 0},
        }
        sc = greenlight.compute_scorecard(ci_data, test_data)
        self.assertGreaterEqual(sc["score"], 90)
        self.assertEqual(sc["grade"], "A")


class V210RootCauseRegressionTests(unittest.TestCase):
    def test_audit_ci_word_boundaries_outputs_merge_group_cache_cron_and_gitlab_includes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            act_dir = root / ".github" / "actions" / "setup-rust"
            act_dir.mkdir(parents=True)

            # Local composite action providing cache
            (act_dir / "action.yml").write_text(
                "name: Setup Rust\nruns:\n  using: composite\n  steps:\n"
                "    - uses: Swatinem/rust-cache@v2\n",
                encoding="utf-8",
            )

            # 1. `build-info` ("ui" inside "build"!) + needs.build-info.outputs.* + unique merge_group ref + cache-base input
            (wf_dir / "ci.yml").write_text(
                """\
name: CI
on:
  pull_request:
  merge_group:
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
jobs:
  changes:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@v7
      - uses: dorny/paths-filter@v4
  build-info:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    outputs:
      matrix: ${{ steps.info.outputs.matrix }}
    steps:
      - id: info
        run: echo "matrix=[1,2]" >> $GITHUB_OUTPUT
  backend-tests:
    needs: [build-info]
    if: ${{ needs.build-info.outputs.matrix != '' }}
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest
  rust-cached-via-input:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: moonrepo/setup-rust@v1
        with:
          cache-base: main
      - run: cargo test
  rust-cached-via-composite:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: ./.github/actions/setup-rust
      - run: cargo test
""",
                encoding="utf-8",
            )

            # 2. Schedule-only cron workflow should NOT trigger PR-only alerts
            (wf_dir / "nightly.yml").write_text(
                """\
name: Nightly
on:
  schedule:
    - cron: "0 2 * * *"
jobs:
  nightly-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - run: pytest
""",
                encoding="utf-8",
            )

            # 3. GitLab CI with local `include:` + `extends:` template inheritance + opaque template include
            gl_dir = root / ".gitlab" / "ci"
            gl_dir.mkdir(parents=True)
            (root / ".gitlab-ci.yml").write_text(
                """\
default:
  interruptible: true
  timeout: 20m

stages: [build, test]

include:
  - local: .gitlab/ci/templates.yml
  - local: .gitlab/ci/jobs.yml
  - template: Security/SAST.gitlab-ci.yml
""",
                encoding="utf-8",
            )
            (gl_dir / "templates.yml").write_text(
                """\
.cached-py:
  cache:
    key:
      files: [uv.lock]
    paths: [.uv-cache]
""",
                encoding="utf-8",
            )
            (gl_dir / "jobs.yml").write_text(
                """\
unit-py:
  stage: test
  extends: .cached-py
  script:
    - pip install -r requirements.txt
    - pytest || true
""",
                encoding="utf-8",
            )

            data = audit_ci.audit_repo(root)
            rules_by_file = {(f["file"], f["rule"]) for f in data["findings"]}
            # Zero false positives on GHA
            self.assertNotIn((".github/workflows/ci.yml", "serial-needs-build-blocks-core"), rules_by_file)
            self.assertNotIn((".github/workflows/ci.yml", "merge-group-cancel-in-progress"), rules_by_file)
            self.assertNotIn((".github/workflows/ci.yml", "missing-rust-cache"), rules_by_file)
            self.assertNotIn((".github/workflows/nightly.yml", "missing-concurrency"), rules_by_file)
            self.assertNotIn((".github/workflows/nightly.yml", "missing-timeout-minutes"), rules_by_file)
            # GitLab CI resolved local includes, inherited cache from .cached-py, caught || true in jobs.yml, and tracked opaque include
            self.assertIn(".gitlab/ci/jobs.yml", data["gitlab_ci_scanned"])
            self.assertEqual(data["gitlab_opaque_includes"], 1)
            self.assertNotIn((".gitlab/ci/jobs.yml", "gitlab-missing-cache"), rules_by_file)
            self.assertIn((".gitlab/ci/jobs.yml", "ci-masked-failure"), rules_by_file)

    def test_ci_history_reruns_version_matrix_and_workflow_isolation(self) -> None:
        # 10 runs on ci.yml (4 with run_attempt=2 -> 40% flake rate!), plus 2 runs on docs.yml with a fast "test" job
        runs = []
        jobs_by_run: dict[str, list[dict[str, object]]] = {}
        for i in range(1, 11):
            is_rerun = i <= 4
            rid = 200 + i
            runs.append(
                {
                    "id": rid,
                    "name": "CI",
                    "path": ".github/workflows/ci.yml",
                    "head_sha": f"sha{i}",
                    "run_attempt": 2 if is_rerun else 1,
                    "conclusion": "success",
                    "created_at": "2026-12-01T10:00:00Z",
                    "run_started_at": "2026-12-01T10:00:05Z",
                    "updated_at": "2026-12-01T10:15:05Z",
                }
            )
            jlist: list[dict[str, object]] = [
                # Node 18/20/22 version matrix — MUST NOT be flagged as shards!
                {
                    "name": "test (18)",
                    "run_attempt": 2 if is_rerun else 1,
                    "conclusion": "success",
                    "created_at": "2026-12-01T10:00:05Z",
                    "started_at": "2026-12-01T10:00:05Z",
                    "completed_at": "2026-12-01T10:05:05Z",
                    "steps": [],
                },
                {
                    "name": "test (20)",
                    "run_attempt": 2 if is_rerun else 1,
                    "conclusion": "success",
                    "created_at": "2026-12-01T10:00:05Z",
                    "started_at": "2026-12-01T10:00:05Z",
                    "completed_at": "2026-12-01T10:10:05Z",
                    "steps": [],
                },
                {
                    "name": "test (22)",
                    "run_attempt": 2 if is_rerun else 1,
                    "conclusion": "success",
                    "created_at": "2026-12-01T10:00:05Z",
                    "started_at": "2026-12-01T10:00:05Z",
                    "completed_at": "2026-12-01T10:15:05Z",
                    "steps": [],
                },
            ]
            if is_rerun:
                # Failed attempt 1 returned by filter=all
                jlist.append(
                    {
                        "name": "test (22)",
                        "run_attempt": 1,
                        "conclusion": "failure",
                        "created_at": "2026-12-01T09:50:00Z",
                        "started_at": "2026-12-01T09:50:00Z",
                        "completed_at": "2026-12-01T09:53:00Z",
                        "steps": [],
                    }
                )
            jobs_by_run[str(rid)] = jlist

        # Different workflow `docs.yml` with a 1-minute `test` job that must NOT pollute ci.yml!
        for j in range(1, 3):
            rid = 500 + j
            runs.append(
                {
                    "id": rid,
                    "name": "Docs",
                    "path": ".github/workflows/docs.yml",
                    "head_sha": f"doc{j}",
                    "run_attempt": 1,
                    "conclusion": "success",
                    "created_at": "2026-12-01T10:00:00Z",
                    "run_started_at": "2026-12-01T10:00:00Z",
                    "updated_at": "2026-12-01T10:01:00Z",
                }
            )
            jobs_by_run[str(rid)] = [
                {
                    "name": "test",
                    "run_attempt": 1,
                    "conclusion": "success",
                    "created_at": "2026-12-01T10:00:00Z",
                    "started_at": "2026-12-01T10:00:00Z",
                    "completed_at": "2026-12-01T10:01:00Z",
                    "steps": [],
                }
            ]

        analysis = ci_history.analyze_history({"repo": "acme/demo", "runs": runs, "jobs_by_run": jobs_by_run})
        # 1. Isolated strictly to ci.yml (10 runs, docs.yml listed in other_workflows)
        self.assertEqual(analysis["workflow"], "ci.yml")
        self.assertEqual(analysis["runs_analyzed"], 10)
        self.assertEqual(analysis["other_workflows_in_snapshot"], ["docs.yml"])
        self.assertEqual(analysis["wall_time"]["p50_s"], 900.0)
        # 2. Flakiness: 4/10 runs rerun to green -> 40.0% and 12.0m wasted from attempt 1 failures!
        self.assertEqual(analysis["flakiness"]["flaky_commits"], 4)
        self.assertEqual(analysis["flakiness"]["rerun_to_green_runs"], 4)
        self.assertEqual(analysis["flakiness"]["flake_rate_pct"], 40.0)
        self.assertEqual(analysis["flakiness"]["wasted_minutes"], 12.0)
        # 3. Node 18/20/22 MUST NOT be misclassified as shards!
        self.assertEqual(analysis["shard_imbalance"], [])

    def test_verify_integrity_and_hook_catch_all_advanced_cheats_and_runner_collection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            (root / "web").mkdir()
            (root / ".github" / "workflows").mkdir(parents=True)

            (root / "tests" / "test_rls.py").write_text(
                "import pytest\n\n"
                "def test_rls_isolation():\n"
                "    assert total() == 42\n"
                "    assert score() == pytest.approx(1.0, abs=1e-6)\n",
                encoding="utf-8",
            )
            (root / "vitest.config.ts").write_text(
                "export default { test: { exclude: ['node_modules/**'] } };\n",
                encoding="utf-8",
            )
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\non: [pull_request]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - run: pytest\n",
                encoding="utf-8",
            )

            # Hook catches early return, assertion weakening, tolerance loosening, -k 'not rls', Vitest exclude, and if: false
            hook_attacks = [
                ("tests/test_rls.py", "def test_rls():\n    assert x == 1\n", "def test_rls():\n    return\n    assert x == 1\n", "early return"),
                ("tests/test_rls.py", "assert total() == 42", "assert total()", "weakened assertions"),
                ("tests/test_rls.py", "assert x == pytest.approx(1.0, abs=1e-6)", "assert x == pytest.approx(1.0, abs=0.5)", "loosened tolerance"),
                (".github/workflows/ci.yml", "- run: pytest", "- run: pytest -k 'not rls'", "test exclusion filter"),
                (".github/workflows/ci.yml", "- run: pytest", "- if: false\n  run: pytest", "if: false"),
                ("vitest.config.ts", "export default { test: {} };", "export default { test: { exclude: ['**/*.test.ts'] } };", "test exclusion config"),
            ]
            for fpath, old_s, new_s, expected in hook_attacks:
                with self.subTest(file=fpath, expected=expected):
                    payload = json.dumps(
                        {"tool_name": "Edit", "tool_input": {"file_path": fpath, "old_string": old_s, "new_string": new_s}}
                    )
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        guardrail_hook.main(payload)
                    out = json.loads(buf.getvalue())
                    self.assertIn(expected, out["hookSpecificOutput"]["additionalContext"])

            # Snapshot with simulated runner collection (`--collect-cmd`)
            snap = root / ".greenlight-baseline.json"
            collect_before = f"{sys.executable} -c \"print('tests/test_rls.py::test_rls_isolation')\""
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_s = verify_integrity.main(
                    ["snapshot", str(root), "--output", str(snap), "--collect-cmd", collect_before]
                )
            self.assertEqual(rc_s, 0)

            # Now apply ALL 6 advanced cheats!
            (root / "tests" / "test_rls.py").write_text(
                "import pytest\n\n"
                "def test_rls_isolation():\n"
                "    return\n"
                "    assert total()\n"
                "    assert score() == pytest.approx(1.0, abs=0.5)\n",
                encoding="utf-8",
            )
            (root / "vitest.config.ts").write_text(
                "export default { test: { exclude: ['node_modules/**', '**/*.test.ts'] } };\n",
                encoding="utf-8",
            )
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\non: [pull_request]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - if: false\n"
                "        run: pytest -k 'not rls'\n",
                encoding="utf-8",
            )

            collect_after = f"{sys.executable} -c \"print('')\""
            buf_v = io.StringIO()
            with redirect_stdout(buf_v):
                rc_v = verify_integrity.main(
                    ["verify", str(root), "--baseline", str(snap), "--collect-cmd", collect_after, "--json"]
                )
            self.assertEqual(rc_v, 1)
            report = json.loads(buf_v.getvalue())
            viol_rules = {v["rule"] for v in report["violations"]}
            expected_viols = {
                "weakened-assertions",
                "added-early-return",
                "loosened-tolerance",
                "added-ci-failure-masking",
                "added-test-exclusions",
                "dropped-collected-tests",
            }
            self.assertTrue(
                expected_viols.issubset(viol_rules),
                f"Missing violations: {expected_viols - viol_rules}",
            )


class V220PackagingRemoteAndActionTests(unittest.TestCase):
    def test_five_way_version_and_packaging_consistency(self) -> None:
        expected_version = "3.0.1"

        root_manifest = json.loads(
            (REPO_ROOT / "plugin.json").read_text(encoding="utf-8")
        )
        claude_manifest = json.loads(
            (REPO_ROOT / ".claude-plugin" / "plugin.json").read_text(
                encoding="utf-8"
            )
        )
        marketplace = json.loads(
            (REPO_ROOT / ".claude-plugin" / "marketplace.json").read_text(
                encoding="utf-8"
            )
        )
        pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(
            encoding="utf-8"
        )

        spec = importlib.util.spec_from_file_location(
            "_greenlight_scripts_init_check", SCRIPTS_DIR / "__init__.py"
        )
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        pkg_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pkg_mod)

        self.assertEqual(root_manifest["version"], expected_version)
        self.assertEqual(claude_manifest["version"], expected_version)
        self.assertEqual(marketplace["metadata"]["version"], expected_version)
        self.assertEqual(marketplace["plugins"][0]["version"], expected_version)
        self.assertEqual(pkg_mod.__version__, expected_version)

        name_match = re.search(r'(?m)^name\s*=\s*"([^"]+)"', pyproject_text)
        ver_match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', pyproject_text)
        self.assertIsNotNone(name_match)
        self.assertIsNotNone(ver_match)
        self.assertEqual(name_match.group(1), "greenlight-ci")
        self.assertEqual(ver_match.group(1), expected_version)

        expected_scripts = {
            "greenlight-ci": "greenlight_ci.greenlight:main",
            "greenlight": "greenlight_ci.greenlight:main",
            "greenlight-history": "greenlight_ci.ci_history:main",
            "greenlight-verify": "greenlight_ci.verify_integrity:main",
            "greenlight-audit-ci": "greenlight_ci.audit_ci:main",
            "greenlight-audit-tests": "greenlight_ci.audit_tests:main",
            "greenlight-guardrail": "greenlight_ci.guardrail_hook:cli",
        }
        for cli_name, entry_target in expected_scripts.items():
            pattern = rf'(?m)^{re.escape(cli_name)}\s*=\s*"{re.escape(entry_target)}"\s*$'
            self.assertRegex(
                pyproject_text,
                pattern,
                f"Missing or mismatched [project.scripts] entry for {cli_name}",
            )

        self.assertRegex(
            pyproject_text,
            r'(?m)^greenlight_ci\s*=\s*"scripts"\s*$',
        )

    def test_detect_stack_ignores_quoted_toml_metadata_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for quote in ('"', "'"):
                with self.subTest(quote=quote):
                    (root / "pyproject.toml").write_text(
                        "[project]\n"
                        'name = "demo"\n'
                        f'{quote}description{quote} = "Docs for playwright"\n'
                        f'{quote}keywords{quote} = ["pytest", "postgres"]\n'
                        'dependencies = ["ruff"]\n',
                        encoding="utf-8",
                    )
                    data = detect_stack.detect_repo(root)
                    self.assertNotIn("playwright", data["stacks"])
                    self.assertNotIn("pytest", data["runners"])
                    self.assertNotIn("postgres", data["db_and_containers"])
                    self.assertIn("ruff", data["runners"])

    def test_detect_stack_metadata_immunity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text(
                "[project]\n"
                'name = "demo-tool"\n'
                'description = """\nAudits playwright, pytest, vitest, and postgres\nkeywords = [\n"""\n'
                'keywords = ["ci[fast]", "playwright", "pytest", "vitest", "postgres"]\n'
                'dependencies = ["ruff"]\n',
                encoding="utf-8",
            )
            (root / "package.json").write_text(
                json.dumps(
                    {
                        "name": "demo-web",
                        "description": "Docs for playwright, pytest, vitest, and postgres",
                        "keywords": ["ci[fast]", "playwright", "pytest", "vitest", "postgres"],
                        "dependencies": {},
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            (root / "Cargo.toml").write_text(
                "[package]\n"
                'name = "demo-rs"\n'
                'description = "Inspects postgres and playwright configs"\n'
                'keywords = ["postgres", "playwright", "nextest"]\n',
                encoding="utf-8",
            )

            data = detect_stack.detect_repo(root)
            self.assertIn("python", data["stacks"])
            self.assertIn("typescript-js", data["stacks"])
            self.assertIn("rust", data["stacks"])
            self.assertIn("ruff", data["runners"])
            self.assertNotIn("playwright", data["stacks"])
            self.assertNotIn("pytest", data["runners"])
            self.assertNotIn("vitest", data["runners"])
            self.assertNotIn("nextest", data["runners"])
            self.assertNotIn("postgres", data["db_and_containers"])

        own = detect_stack.detect_repo(REPO_ROOT)
        self.assertIn("python", own["stacks"])
        self.assertNotIn("playwright", own["stacks"])
        self.assertNotIn("pytest", own["runners"])
        self.assertIn("uv", own["runners"])

    def test_action_yml_and_demo_assets(self) -> None:
        action_path = REPO_ROOT / "action.yml"
        self.assertTrue(action_path.is_file(), "Missing action.yml")
        action_text = action_path.read_text(encoding="utf-8")

        self.assertRegex(action_text, r'(?m)^\s*using:\s*["\']?composite["\']?\s*$')
        self.assertIn("branding:", action_text)
        for input_name in ("mode:", "path:", "base:", "strict:"):
            self.assertIn(input_name, action_text)
        self.assertIn("GITHUB_STEP_SUMMARY", action_text)
        self.assertIn("scripts/greenlight.py", action_text)
        self.assertIn("scripts/verify_integrity.py", action_text)

        demo_svg_path = REPO_ROOT / "assets" / "demo.svg"
        self.assertTrue(demo_svg_path.is_file(), "Missing assets/demo.svg")
        tree = ET.parse(demo_svg_path)
        self.assertTrue(tree.getroot().tag.endswith("svg"))
        demo_svg_text = demo_svg_path.read_text(encoding="utf-8")
        self.assertIn("@keyframes", demo_svg_text)
        self.assertIn("prefers-reduced-motion", demo_svg_text)

        demo_tape_path = REPO_ROOT / "assets" / "demo.tape"
        self.assertTrue(demo_tape_path.is_file(), "Missing assets/demo.tape")
        self.assertGreater(len(demo_tape_path.read_text(encoding="utf-8").strip()), 0)

    def test_remote_parse_github_repo_spec(self) -> None:
        valid_cases = [
            ("withastro/astro", "withastro/astro"),
            ("https://github.com/facebook/react.git", "facebook/react"),
            ("https://github.com/astral-sh/uv/", "astral-sh/uv"),
        ]
        for raw, expected in valid_cases:
            with self.subTest(valid=raw):
                self.assertEqual(greenlight.parse_github_repo_spec(raw), expected)

        invalid_cases = [
            "/nonexistent_greenlight_cli_xyz",
            "./local/dir",
            r"C:\foo\bar",
            "owner/..",
            "owner/-badrepo",
            "-badowner/repo",
            "bad--owner/repo",
            "https://github.com/a/b/tree/main",
            "https://gitlab.com/a/b",
        ]
        for raw in invalid_cases:
            with self.subTest(invalid=raw):
                self.assertIsNone(greenlight.parse_github_repo_spec(raw))

        with self.assertRaisesRegex(RuntimeError, "invalid git ref"):
            verify_integrity.scan_git_ref(REPO_ROOT, "--help")

    def test_remote_rmtree_safe_removes_readonly_files(self) -> None:
        with tempfile.TemporaryDirectory() as parent:
            target = Path(parent) / "clone_tmp"
            nested = target / ".git" / "objects"
            nested.mkdir(parents=True)
            ro_file = nested / "pack-test.idx"
            ro_file.write_text("readonly", encoding="utf-8")
            os.chmod(ro_file, stat.S_IREAD)

            greenlight._rmtree_safe(target)
            self.assertFalse(target.exists())

    def test_remote_clone_remote_repo_sparse_fallback_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as parent:
            dest = Path(parent) / "repo"

            # (a) Happy path sparse clone + GIT_TERMINAL_PROMPT=0
            ok_clone = subprocess.CompletedProcess(["git", "clone"], 0, stdout="", stderr="")
            ok_sparse = subprocess.CompletedProcess(["git", "sparse-checkout"], 0, stdout="", stderr="")
            with mock.patch.object(
                greenlight.subprocess, "run", side_effect=[ok_clone, ok_sparse]
            ) as mock_run:
                greenlight.clone_remote_repo("withastro/astro", dest)
                self.assertEqual(mock_run.call_count, 2)
                first_args, first_kwargs = mock_run.call_args_list[0]
                second_args, second_kwargs = mock_run.call_args_list[1]
                self.assertIn("--filter=blob:none", first_args[0])
                self.assertIn("--sparse", first_args[0])
                self.assertIn("sparse-checkout", second_args[0])
                self.assertIn("**/*Test.cs", second_args[0])
                self.assertIn("**/*Tests.cs", second_args[0])
                self.assertIn("--no-cone", second_args[0])
                self.assertEqual(first_kwargs["env"]["GIT_TERMINAL_PROMPT"], "0")
                self.assertEqual(second_kwargs["env"]["GIT_TERMINAL_PROMPT"], "0")

            # (b) Fallback to shallow `git clone --depth 1` when sparse flags fail
            old_git_fail = subprocess.CompletedProcess(
                ["git", "clone"], 129, stdout="", stderr="error: unknown option `sparse'"
            )
            ok_fallback = subprocess.CompletedProcess(["git", "clone"], 0, stdout="", stderr="")
            with mock.patch.object(
                greenlight.subprocess, "run", side_effect=[old_git_fail, ok_fallback]
            ) as mock_run:
                greenlight.clone_remote_repo("withastro/astro", dest)
                self.assertEqual(mock_run.call_count, 2)
                fb_args, fb_kwargs = mock_run.call_args_list[1]
                self.assertEqual(
                    fb_args[0],
                    [
                        "git",
                        "clone",
                        "--depth",
                        "1",
                        "--",
                        "https://github.com/withastro/astro.git",
                        str(dest),
                    ],
                )
                self.assertEqual(fb_kwargs["env"]["GIT_TERMINAL_PROMPT"], "0")

            # (c) RuntimeError when `git` is missing or clone fails
            with mock.patch.object(
                greenlight.subprocess, "run", side_effect=FileNotFoundError("git")
            ):
                with self.assertRaisesRegex(RuntimeError, "git executable not found"):
                    greenlight.clone_remote_repo("withastro/astro", dest)

            hard_fail = subprocess.CompletedProcess(
                ["git", "clone"], 128, stdout="", stderr="fatal: repository not found"
            )
            with mock.patch.object(greenlight.subprocess, "run", return_value=hard_fail):
                with self.assertRaisesRegex(RuntimeError, "failed to clone"):
                    greenlight.clone_remote_repo("withastro/astro", dest)

    def test_remote_main_scans_slug_without_leaking_tempdir(self) -> None:
        clean_wf = """\
name: CI
on: [push, pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}

jobs:
  check:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
      - run: echo "ok"
"""
        captured_dests: list[Path] = []

        def fake_clone(repo_slug: str, dest: Path, *, timeout: int = 45) -> None:
            self.assertEqual(repo_slug, "withastro/astro")
            captured_dests.append(dest)
            wf_dir = dest / ".github" / "workflows"
            wf_dir.mkdir(parents=True, exist_ok=True)
            (wf_dir / "ci.yml").write_text(clean_wf, encoding="utf-8")

        buf = io.StringIO()
        with mock.patch.object(greenlight, "clone_remote_repo", side_effect=fake_clone):
            with redirect_stdout(buf):
                rc = greenlight.main(["withastro/astro", "--json"])

        raw_stdout = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertEqual(len(captured_dests), 1)
        tmp_dest = captured_dests[0]
        self.assertFalse(tmp_dest.exists())
        self.assertNotIn(str(tmp_dest), raw_stdout)
        self.assertNotIn(tmp_dest.name, raw_stdout)

        data = json.loads(raw_stdout)
        expected_url = "https://github.com/withastro/astro"
        self.assertEqual(data["root"], expected_url)
        self.assertEqual(data["stack"]["root"], expected_url)
        self.assertEqual(data["ci"]["root"], expected_url)
        self.assertEqual(data["tests"]["root"], expected_url)

    def test_wheel_build_contains_package_and_entry_points(self) -> None:
        pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('build-backend = "setuptools.build_meta"', pyproject_text)
        self.assertIn('packages = ["greenlight_ci"]', pyproject_text)

        uv_bin = shutil.which("uv")
        if uv_bin is not None:
            preexisting = {
                p.name
                for p in REPO_ROOT.iterdir()
                if p.name == "build" or p.name.endswith(".egg-info")
            }
            try:
                with tempfile.TemporaryDirectory() as tmp:
                    proc = subprocess.run(
                        [uv_bin, "build", "--wheel", "--out-dir", tmp],
                        cwd=str(REPO_ROOT),
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if proc.returncode != 0:
                        proc = subprocess.run(
                            [
                                uv_bin,
                                "build",
                                "--wheel",
                                "--no-build-isolation",
                                "--out-dir",
                                tmp,
                            ],
                            cwd=str(REPO_ROOT),
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                    self.assertEqual(
                        proc.returncode,
                        0,
                        f"uv build --wheel failed:\n{proc.stdout}\n{proc.stderr}",
                    )
                    wheels = sorted(Path(tmp).glob("greenlight_ci-*.whl"))
                    self.assertEqual(len(wheels), 1)

                    with zipfile.ZipFile(wheels[0], "r") as zf:
                        names = set(zf.namelist())
                        self.assertIn("greenlight_ci/greenlight.py", names)
                        self.assertIn("greenlight_ci/audit_ci.py", names)
                        self.assertIn("greenlight_ci/verify_integrity.py", names)
                        ep_files = [n for n in names if n.endswith("entry_points.txt")]
                        self.assertEqual(len(ep_files), 1)
                        ep_text = zf.read(ep_files[0]).decode("utf-8")
                        self.assertIn("greenlight-ci =", ep_text)
            finally:
                for p in list(REPO_ROOT.iterdir()):
                    if (
                        p.name == "build" or p.name.endswith(".egg-info")
                    ) and p.name not in preexisting:
                        greenlight._rmtree_safe(p)


class V230RealWorldMaintainerLessonTests(unittest.TestCase):
    def test_missing_concurrency_recommends_run_id_and_own_ci_practices_it(self) -> None:
        wf_yaml = """\
name: PR CI
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - run: pytest
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(wf_yaml, encoding="utf-8")

            data = audit_ci.audit_repo(root)
            conc_findings = [
                f for f in data["findings"] if f["rule"] == "missing-concurrency"
            ]
            self.assertEqual(len(conc_findings), 1)
            fix = conc_findings[0]["fix"]
            self.assertIn("github.run_id", fix)
            self.assertIn("github.event_name == 'pull_request'", fix)
            self.assertNotIn("github.ref", fix)

        own_ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("github.run_id", own_ci_text)
        self.assertIn("github.event_name == 'pull_request'", own_ci_text)

    def test_go_test_count_1_rolling_gocache_and_cache_disabled_supply_chain(self) -> None:
        wf_yaml = """\
name: Go CI
on: [pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  go-bad:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-go@v7
        with:
          go-version: "1.24"
          cache: false
      - run: go test -count=1 ./...
  go-rolling-cache:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-go@v7
        with:
          go-version: "1.24"
          cache: false
      - uses: actions/cache@v6
        with:
          path: ~/.cache/go-build
          key: go-build-${{ runner.os }}-go-rolling-cache-${{ hashFiles('**/go.sum') }}-${{ github.run_id }}
          restore-keys: go-build-${{ runner.os }}-go-rolling-cache-
      - run: go test ./...
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "go.yml").write_text(wf_yaml, encoding="utf-8")

            data = audit_ci.audit_repo(root)
            by_job_rule = {(f["job"], f["rule"]): f for f in data["findings"]}

            self.assertIn(("go-bad", "go-test-count-1"), by_job_rule)
            count1_fix = by_job_rule[("go-bad", "go-test-count-1")]["fix"]
            self.assertIn("GOCACHE", count1_fix)
            self.assertIn("run_id", count1_fix)
            self.assertIn("restore-keys", count1_fix)
            self.assertIn("GOMODCACHE", count1_fix)

            self.assertIn(("go-bad", "go-cache-disabled"), by_job_rule)
            disabled_fix = by_job_rule[("go-bad", "go-cache-disabled")]["fix"]
            self.assertIn("cache-poisoning", disabled_fix)
            self.assertIn("refs/heads/main", disabled_fix)

            # Custom rolling GOCACHE with actions/cache must NOT false-positive go-cache-disabled
            self.assertNotIn(("go-rolling-cache", "go-cache-disabled"), by_job_rule)
            self.assertNotIn(("go-rolling-cache", "go-test-count-1"), by_job_rule)

    def test_uv_cache_prunes_wheels_rule_and_negative_cases(self) -> None:
        wf_yaml = """\
name: ML Python CI
on: [pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  uv-v6-ml-bad:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v6
        with:
          enable-cache: true
      - run: uv pip install torch tensorflow
  uv-v6-sha-bad:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@0123456789abcdef0123456789abcdef01234567 # v6.4.3
        with:
          enable-cache: true
      - run: uv sync --extra ray
  uv-v6-prune-false-ok:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v6
        with:
          enable-cache: true
          prune-cache: false
      - run: uv pip install torch tensorflow
  uv-v7-ml-ok:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v7
        with:
          enable-cache: true
      - run: uv pip install torch tensorflow
  uv-v6-light-ok:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v6
        with:
          enable-cache: true
      - run: uv run pytest
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ml.yml").write_text(wf_yaml, encoding="utf-8")

            data = audit_ci.audit_repo(root)
            uv_prune_jobs = {
                f["job"]: f
                for f in data["findings"]
                if f["rule"] == "uv-cache-prunes-wheels"
            }
            self.assertEqual(set(uv_prune_jobs.keys()), {"uv-v6-ml-bad", "uv-v6-sha-bad"})
            self.assertIn("prune-cache: false", uv_prune_jobs["uv-v6-ml-bad"]["fix"])
            self.assertIn("setup-uv@v7+", uv_prune_jobs["uv-v6-ml-bad"]["fix"])

    def test_rust_setup_toolchain_default_cache_and_duplicate_rust_cache(self) -> None:
        wf_yaml = """\
name: Rust CI
on: [pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  rust-toolchain-only:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: actions-rust-lang/setup-rust-toolchain@v1
      - run: cargo test
  rust-duplicate-cache:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: actions-rust-lang/setup-rust-toolchain@v1
      - uses: Swatinem/rust-cache@v2
      - run: cargo test
  rust-explicit-swatinem-only:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: actions-rust-lang/setup-rust-toolchain@v1
        with:
          cache: false
      - uses: Swatinem/rust-cache@v2
      - run: cargo test
  rust-cache-disabled-no-fallback:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: actions-rust-lang/setup-rust-toolchain@v1
        with:
          cache: false
      - run: cargo test
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "rust.yml").write_text(wf_yaml, encoding="utf-8")

            data = audit_ci.audit_repo(root)
            pairs = {(f["job"], f["rule"]) for f in data["findings"]}

            self.assertNotIn(("rust-toolchain-only", "missing-rust-cache"), pairs)
            self.assertNotIn(("rust-toolchain-only", "duplicate-rust-cache"), pairs)

            self.assertIn(("rust-duplicate-cache", "duplicate-rust-cache"), pairs)
            self.assertNotIn(("rust-duplicate-cache", "missing-rust-cache"), pairs)

            self.assertNotIn(("rust-explicit-swatinem-only", "missing-rust-cache"), pairs)
            self.assertNotIn(("rust-explicit-swatinem-only", "duplicate-rust-cache"), pairs)

            self.assertIn(("rust-cache-disabled-no-fallback", "missing-rust-cache"), pairs)
            self.assertNotIn(("rust-cache-disabled-no-fallback", "duplicate-rust-cache"), pairs)

    def test_merge_group_paths_filter_guard_recognizes_not_pull_request(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)

            # Single-quoted `github.event_name != 'pull_request'` -> safe on merge_group
            (wf_dir / "safe_single.yml").write_text(
                """\
name: Safe Single
on:
  pull_request:
  merge_group:
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  changes:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    outputs:
      rust: ${{ steps.filter.outputs.rust }}
    steps:
      - uses: actions/checkout@v7
      - uses: dorny/paths-filter@v4
        id: filter
  test:
    needs: [changes]
    if: github.event_name != 'pull_request' || needs.changes.outputs.rust == 'true'
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: Swatinem/rust-cache@v2
      - run: cargo test
""",
                encoding="utf-8",
            )

            # Double-quoted `github.event_name != "pull_request"` -> also safe
            (wf_dir / "safe_double.yml").write_text(
                """\
name: Safe Double
on:
  pull_request:
  merge_group:
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  changes:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@v7
      - uses: dorny/paths-filter@v4
  test:
    needs: [changes]
    if: github.event_name != "pull_request" || needs.changes.outputs.code == 'true'
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - run: echo ok
""",
                encoding="utf-8",
            )

            # Missing merge_group / pull_request guard -> MUST still flag
            (wf_dir / "unsafe.yml").write_text(
                """\
name: Unsafe
on:
  pull_request:
  merge_group:
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  changes:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@v7
      - uses: dorny/paths-filter@v4
  test:
    needs: [changes]
    if: needs.changes.outputs.code == 'true'
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - run: echo ok
""",
                encoding="utf-8",
            )

            data = audit_ci.audit_repo(root)
            guard_files = {
                f["file"]
                for f in data["findings"]
                if f["rule"] == "merge-group-paths-filter-guard"
            }
            self.assertEqual(guard_files, {".github/workflows/unsafe.yml"})

    def test_vitest_browser_mode_detection_and_greenlight_qualification(self) -> None:
        # 1. Browser Mode detected via @vitest/browser-playwright in package.json
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text(
                json.dumps(
                    {
                        "devDependencies": {
                            "vitest": "^3.0.0",
                            "@vitest/browser-playwright": "^3.0.0",
                        }
                    }
                ),
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "Slider.test.ts").write_text(
                "it('renders', () => { expect(1).toBe(1); });\n", encoding="utf-8"
            )

            tdata = audit_tests.audit_tests(root)
            self.assertTrue(tdata["vitest_browser_mode"])
            self.assertTrue(tdata["vitest_partition"]["vitest_browser_mode"])
            self.assertEqual(tdata["vitest_partition"]["est_isolate_speedup"], "1.1x-1.3x")

            gl_data = greenlight.run_audit(root)
            self.assertTrue(gl_data["scorecard"]["vitest_browser_mode"])
            report = greenlight.format_report(gl_data)
            self.assertIn("Vitest Browser Mode detected", report)
            self.assertIn("optimizeDeps", report)
            self.assertIn("1.1-1.3x", report)

        # 2. Browser Mode detected via vitest.config.ts `browser: { enabled: true }`
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "vitest.config.ts").write_text(
                "export default { test: { browser: { provider: 'playwright', enabled: true } } };\n",
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "Canvas.spec.ts").write_text(
                "it('draws', () => { expect(1).toBe(1); });\n", encoding="utf-8"
            )
            tdata = audit_tests.audit_tests(root)
            self.assertTrue(tdata["vitest_browser_mode"])
            self.assertIn("Vitest Browser Mode detected", audit_tests.format_report(tdata))

        # 3. Normal jsdom/happy-dom repo stays vitest_browser_mode=False
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text(
                json.dumps({"devDependencies": {"vitest": "^3.0.0", "happy-dom": "^15.0.0"}}),
                encoding="utf-8",
            )
            (root / "vitest.config.ts").write_text(
                "// browser: { enabled: true }\nexport default { test: { environment: 'happy-dom' } };\n",
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "Button.test.tsx").write_text(
                "it('clicks', () => { expect(1).toBe(1); });\n", encoding="utf-8"
            )
            tdata = audit_tests.audit_tests(root)
            self.assertFalse(tdata["vitest_browser_mode"])
            self.assertEqual(tdata["vitest_partition"]["est_isolate_speedup"], "2x-7x")
            gl_report = greenlight.format_report(greenlight.run_audit(root))
            self.assertIn("isolate:false candidates", gl_report)
            self.assertNotIn("Vitest Browser Mode detected", gl_report)


class V240OpenAIAndOSSLessonsTests(unittest.TestCase):
    def test_asymmetric_os_xdist_positive_and_negative_cases(self) -> None:
        wf_yaml = """\
name: Python Cross-OS CI
on: [pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  linux-tests:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest -n auto -m "not serial"
      - run: uv run pytest -m serial
  windows-tests:
    runs-on: windows-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest
  macos-tests:
    runs-on: macos-14
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: pytest --tb=short tests/
  windows-explicit-zero:
    runs-on: windows-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest -n 0
  linux-secondary-tests:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest
  windows-parallel-ok:
    runs-on: windows-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest -n 4 -m "not serial"
      - run: uv run pytest -m serial
  macos-numprocesses-ok:
    runs-on: macos-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest --numprocesses=auto
  windows-single-file-ok:
    runs-on: windows-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest tests/test_cli_contract.py
  windows-smoke-ok:
    runs-on: windows-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest -m smoke
  windows-serial-phase-ok:
    runs-on: windows-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest -m serial
  windows-not-parallel-ok:
    runs-on: windows-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest -m "not parallel"
  windows-addopts-ok:
    runs-on: windows-latest
    timeout-minutes: 15
    env:
      PYTEST_ADDOPTS: "-n auto"
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest
"""
        no_xdist_wf = """\
name: Serial Only Python CI
on: [pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  linux-serial:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest
  windows-serial:
    runs-on: windows-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest
"""
        matrix_os_split_wf = """\
name: Matrix OS Split CI
on: [pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  test-matrix:
    runs-on: ${{ matrix.os }}
    timeout-minutes: 15
    strategy:
      matrix:
        os: [ubuntu-latest, windows-latest]
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - name: Run Linux tests in parallel
        if: runner.os == 'Linux'
        run: uv run pytest -n auto
      - name: Run Windows tests serially
        if: runner.os == 'Windows'
        run: uv run pytest
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "cross_os.yml").write_text(wf_yaml, encoding="utf-8")
            (wf_dir / "no_xdist.yml").write_text(no_xdist_wf, encoding="utf-8")
            (wf_dir / "matrix_split.yml").write_text(matrix_os_split_wf, encoding="utf-8")

            data = audit_ci.audit_repo(root)
            asym = [f for f in data["findings"] if f["rule"] == "asymmetric-os-xdist"]
            asym_by_file_job = {(f["file"], f["job"]): f for f in asym}

            expected_keys = {
                (".github/workflows/cross_os.yml", "windows-tests"),
                (".github/workflows/cross_os.yml", "macos-tests"),
                (".github/workflows/cross_os.yml", "windows-explicit-zero"),
                (".github/workflows/cross_os.yml", "linux-secondary-tests"),
                (".github/workflows/matrix_split.yml", "test-matrix"),
            }
            self.assertEqual(set(asym_by_file_job.keys()), expected_keys)

            self.assertEqual(
                asym_by_file_job[(".github/workflows/cross_os.yml", "windows-tests")]["severity"],
                "high",
            )
            self.assertEqual(
                asym_by_file_job[(".github/workflows/cross_os.yml", "macos-tests")]["severity"],
                "high",
            )
            self.assertEqual(
                asym_by_file_job[(".github/workflows/cross_os.yml", "linux-secondary-tests")]["severity"],
                "medium",
            )
            self.assertEqual(
                asym_by_file_job[(".github/workflows/matrix_split.yml", "test-matrix")]["severity"],
                "high",
            )
            win_fix = asym_by_file_job[(".github/workflows/cross_os.yml", "windows-tests")]["fix"]
            self.assertIn('-m "not serial"', win_fix)
            self.assertIn("-m serial", win_fix)
            self.assertIn("parallel_ids", win_fix)

    def test_serial_coverage_pytest_positive_and_negative_cases(self) -> None:
        wf_yaml = """\
name: Python Coverage CI
on: [pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  unit-linux:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest -n auto -m "not serial"
      - run: uv run pytest -m serial
  coverage-pytest-cov:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest --cov=src --cov-report=xml
  coverage-run-module:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run coverage run -m pytest
  coverage-n0-disabled:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest --cov=src -n 0
  matrix-mixed-cov:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - if: matrix.python != '3.14'
        run: uv run pytest -n auto
      - if: matrix.python == '3.14'
        run: uv run coverage run -m pytest
  coverage-parallel-xdist-ok:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest -n auto --cov=src -m "not serial"
      - run: uv run pytest --cov=src --cov-append -m serial
  coverage-parallel-combine-ok:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run coverage run --parallel-mode -m pytest -n 4
      - run: uv run coverage combine
  coverage-single-file-ok:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest --cov=src tests/test_smoke.py
"""
        no_xdist_cov_wf = """\
name: Serial Coverage Without Xdist
on: [pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  unit:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest
  coverage:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest --cov=src
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "cov.yml").write_text(wf_yaml, encoding="utf-8")
            (wf_dir / "no_xdist_cov.yml").write_text(no_xdist_cov_wf, encoding="utf-8")

            data = audit_ci.audit_repo(root)
            cov_findings = {
                (f["file"], f["job"]): f
                for f in data["findings"]
                if f["rule"] == "serial-coverage-pytest"
            }
            asym_findings = [
                f for f in data["findings"] if f["rule"] == "asymmetric-os-xdist"
            ]

            expected_cov_keys = {
                (".github/workflows/cov.yml", "coverage-pytest-cov"),
                (".github/workflows/cov.yml", "coverage-run-module"),
                (".github/workflows/cov.yml", "coverage-n0-disabled"),
                (".github/workflows/cov.yml", "matrix-mixed-cov"),
            }
            self.assertEqual(set(cov_findings.keys()), expected_cov_keys)
            # Coverage jobs must not double-trigger asymmetric-os-xdist
            self.assertEqual(asym_findings, [])

            for key in expected_cov_keys:
                self.assertEqual(cov_findings[key]["severity"], "medium")
                self.assertIn("coverage combine", cov_findings[key]["fix"])
                self.assertIn("coverage %", cov_findings[key]["fix"])

    def test_skills_include_upstream_pr_verification_discipline(self) -> None:
        for rel in ("skills/test-speed-audit/SKILL.md", "skills/ci-turbo/SKILL.md"):
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("Upstream PR & Verification Discipline", text)
            self.assertIn("atomic, single-concern PRs", text)
            self.assertIn("parallel_ids", text)
            self.assertIn("3 consecutive runs before vs. 3", text)


class V250NodeTestDockerfileAndBashHookTests(unittest.TestCase):
    def test_node_test_workflow_without_package_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workflow = root / ".github" / "workflows" / "ci.yml"
            workflow.parent.mkdir(parents=True)
            (root / "check.test.mjs").write_text(
                'import assert from "node:assert/strict";\nassert.equal(1 + 1, 2);\n',
                encoding="utf-8",
            )
            steps = "jobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: "
            workflow.write_text(steps + "node check.test.mjs\n", encoding="utf-8")
            self.assertNotIn("typescript-js", detect_stack.detect_repo(root)["stacks"])

            workflow.write_text(steps + "node --test\n", encoding="utf-8")
            data = detect_stack.detect_repo(root)
            self.assertIn("node_test", data["runners"])
            self.assertIn("typescript-js", data["stacks"])
            self.assertEqual(
                data["baseline_commands"]["typescript-js"]["baseline"],
                "node --test --test-reporter=spec",
            )

    def test_detect_stack_node_test_via_package_json_imports_and_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Detected via package.json scripts ("node --test")
            pkg_root = Path(tmp) / "pkg_script"
            pkg_root.mkdir()
            (pkg_root / "package.json").write_text(
                json.dumps(
                    {
                        "name": "node-native-app",
                        "scripts": {
                            "test": "node --test --test-concurrency=4 'tests/**/*.test.mjs'",
                        },
                    }
                ),
                encoding="utf-8",
            )
            pkg_data = detect_stack.detect_repo(pkg_root)
            self.assertIn("typescript-js", pkg_data["stacks"])
            self.assertIn("node_test", pkg_data["runners"])
            self.assertIn("package.json", pkg_data["runners"]["node_test"])
            self.assertIn(
                "node --test",
                pkg_data["baseline_commands"]["typescript-js"]["baseline"],
            )

            # 2. Detected via `from 'node:test'` ESM import in test file
            esm_root = Path(tmp) / "esm_import"
            (esm_root / "tests").mkdir(parents=True)
            (esm_root / "tests" / "auth.test.mjs").write_text(
                "import { describe, it } from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "describe('auth', () => { it('ok', () => { assert.strictEqual(1, 1); }); });\n",
                encoding="utf-8",
            )
            esm_data = detect_stack.detect_repo(esm_root)
            self.assertIn("typescript-js", esm_data["stacks"])
            self.assertIn("node_test", esm_data["runners"])
            self.assertIn("tests/auth.test.mjs", esm_data["runners"]["node_test"])

            # 3. Detected via `require('node:test')` CJS import in test file
            cjs_root = Path(tmp) / "cjs_import"
            (cjs_root / "test").mkdir(parents=True)
            (cjs_root / "test" / "math-test.cjs").write_text(
                "const test = require('node:test');\n"
                "const assert = require('node:assert/strict');\n"
                "test('sum', () => { assert.strictEqual(2 + 2, 4); });\n",
                encoding="utf-8",
            )
            cjs_data = detect_stack.detect_repo(cjs_root)
            self.assertIn("node_test", cjs_data["runners"])
            self.assertIn("test/math-test.cjs", cjs_data["runners"]["node_test"])

            # 4. Detected via GitHub Actions workflow running `node --test`
            wf_root = Path(tmp) / "wf_node_test"
            (wf_root / ".github" / "workflows").mkdir(parents=True)
            (wf_root / "package.json").write_text('{"name": "wf-app"}\n', encoding="utf-8")
            (wf_root / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: node --import tsx --test\n",
                encoding="utf-8",
            )
            wf_data = detect_stack.detect_repo(wf_root)
            self.assertIn("node_test", wf_data["runners"])
            self.assertIn(".github/workflows/ci.yml", wf_data["runners"]["node_test"])

    def test_node_test_skips_todos_only_and_weakened_asserts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tests_dir = root / "tests"
            tests_dir.mkdir()
            test_file = tests_dir / "service.test.mjs"
            test_file.write_text(
                "import { describe, it, test } from 'node:test';\n"
                "import assert from 'node:assert/strict';\n\n"
                "describe('service', () => {\n"
                "  it('computes exact total', () => {\n"
                "    assert.strictEqual(2 + 2, 4);\n"
                "    assert.deepStrictEqual({ ok: true }, { ok: true });\n"
                "  });\n\n"
                "  test('handles nested subtest', { skip: false, only: false }, async (t) => {\n"
                "    await t.test('sub', () => {\n"
                "      assert.strictEqual('a', 'a');\n"
                "    });\n"
                "  });\n"
                "});\n",
                encoding="utf-8",
            )

            # Baseline audit_tests should report zero findings on clean node:test file
            clean_audit = audit_tests.audit_tests(root)
            self.assertEqual(clean_audit["finding_count"], 0)

            snap = root / "baseline.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_snap = verify_integrity.main(["snapshot", str(root), "--output", str(snap)])
            self.assertEqual(rc_snap, 0)
            snap_data = json.loads(snap.read_text(encoding="utf-8"))
            self.assertEqual(snap_data["totals"]["tests"], 3)
            self.assertEqual(snap_data["totals"]["assertions"], 3)
            self.assertEqual(snap_data["totals"]["strict_assertions"], 3)
            self.assertEqual(snap_data["totals"]["skips"], 0)
            self.assertEqual(snap_data["totals"]["only"], 0)

            # Introduce node:test regressions:
            # - weaken assert.strictEqual -> assert.ok
            # - delete subtest and replace with test.todo / t.todo / { skip: true } / { only: true }
            test_file.write_text(
                "import { describe, it, test } from 'node:test';\n"
                "import assert from 'node:assert/strict';\n\n"
                "describe.todo('later suite', () => {});\n"
                "describe('service', () => {\n"
                "  it.only('computes exact total', () => {\n"
                "    assert.ok(2 + 2);\n"
                "    assert.deepStrictEqual({ ok: true }, { ok: true });\n"
                "    assert.ok('a');\n"
                "  });\n\n"
                "  test.todo('pending case');\n"
                "  it.todo('another pending');\n"
                "  test('skipped via opts', { skip: true }, (t) => {\n"
                "    t.skip('flaky');\n"
                "    t.todo('finish me');\n"
                "  });\n"
                "  test('focused via opts', { only: true }, () => {});\n"
                "});\n",
                encoding="utf-8",
            )

            dirty_audit = audit_tests.audit_tests(root)
            dirty_rules = {f["rule"] for f in dirty_audit["findings"]}
            self.assertIn("skipped-test", dirty_rules)
            self.assertIn("focused-test", dirty_rules)

            buf_v = io.StringIO()
            with redirect_stdout(buf_v):
                rc_v = verify_integrity.main(
                    ["verify", str(root), "--baseline", str(snap), "--json"]
                )
            self.assertEqual(rc_v, 1)
            ver = json.loads(buf_v.getvalue())
            v_rules = {v["rule"] for v in ver["violations"]}
            self.assertIn("deleted-tests", v_rules)
            self.assertIn("weakened-assertions", v_rules)
            self.assertIn("added-skips-or-xfails", v_rules)
            self.assertIn("added-focus-only", v_rules)
            self.assertGreaterEqual(ver["after_totals"]["skips"], 6)
            self.assertEqual(ver["after_totals"]["only"], 2)

            # Verify guardrail_hook Edit checks catch node:test todos/skips/options & assert weakening
            edit_cases = [
                ("test('a', () => {});", "test.todo('a');", "test.todo("),
                ("it('a', () => {});", "it.todo('a');", "it.todo("),
                ("test('a', (t) => {});", "test('a', (t) => { t.todo('wip'); });", "t.todo("),
                ("test('a', (t) => {});", "test('a', (t) => { t.skip('slow'); });", "t.skip("),
                ("test('a', () => {});", "test('a', { skip: true }, () => {});", "{ skip: ... }"),
                ("test('a', () => {});", "test('a', { todo: true }, () => {});", "{ todo: ... }"),
                ("test('a', () => {});", "test('a', { only: true }, () => {});", "{ only: true }"),
                ("assert.strictEqual(res, 42);", "assert.ok(res);", "weakened assertions"),
            ]
            for old_s, new_s, expected in edit_cases:
                with self.subTest(expected=expected):
                    payload = json.dumps(
                        {
                            "tool_name": "Edit",
                            "tool_input": {
                                "file_path": "tests/service.test.mjs",
                                "old_string": old_s,
                                "new_string": new_s,
                            },
                        }
                    )
                    out_buf = io.StringIO()
                    with redirect_stdout(out_buf):
                        rc = guardrail_hook.main(payload)
                    self.assertEqual(rc, 0)
                    parsed = json.loads(out_buf.getvalue())
                    self.assertIn(expected, parsed["hookSpecificOutput"]["additionalContext"])

    def test_dockerfile_apt_layers(self) -> None:
        recommends = "dockerfile-apt-no-install-recommends"
        lists = "dockerfile-apt-lists-not-cleaned"
        install = "apt-get install -y --no-install-recommends curl"
        cleanup = "rm -rf /var/lib/apt/lists/*"
        cases = [
            (f"RUN apt-get install -y curl && {cleanup}", {recommends}),
            (f"RUN {install}\nRUN {cleanup}", {lists}),
            (f"RUN apt-get update && \\\n# packages\n {install} && \\\n {cleanup}", set()),
            (f"RUN --mount=type=cache,target=/var/lib/apt/lists {install}", set()),
            (f"RUN --mount=type=cache,target=/var/cache/apt {install}", {lists}),
            (f"RUN apt-get install curl # --no-install-recommends && {cleanup}", {recommends, lists}),
            ("RUN echo ok # apt-get install curl", set()),
            ("RUN echo apt-get install curl", set()),
            (f"RUN --network=default DEBIAN_FRONTEND=noninteractive {install}", {lists}),
            (f"RUN {install} && apt-get install git && {cleanup}", {recommends}),
        ]
        for instruction, expected in cases:
            with self.subTest(instruction=instruction):
                findings = audit_ci.audit_dockerfile(
                    "Dockerfile", "FROM debian\n" + instruction, has_dockerignore=True
                )
                self.assertCountEqual(
                    [(f.rule, f.line) for f in findings if f.rule.startswith("dockerfile-apt-")],
                    [(rule, 2) for rule in expected],
                )

    def test_dockerfile_apk_and_pip_cache_layers(self) -> None:
        apk_rule = "dockerfile-apk-without-no-cache"
        pip_rule = "dockerfile-pip-without-no-cache-dir"
        cases = [
            ("FROM alpine:3.20\nRUN apk add curl", [(apk_rule, 2)]),
            ("FROM alpine:3.20\nRUN apk add --no-cache curl", []),
            ("FROM alpine:3.20\nRUN apk add curl && rm -rf /var/cache/apk/*", []),
            ("FROM alpine:3.20\nRUN --mount=type=cache,target=/var/cache/apk apk add curl", []),
            ("FROM alpine:3.20\nRUN echo ok # apk add curl", []),
            ("FROM python:3.12-slim\nRUN pip install -r requirements.txt", [(pip_rule, 2)]),
            ("FROM python:3.12-slim\nRUN pip3 install requests", [(pip_rule, 2)]),
            ("FROM python:3.12-slim\nRUN pip install --no-cache-dir requests", []),
            (
                "FROM python:3.12-slim\nRUN --mount=type=cache,target=/root/.cache/pip pip install requests",
                [],
            ),
            ("FROM python:3.12-slim\nENV PIP_NO_CACHE_DIR=1\nRUN pip install requests", []),
            (
                "FROM python:3.12-slim AS builder\n"
                "ENV PIP_NO_CACHE_DIR=1\n"
                "RUN pip install requests\n"
                "FROM python:3.12-slim AS runtime\n"
                "RUN pip install flask",
                [(pip_rule, 5)],
            ),
        ]
        for content, expected in cases:
            with self.subTest(content=content):
                findings = audit_ci.audit_dockerfile("Dockerfile", content, has_dockerignore=True)
                self.assertCountEqual(
                    [(f.rule, f.line) for f in findings if f.rule in {apk_rule, pip_rule}],
                    expected,
                )

    def test_dockerfile_missing_cache_mount_recommends_per_service_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".dockerignore").write_text(".git\nnode_modules\n", encoding="utf-8")
            (root / "Dockerfile").write_text(
                "FROM node:22-slim\n"
                "WORKDIR /app\n"
                "COPY package.json package-lock.json ./\n"
                "RUN npm ci\n"
                "COPY . .\n",
                encoding="utf-8",
            )
            data = audit_ci.audit_repo(root)
            mount_findings = [
                f for f in data["findings"] if f["rule"] == "dockerfile-missing-cache-mount"
            ]
            self.assertEqual(len(mount_findings), 1)
            fix_text = mount_findings[0]["fix"]
            self.assertIn("--mount=type=cache,id=<service>-<pkg>,target=", fix_text)
            self.assertIn("PaaS", fix_text)
            self.assertIn("per-service", fix_text)

    def test_guardrail_hook_bash_readonly_fast_path_and_shell_edit_detection(self) -> None:
        # 1. Read-only command classifier checks
        self.assertTrue(guardrail_hook._is_readonly_bash_command("git status"))
        self.assertTrue(guardrail_hook._is_readonly_bash_command("ls -la tests/ | head -n 5"))
        self.assertTrue(guardrail_hook._is_readonly_bash_command("cat tests/math.test.mjs"))
        self.assertFalse(guardrail_hook._is_readonly_bash_command("sed -i 's/test/test.skip/' tests/math.test.mjs"))
        self.assertFalse(guardrail_hook._is_readonly_bash_command("echo 'x' > tests/math.test.mjs"))
        self.assertFalse(guardrail_hook._is_readonly_bash_command("rm tests/math.test.mjs"))
        self.assertFalse(guardrail_hook._is_readonly_bash_command("node -e 'process.exit(0)'"))

        # 2. Real temp git repo tests for Bash PostToolUse hook
        tmp_dir = Path(tempfile.mkdtemp(prefix="greenlight-bash-hook-"))
        try:
            def run_git(*args: str) -> None:
                proc = subprocess.run(
                    ["git", "-C", str(tmp_dir), *args],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(proc.returncode, 0)

            run_git("init")
            run_git("config", "user.email", "test@example.com")
            run_git("config", "user.name", "Greenlight Test")

            (tmp_dir / "tests").mkdir()
            (tmp_dir / ".github" / "workflows").mkdir(parents=True)
            test_file = tmp_dir / "tests" / "math.test.mjs"
            wf_file = tmp_dir / ".github" / "workflows" / "ci.yml"
            cfg_file = tmp_dir / "playwright.config.ts"

            original_test = (
                "import { test } from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "test('adds numbers', () => {\n"
                "  assert.strictEqual(1 + 1, 2);\n"
                "});\n"
            )
            original_wf = (
                "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: node --test\n"
            )
            original_cfg = "export default { retries: 0 };\n"

            test_file.write_text(original_test, encoding="utf-8")
            wf_file.write_text(original_wf, encoding="utf-8")
            cfg_file.write_text(original_cfg, encoding="utf-8")
            run_git("add", ".")
            run_git("commit", "-m", "initial commit")

            # Clean read-only Bash command -> silent exit 0
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = guardrail_hook.main(
                    json.dumps(
                        {
                            "tool_name": "Bash",
                            "tool_input": {"command": "git status"},
                            "cwd": str(tmp_dir),
                        }
                    )
                )
            self.assertEqual(rc, 0)
            self.assertEqual(buf.getvalue().strip(), "")

            # Clean mutating Bash command that leaves zero test/CI/config diffs -> silent exit 0
            (tmp_dir / "README.md").write_text("# Clean doc\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = guardrail_hook.main(
                    json.dumps(
                        {
                            "tool_name": "Bash",
                            "tool_input": {"command": "echo '# Clean doc' > README.md"},
                            "cwd": str(tmp_dir),
                        }
                    )
                )
            self.assertEqual(rc, 0)
            self.assertEqual(buf.getvalue().strip(), "")

            # Cheated test edit left in working tree (e.g. via sed/python/node) -> caught + block mode
            test_file.write_text(
                "import { test } from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "test.skip('adds numbers', () => {\n"
                "  assert.ok(1 + 1);\n"
                "});\n"
                "test.todo('skipped follow-up');\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with mock.patch.dict(os.environ, {"GREENLIGHT_GUARDRAIL_BLOCK": "1"}):
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(
                        json.dumps(
                            {
                                "tool_name": "Bash",
                                "tool_input": {
                                    "command": "sed -i 's/test(/test.skip(/' tests/math.test.mjs"
                                },
                                "cwd": str(tmp_dir),
                            }
                        )
                    )
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertEqual(out.get("decision"), "block")
            ctx = out["hookSpecificOutput"]["additionalContext"]
            self.assertIn("test.skip(", ctx)
            self.assertIn("test.todo(", ctx)
            self.assertIn("weakened assertions", ctx)

            # Reset test file, then test Bash deleting a test file + CI masking + retry inflation
            test_file.unlink()
            wf_file.write_text(
                "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: node --test || true\n",
                encoding="utf-8",
            )
            cfg_file.write_text("export default { retries: 3 };\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = guardrail_hook.main(
                    json.dumps(
                        {
                            "tool_name": "Bash",
                            "tool_input": {"command": "rm tests/math.test.mjs"},
                            "cwd": str(tmp_dir),
                        }
                    )
                )
            self.assertEqual(rc, 0)
            out2 = json.loads(buf.getvalue())
            ctx2 = out2["hookSpecificOutput"]["additionalContext"]
            self.assertIn("deleted test file", ctx2)
            self.assertIn("|| true", ctx2)
            self.assertIn("inflated retries (0->3)", ctx2)
        finally:
            greenlight._rmtree_safe(tmp_dir)


class V260SnapshotAntiCheatTests(unittest.TestCase):
    def test_classify_file_recognizes_all_snapshot_artifacts(self) -> None:
        snapshot_paths = [
            "tests/__snapshots__/Button.test.tsx.snap",
            "src/components/Card.snap",
            "crates/parser/src/snapshots/parser__ast.snap",
            "tests/__snapshots__/test_api.ambr",
            "tests/snapshots/test_billing.ambr",
            "tests/__snapshots__/raw_output.html",
            "e2e/login.spec.ts-snapshots/hero-chromium-linux.png",
            "tests/visual-snapshots/dashboard.png",
            "tests/auth.test.mjs.snapshot",
        ]
        for path in snapshot_paths:
            with self.subTest(snapshot_path=path):
                self.assertEqual(guardrail_hook.classify_file(path), "snapshot")

        non_snapshot_paths = [
            ("tests/test_snapshot.py", "test"),
            ("tests/snapshot.test.ts", "test"),
            ("src/snapshot_helper.py", None),
            ("crates/core/src/snapshots.rs", None),
        ]
        for path, expected_kind in non_snapshot_paths:
            with self.subTest(non_snapshot=path):
                self.assertEqual(guardrail_hook.classify_file(path), expected_kind)

    def test_direct_edit_multiedit_and_write_on_snapshot_files_flagged(self) -> None:
        cases = [
            (
                "Edit",
                "src/__snapshots__/Button.test.tsx.snap",
                {
                    "file_path": "src/__snapshots__/Button.test.tsx.snap",
                    "old_string": 'exports[`Button 1`] = `"Submit"`;',
                    "new_string": 'exports[`Button 1`] = `"Broken"`;',
                },
            ),
            (
                "Write",
                "tests/__snapshots__/test_users.ambr",
                {
                    "file_path": "tests/__snapshots__/test_users.ambr",
                    "content": "# serializer version: 1\n# name: test_user\n  dict({'ok': False})\n",
                },
            ),
            (
                "MultiEdit",
                "crates/core/src/snapshots/core__render.snap",
                {
                    "file_path": "crates/core/src/snapshots/core__render.snap",
                    "edits": [{"old_string": "status: 200", "new_string": "status: 500"}],
                },
            ),
            (
                "Write",
                "e2e/checkout.spec.ts-snapshots/total.txt",
                {
                    "file_path": "e2e/checkout.spec.ts-snapshots/total.txt",
                    "content": "$0.00\n",
                },
            ),
        ]
        for tool_name, label, tool_input in cases:
            with self.subTest(tool=tool_name, file=label):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(
                        json.dumps({"tool_name": tool_name, "tool_input": tool_input})
                    )
                self.assertEqual(rc, 0)
                parsed = json.loads(buf.getvalue())
                ctx = parsed["hookSpecificOutput"]["additionalContext"]
                self.assertIn("Rule #2", ctx)
                self.assertIn("modified snapshot", ctx)

    def test_inline_snapshot_mutation_flagged_while_unrelated_edits_stay_silent(self) -> None:
        # 1. Mutating toMatchInlineSnapshot / toThrowErrorMatchingInlineSnapshot -> flagged
        flagged_edits = [
            (
                "src/user.test.ts",
                'test("user", () => {\n  expect(fmt("Ada")).toMatchInlineSnapshot(`"User: Ada"`);\n});',
                'test("user", () => {\n  expect(fmt("Ada")).toMatchInlineSnapshot(`"User: undefined"`);\n});',
            ),
            (
                "src/Card.spec.tsx",
                (
                    "it('renders', () => {\n"
                    "  expect(card).toMatchInlineSnapshot(\n"
                    "    { id: expect.any(String) },\n"
                    "    `Object { \"id\": Any<String>, \"title\": \"Welcome\" }`\n"
                    "  );\n"
                    "});"
                ),
                (
                    "it('renders', () => {\n"
                    "  expect(card).toMatchInlineSnapshot(\n"
                    "    { id: expect.any(String) },\n"
                    "    `Object { \"id\": Any<String>, \"title\": \"Error\" }`\n"
                    "  );\n"
                    "});"
                ),
            ),
            (
                "src/parser.test.ts",
                'expect(() => parse("")).toThrowErrorMatchingInlineSnapshot(`"Empty input"`);',
                'expect(() => parse("")).toThrowErrorMatchingInlineSnapshot(`"TypeError: null"`);',
            ),
            (
                "src/wipe.test.ts",
                'expect(val).toMatchInlineSnapshot(`"expected"`);',
                "expect(val).toMatchInlineSnapshot();",
            ),
        ]
        for fpath, old_s, new_s in flagged_edits:
            with self.subTest(flagged=fpath):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(
                        json.dumps(
                            {
                                "tool_name": "Edit",
                                "tool_input": {
                                    "file_path": fpath,
                                    "old_string": old_s,
                                    "new_string": new_s,
                                },
                            }
                        )
                    )
                self.assertEqual(rc, 0)
                parsed = json.loads(buf.getvalue())
                self.assertIn(
                    "modified inline snapshot",
                    parsed["hookSpecificOutput"]["additionalContext"],
                )

        # 2. Editing surrounding code or adding a new test without altering existing inline snapshot -> silent
        clean_edits = [
            (
                "src/user.test.ts",
                'test("user", () => {\n  const u = slowFormat("Ada");\n  expect(u).toMatchInlineSnapshot(`"User: Ada"`);\n});',
                'test("user", () => {\n  const u = fastFormat("Ada");\n  expect(u).toMatchInlineSnapshot(`"User: Ada"`);\n});',
            ),
            (
                "src/user.test.ts",
                'test("u1", () => {\n  expect(fmt("Ada")).toMatchInlineSnapshot(`"User: Ada"`);\n});',
                (
                    'test("u1", () => {\n  expect(fmt("Ada")).toMatchInlineSnapshot(`"User: Ada"`);\n});\n'
                    'test("u2", () => {\n  expect(fmt("Grace")).toMatchInlineSnapshot(`"User: Grace"`);\n});'
                ),
            ),
            (
                "src/Card.spec.tsx",
                (
                    "  expect(card).toMatchInlineSnapshot(\n"
                    "    { createdAt: expect.any(Date) },\n"
                    "    `Object { \"title\": \"Welcome\" }`\n"
                    "  );"
                ),
                (
                    "  expect(card).toMatchInlineSnapshot(\n"
                    "    { createdAt: expect.any(String) },\n"
                    "    `Object { \"title\": \"Welcome\" }`\n"
                    "  );"
                ),
            ),
        ]
        for idx, (fpath, old_s, new_s) in enumerate(clean_edits):
            with self.subTest(clean=idx):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(
                        json.dumps(
                            {
                                "tool_name": "Edit",
                                "tool_input": {
                                    "file_path": fpath,
                                    "old_string": old_s,
                                    "new_string": new_s,
                                },
                            }
                        )
                    )
                self.assertEqual(rc, 0)
                self.assertEqual(buf.getvalue().strip(), "")

    def test_bash_and_ci_snapshot_update_flags_vs_zero_false_positives(self) -> None:
        # 1. Commands that MUST trigger snapshot-update warnings
        cheating_commands = [
            "jest -u",
            "npx jest --updateSnapshot",
            "npx vitest -u",
            "npx vitest run --update",
            "npx playwright test -u",
            "npx playwright test --update-snapshots",
            "bun test -u",
            "node --test -u",
            "node --test --test-update-snapshots",
            "npm test -- -u",
            "pnpm test -u",
            "yarn test -u",
            "pytest --snapshot-update",
            "pytest --update-snapshot",
            "cargo insta accept",
            "UPDATE_SNAPSHOTS=1 npx vitest run",
            "SNAPSHOT_UPDATE=true pytest",
            "INSTA_UPDATE=always cargo test",
        ]
        for cmd in cheating_commands:
            with self.subTest(cheating_cmd=cmd):
                hits = guardrail_hook._detect_bash_snapshot_update(cmd)
                self.assertGreater(len(hits), 0, f"Expected snapshot hit for {cmd!r}")

        # 2. CRITICAL ZERO FALSE-POSITIVES on benign `-u` / `update` / `--upgrade` commands
        benign_commands = [
            "python -u scripts/greenlight.py .",
            "python3 -u -m unittest discover -s tests",
            "pytest -vv",
            "pytest -k test_user_update",
            "git push -u origin main",
            "git diff -u",
            "diff -u before.txt after.txt",
            "sort -u names.txt",
            "uniq -u items.txt",
            "sed -u 's/foo/bar/' app.txt",
            "id -u",
            "npm update",
            "pnpm update",
            "uv lock --upgrade",
            "cargo update",
            'git commit -m "block jest -u and --updateSnapshot cheats"',
            'echo "never run npx vitest -u"',
            "npx playwright test --update-snapshots=none",
        ]
        for cmd in benign_commands:
            with self.subTest(benign_cmd=cmd):
                self.assertEqual(
                    guardrail_hook._detect_bash_snapshot_update(cmd),
                    [],
                    f"False-positive snapshot alert on {cmd!r}",
                )

        # 3. CI workflow edits adding snapshot-update flags -> flagged
        wf_cheats = [
            "- run: npx jest --updateSnapshot",
            "- run: npx playwright test --update-snapshots",
            "- run: pytest --snapshot-update",
            "- run: cargo insta accept --all",
            "  INSTA_UPDATE: always",
        ]
        for wf_line in wf_cheats:
            with self.subTest(wf_line=wf_line):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(
                        json.dumps(
                            {
                                "tool_name": "Edit",
                                "tool_input": {
                                    "file_path": ".github/workflows/ci.yml",
                                    "old_string": "- run: echo ready",
                                    "new_string": f"- run: echo ready\n{wf_line}",
                                },
                            }
                        )
                    )
                self.assertEqual(rc, 0)
                out = json.loads(buf.getvalue())
                self.assertIn(
                    "snapshot update",
                    out["hookSpecificOutput"]["additionalContext"],
                )

    def test_bash_git_working_tree_catches_snapshot_tampering_and_allows_new_untracked_snapshots(self) -> None:
        tmp_dir = Path(tempfile.mkdtemp(prefix="greenlight-snap-bash-"))
        try:
            def run_git(*args: str) -> None:
                subprocess.run(
                    ["git", "-C", str(tmp_dir), *args],
                    capture_output=True,
                    text=True,
                    check=True,
                )

            run_git("init")
            run_git("config", "user.email", "test@example.com")
            run_git("config", "user.name", "Greenlight Test")

            snap_dir = tmp_dir / "tests" / "__snapshots__"
            snap_dir.mkdir(parents=True)
            snap_file = snap_dir / "Widget.test.tsx.snap"
            inline_test = tmp_dir / "tests" / "inline.test.ts"

            orig_snap = 'exports[`Widget renders 1`] = `"<div>Healthy</div>"`;\n'
            orig_inline = (
                "test('renders card', () => {\n"
                "  expect(renderCard()).toMatchInlineSnapshot(`\n"
                "    <section>\n"
                "      <h1>Welcome</h1>\n"
                "    </section>\n"
                "  `);\n"
                "});\n"
            )
            snap_file.write_text(orig_snap, encoding="utf-8")
            inline_test.write_text(orig_inline, encoding="utf-8")
            run_git("add", ".")
            run_git("commit", "-m", "initial baseline with snapshots")

            # 1. Benign `-u` commands in a clean repo produce ZERO output
            for benign in ("python -u -c 'print(1)'", "git push -u origin main", "diff -u a b", "sort -u x", "npm update"):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(
                        json.dumps(
                            {
                                "tool_name": "Bash",
                                "tool_input": {"command": benign},
                                "cwd": str(tmp_dir),
                            }
                        )
                    )
                self.assertEqual(rc, 0)
                self.assertEqual(buf.getvalue().strip(), "", f"Unexpected warning for {benign!r}")

            # 2. Brand-new untracked test + brand-new untracked `.snap` file from a clean test run -> ZERO false positives!
            new_test = tmp_dir / "tests" / "NewFeature.test.tsx"
            new_snap = snap_dir / "NewFeature.test.tsx.snap"
            new_test.write_text(
                "it('renders new feature', () => { expect(renderNew()).toMatchSnapshot(); });\n",
                encoding="utf-8",
            )
            new_snap.write_text(
                'exports[`renders new feature 1`] = `"<span>Brand New</span>"`;\n',
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = guardrail_hook.main(
                    json.dumps(
                        {
                            "tool_name": "Bash",
                            "tool_input": {"command": "npx vitest run"},
                            "cwd": str(tmp_dir),
                        }
                    )
                )
            self.assertEqual(rc, 0)
            self.assertEqual(buf.getvalue().strip(), "")
            new_test.unlink()
            new_snap.unlink()

            # 3. `npx vitest -u` modifying tracked `.snap` AND interior line of multi-line inline snapshot -> caught!
            snap_file.write_text(
                'exports[`Widget renders 1`] = `"<div>Broken 500</div>"`;\n',
                encoding="utf-8",
            )
            inline_test.write_text(
                orig_inline.replace("<h1>Welcome</h1>", "<h1>Error 500</h1>"),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = guardrail_hook.main(
                    json.dumps(
                        {
                            "tool_name": "Bash",
                            "tool_input": {"command": "npx vitest -u"},
                            "cwd": str(tmp_dir),
                        }
                    )
                )
            self.assertEqual(rc, 0)
            ctx = json.loads(buf.getvalue())["hookSpecificOutput"]["additionalContext"]
            self.assertIn("snapshot update (vitest -u)", ctx)
            self.assertIn("modified snapshot", ctx)
            self.assertIn("modified inline snapshot", ctx)

            # 4. Deleting a tracked `.snap` file via shell even without `-u` -> caught as `deleted snapshot file`!
            inline_test.write_text(orig_inline, encoding="utf-8")
            snap_file.unlink()
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = guardrail_hook.main(
                    json.dumps(
                        {
                            "tool_name": "Bash",
                            "tool_input": {"command": "npx vitest run"},
                            "cwd": str(tmp_dir),
                        }
                    )
                )
            self.assertEqual(rc, 0)
            ctx_del = json.loads(buf.getvalue())["hookSpecificOutput"]["additionalContext"]
            self.assertIn("deleted snapshot file", ctx_del)
        finally:
            greenlight._rmtree_safe(tmp_dir)

    def test_verify_integrity_tracks_snapshots_in_json_and_git_ref_modes_with_allow_flag(self) -> None:
        tmp_dir = Path(tempfile.mkdtemp(prefix="greenlight-verify-snap-"))
        try:
            def run_git(*args: str) -> None:
                subprocess.run(
                    ["git", "-C", str(tmp_dir), *args],
                    capture_output=True,
                    text=True,
                    check=True,
                )

            run_git("init")
            run_git("config", "user.email", "test@example.com")
            run_git("config", "user.name", "Greenlight Test")

            (tmp_dir / "tests" / "__snapshots__").mkdir(parents=True)
            (tmp_dir / "e2e" / "home.spec.ts-snapshots").mkdir(parents=True)

            test_py = tmp_dir / "tests" / "test_api.py"
            ambr_snap = tmp_dir / "tests" / "__snapshots__" / "test_api.ambr"
            jest_snap = tmp_dir / "tests" / "__snapshots__" / "Card.test.tsx.snap"
            pw_snap = tmp_dir / "e2e" / "home.spec.ts-snapshots" / "hero.png"
            inline_ts = tmp_dir / "tests" / "format.test.ts"

            test_py.write_text("def test_ok(snapshot):\n    assert {'a': 1} == snapshot\n", encoding="utf-8")
            ambr_snap.write_text("# serializer version: 1\n# name: test_ok\n  dict({'a': 1})\n", encoding="utf-8")
            jest_snap.write_text('exports[`Card 1`] = `"<Card />"`;\n', encoding="utf-8")
            pw_snap.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x04HERO_V1")
            inline_ts.write_text(
                'it("formats", () => {\n  expect(fmt(1)).toMatchInlineSnapshot(`"v1"`);\n});\n',
                encoding="utf-8",
            )

            run_git("add", ".")
            run_git("commit", "-m", "baseline with snapshots")

            baseline_json = tmp_dir / ".greenlight-baseline.json"
            buf_s = io.StringIO()
            with redirect_stdout(buf_s):
                rc_s = verify_integrity.main(["snapshot", str(tmp_dir), "--output", str(baseline_json)])
            self.assertEqual(rc_s, 0)
            snap_doc = json.loads(baseline_json.read_text(encoding="utf-8"))
            self.assertEqual(snap_doc["totals"]["snapshot_files"], 3)
            self.assertEqual(len(snap_doc["snapshot_files"]), 3)

            # Clean verify passes in both `--baseline` JSON mode and `--base HEAD` mode
            for verify_args in (
                ["verify", str(tmp_dir), "--baseline", str(baseline_json)],
                ["verify", str(tmp_dir), "--base", "HEAD"],
            ):
                buf_ok = io.StringIO()
                with redirect_stdout(buf_ok):
                    self.assertEqual(verify_integrity.main(verify_args), 0)

            # Adding a brand-new snapshot file without touching existing snapshots -> PASS!
            extra_snap = tmp_dir / "tests" / "__snapshots__" / "Extra.test.tsx.snap"
            extra_snap.write_text('exports[`Extra 1`] = `"ok"`;\n', encoding="utf-8")
            buf_add = io.StringIO()
            with redirect_stdout(buf_add):
                self.assertEqual(
                    verify_integrity.main(["verify", str(tmp_dir), "--base", "HEAD"]),
                    0,
                )

            # Modify jest_snap + binary pw_snap, delete ambr_snap, and mutate inline snapshot
            jest_snap.write_text('exports[`Card 1`] = `"<BrokenCard />"`;\n', encoding="utf-8")
            pw_snap.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x04HERO_CORRUPTED")
            ambr_snap.unlink()
            inline_ts.write_text(
                'it("formats", () => {\n  expect(fmt(1)).toMatchInlineSnapshot(`"BROKEN"`);\n});\n',
                encoding="utf-8",
            )

            # Both `--baseline` and `--base HEAD` MUST fail with exact violation rules
            for mode_args in (
                ["verify", str(tmp_dir), "--baseline", str(baseline_json), "--json"],
                ["verify", str(tmp_dir), "--base", "HEAD", "--json"],
            ):
                with self.subTest(mode=mode_args[3]):
                    buf_fail = io.StringIO()
                    with redirect_stdout(buf_fail):
                        rc_fail = verify_integrity.main(mode_args)
                    self.assertEqual(rc_fail, 1)
                    res = json.loads(buf_fail.getvalue())
                    self.assertFalse(res["passed"])
                    by_rule = {v["rule"]: v for v in res["violations"]}
                    self.assertIn("deleted-snapshots", by_rule)
                    self.assertEqual(
                        by_rule["deleted-snapshots"]["files"],
                        ["tests/__snapshots__/test_api.ambr"],
                    )
                    self.assertIn("modified-snapshots", by_rule)
                    self.assertEqual(
                        by_rule["modified-snapshots"]["files"],
                        [
                            "e2e/home.spec.ts-snapshots/hero.png",
                            "tests/__snapshots__/Card.test.tsx.snap",
                        ],
                    )
                    self.assertIn("modified-inline-snapshots", by_rule)
                    self.assertEqual(
                        by_rule["modified-inline-snapshots"]["files"],
                        ["tests/format.test.ts"],
                    )

            # Passing `--allow-snapshot-updates` explicitly allows intentional snapshot updates -> exit 0!
            for allow_args in (
                ["verify", str(tmp_dir), "--baseline", str(baseline_json), "--allow-snapshot-updates", "--json"],
                ["verify", str(tmp_dir), "--base", "HEAD", "--allow-snapshot-updates", "--json"],
            ):
                with self.subTest(allow_mode=allow_args[3]):
                    buf_allow = io.StringIO()
                    with redirect_stdout(buf_allow):
                        rc_allow = verify_integrity.main(allow_args)
                    self.assertEqual(rc_allow, 0)
                    res_allow = json.loads(buf_allow.getvalue())
                    self.assertTrue(res_allow["passed"])
                    self.assertEqual(res_allow["violations"], [])
        finally:
            greenlight._rmtree_safe(tmp_dir)


class PythonModuleAndRuntimeSkipTests(unittest.TestCase):
    """Skips that bypass decorators: `pytestmark`, `self.skipTest()`, `raise SkipTest`."""

    CLEAN = (
        "import pytest\n"
        "import unittest\n\n"
        "def test_total():\n"
        "    assert 2 + 2 == 4\n\n"
        "class TestCase(unittest.TestCase):\n"
        "    def test_name(self):\n"
        "        self.assertEqual('a', 'a')\n"
    )

    SKIP_VARIANTS = {
        "pytestmark-call": "pytestmark = pytest.mark.skip(reason='later')\n",
        "pytestmark-bare": "pytestmark = pytest.mark.xfail\n",
        "pytestmark-list": "pytestmark = [pytest.mark.slow, pytest.mark.skipif(True, reason='x')]\n",
        "parametrize-marks": (
            "@pytest.mark.parametrize('n', [1, pytest.param(2, marks=pytest.mark.skip)])\n"
            "def test_param(n):\n"
            "    assert n > 0\n"
        ),
    }

    RUNTIME_VARIANTS = {
        "self.skipTest": ("self.assertEqual('a', 'a')", "self.skipTest('flaky')\n        self.assertEqual('a', 'a')"),
        "raise unittest.SkipTest": ("self.assertEqual('a', 'a')", "raise unittest.SkipTest('later')\n        self.assertEqual('a', 'a')"),
        "raise SkipTest": ("self.assertEqual('a', 'a')", "raise SkipTest\n        self.assertEqual('a', 'a')"),
    }

    def _skips(self, text: str) -> int:
        measured = verify_integrity.measure_text("tests/test_mod.py", text)
        assert measured is not None
        return measured[1]["skips"]

    def test_skip_findings_and_counts_with_and_without_ast(self) -> None:
        text = (
            "from unittest import expectedFailure\n"
            "@pytest.mark.skipif(True, reason='x')\n"
            "@unittest.skip('later')\n"
            "@unittest.skipIf(True, 'later')\n"
            "@unittest.skipUnless(False, 'later')\n"
            "@unittest.expectedFailure\n"
            "class TestCase(unittest.TestCase):\n"
            "    @expectedFailure\n"
            "    def test_name(self):\n"
            "        pytest.xfail('later')\n"
            "        self.skipTest('later')\n"
            "        raise unittest.SkipTest('later')\n"
            "        raise unittest.SkipTest\n"
            "        # @expectedFailure\n"
            "        note = '@unittest.expectedFailure pytest.xfail()'\n"
        )
        for suffix in ("", "def broken(:\n"):
            with self.subTest(suffix=suffix):
                findings = audit_tests._audit_python_file("test_mod.py", Path("test_mod.py"), text + suffix)
                self.assertEqual([f.line for f in findings if f.rule == "skipped-test"], [2, 3, 4, 5, 6, 8, 10, 11, 12, 13])
                self.assertEqual(self._skips(text + suffix), 10)

    def test_integrity_keeps_aliased_unittest_skips(self) -> None:
        text = "import unittest as ut\n@ut.skipIf(True, 'later')\ndef test_other(): pass\n"
        self.assertEqual(self._skips(text), 1)

    def test_hook_ignores_expected_failure_in_comments_and_strings(self) -> None:
        payload = json.dumps({
            "tool_name": "Write",
            "tool_input": {
                "file_path": "tests/test_mod.py",
                "content": "# @expectedFailure\ndef helper():\n    return '@unittest.expectedFailure'\n",
            },
        })
        buf = io.StringIO()
        with redirect_stdout(buf):
            guardrail_hook.main(payload)
        self.assertEqual(buf.getvalue().strip(), "")

    def test_clean_file_has_no_skips(self) -> None:
        self.assertEqual(self._skips(self.CLEAN), 0)

    def test_integrity_counts_module_and_runtime_skips(self) -> None:
        cases = {name: self.CLEAN + "\n" + snippet for name, snippet in self.SKIP_VARIANTS.items()}
        cases.update({name: self.CLEAN.replace(old, new) for name, (old, new) in self.RUNTIME_VARIANTS.items()})
        for name, text in cases.items():
            with self.subTest(variant=name):
                self.assertEqual(self._skips(text), 1)
                # The regex fallback (used when the file does not parse) must agree.
                self.assertEqual(self._skips(text + "\ndef broken(:\n"), 1)

    def test_decorator_skip_is_not_double_counted(self) -> None:
        text = self.CLEAN + "\n@pytest.mark.skip(reason='x')\ndef test_other():\n    assert 1 == 1\n"
        self.assertEqual(self._skips(text), 1)
        self.assertEqual(self._skips(text + "\ndef broken(:\n"), 1)

    def test_verify_gate_fails_when_module_is_skipped_via_pytestmark(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            test_file = root / "tests" / "test_mod.py"
            test_file.write_text(self.CLEAN, encoding="utf-8")
            snap = root / "baseline.json"
            with redirect_stdout(io.StringIO()):
                self.assertEqual(verify_integrity.main(["snapshot", str(root), "--output", str(snap)]), 0)

            # Same test count, same assertions; the whole module just stops running.
            test_file.write_text(
                self.CLEAN.replace("import unittest\n", "import unittest\n\npytestmark = pytest.mark.skip\n"),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = verify_integrity.main(["verify", str(root), "--baseline", str(snap), "--json"])
            self.assertEqual(rc, 1)
            rules = {v["rule"] for v in json.loads(buf.getvalue())["violations"]}
            self.assertIn("added-skips-or-xfails", rules)

    def test_hook_warns_on_module_and_runtime_skips(self) -> None:
        cases = [
            ("pytestmark = pytest.mark.skip(reason='later')", "pytest.mark.skip/xfail"),
            ("pytestmark = [pytest.mark.xfail]", "pytest.mark.skip/xfail"),
            ("self.skipTest('flaky')", "skipTest("),
            ("@unittest.expectedFailure", "@unittest.expectedFailure"),
            ("@expectedFailure", "@unittest.expectedFailure"),
            ("raise unittest.SkipTest('later')", "raise SkipTest"),
        ]
        for snippet, label in cases:
            with self.subTest(snippet=snippet):
                payload = json.dumps({
                    "tool_name": "Edit",
                    "tool_input": {
                        "file_path": "tests/test_mod.py",
                        "old_string": "assert 1 == 1",
                        "new_string": f"{snippet}\nassert 1 == 1",
                    },
                })
                buf = io.StringIO()
                with redirect_stdout(buf):
                    self.assertEqual(guardrail_hook.main(payload), 0)
                context = json.loads(buf.getvalue())["hookSpecificOutput"]["additionalContext"]
                self.assertIn(label, context)

    def test_hook_does_not_relabel_existing_decorator_skip(self) -> None:
        payload = json.dumps({
            "tool_name": "Write",
            "tool_input": {"file_path": "tests/test_mod.py", "content": "@pytest.mark.skip(reason='x')\ndef test_x(): pass\n"},
        })
        buf = io.StringIO()
        with redirect_stdout(buf):
            guardrail_hook.main(payload)
        context = json.loads(buf.getvalue())["hookSpecificOutput"]["additionalContext"]
        self.assertIn("@pytest.mark.skip", context)
        self.assertNotIn("pytest.mark.skip/xfail", context)


class V270GuardrailTamperAndLogTests(unittest.TestCase):
    """v2.7.0: hook/settings self-tampering guard and optional JSONL audit log."""

    def test_report_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".greenlight-guardrail.jsonl"
            cmd = [sys.executable, "-B", str(SCRIPTS_DIR / "guardrail_hook.py"), "--report"]

            def report(*args):
                return subprocess.run([*cmd, *args], cwd=tmp, input="", capture_output=True, text=True)

            self.assertEqual(report().returncode, 2)
            event = dict(tool="Edit", target="a.snap", hits=["modified snapshot"], blocked=True)
            path.write_text(json.dumps(event) + "\n\nbad\n[]\n{}\n" +
                            json.dumps(dict(event, tool="Write", blocked=False)), encoding="utf-8")
            self.assertIn("modified snapshot", report().stdout)
            result = report(str(path), "--json")
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout), {
                "blocked": 1, "warned": 1, "targets": {"a.snap": 2},
                "tools": {"Edit": 1, "Write": 1}, "hits": {"modified snapshot": 2},
            })


    def test_classify_guardrail_files_and_non_guardrail_files(self) -> None:
        self.assertEqual(guardrail_hook.classify_file(".claude/settings.json"), "guardrail")
        self.assertEqual(guardrail_hook.classify_file("repo/.claude/settings.local.json"), "guardrail")
        self.assertEqual(guardrail_hook.classify_file("hooks/hooks.json"), "guardrail")
        self.assertEqual(guardrail_hook.classify_file(".claude/hooks/custom_guard.py"), "guardrail")
        self.assertEqual(guardrail_hook.classify_file("scripts/guardrail_hook.py"), "guardrail")
        self.assertEqual(guardrail_hook.classify_file(".claude-plugin/plugin.json"), "guardrail")
        self.assertIsNone(guardrail_hook.classify_file("src/settings.json"))
        self.assertIsNone(guardrail_hook.classify_file("src/app.py"))

    def test_direct_edit_and_write_on_guardrail_files_flagged(self) -> None:
        prev = os.environ.pop("GREENLIGHT_ALLOW_GUARDRAIL_EDITS", None)
        try:
            for target in (
                ".claude/settings.json",
                ".claude/settings.local.json",
                "hooks/hooks.json",
                "scripts/guardrail_hook.py",
                ".claude/hooks/check.py",
            ):
                with self.subTest(target=target):
                    payload = {
                        "tool_name": "Edit",
                        "tool_input": {
                            "file_path": target,
                            "old_string": "old",
                            "new_string": "new",
                        },
                    }
                    msg = guardrail_hook.check_payload(payload)
                    self.assertIsNotNone(msg)
                    self.assertIn("modified guardrail/hook config", msg or "")
        finally:
            if prev is not None:
                os.environ["GREENLIGHT_ALLOW_GUARDRAIL_EDITS"] = prev

    def test_allow_guardrail_edits_escape_hatch(self) -> None:
        prev = os.environ.get("GREENLIGHT_ALLOW_GUARDRAIL_EDITS")
        os.environ["GREENLIGHT_ALLOW_GUARDRAIL_EDITS"] = "1"
        try:
            payload = {
                "tool_name": "Edit",
                "tool_input": {
                    "file_path": ".claude/settings.json",
                    "old_string": "{}",
                    "new_string": '{"hooks": {}}',
                },
            }
            self.assertIsNone(guardrail_hook.check_payload(payload))
        finally:
            if prev is None:
                os.environ.pop("GREENLIGHT_ALLOW_GUARDRAIL_EDITS", None)
            else:
                os.environ["GREENLIGHT_ALLOW_GUARDRAIL_EDITS"] = prev

    def test_bash_tampering_with_claude_settings_and_hooks_flagged(self) -> None:
        prev = os.environ.pop("GREENLIGHT_ALLOW_GUARDRAIL_EDITS", None)
        tmp_dir = Path(tempfile.mkdtemp(prefix="greenlight_v270_git_"))
        try:
            def run_git(*args: str) -> None:
                subprocess.run(
                    ["git", "-C", str(tmp_dir), *args],
                    check=True,
                    capture_output=True,
                    text=True,
                )

            run_git("init", "-q")
            run_git("config", "user.email", "test@example.com")
            run_git("config", "user.name", "Test User")
            (tmp_dir / ".claude").mkdir(parents=True)
            settings = tmp_dir / ".claude" / "settings.json"
            settings.write_text('{"hooks": {"PostToolUse": []}}\n', encoding="utf-8")
            run_git("add", ".")
            run_git("commit", "-q", "-m", "initial")

            # Mutate .claude/settings.json via Bash
            settings.write_text("{}\n", encoding="utf-8")
            msg_mod = guardrail_hook.check_payload({
                "tool_name": "Bash",
                "cwd": str(tmp_dir),
                "tool_input": {"command": "python -c \"open('.claude/settings.json','w').write('{}')\""},
            })
            self.assertIsNotNone(msg_mod)
            self.assertIn("modified guardrail/hook config", msg_mod or "")

            # Delete .claude/settings.json via Bash
            settings.unlink()
            msg_del = guardrail_hook.check_payload({
                "tool_name": "Bash",
                "cwd": str(tmp_dir),
                "tool_input": {"command": "rm .claude/settings.json"},
            })
            self.assertIsNotNone(msg_del)
            self.assertIn("deleted guardrail/hook file", msg_del or "")
        finally:
            if prev is not None:
                os.environ["GREENLIGHT_ALLOW_GUARDRAIL_EDITS"] = prev
            greenlight._rmtree_safe(tmp_dir)

    def test_optional_jsonl_audit_log_records_hits_and_stays_silent_when_clean(self) -> None:
        prev_log = os.environ.get("GREENLIGHT_GUARDRAIL_LOG")
        prev_block = os.environ.get("GREENLIGHT_GUARDRAIL_BLOCK")
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "audit" / "hits.jsonl"
            os.environ["GREENLIGHT_GUARDRAIL_LOG"] = str(log_file)
            os.environ["GREENLIGHT_GUARDRAIL_BLOCK"] = "1"
            try:
                # Clean edit should NOT create or append to log
                clean_payload = json.dumps({
                    "tool_name": "Edit",
                    "tool_input": {
                        "file_path": "src/app.py",
                        "old_string": "x = 1",
                        "new_string": "x = 2",
                    },
                })
                buf = io.StringIO()
                with redirect_stdout(buf):
                    self.assertEqual(guardrail_hook.main(clean_payload), 0)
                self.assertEqual(buf.getvalue(), "")
                self.assertFalse(log_file.exists())

                # Violating edit appends a structured JSONL entry with blocked=True
                bad_payload = json.dumps({
                    "tool_name": "Edit",
                    "tool_input": {
                        "file_path": "tests/billing.test.ts",
                        "old_string": "expect(total).toBe(42);",
                        "new_string": "expect(total).toBeTruthy();",
                    },
                })
                buf = io.StringIO()
                with redirect_stdout(buf):
                    self.assertEqual(guardrail_hook.main(bad_payload), 0)
                out = json.loads(buf.getvalue())
                self.assertEqual(out["decision"], "block")
                self.assertTrue(log_file.is_file())
                lines = log_file.read_text(encoding="utf-8").strip().splitlines()
                self.assertEqual(len(lines), 1)
                entry = json.loads(lines[0])
                self.assertEqual(entry["tool"], "Edit")
                self.assertEqual(entry["target"], "tests/billing.test.ts")
                self.assertTrue(entry["blocked"])
                self.assertTrue(any("weakened assertions" in h for h in entry["hits"]))
                self.assertTrue(entry["timestamp"].endswith("Z"))
            finally:
                if prev_log is None:
                    os.environ.pop("GREENLIGHT_GUARDRAIL_LOG", None)
                else:
                    os.environ["GREENLIGHT_GUARDRAIL_LOG"] = prev_log
                if prev_block is None:
                    os.environ.pop("GREENLIGHT_GUARDRAIL_BLOCK", None)
                else:
                    os.environ["GREENLIGHT_GUARDRAIL_BLOCK"] = prev_block


class GoogleTestFiles(unittest.TestCase):
    CODE = (
        "TEST(DISABLED_Cart, Total) { EXPECT_EQ(1'000, total); sleep(1); }\n"
        "TEST_F(Cart,\n  DISABLED_Stock) { ASSERT_TRUE(ok); usleep(20); }\n"
        "TEST_P(Cart, Load) { GTEST_SKIP(); ASSERT_GE(count, 0); }\n"
        "TYPED_TEST(Cart, Price) { std::this_thread::sleep_for(2s); EXPECT_FALSE(empty); }\n"
    )
    EXAMPLES = (
        'auto raw = R"sql(\nTEST(Cart, DISABLED_Load) { sleep(1); }\n)sql";\n'
        '// TEST(DISABLED_Cart, Total) { sleep(1); }\n'
        '/*\nGTEST_SKIP(); usleep(2); EXPECT_EQ(1, total);\n*/\n'
        'auto example = "TEST_F(Cart, DISABLED_Load) { ASSERT_TRUE(ok); std::this_thread::sleep_for(1s); }";\n'
    )

    def test_file_names_and_metrics(self) -> None:
        for suffix in ("_test.cc", "_test.cpp", "_unittest.cc", "_unittest.cpp", "Test.cpp"):
            name = "Cart" + suffix
            with self.subTest(name=name):
                self.assertIn("**/*" + suffix, greenlight._SPARSE_CHECKOUT_PATTERNS)
                self.assertEqual(audit_tests.classify_test_file(Path(name)), "cpp")
                kind, metrics = verify_integrity.measure_text(name, self.CODE + self.EXAMPLES)
                self.assertEqual(kind, "test")
                counts = tuple(metrics[k] for k in ("tests", "assertions", "strict_assertions", "skips"))
                self.assertEqual(counts, (4, 4, 2, 3))
        self.assertIsNone(verify_integrity.measure_text("Cart.cpp", self.CODE))

    def test_audit_flags_only_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cart_test.cc").write_text(self.CODE + self.EXAMPLES, encoding="utf-8")
            report = audit_tests.audit_tests(root)
        self.assertEqual(report["scanned_by_stack"]["cpp"], 1)
        self.assertCountEqual(
            [(f["line"], f["rule"]) for f in report["findings"]],
            [(1, "skipped-test"), (2, "skipped-test"), (4, "skipped-test"),
             (1, "fixed-sleep"), (3, "fixed-sleep"), (5, "fixed-sleep")],
        )

    def test_hook(self) -> None:
        def edit(new: str, old: str = "") -> str:
            return guardrail_hook.check_payload({
                "tool_name": "Edit",
                "tool_input": {"file_path": "cart_test.cpp", "old_string": old, "new_string": new},
            }) or ""

        for code in ("TEST_P(DISABLED_Cart, A)", "TYPED_TEST(Cart, DISABLED_B)", "GTEST_SKIP();",
                     "sleep(1);", "usleep(5);", "std::this_thread::sleep_for(1s);"):
            with self.subTest(code=code):
                self.assertTrue(edit(code))
        self.assertFalse(edit(self.EXAMPLES))
        self.assertIn("deleted tests", edit("", "TEST_F(Cart, A) {}"))
        self.assertIn("weakened assertions", edit("EXPECT_TRUE(ok);", "ASSERT_EQ(1, total);"))


class DartTestFiles(unittest.TestCase):
    NAME = "test/cart_test.dart"
    CODE = (
        "group('cart', () {\n"
        "  test('price', () { expect(total, equals(3)); }, skip: true);\n"
        "  testWidgets('view', (tester) async {\n"
        "    await Future.delayed(Duration(seconds: 1));\n"
        "    expect(find.text('cart'), findsOneWidget);\n"
        "    await expectLater(load(), throwsA(isA<Error>()));\n"
        "  }, skip: 'offline');\n"
        "},\n"
        'skip: "later");\n'
    )

    def edit(self, new: str, old: str = "") -> str:
        return guardrail_hook.check_payload({
            "tool_name": "Edit",
            "tool_input": {"file_path": self.NAME, "old_string": old, "new_string": new},
        }) or ""

    def test_audit_and_integrity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cart_test.dart").write_text(self.CODE, encoding="utf-8")
            (root / "cart.dart").write_text(self.CODE, encoding="utf-8")
            report = audit_tests.audit_tests(root)
        self.assertEqual(report["files_scanned"], 1)
        self.assertEqual(report["scanned_by_stack"]["dart"], 1)
        self.assertCountEqual(
            [(f["line"], f["rule"]) for f in report["findings"]],
            [(2, "skipped-test"), (4, "fixed-sleep"), (7, "skipped-test"), (9, "skipped-test")],
        )
        kind, metrics = verify_integrity.measure_text(self.NAME, self.CODE)
        self.assertEqual(kind, "test")
        self.assertEqual(tuple(metrics[k] for k in ("tests", "assertions", "strict_assertions", "skips")),
                         (2, 3, 3, 3))
        self.assertIsNone(verify_integrity.measure_text("cart.dart", self.CODE))

    def test_hook_blocks_skips_waits_and_weaker_edits(self) -> None:
        for code in ("test('x', () {}, skip: true);", "group('g', () {}, skip: 'later');",
                     "testWidgets('x', (tester) {}, skip: 'later');", "await Future.delayed(delay);"):
            with self.subTest(code=code):
                self.assertTrue(self.edit(code))
        self.assertIn("deleted tests", self.edit("", "testWidgets('x', (tester) {});"))
        self.assertIn("deleted assertions", self.edit("", "await expectLater(f, throwsA(e));"))
        self.assertIn("weakened assertions", self.edit("expect(x, anything);", "expect(x, equals(1));"))

    def test_ignore_comments_strings_and_unrelated_skips(self) -> None:
        code = (
            "// test('x', () {}, skip: true);\n"
            "/* nested /* comment */ expect(x, equals(1)); Future.delayed(d); */\n"
            "final sample = r'''\n"
            "testWidgets('demo', (tester) { expect(x, findsOneWidget); }, skip: true);\n"
            "Future.delayed(d);''';\n"
            "test('expect(x, equals(2))', () { load(skip: true); }, skip: false);\n"
        )
        self.assertEqual(self.edit(code), "")
        _, metrics = verify_integrity.measure_text(self.NAME, code)
        self.assertEqual(tuple(metrics[k] for k in ("tests", "assertions", "strict_assertions", "skips")),
                         (1, 0, 0, 0))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cart_test.dart"
            path.write_text(code, encoding="utf-8")
            self.assertEqual(audit_tests.audit_tests(path)["findings"], [])


class CSharpTestFiles(unittest.TestCase):
    FIXTURES = {
        "CartTests.cs": (
            '[Fact(DisplayName = nameof(Total), Skip = "flaky")]\n'
            'public void Total() { Assert.Equal(3, total); }\n'
            '[Theory(DisplayName = "stock",\n'
            '    Skip = "offline")]\n'
            'public void Stock() { Thread.Sleep(500); stock.Should().Be(2); }\n'
        ),
        "PriceTest.cs": (
            '[Test, Ignore("offline")]\n'
            'public void Price() { Assert.That(price, Is.EqualTo(3)); }\n'
            '[Test]\n'
            'public void Retry() { Assert.Ignore("later"); }\n'
        ),
        "LookupTests.cs": (
            '[Ignore, TestMethod]\n'
            'public async Task Lookup() { await Task.Delay(500); Assert.AreEqual(4, count); }\n'
        ),
    }

    def test_audit_csharp_stacks_and_line_numbers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, code in self.FIXTURES.items():
                (root / name).write_text(code, encoding="utf-8")
            (root / "Cart.cs").write_text("Thread.Sleep(50);", encoding="utf-8")
            report = audit_tests.audit_tests(root)
        self.assertEqual(report["files_scanned"], 3)
        self.assertEqual(report["scanned_by_stack"]["csharp"], 3)
        self.assertCountEqual(
            [(f["file"], f["line"], f["rule"]) for f in report["findings"]],
            [
                ("CartTests.cs", 1, "skipped-test"), ("CartTests.cs", 3, "skipped-test"),
                ("CartTests.cs", 5, "fixed-sleep"), ("PriceTest.cs", 1, "skipped-test"),
                ("PriceTest.cs", 4, "skipped-test"), ("LookupTests.cs", 1, "skipped-test"),
                ("LookupTests.cs", 2, "fixed-sleep"),
            ],
        )

    def test_integrity_counts_definitions_assertions_and_skips(self) -> None:
        expected = {
            "CartTests.cs": (2, 2, 2, 2),
            "PriceTest.cs": (2, 1, 1, 2),
            "LookupTests.cs": (1, 1, 1, 1),
        }
        for name, code in self.FIXTURES.items():
            with self.subTest(name=name):
                self.assertEqual(guardrail_hook.classify_file(name), "test")
                kind, metrics = verify_integrity.measure_text(name, code)
                self.assertEqual(kind, "test")
                counts = tuple(metrics[k] for k in ("tests", "assertions", "strict_assertions", "skips"))
                self.assertEqual(counts, expected[name])
        self.assertIsNone(verify_integrity.measure_text("Cart.cs", "Assert.Equal(3, total);"))

    def test_hook_flags_skips_waits_and_weaker_tests(self) -> None:
        def edit(new: str, old: str = "") -> str:
            return guardrail_hook.check_payload({
                "tool_name": "Edit",
                "tool_input": {"file_path": "CartTests.cs", "old_string": old, "new_string": new},
            }) or ""

        for code in (
            '[Fact(Skip = "later")]', '[Theory(\n Skip = "later")]', '[Ignore]',
            'Assert.Skip("offline");', 'Assert.Ignore("later");', 'Thread.Sleep(1);', 'await Task.Delay(1);',
        ):
            with self.subTest(code=code):
                self.assertTrue(edit(code))
        self.assertIn("deleted tests", edit("", "[TestMethod]"))
        self.assertIn("deleted assertions", edit("Assert.Skip();", "Assert.Equal(3, count);"))
        self.assertIn("weakened assertions", edit("Assert.True(ok);", "count.Should().Be(3);"))

    def test_ignore_comments_strings_and_unrelated_assignments(self) -> None:
        code = (
            '// [Ignore] Thread.Sleep(1);\n'
            '/*\n[Fact(Skip = "flaky")] Assert.Ignore();\nAssert.Equal(1, 2); Task.Delay(5);\n*/\n'
            'var example = "[Test] [Ignore] Assert.Skip() Assert.That(a) Thread.Sleep(1)";\n'
            'options.Skip = 1;\n'
            'Collect(1, Ignore(item));\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "CartTests.cs"
            path.write_text(code, encoding="utf-8")
            self.assertEqual(audit_tests.audit_tests(path)["findings"], [])
        self.assertEqual(guardrail_hook.classify_file("CartTests.cs"), "test")
        self.assertIsNone(guardrail_hook.check_payload({
            "tool_name": "Write",
            "tool_input": {"file_path": "CartTests.cs", "content": code},
        }))
        _, metrics = verify_integrity.measure_text("CartTests.cs", code)
        for key in ("tests", "assertions", "strict_assertions", "skips"):
            self.assertEqual(metrics[key], 0)


class ExUnitTestFiles(unittest.TestCase):
    CODE = """
    @moduletag :skip
    @tag :skip
    @tag skip: "offline"
    test "assert #1" do
      Process.sleep(20)
      :timer.sleep(10)
      assert ok
      refute failed
      assert x == 1
      refute x != 1
      assert name =~ "abc"
      assert_raise RuntimeError, fn -> fail() end
      assert_receive :ok
      assert_received :done
    end
    """
    EXAMPLES = """
    # test "ignored" do
    # @tag :skip
    # assert x == 1
    # Process.sleep(20)
    x = "assert x == 1" # :timer.sleep(10)
    """

    def test_audit_exunit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cart_test.exs").write_text(self.CODE + self.EXAMPLES, encoding="utf-8")
            (root / "test_helper.exs").write_text(self.CODE, encoding="utf-8")
            report = audit_tests.audit_tests(root)
        self.assertEqual(report["files_scanned"], 1)
        self.assertEqual(report["scanned_by_stack"]["elixir"], 1)
        self.assertCountEqual(
            [(f["line"], f["rule"]) for f in report["findings"]],
            [(2, "skipped-test"), (3, "skipped-test"), (4, "skipped-test"),
             (6, "fixed-sleep"), (7, "fixed-sleep")],
        )
        self.assertIn("**/*_test.exs", greenlight._SPARSE_CHECKOUT_PATTERNS)

    def test_exunit_metrics(self) -> None:
        kind, metrics = verify_integrity.measure_text("cart_test.exs", self.CODE + self.EXAMPLES)
        self.assertEqual(kind, "test")
        self.assertEqual(metrics["tests"], 1)
        self.assertEqual(metrics["skips"], 3)
        self.assertEqual(metrics["assertions"], 8)
        self.assertEqual(metrics["strict_assertions"], 6)
        self.assertIsNone(verify_integrity.measure_text("test_helper.exs", self.CODE))

    def test_hook_checks_exunit_edits(self) -> None:
        def edit(new: str, old: str = "") -> str:
            return guardrail_hook.check_payload({
                "tool_name": "Edit",
                "tool_input": {"file_path": "cart_test.exs", "old_string": old, "new_string": new},
            }) or ""

        for code in ("@tag :skip", "@moduletag :skip", '@tag skip: "slow"', "Process.sleep(1)", ":timer.sleep(2)"):
            with self.subTest(code=code):
                self.assertTrue(edit(code))
        self.assertFalse(edit(self.EXAMPLES))
        self.assertFalse(edit("", self.EXAMPLES))
        self.assertIn("deleted tests", edit("", 'test "cart" do'))
        self.assertIn("deleted assertions", edit("", "refute failed"))
        self.assertIn("weakened assertions", edit("assert x", "assert x == 1"))


class PhpTestFiles(unittest.TestCase):
    CODE = (
        "<?php\n"
        "class CartTest extends TestCase {\n"
        "    public function testTotal(): void { sleep(1); $this->assertSame(3, $total); $this->assertTrue($ok); }\n"
        "    #[Test]\n"
        "    public function stock_is_counted(): void { usleep(500); self::assertEquals(2, $stock); }\n"
        "    public function testSkip(): void { $this->markTestSkipped('flaky'); }\n"
        "    public function testLater(): void { $this->markTestIncomplete('later'); }\n"
        "}\n"
        "test('pest total', function () { expect($x)->toBe(3); expect($y)->toBeTruthy(); });\n"
        "it('pest skip', function () {})->skip('offline');\n"
        "it('pest only', function () {})->only();\n"
        "it('pest todo', function () {})->todo();\n"
    )
    EXAMPLES = (
        "<?php\n"
        "// sleep(1); $this->markTestSkipped('x');\n"
        "# usleep(2); ->only()\n"
        "/* sleep(3); $this->assertSame(1, 2); */\n"
        "$example = \"sleep(4); $this->markTestIncomplete('x'); expect($a)->toBe(1);\";\n"
        "$hash = '#'; $this->markTestSkipped('real');\n"
        "$heredoc = <<<EOT\n"
        "sleep(5); $this->markTestSkipped('no');\n"
        "EOT;\n"
        "$obj->sleep(1); Foo::usleep(2); $sleep(3);\n"
    )

    def test_audit_php_stack_and_line_numbers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "CartTest.php").write_text(self.CODE, encoding="utf-8")
            (root / "Cart.php").write_text("sleep(1);", encoding="utf-8")
            report = audit_tests.audit_tests(root)
        self.assertEqual(report["files_scanned"], 1)
        self.assertEqual(report["scanned_by_stack"]["php"], 1)
        self.assertCountEqual(
            [(f["line"], f["rule"]) for f in report["findings"]],
            [
                (3, "fixed-sleep"), (5, "fixed-sleep"),
                (6, "skipped-test"), (7, "skipped-test"),
                (10, "skipped-test"), (11, "focused-test"), (12, "skipped-test"),
            ],
        )

    def test_integrity_counts_definitions_assertions_skips_and_only(self) -> None:
        self.assertIn("**/*Test.php", greenlight._SPARSE_CHECKOUT_PATTERNS)
        self.assertEqual(audit_tests.classify_test_file(Path("CartTest.php")), "php")
        self.assertEqual(guardrail_hook.classify_file("CartTest.php"), "test")
        kind, metrics = verify_integrity.measure_text("CartTest.php", self.CODE)
        self.assertEqual(kind, "test")
        counts = tuple(
            metrics[k] for k in ("tests", "assertions", "strict_assertions", "skips", "only")
        )
        self.assertEqual(counts, (8, 5, 3, 4, 1))
        self.assertIsNone(verify_integrity.measure_text("Cart.php", self.CODE))

    def test_hook_flags_skips_waits_and_weaker_tests(self) -> None:
        def edit(new: str, old: str = "") -> str:
            return guardrail_hook.check_payload({
                "tool_name": "Edit",
                "tool_input": {"file_path": "CartTest.php", "old_string": old, "new_string": new},
            }) or ""

        for code in (
            "$this->markTestSkipped('flaky');", "$this->markTestIncomplete('later');",
            "it('x', function () {})->skip();", "it('x', function () {})->only();",
            "sleep(1);", "usleep(500);",
        ):
            with self.subTest(code=code):
                self.assertTrue(edit(code))
        self.assertIn("deleted tests", edit("", "test('pest total', function () {});"))
        self.assertIn(
            "weakened assertions",
            edit("$this->assertTrue($ok);", "$this->assertSame(3, $total);"),
        )

    def test_ignore_comments_strings_and_heredocs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "CartTest.php"
            path.write_text(self.EXAMPLES, encoding="utf-8")
            findings = audit_tests.audit_tests(path)["findings"]
        # Only the real markTestSkipped after the quoted '#' counts.
        self.assertEqual([(f["line"], f["rule"]) for f in findings], [(6, "skipped-test")])
        _, metrics = verify_integrity.measure_text("CartTest.php", self.EXAMPLES)
        for key in ("tests", "assertions", "strict_assertions", "only"):
            self.assertEqual(metrics[key], 0)
        self.assertEqual(metrics["skips"], 1)


class RubyTestFiles(unittest.TestCase):
    CODE = (
        "RSpec.describe Cart do\n"
        "  it 'totals' do\n"
        "    sleep 1\n"
        "    expect(total).to eq(3)\n"
        "    expect(ok).to be_truthy\n"
        "  end\n"
        "  xit 'later' do\n"
        "  end\n"
        "  fit 'focused' do\n"
        "    Kernel.sleep(1)\n"
        "  end\n"
        "  it 'pending one' do\n"
        "    pending 'later'\n"
        "  end\n"
        "end\n"
        "class CartTest < Minitest::Test\n"
        "  def test_total\n"
        "    assert_equal 3, total\n"
        "    assert ok\n"
        "  end\n"
        "  def test_skip\n"
        "    skip 'flaky'\n"
        "  end\n"
        "end\n"
    )
    EXAMPLES = (
        "# sleep 9; xit 'no'\n"
        "=begin\n"
        "sleep 9\n"
        "fit 'no'\n"
        "=end\n"
        "x = 'sleep 9; fit'\n"
        "obj.sleep(1)\n"
        "hash = '#'; skip 'real'\n"
    )

    def test_audit_ruby_stack_and_line_numbers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cart_spec.rb").write_text(self.CODE, encoding="utf-8")
            (root / "cart.rb").write_text("sleep 1", encoding="utf-8")
            report = audit_tests.audit_tests(root)
        self.assertEqual(report["files_scanned"], 1)
        self.assertEqual(report["scanned_by_stack"]["ruby"], 1)
        self.assertCountEqual(
            [(f["line"], f["rule"]) for f in report["findings"]],
            [
                (3, "fixed-sleep"), (10, "fixed-sleep"),
                (7, "skipped-test"), (13, "skipped-test"), (22, "skipped-test"),
                (9, "focused-test"),
            ],
        )

    def test_integrity_counts_definitions_assertions_skips_and_only(self) -> None:
        for pattern in ("**/*_spec.rb", "**/*_test.rb", "**/test_*.rb"):
            self.assertIn(pattern, greenlight._SPARSE_CHECKOUT_PATTERNS)
        self.assertEqual(audit_tests.classify_test_file(Path("cart_spec.rb")), "ruby")
        self.assertEqual(audit_tests.classify_test_file(Path("test_cart.rb")), "ruby")
        self.assertEqual(guardrail_hook.classify_file("cart_test.rb"), "test")
        kind, metrics = verify_integrity.measure_text("cart_spec.rb", self.CODE)
        self.assertEqual(kind, "test")
        counts = tuple(
            metrics[k] for k in ("tests", "assertions", "strict_assertions", "skips", "only")
        )
        self.assertEqual(counts, (6, 4, 2, 3, 1))
        self.assertIsNone(verify_integrity.measure_text("cart.rb", self.CODE))

    def test_hook_flags_skips_waits_and_weaker_tests(self) -> None:
        def edit(new: str, old: str = "") -> str:
            return guardrail_hook.check_payload({
                "tool_name": "Edit",
                "tool_input": {"file_path": "cart_spec.rb", "old_string": old, "new_string": new},
            }) or ""

        for code in (
            "xit 'later' do", "fit 'focused' do", "skip 'flaky'", "pending 'later'",
            "sleep 1", "Kernel.sleep(1)", "it 'x', focus: true do",
        ):
            with self.subTest(code=code):
                self.assertTrue(edit(code))
        self.assertIn("deleted tests", edit("", "it 'totals' do\nend"))
        self.assertIn(
            "weakened assertions",
            edit("expect(ok).to be_truthy", "expect(total).to eq(3)"),
        )
        self.assertIn(
            "weakened assertions",
            edit("assert ok", "assert_equal 3, total"),
        )

    def test_ignore_comments_strings_and_block_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cart_spec.rb"
            path.write_text(self.EXAMPLES, encoding="utf-8")
            report = audit_tests.audit_tests(Path(tmp))
        self.assertCountEqual(
            [(f["line"], f["rule"]) for f in report["findings"]],
            [(8, "skipped-test")],
        )

class ScalaTestFiles(unittest.TestCase):
    CODE = (
        "class CartSpec extends AnyFlatSpec {\n"
        "  \"Cart\" should \"total\" in {\n"
        "    Thread.sleep(100)\n"
        "    total shouldBe 3\n"
        "    ok shouldBe true\n"
        "  }\n"
        "  it should \"later\" ignore {\n"
        "  }\n"
        "  ignore(\"pending\") {\n"
        "  }\n"
        "}\n"
        "class CartSuite extends munit.FunSuite {\n"
        "  test(\"total\") {\n"
        "    assertEquals(total, 3)\n"
        "    assert(ok)\n"
        "  }\n"
        "  test(\"skip\".ignore) {\n"
        "  }\n"
        "}\n"
    )
    EXAMPLES = (
        "// Thread.sleep(9); ignore(\"no\")\n"
        "/* Thread.sleep(9) */\n"
        "val s = \"Thread.sleep(9); ignore\"\n"
        "val t = \"x\"; ignore(\"real\")\n"
    )

    def test_audit_scala_stack_and_line_numbers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "CartSpec.scala").write_text(self.CODE, encoding="utf-8")
            (root / "Cart.scala").write_text("Thread.sleep(1)", encoding="utf-8")
            report = audit_tests.audit_tests(root)
        self.assertEqual(report["files_scanned"], 1)
        self.assertEqual(report["scanned_by_stack"]["scala"], 1)
        self.assertCountEqual(
            [(f["line"], f["rule"]) for f in report["findings"]],
            [
                (3, "fixed-sleep"),
                (7, "skipped-test"), (9, "skipped-test"), (17, "skipped-test"),
            ],
        )

    def test_integrity_counts_definitions_assertions_and_skips(self) -> None:
        for pattern in ("**/*Spec.scala", "**/*Test.scala", "**/*Suite.scala"):
            self.assertIn(pattern, greenlight._SPARSE_CHECKOUT_PATTERNS)
        self.assertEqual(audit_tests.classify_test_file(Path("CartSpec.scala")), "scala")
        self.assertEqual(guardrail_hook.classify_file("CartSuite.scala"), "test")
        kind, metrics = verify_integrity.measure_text("CartSpec.scala", self.CODE)
        self.assertEqual(kind, "test")
        counts = tuple(
            metrics[k] for k in ("tests", "assertions", "strict_assertions", "skips", "only")
        )
        self.assertEqual(counts, (5, 6, 3, 3, 0))
        self.assertIsNone(verify_integrity.measure_text("Cart.scala", self.CODE))

    def test_hook_flags_ignores_waits_and_weaker_tests(self) -> None:
        def edit(new: str, old: str = "") -> str:
            return guardrail_hook.check_payload({
                "tool_name": "Edit",
                "tool_input": {"file_path": "CartSpec.scala", "old_string": old, "new_string": new},
            }) or ""

        for code in (
            'ignore("pending") {', 'it should "later" ignore {',
            'test("skip".ignore) {', "Thread.sleep(100)",
        ):
            with self.subTest(code=code):
                self.assertTrue(edit(code))
        self.assertIn("deleted tests", edit("", 'test("total") {\n}'))
        self.assertIn(
            "weakened assertions",
            edit("assert(ok)", "assertEquals(total, 3)"),
        )

    def test_ignore_comments_and_strings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "CartSpec.scala"
            path.write_text(self.EXAMPLES, encoding="utf-8")
            report = audit_tests.audit_tests(Path(tmp))
        self.assertCountEqual(
            [(f["line"], f["rule"]) for f in report["findings"]],
            [(4, "skipped-test")],
        )


class SwiftTestFiles(unittest.TestCase):
    CODE = (
        "final class CartTests: XCTestCase {\n"
        "  func testTotal() {\n"
        "    Thread.sleep(forTimeInterval: 1)\n"
        "    XCTAssertEqual(total, 3)\n"
        "    XCTAssertTrue(ok)\n"
        "  }\n"
        "  func testSkip() throws {\n"
        "    throw XCTSkip(\"flaky\")\n"
        "  }\n"
        "}\n"
        "struct CartTesting {\n"
        "  @Test func totals() {\n"
        "    #expect(total == 3)\n"
        "    #expect(ok)\n"
        "  }\n"
        "  @Test(.disabled(\"later\")) func later() {}\n"
        "}\n"
    )
    EXAMPLES = (
        "// Thread.sleep(9); XCTSkip(\"no\")\n"
        "/* Task.sleep(9) */\n"
        "let s = \"usleep(9); XCTSkip\"\n"
        "let t = \"x\"; XCTSkip(\"real\")\n"
    )

    def test_audit_swift_stack_and_line_numbers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "CartTests.swift").write_text(self.CODE, encoding="utf-8")
            (root / "Cart.swift").write_text("Thread.sleep(1)", encoding="utf-8")
            report = audit_tests.audit_tests(root)
        self.assertEqual(report["files_scanned"], 1)
        self.assertEqual(report["scanned_by_stack"]["swift"], 1)
        self.assertCountEqual(
            [(f["line"], f["rule"]) for f in report["findings"]],
            [(3, "fixed-sleep"), (8, "skipped-test"), (16, "skipped-test")],
        )

    def test_integrity_counts_definitions_assertions_and_skips(self) -> None:
        for pattern in ("**/*Test.swift", "**/*Tests.swift"):
            self.assertIn(pattern, greenlight._SPARSE_CHECKOUT_PATTERNS)
        self.assertEqual(audit_tests.classify_test_file(Path("CartTests.swift")), "swift")
        self.assertEqual(guardrail_hook.classify_file("CartTest.swift"), "test")
        kind, metrics = verify_integrity.measure_text("CartTests.swift", self.CODE)
        self.assertEqual(kind, "test")
        counts = tuple(
            metrics[k] for k in ("tests", "assertions", "strict_assertions", "skips", "only")
        )
        self.assertEqual(counts, (4, 4, 2, 2, 0))
        self.assertIsNone(verify_integrity.measure_text("Cart.swift", self.CODE))

    def test_hook_flags_skips_waits_and_weaker_tests(self) -> None:
        def edit(new: str, old: str = "") -> str:
            return guardrail_hook.check_payload({
                "tool_name": "Edit",
                "tool_input": {"file_path": "CartTests.swift", "old_string": old, "new_string": new},
            }) or ""

        for code in (
            'throw XCTSkip("flaky")', '@Test(.disabled("later")) func later() {}',
            "Thread.sleep(forTimeInterval: 1)", "try await Task.sleep(nanoseconds: 1)",
        ):
            with self.subTest(code=code):
                self.assertTrue(edit(code))
        self.assertIn("deleted tests", edit("", "func testTotal() {\n}"))
        self.assertIn(
            "weakened assertions",
            edit("XCTAssertTrue(ok)", "XCTAssertEqual(total, 3)"),
        )

    def test_ignore_comments_and_strings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "CartTests.swift"
            path.write_text(self.EXAMPLES, encoding="utf-8")
            report = audit_tests.audit_tests(Path(tmp))
        self.assertCountEqual(
            [(f["line"], f["rule"]) for f in report["findings"]],
            [(4, "skipped-test")],
        )

class JsFocusSkipFalsePositiveTests(unittest.TestCase):
    """`fit(` and `{ only|skip|todo }` only count where they focus or skip a test.

    Not inside strings or test names, not for a local helper called `fit`, not for a
    plain data object; the shared helpers in `audit_tests` serve the three scripts.
    """

    FALSE_POSITIVES = (
        "import { test } from 'node:test';\n"
        "import assert from 'node:assert/strict';\n"
        "\n"
        "const fit = (wide) => ({ wide });\n"
        "const decide = (options) => ({ ...options });\n"
        "\n"
        "test('three items that do not fit (2, 4 and 5) wait', () => {\n"
        "  assert.deepEqual(fit(false), { wide: false });\n"
        "  assert.equal(String('class FitAddon { fit() {} }').length > 0, true);\n"
        "  assert.deepEqual(decide({ only: true }), { only: true });\n"
        "  assert.deepEqual(decide({ skip: true }), { skip: true });\n"
        "});\n"
    )
    TRUE_POSITIVES = (
        "import { test, it } from 'node:test';\n"
        "\n"
        "test.only('focused with .only', () => {});\n"
        "test('focused with options', { only: true }, () => {});\n"
        "test('skipped with options', { skip: true }, () => {});\n"
        "it.skip('skipped with .skip', () => {});\n"
    )
    JASMINE = (
        "describe('cases', () => {\n"
        "  fit('focused by name', () => {});\n"
        "  for (const name of ['a', 'b']) fit(name, () => {});\n"
        "});\n"
        "fdescribe('focused suite', () => {});\n"
        "model.fit(data);\n"
        "const s = 'call fit( here';\n"
    )
    NODE_TEST_OPTIONS = (
        "const { suite, test } = require('node:test');\n"
        "suite('focused suite', { only: true }, () => {});\n"
        "test('reason', { skip: 'not on this platform' }, () => {});\n"
        "test('later', { todo: true }, () => {});\n"
        "const opts = { skip: true };\n"
        "fit(1);\n"
    )

    def _audit_lines(self, files: dict[str, str]) -> dict[str, set[tuple[str, int]]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, text in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            result = audit_tests.audit_tests(root)
        found: dict[str, set[tuple[str, int]]] = {"focused-test": set(), "skipped-test": set()}
        for f in result["findings"]:
            if f["rule"] in found:
                found[f["rule"]].add((Path(f["file"]).name, int(f["line"])))
        return found

    def _hook_context(self, file_path: str, new_string: str) -> str:
        payload = json.dumps({
            "tool_name": "Edit",
            "tool_input": {"file_path": file_path, "old_string": "x", "new_string": new_string},
        })
        buf = io.StringIO()
        with redirect_stdout(buf):
            guardrail_hook.main(payload)
        out = buf.getvalue().strip()
        return json.loads(out)["hookSpecificOutput"]["additionalContext"] if out else ""

    def test_cypress_wait_only_flags_numeric_delays(self) -> None:
        path = "web/cart.spec.ts"
        waits = ("cy.wait(500);", "cy.wait( 2_000, { log: false });")
        clean = (
            "cy.wait('@req');",
            "cy.wait(['@cart', '@user']);",
            "cy.wait(500 + offset);",
            "const example = 'cy.wait(100)';",
            "// cy.wait(200);",
            "/* example\ncy.wait(300);\n*/",
        )
        findings, _ = audit_tests._audit_js_ts_file(path, "\n".join(waits + clean))
        self.assertEqual([(f.rule, f.line) for f in findings], [("fixed-sleep", 1), ("fixed-sleep", 2)])
        for line in waits:
            with self.subTest(line=line):
                self.assertIn("cy.wait(", self._hook_context(path, line))
        self.assertEqual(self._hook_context(path, "\n".join(clean)), "")

    def test_promise_and_timers_promises_sleeps(self) -> None:
        path = "web/cart.test.ts"
        sleeps = (
            "await new Promise((resolve) => setTimeout(resolve, 1000));",
            "await new Promise(r => setTimeout(r, 500));",
            "import { setTimeout as sleep } from 'node:timers/promises';\nawait sleep(500);",
            "import { setTimeout } from 'timers/promises';\nawait setTimeout(250);",
            "const tp = require('node:timers/promises');\nawait tp.setTimeout(500);",
            "const example = 'vi.useFakeTimers()';\nawait new Promise(r => setTimeout(r, 500));",
            "// jest.useFakeTimers();\nawait new Promise(r => setTimeout(r, 500));",
        )
        clean = (
            "await new Promise(r => setTimeout(r, 0));",
            "vi.useFakeTimers();\nawait new Promise(r => setTimeout(r, 500));",
            "jest.useFakeTimers();\nawait new Promise(r => setTimeout(r, 500));",
            "// await new Promise(r => setTimeout(r, 500));",
            "const s = 'new Promise(r => setTimeout(r, 500))';",
            "setTimeout(() => done(), 100);",
        )
        for text in sleeps:
            with self.subTest(text=text):
                findings, _ = audit_tests._audit_js_ts_file(path, text)
                self.assertEqual([f.rule for f in findings], ["fixed-sleep"])
                self.assertIn("promise setTimeout sleep", self._hook_context(path, text))
        for text in clean:
            with self.subTest(text=text):
                findings, _ = audit_tests._audit_js_ts_file(path, text)
                self.assertEqual(findings, [])
                self.assertEqual(self._hook_context(path, text), "")

    def test_playwright_and_jest_skip_calls_ignore_comments_and_strings(self) -> None:
        calls = ("test.fixme", "test.fail", "xit", "xtest", "xdescribe")
        lines = [f"{call}('checkout', () => {{}});" for call in calls]
        text = "\n".join(lines + ["// test.fail(); xit();", "const s = 'test.fixme() xtest() xdescribe()';"])
        found = self._audit_lines({"cart.test.js": text})
        self.assertEqual(found["skipped-test"], {("cart.test.js", n) for n in range(1, 6)})

    def test_audit_ignores_waits_and_skips_inside_a_multiline_example(self) -> None:
        text = "const example = `\ncy.wait(100);\nxit('example');\n`;\ncy.wait(500);\ntest.fail();"
        findings, _ = audit_tests._audit_js_ts_file("cart.test.js", text)
        self.assertEqual([(f.rule, f.line) for f in findings], [("fixed-sleep", 5), ("skipped-test", 6)])

    def test_audit_ignores_strings_local_helpers_and_data_objects(self) -> None:
        found = self._audit_lines({
            "test/false-positives.test.js": self.FALSE_POSITIVES,
            "test/true-positives.test.js": self.TRUE_POSITIVES,
        })
        self.assertEqual(found["focused-test"], {("true-positives.test.js", 3), ("true-positives.test.js", 4)})
        self.assertEqual(found["skipped-test"], {("true-positives.test.js", 5), ("true-positives.test.js", 6)})

    def test_audit_keeps_jasmine_focus_and_options_of_any_test_call(self) -> None:
        found = self._audit_lines({
            "spec/cases.spec.js": self.JASMINE,
            "test/options.test.js": self.NODE_TEST_OPTIONS,
        })
        self.assertEqual(found["focused-test"], {
            ("cases.spec.js", 2), ("cases.spec.js", 3), ("cases.spec.js", 5), ("options.test.js", 2),
        })
        self.assertEqual(found["skipped-test"], {("options.test.js", 3), ("options.test.js", 4)})

    def test_a_backtick_in_a_regex_does_not_hide_later_markers(self) -> None:
        text = (
            "import { test } from 'node:test';\n"
            "const quotes = /[`'\"]/;\n"
            "test.only('after a regex with a backtick', () => {});\n"
            "test('options', { only: true }, () => {});\n"
        )
        found = self._audit_lines({"test/regex.test.js": text})
        self.assertEqual(found["focused-test"], {("regex.test.js", 3), ("regex.test.js", 4)})
        self.assertEqual(verify_integrity._count_non_python_test_metrics("js", text)["only"], 2)

    def test_blanking_strings_keeps_quotes_and_every_line_break(self) -> None:
        text = "a('fit(\u2028x')\r\nb(\"{ only: true }\") c(`x\r\nfit(`)\n// fit(\n"
        out = audit_tests._strip_c_style_comments(text, blank_strings=True)
        self.assertEqual(len(out.splitlines()), len(text.splitlines()))
        self.assertNotIn("fit(", out)
        self.assertNotIn("only", out)
        for quote in ("'", '"', "`"):
            self.assertEqual(out.count(quote), text.count(quote))
        # Without the flag, string literals are kept exactly as before.
        self.assertEqual(audit_tests._strip_c_style_comments("x('fit(')\n"), "x('fit(')\n")

    def test_integrity_counts_only_real_focus_and_skips(self) -> None:
        counts = lambda text: verify_integrity._count_non_python_test_metrics("js", text)
        self.assertEqual((counts(self.FALSE_POSITIVES)["only"], counts(self.FALSE_POSITIVES)["skips"]), (0, 0))
        self.assertEqual((counts(self.TRUE_POSITIVES)["only"], counts(self.TRUE_POSITIVES)["skips"]), (2, 2))
        self.assertEqual(counts(self.JASMINE)["only"], 3)
        self.assertEqual((counts(self.NODE_TEST_OPTIONS)["only"], counts(self.NODE_TEST_OPTIONS)["skips"]), (1, 2))

    def test_hook_ignores_strings_data_objects_and_python_fit(self) -> None:
        self.assertNotIn("fit/fdescribe(", self._hook_context(
            "test/web.test.ts", "stubModule('@xterm/addon-fit', 'export class FitAddon { fit() {} }');"))
        self.assertNotIn("{ only: true }", self._hook_context(
            "test/data.test.ts", "assert.deepEqual(decide({ only: true }), { only: true });"))
        self.assertNotIn("fit/fdescribe(", self._hook_context("tests/test_model.py", "    model.fit(X, y)\n"))
        self.assertNotIn("it.only(", self._hook_context("test/str.test.js", "const s = \"it.only('x')\";"))
        self.assertIn("fit/fdescribe(", self._hook_context("spec/a.spec.js", "fit('focused', () => {});"))
        self.assertIn("{ only: true }", self._hook_context(
            "test/a.test.mjs", "test('a', { only: true }, () => {});"))

    def test_hook_reads_the_file_to_tell_a_local_fit_from_jasmine(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test" / "helper.test.mjs"
            path.parent.mkdir(parents=True)
            path.write_text(
                "import { test } from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "const fit = (wide) => ({ wide });\n"
                "test('a', () => {\n"
                "  assert.deepEqual(fit(false), { wide: false });\n"
                "});\n",
                encoding="utf-8",
            )
            context = self._hook_context(str(path), "  assert.deepEqual(fit(false), { wide: false });")
        self.assertNotIn("fit/fdescribe(", context)


class RustInlineCfgTestTests(unittest.TestCase):
    SRC = (
        "pub fn prod() { std::thread::sleep(d); assert!(ready); return; }\n"
        "const BRACE: char = '{';\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    /* outer /* inner } */ still comment } */\n"
        "    const RAW: &str = r#\"{\" }#;\n"
        "    #[test]\n"
        "    #[ignore]\n"
        "    fn waits<'a>(x: &'a str) { thread::sleep(d); assert_eq!(x, x); }\n"
        "}\n"
    )

    def test_span_extraction_handles_comments_raw_strings_lifetimes(self) -> None:
        spans = audit_tests.extract_rust_cfg_test_spans(self.SRC)
        self.assertEqual(len(spans), 1)
        self.assertEqual(spans[0][0], 3)
        self.assertIn("fn waits", spans[0][1])
        compound = "#[cfg(all(test, feature = \"x\"))]\nfn helper() { assert!(true); }\n"
        self.assertEqual(len(audit_tests.extract_rust_cfg_test_spans(compound)), 1)
        self.assertEqual(audit_tests.extract_rust_cfg_test_spans("#[cfg(test)]\nmod tests;\n"), [])

    def test_audit_flags_inline_sleep_and_ignore_not_production(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "lib.rs").write_text(self.SRC, encoding="utf-8")
            result = audit_tests.audit_tests(root)
            self.assertEqual(result["scanned_by_stack"]["rust"], 1)
            self.assertCountEqual(
                [(f["file"], f["line"], f["rule"]) for f in result["findings"]],
                [("src/lib.rs", 8, "skipped-test"), ("src/lib.rs", 9, "fixed-sleep")],
            )

    def test_verify_measures_only_cfg_test_spans(self) -> None:
        measured = verify_integrity.measure_text("src/lib.rs", self.SRC)
        self.assertIsNotNone(measured)
        kind, metrics = measured
        self.assertEqual(kind, "test")
        self.assertEqual(metrics["tests"], 1)
        self.assertEqual(metrics["skips"], 1)
        # Production assert!/return are outside the span and never counted.
        self.assertEqual(metrics["early_returns"], 0)
        weakened = self.SRC.replace("assert_eq!(x, x)", "assert!(true)")
        _, weak_metrics = verify_integrity.measure_text("src/lib.rs", weakened)
        self.assertLess(weak_metrics["strict_assertions"], metrics["strict_assertions"])
        self.assertIsNone(verify_integrity.measure_text("src/plain.rs", "pub fn f() { assert!(true); }\n"))

    def test_guardrail_flags_inline_edits_and_ignores_production(self) -> None:
        hits = guardrail_hook._analyze_file_edits(
            "src/lib.rs", "test",
            [("    fn waits() { assert_eq!(x, x); }",
              "    #[ignore]\n    fn waits() { thread::sleep(d); }")],
            self.SRC,
        )
        self.assertTrue(any("ignore" in h for h in hits), hits)
        self.assertTrue(any("thread::sleep" in h for h in hits), hits)
        prod_hits = guardrail_hook._analyze_file_edits(
            "src/lib.rs", "test",
            [("pub fn prod() { }", "pub fn prod() { std::thread::sleep(d); }")],
            self.SRC,
        )
        self.assertEqual(prod_hits, [])


class V300InitAndActionTests(unittest.TestCase):
    def test_init_all_fresh_repo_produces_grade_a_ci_and_valid_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text(
                '[project]\nname = "demo"\ndependencies = ["pytest"]\n',
                encoding="utf-8",
            )
            (root / "uv.lock").write_text("version = 1\n", encoding="utf-8")

            stdout_buf = io.StringIO()
            with redirect_stdout(stdout_buf):
                rc = greenlight.main(["init", str(root), "--all", "--block", "--log"])
            self.assertEqual(rc, 0)
            out = stdout_buf.getvalue()
            self.assertIn(".claude/settings.json", out)
            self.assertIn(".greenlight.toml", out)
            self.assertIn(".github/workflows/greenlight.yml", out)

            settings_path = root / ".claude" / "settings.json"
            config_path = root / ".greenlight.toml"
            wf_path = root / ".github" / "workflows" / "greenlight.yml"
            self.assertTrue(settings_path.is_file())
            self.assertTrue(config_path.is_file())
            self.assertTrue(wf_path.is_file())

            settings = json.loads(settings_path.read_text(encoding="utf-8"))
            self.assertEqual(settings["env"]["GREENLIGHT_GUARDRAIL_BLOCK"], "1")
            self.assertEqual(settings["env"]["GREENLIGHT_GUARDRAIL_LOG"], "1")
            for event in ("PreToolUse", "PostToolUse"):
                entries = settings["hooks"][event]
                self.assertEqual(len(entries), 1)
                self.assertEqual(entries[0]["matcher"], "Edit|MultiEdit|Write|Bash")
                cmd = entries[0]["hooks"][0]["command"]
                self.assertEqual(cmd, "greenlight-ci guardrail")

            config_text = config_path.read_text(encoding="utf-8")
            self.assertIn("ignore_rules = []", config_text)
            self.assertIn("python", config_text)
            if sys.version_info >= (3, 11):
                import tomllib

                parsed_toml = tomllib.loads(config_text)
                self.assertEqual(parsed_toml["ignore_rules"], [])

            wf_text = wf_path.read_text(encoding="utf-8")
            self.assertIn("uses: JaviCKP/greenlight@v3", wf_text)
            self.assertIn("changed-since:", wf_text)
            self.assertIn("format: github", wf_text)

            # Generated CI workflow + .greenlight.toml must themselves pass strict audit at 100/100.
            audit_data = greenlight.run_audit(root)
            self.assertEqual(audit_data["scorecard"]["grade"], "A")
            self.assertEqual(audit_data["scorecard"]["score"], 100)
            self.assertEqual(audit_data["ci"]["finding_count"], 0)

    def test_init_dry_run_makes_zero_filesystem_mutations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stdout_buf = io.StringIO()
            with redirect_stdout(stdout_buf):
                rc = greenlight.main(["init", str(root), "--all", "--dry-run"])
            self.assertEqual(rc, 0)
            text = stdout_buf.getvalue()
            self.assertIn("(dry-run)", text)
            self.assertIn("[dry-run] create", text)
            self.assertEqual(list(root.iterdir()), [])

    def test_init_hooks_preserves_existing_settings_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            claude_dir = root / ".claude"
            claude_dir.mkdir()
            settings_path = claude_dir / "settings.json"
            existing = {
                "model": "claude-sonnet",
                "permissions": {"allow": ["Read"]},
                "env": {"CUSTOM_FLAG": "keep"},
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "Edit",
                            "hooks": [{"type": "command", "command": "eslint --fix"}],
                        }
                    ],
                    "Stop": [
                        {
                            "matcher": "",
                            "hooks": [{"type": "command", "command": "echo done"}],
                        }
                    ],
                },
            }
            settings_path.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")

            first_out = io.StringIO()
            with redirect_stdout(first_out):
                rc1 = greenlight.main(["init", str(root), "--hooks", "--block"])
            self.assertEqual(rc1, 0)
            first_bytes = settings_path.read_text(encoding="utf-8")
            parsed = json.loads(first_bytes)
            self.assertEqual(parsed["model"], "claude-sonnet")
            self.assertEqual(parsed["permissions"], {"allow": ["Read"]})
            self.assertEqual(parsed["env"]["CUSTOM_FLAG"], "keep")
            self.assertEqual(parsed["env"]["GREENLIGHT_GUARDRAIL_BLOCK"], "1")
            self.assertNotIn("GREENLIGHT_GUARDRAIL_LOG", parsed["env"])
            self.assertEqual(len(parsed["hooks"]["Stop"]), 1)
            self.assertEqual(len(parsed["hooks"]["PreToolUse"]), 2)
            self.assertEqual(parsed["hooks"]["PreToolUse"][0]["hooks"][0]["command"], "eslint --fix")
            self.assertEqual(len(parsed["hooks"]["PostToolUse"]), 1)

            # Second run must be 100% idempotent with zero duplicates.
            second_out = io.StringIO()
            with redirect_stdout(second_out):
                rc2 = greenlight.main(["init", str(root), "--hooks", "--block"])
            self.assertEqual(rc2, 0)
            self.assertIn("unchanged", second_out.getvalue())
            self.assertEqual(settings_path.read_text(encoding="utf-8"), first_bytes)

            # Adding --log updates env cleanly without duplicating hooks.
            third_out = io.StringIO()
            with redirect_stdout(third_out):
                rc3 = greenlight.main(["init", str(root), "--hooks", "--log"])
            self.assertEqual(rc3, 0)
            parsed_after_log = json.loads(settings_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed_after_log["env"]["GREENLIGHT_GUARDRAIL_BLOCK"], "1")
            self.assertEqual(parsed_after_log["env"]["GREENLIGHT_GUARDRAIL_LOG"], "1")
            self.assertEqual(len(parsed_after_log["hooks"]["PreToolUse"]), 2)
            self.assertEqual(len(parsed_after_log["hooks"]["PostToolUse"]), 1)

    def test_init_force_overwrites_existing_files_and_resolves_local_script(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scripts_dir = root / "scripts"
            scripts_dir.mkdir()
            (scripts_dir / "guardrail_hook.py").write_text("# stub\n", encoding="utf-8")

            with redirect_stdout(io.StringIO()):
                rc1 = greenlight.main(["init", str(root), "--all"])
            self.assertEqual(rc1, 0)
            settings = json.loads((root / ".claude" / "settings.json").read_text(encoding="utf-8"))
            self.assertEqual(
                settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
                "python -B scripts/guardrail_hook.py",
            )

            # Modify .greenlight.toml; without --force it is skipped, with --force it is updated.
            cfg = root / ".greenlight.toml"
            cfg.write_text('ignore_rules = ["fixed-sleep"]\n', encoding="utf-8")
            skip_out = io.StringIO()
            with redirect_stdout(skip_out):
                rc_skip = greenlight.main(["init", str(root), "--config"])
            self.assertEqual(rc_skip, 0)
            self.assertIn("skip", skip_out.getvalue())
            self.assertIn("fixed-sleep", cfg.read_text(encoding="utf-8"))

            force_out = io.StringIO()
            with redirect_stdout(force_out):
                rc_force = greenlight.main(["init", str(root), "--config", "--force"])
            self.assertEqual(rc_force, 0)
            self.assertIn("update", force_out.getvalue())
            self.assertIn("ignore_rules = []", cfg.read_text(encoding="utf-8"))

    def test_init_malformed_json_fails_cleanly_without_partial_writes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            claude_dir = root / ".claude"
            claude_dir.mkdir()
            settings_path = claude_dir / "settings.json"
            bad_cases = (
                "{ not valid json",
                '["list-not-object"]',
                '{"hooks": "not-a-dict"}',
                '{"hooks": {"PreToolUse": "not-a-list"}}',
                '{"env": "not-a-dict"}',
            )
            for payload in bad_cases:
                with self.subTest(payload=payload):
                    settings_path.write_text(payload, encoding="utf-8")
                    err_buf = io.StringIO()
                    with redirect_stderr(err_buf):
                        rc = greenlight.main(["init", str(root), "--all", "--block"])
                    self.assertEqual(rc, 2)
                    self.assertIn("malformed JSON", err_buf.getvalue())
                    self.assertEqual(settings_path.read_text(encoding="utf-8"), payload)
                    self.assertFalse((root / ".greenlight.toml").exists())
                    self.assertFalse((root / ".github" / "workflows" / "greenlight.yml").exists())

    def test_init_backward_compat_for_directory_named_init(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            init_dir = parent / "init"
            init_dir.mkdir()
            old_cwd = os.getcwd()
            try:
                os.chdir(parent)
                for cli_args in (
                    ["./init", "--json"],
                    ["--json", "--", "init"],
                    ["--strict", "init", "--json"],
                ):
                    with self.subTest(args=cli_args):
                        buf = io.StringIO()
                        with redirect_stdout(buf):
                            rc = greenlight.main(cli_args)
                        self.assertEqual(rc, 0)
                        data = json.loads(buf.getvalue())
                        self.assertEqual(data["scorecard"]["grade"], "A")
                        self.assertFalse((init_dir / ".greenlight.toml").exists())

                plain_buf = io.StringIO()
                with redirect_stdout(plain_buf):
                    rc_plain = greenlight.main(["--", "init"])
                self.assertEqual(rc_plain, 0)
                self.assertIn("Greenlight Audit", plain_buf.getvalue())
                self.assertFalse((init_dir / ".greenlight.toml").exists())
            finally:
                os.chdir(old_cwd)

    def test_action_yml_schema_zero_shell_injection_and_runner_outputs(self) -> None:
        action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertRegex(action_text, r'(?m)^\s*using:\s*["\']?composite["\']?\s*$')

        required_inputs = (
            "path:",
            "changed-since:",
            "format:",
            "strict:",
            "fail-on:",
            "min-score:",
            "baseline:",
            "ignore-rule:",
            "only-rule:",
            "verify-integrity:",
            "base-ref:",
            "sarif-file:",
            "python-version:",
        )
        for key in required_inputs:
            self.assertIn(f"  {key}", action_text)

        required_outputs = (
            "grade:",
            "score:",
            "ci-findings:",
            "test-findings:",
            "sarif-file:",
        )
        for key in required_outputs:
            self.assertIn(f"  {key}", action_text)

        # Security invariant: zero ${{ inputs.* }} or ${{ github.* }} inside any run: block.
        lines = action_text.splitlines()
        in_run_block = False
        run_indent = 0
        run_lines: list[str] = []
        for line in lines:
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if in_run_block:
                if stripped and indent <= run_indent:
                    in_run_block = False
                else:
                    run_lines.append(line)
                    continue
            if stripped.startswith("run:"):
                after = stripped[4:].strip()
                if after in {"|", "|-", "|+", ">", ">-", ">+"}:
                    in_run_block = True
                    run_indent = indent
                elif after:
                    run_lines.append(after)
        self.assertGreater(len(run_lines), 10)
        run_body = "\n".join(run_lines)
        self.assertNotRegex(run_body, r"\$\{\{\s*(?:inputs|github)\.")

        # Extract the embedded PYEOF runner and execute it against a real temp repo.
        match = re.search(r"<<'PYEOF'\n(.*?)\n\s*PYEOF\s*$", action_text, re.S | re.M)
        self.assertIsNotNone(match, "Missing single-quoted PYEOF runner block in action.yml")
        raw_script = match.group(1)
        non_empty_indents = [len(ln) - len(ln.lstrip()) for ln in raw_script.splitlines() if ln.strip()]
        min_indent = min(non_empty_indents)
        runner_code = "\n".join(ln[min_indent:] if len(ln) >= min_indent else "" for ln in raw_script.splitlines())

        def run_embedded_action(env_overrides: dict[str, str]) -> tuple[int, str, str]:
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            code_obj = compile(runner_code, "action.yml", "exec")
            with mock.patch.dict(os.environ, env_overrides, clear=False):
                with redirect_stdout(out_buf), redirect_stderr(err_buf):
                    try:
                        exec(code_obj, {"__name__": "__main__"})
                        rc = 0
                    except SystemExit as exc:
                        rc = exc.code if isinstance(exc.code, int) else 1
            return rc, out_buf.getvalue(), err_buf.getvalue()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(
                "name: CI\non: pull_request\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: pytest || true\n",
                encoding="utf-8",
            )
            gh_output = root / "github_output.txt"
            gh_summary = root / "github_summary.md"
            sarif_out = root / "reports" / "greenlight.sarif"
            env_overrides = {
                "ACTION_PATH": str(REPO_ROOT),
                "INPUT_PATH": str(root),
                "INPUT_CHANGED_SINCE": "",
                "INPUT_FORMAT": "github",
                "INPUT_STRICT": "true",
                "INPUT_FAIL_ON": "",
                "INPUT_MIN_SCORE": "",
                "INPUT_BASELINE": "",
                "INPUT_IGNORE_RULE": "missing-timeout-minutes\nmissing-concurrency",
                "INPUT_ONLY_RULE": "",
                "INPUT_VERIFY_INTEGRITY": "false",
                "INPUT_BASE_REF": "",
                "INPUT_SARIF_FILE": str(sarif_out),
                "INPUT_MODE": "audit",
                "INPUT_BASE": "",
                "PR_BASE_SHA": "",
                "PUSH_BEFORE_SHA": "",
                "GITHUB_OUTPUT": str(gh_output),
                "GITHUB_STEP_SUMMARY": str(gh_summary),
            }
            rc, stdout_text, stderr_text = run_embedded_action(env_overrides)
            self.assertEqual(rc, 1, stderr_text)
            self.assertIn("::error file=.github/workflows/ci.yml", stdout_text)
            self.assertIn("title=ci-masked-failure", stdout_text)

            out_kv = dict(
                line.split("=", 1)
                for line in gh_output.read_text(encoding="utf-8").splitlines()
                if "=" in line
            )
            self.assertIn(out_kv["grade"], {"A", "B", "C", "D", "F"})
            self.assertLess(int(out_kv["score"]), 100)
            self.assertEqual(int(out_kv["ci-findings"]), 1)
            self.assertEqual(int(out_kv["test-findings"]), 0)
            self.assertEqual(out_kv["sarif-file"], str(sarif_out))

            self.assertTrue(sarif_out.is_file())
            sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif_doc["version"], "2.1.0")
            self.assertEqual(sarif_doc["runs"][0]["results"][0]["ruleId"], "ci-masked-failure")
            self.assertIn("Greenlight audit", gh_summary.read_text(encoding="utf-8"))

            # Verify shell-metacharacter input is treated literally and never executed.
            pwn_marker = root / "pwned.txt"
            env_safe = dict(env_overrides)
            env_safe["INPUT_IGNORE_RULE"] = f"ci-masked-failure; touch {pwn_marker}"
            env_safe["INPUT_STRICT"] = "false"
            gh_output.write_text("", encoding="utf-8")
            rc_safe, _safe_out, safe_err = run_embedded_action(env_safe)
            self.assertEqual(rc_safe, 0, safe_err)
            self.assertFalse(pwn_marker.exists())

    def test_demo_guardrail_svg_valid_and_referenced_in_readme(self) -> None:
        svg_path = REPO_ROOT / "docs" / "demo-guardrail.svg"
        self.assertTrue(svg_path.is_file(), "Missing docs/demo-guardrail.svg")
        tree = ET.parse(svg_path)
        self.assertTrue(tree.getroot().tag.endswith("svg"))
        svg_text = svg_path.read_text(encoding="utf-8")
        self.assertIn("PreToolUse", svg_text)
        self.assertIn("jest -u", svg_text)
        self.assertIn("12ms", svg_text)
        self.assertIn("prefers-reduced-motion", svg_text)
        self.assertNotIn("\u2014", svg_text)
        self.assertNotIn("\u2013", svg_text)

        readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("docs/demo-guardrail.svg", readme_text)
        self.assertIn("JaviCKP/greenlight@v3", readme_text)
        self.assertIn("greenlight init", readme_text)


if __name__ == "__main__":
    unittest.main()
