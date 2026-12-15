"""Zero-dependency self-test suite for the Greenlight Agent Plugin."""

from __future__ import annotations

import io
import json
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_ci  # noqa: E402
import detect_stack  # noqa: E402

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
        for disallowed in ("displayName", "source", "category"):
            self.assertNotIn(disallowed, claude_manifest)

        # Marketplace checks
        plugins = marketplace.get("plugins", [])
        self.assertEqual(len(plugins), 1)
        entry = plugins[0]
        self.assertEqual(entry["name"], "greenlight")
        self.assertEqual(entry["version"], version)
        self.assertEqual(entry["source"], "./")
        self.assertEqual(entry["repository"], EXPECTED_REPO_URL)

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

        # Verify diagnostic scripts are wired into test-speed-audit and ci-turbo
        tsa_text = (skills_dir / "test-speed-audit" / "SKILL.md").read_text(
            encoding="utf-8"
        )
        ci_text = (skills_dir / "ci-turbo" / "SKILL.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("scripts/detect_stack.py", tsa_text)
        self.assertIn("scripts/audit_ci.py", tsa_text)
        self.assertIn("scripts/audit_ci.py", ci_text)
        self.assertIn("scripts/detect_stack.py", ci_text)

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
        md_files = sorted((REPO_ROOT / "skills").rglob("*.md")) + sorted(
            (REPO_ROOT / "commands").rglob("*.md")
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
    steps:
      - uses: actions/checkout@v4
      - uses: dorny/paths-filter@v3
        id: filter

  core:
    needs: [changes]
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v5
        with: { enable-cache: true }
      - run: uv sync --frozen && uv run pytest -m "not web"

  e2e:
    needs: [changes]
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        shard: [1, 2, 3, 4]
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "22"
          cache: pnpm
      - run: pnpm install --frozen-lockfile && npx playwright test --shard=${{ matrix.shard }}/4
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
        self.assertEqual(data["workflows_scanned"], [".github/workflows/ci.yml"])
        self.assertEqual(data["finding_count"], 0)


if __name__ == "__main__":
    unittest.main()
