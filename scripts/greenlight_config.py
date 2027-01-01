"""Repository defaults shared by the three audit commands."""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path


def get_version() -> str:
    """Return the package version from scripts/__init__.py."""
    if __package__:
        from . import __version__

        return __version__
    import ast

    init_path = Path(__file__).resolve().with_name("__init__.py")
    tree = ast.parse(init_path.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "__version__"
            for target in node.targets
        ):
            return str(ast.literal_eval(node.value))
    raise RuntimeError(f"__version__ not found in {init_path}")


def add_version_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {get_version()}",
        help="Show the Greenlight version and exit.",
    )


def add_ignore_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--only-rule",
        action="append",
        default=[],
        metavar="RULE",
        help="Report only selected rule IDs. Repeat the option or separate IDs with commas. Ignored rules stay excluded.",
    )
    parser.add_argument(
        "--ignore-rule",
        action="append",
        default=[],
        metavar="RULE",
        help="Ignore a rule ID. Repeat the option or separate IDs with commas.",
    )
    parser.add_argument("--no-config", action="store_true", help="Skip repository defaults.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--write-baseline", type=Path, metavar="PATH",
                       help="Save current findings as an audit baseline and exit.")
    group.add_argument("--audit-baseline", type=Path, metavar="PATH",
                       help="Report only findings beyond the audit baseline.")


def _rule_ids(groups: list[str]) -> set[str]:
    return {rule.strip() for group in groups for rule in group.split(",") if rule.strip()}


def only_rules(args: argparse.Namespace) -> set[str] | None:
    return _rule_ids(args.only_rule) if args.only_rule else None


def _repository_rules(root: Path) -> tuple[set[str], str | None]:
    path = root / ".greenlight.toml"
    if not path.is_file():
        path = root / "pyproject.toml"
    if not path.is_file():
        return set(), None
    if path.is_symlink():
        raise ValueError(f"refusing to read symlink {path}")

    if sys.version_info < (3, 11):
        if path.name == "pyproject.toml" and "[tool.greenlight]" not in path.read_text(encoding="utf-8"):
            return set(), None
        raise ValueError(f"{path}: repository config requires Python 3.11+ or --no-config")

    import tomllib

    try:
        with path.open("rb") as stream:
            config = tomllib.load(stream)
    except ValueError as exc:
        raise ValueError(f"{path}: {exc}") from exc
    if path.name == "pyproject.toml":
        for key in ("tool", "greenlight"):
            config = config.get(key, {})
            if not isinstance(config, dict):
                raise ValueError(f"{path}: expected a [tool.greenlight] table")
    rules = config.get("ignore_rules", [])
    if not isinstance(rules, list) or not all(isinstance(rule, str) for rule in rules):
        raise ValueError(f"{path}: ignore_rules must be a list of strings")
    return {rule.strip() for rule in rules if rule.strip()}, config.get("baseline")


Baseline = Counter[tuple[str, str, str, str]]


def _configured_path(root: Path, value: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("baseline must be a non-empty relative path")
    path = Path(value)
    if path.anchor or ".." in path.parts:
        raise ValueError(f"baseline must stay inside the repository: {path}")
    for part in path.parts:
        root = root / part
        if root.is_symlink() or getattr(root, "is_junction", lambda: False)():
            raise ValueError(f"refusing to read symlink {root}")
    if not root.is_file():
        raise ValueError(f"baseline file not found: {root}")
    return root


def _load_baseline(path: Path) -> Baseline:
    try:
        rows = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(rows, list):
            raise ValueError("expected a list")
        counts = Counter()
        for row in rows:
            if not isinstance(row, list) or len(row) != 5:
                raise ValueError("expected [section, rule, file, job, count]")
            section, rule, file, job, count = row
            if (section not in ("ci", "tests") or not all(isinstance(s, str) for s in row[:4])
                    or not rule or not file or (section == "tests" and job)
                    or type(count) is not int or count <= 0):
                raise ValueError("invalid baseline entry")
            key = (section, rule, file, job)
            if key in counts:
                raise ValueError("duplicate baseline entry")
            counts[key] = count
        return counts
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError(f"{path}: {exc}") from exc


def audit_options(root: Path, args: argparse.Namespace) -> tuple[set[str], Baseline | None] | None:
    rules = _rule_ids(args.ignore_rule)
    root = root if root.is_dir() else root.parent
    path = args.audit_baseline
    try:
        if not args.no_config:
            defaults, baseline = _repository_rules(root)
            rules.update(defaults)
            if path is None and args.write_baseline is None and baseline is not None:
                path = _configured_path(root, baseline)
        return rules, _load_baseline(path) if path is not None else None
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return None


def write_baseline(path: Path, **sections: dict) -> int:
    counts = Counter(
        (section, f["rule"], f["file"], f.get("job", ""))
        for section, data in sections.items() for f in data["findings"]
    )
    rows = [[*key, count] for key, count in sorted(counts.items())]
    try:
        path.write_text(json.dumps(rows) + "\n", encoding="utf-8", newline="\n")
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


def apply_baseline(section: str, findings: list, baseline: Baseline | None,
                   include_files: set[str] | None, ignore_rules: set[str] | None,
                   only_rules: set[str] | None = None) -> dict[str, int]:
    if baseline is None:
        return {}
    remaining = Counter({key: count for key, count in baseline.items()
                         if key[0] == section and (include_files is None or key[2] in include_files)
                         and (only_rules is None or key[1] in only_rules)
                         and not (ignore_rules and key[1] in ignore_rules)})
    new = []
    for finding in findings:
        key = (section, finding.rule, finding.file, getattr(finding, "job", ""))
        if remaining[key]:
            remaining[key] -= 1
        else:
            new.append(finding)
    suppressed = len(findings) - len(new)
    findings[:] = new
    return {"suppressed_findings": suppressed, "stale_baseline_entries": sum(remaining.values())}


def baseline_summary(data: dict) -> str:
    return (f"Suppressed findings: {data['suppressed_findings']} · "
            f"Stale baseline entries: {data['stale_baseline_entries']}")


def add_changed_since_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--changed-since", metavar="REF",
        help="Only audit files changed since a local Git commit, including uncommitted changes.",
    )


def changed_files(target: Path, ref: str) -> set[str]:
    """Return repository-relative paths touched since REF, including deletions.

    Deleted paths are retained for dependency matching but are never scanned.
    """
    import os
    import subprocess

    if not ref or ref.startswith("-"):
        raise ValueError("invalid Git ref for --changed-since")
    root = target.resolve()
    if not root.is_dir():
        raise ValueError("--changed-since requires a local Git repository directory")

    def git(*args: str) -> bytes:
        try:
            result = subprocess.run(
                ["git", "-C", str(root), *args],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
            )
        except OSError as exc:
            raise ValueError(f"cannot run Git: {exc}") from exc
        if result.returncode:
            message = os.fsdecode(result.stderr).strip()
            raise ValueError(f"Git {args[0]} failed: {message}")
        return result.stdout

    top = Path(os.fsdecode(git("rev-parse", "--show-toplevel")).rstrip("\n"))
    if root != top.resolve():
        raise ValueError("--changed-since requires the Git repository root")
    commit = git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode("ascii").strip()
    if git("ls-files", "--unmerged", "-z", "--"):
        raise ValueError("--changed-since requires a Git index without unresolved merge conflicts")

    # Compare commits, index and worktree so changes that cancel out across these
    # layers are still in scope. Disable rename detection so dependency matching
    # sees both sides of a rename. Findings always reflect the current worktree.
    diff_args = ("--name-only", "-z", "--no-renames", "--no-ext-diff", "--diff-filter=ACDMRT")
    committed = git("diff", *diff_args, commit, "HEAD", "--")
    staged = git("diff", "--cached", *diff_args, "HEAD", "--")
    unstaged = git("diff", *diff_args, "--")
    untracked = git("ls-files", "--others", "--exclude-standard", "-z", "--")
    return {
        os.fsdecode(path)
        for path in (committed + staged + unstaged + untracked).split(b"\0")
        if path
    }
