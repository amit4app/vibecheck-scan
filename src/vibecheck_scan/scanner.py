"""Walk a project, read its text files safely, and run the rules."""

from __future__ import annotations

import fnmatch
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vibecheck_scan.files import SourceFile, classify
from vibecheck_scan.findings import Finding, mask, redact
from vibecheck_scan.rules import ALL_RULES, RULES_BY_ID, Hit, Project, Rule

MAX_FILE_BYTES = 1_000_000
MAX_FILES = 20_000
SNIFF_BYTES = 8192

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", "dist", "build",
    ".next", ".nuxt", ".svelte-kit", ".output", ".vercel", ".netlify", ".turbo", ".cache",
    "coverage", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", "site-packages",
    "bower_components", ".expo", ".angular", "target", ".terraform",
}  # fmt: skip
SKIP_FILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "poetry.lock", "uv.lock",
    "Pipfile.lock", "composer.lock", "Cargo.lock", "go.sum",
}  # fmt: skip
SKIP_SUFFIXES = (".min.js", ".min.css", ".map", ".snap")
BINARY_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svgz", ".pdf", ".zip", ".gz", ".tgz",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov", ".webm", ".wasm",
    ".so", ".dylib", ".dll", ".exe", ".pyc", ".jar", ".db", ".sqlite",
}  # fmt: skip

IGNORE = re.compile(r"vibecheck-scan:\s*ignore\s+((?:VC\d{3}[\s,]*){1,20})")
COMMENT_ONLY = re.compile(r"^\s*(?://|#|--|/\*|\*|<!--|\{/\*)")
CONFIG_KEYS = {"exclude", "disable"}


class ScanError(Exception):
    """A problem the user can fix, such as a missing folder or a broken config file."""


@dataclass
class Config:
    exclude: list[str] = field(default_factory=list)
    disable: set[str] = field(default_factory=set)


@dataclass
class ScanResult:
    root: Path
    findings: list[Finding]
    files_scanned: int
    files_skipped: int
    truncated: bool = False


def _validate(raw: dict[str, Any], source: str) -> Config:
    unknown = set(raw) - CONFIG_KEYS
    if unknown:
        raise ScanError(f"{source}: unknown setting(s): {', '.join(sorted(unknown))}")
    exclude = raw.get("exclude", [])
    disable = raw.get("disable", [])
    if not isinstance(exclude, list) or not all(isinstance(x, str) for x in exclude):
        raise ScanError(f"{source}: 'exclude' must be a list of path patterns")
    if not isinstance(disable, list) or not all(isinstance(x, str) for x in disable):
        raise ScanError(f"{source}: 'disable' must be a list of rule ids")
    bad = [x for x in disable if x.upper() not in RULES_BY_ID]
    if bad:
        raise ScanError(f"{source}: unknown rule id(s): {', '.join(bad)}")
    return Config(exclude=list(exclude), disable={x.upper() for x in disable})


def load_config(root: Path) -> Config:
    own = root / ".vibecheck-scan.toml"
    pyproject = root / "pyproject.toml"
    try:
        if own.is_file():
            return _validate(tomllib.loads(own.read_text(encoding="utf-8")), own.name)
        if pyproject.is_file():
            table = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            section = table.get("tool", {}).get("vibecheck-scan")
            if isinstance(section, dict):
                return _validate(section, "pyproject.toml [tool.vibecheck-scan]")
    except tomllib.TOMLDecodeError as error:
        name = own.name if own.is_file() else pyproject.name
        raise ScanError(f"{name} could not be read: {error}") from None
    return Config()


def _excluded(rel: str, patterns: list[str]) -> bool:
    return any(
        fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel, p.rstrip("/") + "/*") for p in patterns
    )


def _skip_by_name(name: str) -> bool:
    lowered = name.lower()
    return (
        name in SKIP_FILES
        or lowered.endswith(SKIP_SUFFIXES)
        or os.path.splitext(lowered)[1] in BINARY_SUFFIXES
    )


def _read_text(path: Path) -> str | None:
    """The file's text, or None if it is too big, binary or unreadable."""
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:SNIFF_BYTES]:
        return None
    return data.decode("utf-8", errors="replace")


def _candidates(root: Path, config: Config) -> list[tuple[Path, str]]:
    found: list[tuple[Path, str]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        dirnames[:] = sorted(
            d for d in dirnames if d not in SKIP_DIRS and not (here / d).is_symlink()
        )
        for name in sorted(filenames):
            path = here / name
            if path.is_symlink() or _skip_by_name(name):
                continue
            rel = path.relative_to(root).as_posix()
            if not _excluded(rel, config.exclude):
                found.append((path, rel))
    return found


def _ignored_rules(lines: list[str], index: int) -> set[str]:
    rules: set[str] = set()
    candidates = [lines[index]]
    if index > 0 and COMMENT_ONLY.match(lines[index - 1]):
        candidates.append(lines[index - 1])
    for line in candidates:
        m = IGNORE.search(line)
        if m:
            rules.update(re.findall(r"VC\d{3}", m.group(1)))
    return rules


def make_finding(rule: Rule, file: SourceFile, hit: Hit) -> Finding:
    line_text = file.lines[hit.line - 1] if 0 < hit.line <= len(file.lines) else ""
    if hit.secret:
        line_text = line_text.replace(hit.secret, "\0")
    snippet = redact(line_text.strip())[:200].replace("\0", mask(hit.secret) if hit.secret else "")
    detail = redact(hit.detail)
    return Finding(
        rule_id=rule.id,
        title=rule.title,
        severity=hit.severity or rule.severity,
        confidence=hit.confidence,
        path=file.rel,
        line=hit.line,
        column=hit.column,
        message=detail or rule.title,
        why=rule.why,
        fix=rule.fix,
        fix_prompt=rule.prompt.format(path=file.rel, line=hit.line, detail=detail or rule.title),
        snippet=snippet,
    )


def run_rules(project: Project, rules: list[Rule]) -> list[Finding]:
    findings: list[Finding] = []
    for rule in rules:
        if rule.check_file:
            for file in project.files:
                if file.kind not in rule.kinds or (rule.skip_tests and file.is_test):
                    continue
                for hit in rule.check_file(file):
                    if rule.id not in _ignored_rules(file.lines, hit.line - 1):
                        findings.append(make_finding(rule, file, hit))
        if rule.check_project:
            for rel, hit in rule.check_project(project):
                file = project.by_path(rel) or SourceFile(rel=rel, text="", kind="other")
                if not (file.lines and rule.id in _ignored_rules(file.lines, hit.line - 1)):
                    findings.append(make_finding(rule, file, hit))
    findings.sort(key=lambda f: (-f.severity, f.rule_id, f.path, f.line, f.column))
    return findings


def scan_file(root: Path, path: Path) -> list[Finding]:
    """Check one file of a project, judged by its place in the project (used by the hooks).

    Only file rules run; project-wide rules such as VC004 need the whole tree.
    """
    root = root.resolve()
    if path.is_symlink():
        return []
    resolved = path.resolve()
    if not resolved.is_relative_to(root) or not resolved.is_file():
        return []
    config = load_config(root)
    rel = resolved.relative_to(root).as_posix()
    if _excluded(rel, config.exclude) or _skip_by_name(resolved.name):
        return []
    if any(part in SKIP_DIRS for part in Path(rel).parts[:-1]):
        return []
    text = _read_text(resolved)
    if text is None:
        return []
    file = SourceFile(rel=rel, text=text, kind=classify(rel, text))
    rules = [r for r in ALL_RULES if r.check_file and r.id not in config.disable]
    return run_rules(Project(root=root, files=[file], use_git=False), rules)


def scan_path(
    target: Path, *, use_git: bool = True, only_rules: set[str] | None = None
) -> ScanResult:
    target = Path(target)
    if not target.exists():
        raise ScanError(f"{target} not found")
    single = target.is_file()
    root = (target.parent if single else target).resolve()
    config = load_config(root)

    if single:
        if target.is_symlink():
            raise ScanError(f"{target} is a symbolic link; scan the file it points to instead")
        candidates = [(target.resolve(), target.name)]
    else:
        candidates = _candidates(root, config)

    truncated = len(candidates) > MAX_FILES
    files: list[SourceFile] = []
    skipped = 0
    for path, rel in candidates[:MAX_FILES]:
        text = _read_text(path)
        if text is None:
            skipped += 1
            continue
        files.append(SourceFile(rel=rel, text=text, kind=classify(rel, text)))

    rules = [
        r
        for r in ALL_RULES
        if r.id not in config.disable and (only_rules is None or r.id in only_rules)
    ]
    if single:
        rules = [r for r in rules if r.check_file]
    project = Project(root=root, files=files, use_git=use_git and not single)
    return ScanResult(
        root=root,
        findings=run_rules(project, rules),
        files_scanned=len(files),
        files_skipped=skipped,
        truncated=truncated,
    )
