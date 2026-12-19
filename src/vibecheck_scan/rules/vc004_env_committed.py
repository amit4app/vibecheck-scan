from __future__ import annotations

import fnmatch
import re
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path, PurePosixPath

from vibecheck_scan.findings import Severity
from vibecheck_scan.rules.base import Hit, Project, Rule

ENV_NAME = re.compile(r"^\.env(?:\.[\w.-]+)?$")
EXAMPLE_WORDS = ("example", "sample", "template", "defaults", "dist", "schema")
ASSIGNMENT = re.compile(r"^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*\S")

# Settings that make git run programs or hooks are switched off: the scanned
# repository might not be trustworthy.
GIT_SAFE = ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"]


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[str] | None:
    git = shutil.which("git")
    if git is None:
        return None
    try:
        return subprocess.run(  # noqa: S603 (fixed arguments, no shell)
            [git, *GIT_SAFE, *args],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def _in_git_repo(root: Path) -> bool:
    result = _git(root, "rev-parse", "--is-inside-work-tree")
    return result is not None and result.returncode == 0 and result.stdout.strip() == "true"


def _gitignore_says_ignored(root: Path, rel: str) -> bool:
    gitignore = root / ".gitignore"
    if not gitignore.is_file():
        return False
    name = PurePosixPath(rel).name
    ignored = False
    for raw in gitignore.read_text(encoding="utf-8", errors="replace").splitlines():
        pattern = raw.strip()
        if not pattern or pattern.startswith("#"):
            continue
        negate = pattern.startswith("!")
        pattern = pattern.lstrip("!").lstrip("/").rstrip("/")
        if fnmatch.fnmatch(name, pattern) or fnmatch.fnmatch(rel, pattern):
            ignored = not negate
    return ignored


def check(project: Project) -> Iterator[tuple[str, Hit]]:
    env_files = [
        f
        for f in project.files
        if ENV_NAME.match(f.name)
        and not any(word in f.name.lower() for word in EXAMPLE_WORDS)
        and any(ASSIGNMENT.match(line) and not line.lstrip().startswith("#") for line in f.lines)
    ]
    if not env_files:
        return
    use_git = project.use_git and _in_git_repo(project.root)
    for file in env_files:
        if use_git:
            tracked = _git(project.root, "ls-files", "--error-unmatch", "--", file.rel)
            if tracked is not None and tracked.returncode == 0:
                yield file.rel, Hit(1, 1, f"{file.rel} is committed to Git", severity=Severity.HIGH)
                continue
            ignored = _git(project.root, "check-ignore", "-q", "--", file.rel)
            is_ignored = ignored is not None and ignored.returncode == 0
        else:
            is_ignored = _gitignore_says_ignored(project.root, file.rel)
        if not is_ignored:
            yield (
                file.rel,
                Hit(
                    1,
                    1,
                    f"{file.rel} is not in .gitignore, so the next commit can include it",
                    severity=Severity.MEDIUM,
                ),
            )


RULE = Rule(
    id="VC004",
    title=".env file can end up in Git",
    severity=Severity.HIGH,
    why=(
        "An .env file holds your passwords and API keys. Once it is committed it stays in the "
        "repository's history, even if you delete it later, and anyone with access to the "
        "repository (or everyone, if it is public) can read it."
    ),
    fix=(
        "Add .env* (and !.env.example) to .gitignore. If it was already committed, run "
        "git rm --cached on it, and rotate every key it contained."
    ),
    prompt=(
        "{detail}. Add `.env*` and `!.env.example` to .gitignore, stop tracking the file with "
        "`git rm --cached {path}`, and create a .env.example with the same variable names but no "
        "values. Remind me to rotate every secret that was in it."
    ),
    kinds=frozenset({"env"}),
    check_project=check,
)
