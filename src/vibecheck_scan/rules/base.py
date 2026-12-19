"""The shape every rule follows."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from vibecheck_scan.files import Kind, SourceFile
from vibecheck_scan.findings import Confidence, Severity


@dataclass(frozen=True)
class Hit:
    line: int
    """1-based line number."""
    column: int = 1
    detail: str = ""
    """What exactly was found, in a few words. Never contains a secret."""
    secret: str | None = None
    severity: Severity | None = None
    confidence: Confidence = Confidence.HIGH


@dataclass
class Project:
    root: Path
    files: list[SourceFile]
    use_git: bool

    def by_path(self, rel: str) -> SourceFile | None:
        return next((f for f in self.files if f.rel == rel), None)


FileCheck = Callable[[SourceFile], Iterable[Hit]]
ProjectCheck = Callable[[Project], Iterable[tuple[str, Hit]]]


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    why: str
    fix: str
    prompt: str
    """Fix prompt for a coding assistant. May use {path}, {line} and {detail}."""
    kinds: frozenset[Kind] = field(default_factory=frozenset)
    check_file: FileCheck | None = None
    check_project: ProjectCheck | None = None
    skip_tests: bool = True
