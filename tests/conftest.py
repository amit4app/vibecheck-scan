from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from vibecheck_scan.findings import Finding
from vibecheck_scan.scanner import scan_path

MakeProject = Callable[[dict[str, str]], Path]


@pytest.fixture
def project(tmp_path: Path) -> MakeProject:
    """Write {relative path: content} into a fresh folder and return it."""

    def make(files: dict[str, str]) -> Path:
        root = tmp_path / "app"
        root.mkdir(exist_ok=True)
        for rel, content in files.items():
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        return root

    return make


def ids(findings: list[Finding]) -> list[str]:
    return sorted(f.rule_id for f in findings)


def scan_files(project: MakeProject, files: dict[str, str]) -> list[Finding]:
    return scan_path(project(files), use_git=False).findings
