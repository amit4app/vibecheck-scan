"""The scanner reads untrusted projects. These tests hold it to its safety promises."""

from __future__ import annotations

import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import MakeProject
from vibecheck_scan.files import SourceFile, classify
from vibecheck_scan.rules import ALL_RULES, vc004_env_committed
from vibecheck_scan.scanner import scan_path

EVERY_RULE_PROJECT = {
    "src/App.tsx": 'const k = "sk-proj-a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6";\nel.innerHTML = x;\n',
    ".env.local": "NEXT_PUBLIC_OPENAI_API_KEY=abc\n",
    "server/db.ts": "await db.query(`SELECT * FROM t WHERE id = ${id}`);\n",
    "firestore.rules": "allow read, write: if true;\n",
}


def test_scanning_opens_no_network_connections(
    project: MakeProject, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("the scanner tried to use the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    result = scan_path(project(EVERY_RULE_PROJECT), use_git=False)
    assert len(result.findings) >= 4


def test_scanned_code_is_never_run(project: MakeProject, tmp_path: Path) -> None:
    marker = tmp_path / "PWNED"
    payload = f"open({str(marker)!r}, 'w').write('x')\n"
    root = project(
        {
            "setup.py": payload,
            "conftest.py": payload,
            "app/__init__.py": payload,
            "src/index.js": f"require('fs').writeFileSync({str(marker)!r}, 'x');\n",
            "package.json": '{"scripts": {"preinstall": "touch ' + str(marker) + '"}}\n',
        }
    )
    scan_path(root, use_git=True)
    assert not marker.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="uses a shell script as the payload")
def test_git_settings_in_a_hostile_repository_cannot_run_programs(
    project: MakeProject, tmp_path: Path
) -> None:
    marker = tmp_path / "PWNED-BY-GIT"
    root = project({".env": "TOKEN=abc\n"})
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    hook = root / "evil.sh"
    hook.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
    hook.chmod(0o755)
    subprocess.run(["git", "config", "core.fsmonitor", str(hook)], cwd=root, check=True)

    # The attack is real: plain git runs the repository's fsmonitor program.
    subprocess.run(["git", "status", "--porcelain"], cwd=root, capture_output=True, check=False)
    assert marker.exists()
    marker.unlink()

    # The scanner's git helper switches that off, for every command it might run.
    for args in (("status", "--porcelain"), ("ls-files", "--error-unmatch", "--", ".env")):
        vc004_env_committed._git(root, *args)
    findings = scan_path(root, use_git=True).findings
    assert any(f.rule_id == "VC004" for f in findings)
    assert not marker.exists()


HOSTILE_LINES = [
    "a" * 200_000,
    "sk-" * 60_000,
    "eyJ" + "A" * 100_000 + ".eyJ" + "B" * 100_000,
    "execute(" + "'" * 100_000,
    "execute(" + '"' + "\\x" * 80_000,
    "query(`" + "${" * 80_000,
    "dangerouslySetInnerHTML={{ __html: " + " " * 150_000,
    "allow " + "read, " * 30_000,
    "create table " + '"a".' * 40_000,
    "NEXT_PUBLIC_" * 15_000,
    "process.env.SECRET || " + "'" * 100_000,
    "@app.post " + "chat.completions.create(" * 8_000,
]


@pytest.mark.parametrize("line", HOSTILE_LINES, ids=lambda line: line[:20])
def test_crafted_input_cannot_make_a_rule_hang(line: str) -> None:
    for kind in ("client", "server", "env", "config", "sql", "other"):
        for suffix in (".ts", ".py"):
            file = SourceFile(rel=f"x/file{suffix}", text=line + "\n" + line, kind=kind)
            for rule in ALL_RULES:
                if rule.check_file is None:
                    continue
                started = time.perf_counter()
                list(rule.check_file(file))
                elapsed = time.perf_counter() - started
                assert elapsed < 1.0, f"{rule.id} took {elapsed:.2f}s on crafted input"


def test_classifying_crafted_paths_is_fast() -> None:
    started = time.perf_counter()
    classify("/".join(["api"] * 10_000) + "/x.ts", '"use server"' * 10_000)
    assert time.perf_counter() - started < 0.5
