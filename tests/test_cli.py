from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.conftest import MakeProject
from vibecheck_scan import __version__
from vibecheck_scan.cli import main

OPENAI = "sk-proj-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"
VULNERABLE = {
    "src/App.tsx": f'const key = "{OPENAI}";\n',
    "src/view.tsx": "el.innerHTML = name;\n",
    ".gitignore": ".env*\n",
}


def run(args: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(args)
    out, err = capsys.readouterr()
    return code, out, err


def test_clean_project_exits_zero(project: MakeProject, capsys: pytest.CaptureFixture[str]) -> None:
    root = project({"src/App.tsx": "export const x = 1;\n"})
    code, out, _ = run(["scan", str(root), "--no-git"], capsys)
    assert code == 0
    assert "No problems found" in out
    assert "10/10" in out


def test_findings_exit_one_and_read_plainly(
    project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = project(VULNERABLE)
    code, out, _ = run(["scan", str(root), "--no-git", "--no-color"], capsys)
    assert code == 1
    assert "CRITICAL  VC001  Secret key written into the code" in out
    assert "src/App.tsx:1" in out
    assert "Why it matters" in out
    assert "How to fix" in out
    assert "Ask your coding assistant" in out
    assert "2 problems" in out
    assert "\x1b[" not in out


def test_fail_on_sets_the_threshold(
    project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = project({"src/view.tsx": "el.innerHTML = name;\n"})
    assert run(["scan", str(root), "--no-git", "--fail-on", "high"], capsys)[0] == 0
    assert run(["scan", str(root), "--no-git", "--fail-on", "medium"], capsys)[0] == 1
    assert run(["scan", str(root), "--no-git", "--fail-on", "none"], capsys)[0] == 0


def test_json_output(project: MakeProject, capsys: pytest.CaptureFixture[str]) -> None:
    root = project(VULNERABLE)
    code, out, _ = run(["scan", str(root), "--no-git", "--format", "json"], capsys)
    data = json.loads(out)
    assert code == 1
    assert data["tool"] == {"name": "vibecheck-scan", "version": __version__}
    assert data["summary"]["score"] == 6
    assert data["summary"]["by_severity"] == {"critical": 1, "high": 0, "medium": 1, "low": 0}
    first = data["findings"][0]
    assert (first["rule_id"], first["severity"], first["path"], first["line"]) == (
        "VC001",
        "critical",
        "src/App.tsx",
        1,
    )


def test_sarif_output_for_github(project: MakeProject, capsys: pytest.CaptureFixture[str]) -> None:
    root = project(VULNERABLE)
    _, out, _ = run(["scan", str(root), "--no-git", "--format", "sarif"], capsys)
    sarif = json.loads(out)
    assert sarif["version"] == "2.1.0"
    run_ = sarif["runs"][0]
    rules = {r["id"]: r for r in run_["tool"]["driver"]["rules"]}
    assert rules["VC001"]["properties"]["security-severity"] == "9.5"
    result = run_["results"][0]
    assert result["ruleId"] == "VC001"
    assert result["level"] == "error"
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "src/App.tsx"
    assert location["region"]["startLine"] == 1


@pytest.mark.parametrize("fmt", ["text", "json", "sarif"])
def test_no_output_format_ever_contains_a_secret(
    project: MakeProject, capsys: pytest.CaptureFixture[str], fmt: str
) -> None:
    root = project(VULNERABLE)
    _, out, err = run(["scan", str(root), "--no-git", "--format", fmt], capsys)
    for text in (out, err):
        assert OPENAI not in text
        assert OPENAI[8:20] not in text


def test_writes_to_a_file(
    project: MakeProject, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    root = project(VULNERABLE)
    target = tmp_path / "report.sarif"
    code, out, _ = run(
        ["scan", str(root), "--no-git", "--format", "sarif", "--output", str(target)], capsys
    )
    assert code == 1
    assert out == ""
    assert json.loads(target.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_lists_rules(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(["rules"], capsys)
    assert code == 0
    assert "VC001" in out and "VC011" in out


def test_a_missing_path_is_a_usage_error(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    code, _, err = run(["scan", str(tmp_path / "missing")], capsys)
    assert code == 2
    assert "not found" in err


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stop:
        main(["--version"])
    assert stop.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_respects_no_color(
    project: MakeProject, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    root = project(VULNERABLE)
    _, out, _ = run(["scan", str(root), "--no-git"], capsys)
    assert "\x1b[" not in out
