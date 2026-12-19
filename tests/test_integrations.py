from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from tests.conftest import MakeProject
from vibecheck_scan.findings import Severity
from vibecheck_scan.integrations.hook import run_hook
from vibecheck_scan.integrations.mcp import serve
from vibecheck_scan.scanner import scan_file

OPENAI = "sk-proj-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"


def test_scan_file_judges_a_file_by_its_place_in_the_project(project: MakeProject) -> None:
    root = project({"src/App.tsx": f'const k = "{OPENAI}";\n', ".vibecheck-scan.toml": ""})
    (finding,) = scan_file(root, root / "src" / "App.tsx")
    assert (finding.path, finding.severity) == ("src/App.tsx", Severity.CRITICAL)


def test_scan_file_respects_the_project_config(project: MakeProject) -> None:
    root = project(
        {"src/App.tsx": "el.innerHTML = x;\n", ".vibecheck-scan.toml": 'disable = ["VC010"]\n'}
    )
    assert scan_file(root, root / "src" / "App.tsx") == []


def claude_event(path: Path, cwd: Path) -> str:
    return json.dumps(
        {
            "session_id": "s",
            "cwd": str(cwd),
            "hook_event_name": "PostToolUse",
            "tool_name": "Write",
            "tool_input": {"file_path": str(path), "content": "..."},
        }
    )


def test_hook_tells_the_assistant_to_fix_a_mistake(
    project: MakeProject, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    root = project({"src/App.tsx": f'const key = "{OPENAI}";\n'})
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    code = run_hook(claude_event(root / "src" / "App.tsx", root), Severity.MEDIUM)
    out = capsys.readouterr().out
    reply = json.loads(out)
    assert code == 0
    assert reply["decision"] == "block"
    assert "VC001" in reply["reason"]
    assert "src/App.tsx:1" in reply["reason"]
    assert "server-side environment variable" in reply["reason"]
    assert OPENAI not in out


def test_hook_is_silent_when_the_file_is_fine(
    project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = project({"src/App.tsx": "export const x = 1;\n"})
    assert run_hook(claude_event(root / "src" / "App.tsx", root), Severity.MEDIUM) == 0
    assert capsys.readouterr().out == ""


def test_hook_ignores_findings_below_its_threshold(
    project: MakeProject, capsys: pytest.CaptureFixture[str]
) -> None:
    root = project({"src/App.tsx": "el.innerHTML = x;\n"})
    assert run_hook(claude_event(root / "src" / "App.tsx", root), Severity.HIGH) == 0
    assert capsys.readouterr().out == ""


def test_hook_never_scans_outside_the_project(
    project: MakeProject, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    root = project({"src/App.tsx": "x"})
    outside = tmp_path / "elsewhere.ts"
    outside.write_text(f'const k = "{OPENAI}";\n', encoding="utf-8")
    assert run_hook(claude_event(outside, root), Severity.MEDIUM) == 0
    assert capsys.readouterr().out == ""


def test_hook_accepts_a_plain_file_path_event(
    project: MakeProject, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    root = project({"src/App.tsx": f'const k = "{OPENAI}";\n'})
    monkeypatch.chdir(root)
    event = json.dumps({"file_path": str(root / "src" / "App.tsx")})
    assert run_hook(event, Severity.MEDIUM) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "block"


def test_hook_reports_bad_input_without_blocking(capsys: pytest.CaptureFixture[str]) -> None:
    assert run_hook("not json", Severity.MEDIUM) == 1
    assert "could not read" in capsys.readouterr().err


def mcp(messages: list[dict[str, object]], root: Path) -> list[dict[str, object]]:
    stdin = io.StringIO("".join(json.dumps(m) + "\n" for m in messages))
    stdout = io.StringIO()
    assert serve(stdin, stdout, root=root) == 0
    return [json.loads(line) for line in stdout.getvalue().splitlines()]


def test_mcp_server_handshake_and_tool_list(project: MakeProject) -> None:
    root = project({"src/App.tsx": "x"})
    replies = mcp(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18"},
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        ],
        root,
    )
    assert [r["id"] for r in replies] == [1, 2]
    init = replies[0]["result"]
    assert isinstance(init, dict)
    assert init["protocolVersion"] == "2025-06-18"
    assert init["serverInfo"]["name"] == "vibecheck-scan"
    tools = replies[1]["result"]
    assert isinstance(tools, dict)
    assert {t["name"] for t in tools["tools"]} == {"scan_file", "scan_project"}


def test_mcp_scans_a_file_and_the_project(project: MakeProject) -> None:
    root = project({"src/App.tsx": f'const k = "{OPENAI}";\n', ".gitignore": ".env\n"})
    replies = mcp(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "scan_file", "arguments": {"path": "src/App.tsx"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "scan_project", "arguments": {}},
            },
        ],
        root,
    )
    for reply in replies:
        result = reply["result"]
        assert isinstance(result, dict)
        text = result["content"][0]["text"]
        assert "VC001" in text
        assert OPENAI not in text


def test_mcp_refuses_paths_outside_the_project(project: MakeProject, tmp_path: Path) -> None:
    root = project({"src/App.tsx": "x"})
    replies = mcp(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "scan_file", "arguments": {"path": "../../etc/passwd"}},
            }
        ],
        root,
    )
    result = replies[0]["result"]
    assert isinstance(result, dict)
    assert result["isError"] is True
    assert "outside" in result["content"][0]["text"]


def test_mcp_answers_unknown_methods_with_an_error(project: MakeProject) -> None:
    root = project({"a.ts": "x"})
    (reply,) = mcp([{"jsonrpc": "2.0", "id": 9, "method": "nope"}], root)
    error = reply["error"]
    assert isinstance(error, dict)
    assert error["code"] == -32601
