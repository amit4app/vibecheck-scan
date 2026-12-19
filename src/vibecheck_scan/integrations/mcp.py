"""A small MCP server (JSON-RPC over stdio) so any MCP-capable assistant can run the checks.

It only reads files inside the folder it was started in.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, TextIO

from vibecheck_scan import __version__
from vibecheck_scan.findings import Finding, score
from vibecheck_scan.integrations.hook import describe
from vibecheck_scan.scanner import ScanError, scan_file, scan_path

DEFAULT_PROTOCOL = "2025-06-18"

TOOLS = [
    {
        "name": "scan_file",
        "description": (
            "Check one file of this project for common security mistakes (secret keys in code, "
            "SQL injection, unsafe HTML, open CORS, weak secrets and more). Run it after "
            "writing or changing a file."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "file path inside the project"}
            },
            "required": ["path"],
        },
    },
    {
        "name": "scan_project",
        "description": (
            "Check the whole project for common security mistakes, including .env files that "
            "could be committed and open database rules."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "folder inside the project (default: all)",
                }
            },
        },
    },
]


def _inside(root: Path, raw: str) -> Path:
    candidate = (root / raw).resolve()
    if not candidate.is_relative_to(root):
        raise ScanError(f"{raw} is outside the project folder")
    return candidate


def _report(findings: list[Finding]) -> str:
    if not findings:
        return "No problems found. Score 10/10."
    summary = f"Score {score(f.severity for f in findings)}/10.\n"
    return summary + describe(findings)


def _call(root: Path, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        raw = arguments.get("path", ".")
        if not isinstance(raw, str):
            raise ScanError("path must be a string")
        target = _inside(root, raw)
        if name == "scan_file":
            findings = scan_file(root, target)
        elif name == "scan_project":
            findings = scan_path(target).findings
        else:
            raise ScanError(f"unknown tool {name}")
    except ScanError as error:
        return {"content": [{"type": "text", "text": str(error)}], "isError": True}
    return {"content": [{"type": "text", "text": _report(findings)}], "isError": False}


def _handle(root: Path, message: dict[str, Any]) -> dict[str, Any] | None:
    method = message.get("method")
    if "id" not in message:
        return None
    reply: dict[str, Any] = {"jsonrpc": "2.0", "id": message["id"]}
    raw_params = message.get("params")
    params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
    if method == "initialize":
        version = params.get("protocolVersion")
        reply["result"] = {
            "protocolVersion": version if isinstance(version, str) else DEFAULT_PROTOCOL,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "vibecheck-scan", "version": __version__},
        }
    elif method == "ping":
        reply["result"] = {}
    elif method == "tools/list":
        reply["result"] = {"tools": TOOLS}
    elif method == "tools/call":
        raw_arguments = params.get("arguments")
        arguments: dict[str, Any] = raw_arguments if isinstance(raw_arguments, dict) else {}
        reply["result"] = _call(root, str(params.get("name")), arguments)
    else:
        reply["error"] = {"code": -32601, "message": f"method not found: {method}"}
    return reply


def serve(stdin: TextIO, stdout: TextIO, root: Path | None = None) -> int:
    base = (root or Path.cwd()).resolve()
    for line in stdin:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except ValueError:
            reply: dict[str, Any] | None = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "parse error"},
            }
        else:
            reply = _handle(base, message) if isinstance(message, dict) else None
        if reply is not None:
            stdout.write(json.dumps(reply) + "\n")
            stdout.flush()
    return 0
