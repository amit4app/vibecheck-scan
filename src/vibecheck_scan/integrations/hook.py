"""Check a file right after a coding assistant edits it.

Claude Code (PostToolUse) sends an event like
{"cwd": ..., "tool_name": "Write", "tool_input": {"file_path": ...}}. Other tools can send
{"file_path": ...}. When something is found, the reply {"decision": "block", "reason": ...}
hands the findings back to the assistant so it fixes them straight away.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from vibecheck_scan.findings import Finding, Severity
from vibecheck_scan.scanner import ScanError, scan_file


def _edited_path(event: dict[str, Any]) -> str | None:
    tool_input = event.get("tool_input")
    candidates = [event.get("file_path"), event.get("path")]
    if isinstance(tool_input, dict):
        candidates = [tool_input.get("file_path"), tool_input.get("path"), *candidates]
    return next((c for c in candidates if isinstance(c, str) and c), None)


def _project_root(event: dict[str, Any]) -> Path:
    configured = os.environ.get("CLAUDE_PROJECT_DIR")
    if configured:
        return Path(configured)
    cwd = event.get("cwd")
    return Path(cwd) if isinstance(cwd, str) and cwd else Path.cwd()


def describe(findings: list[Finding]) -> str:
    lines = [
        f"vibecheck-scan found {len(findings)} security problem"
        f"{'' if len(findings) == 1 else 's'} in the file you just changed. Please fix "
        f"{'it' if len(findings) == 1 else 'them'} before continuing:"
    ]
    for f in findings:
        lines.append(
            f"- {f.rule_id} ({f.severity.label}) {f.title} at {f.path}:{f.line}: {f.message}. "
            f"{f.fix_prompt}"
        )
    lines.append(
        "If a finding is a false alarm, add a `vibecheck-scan: ignore <id> <reason>` comment."
    )
    return "\n".join(lines)


def run_hook(raw: str, min_severity: Severity) -> int:
    try:
        event = json.loads(raw)
        if not isinstance(event, dict):
            raise ValueError("expected a JSON object")
    except ValueError as error:
        print(f"vibecheck-scan hook: could not read the event: {error}", file=sys.stderr)
        return 1
    edited = _edited_path(event)
    if edited is None:
        return 0
    root = _project_root(event)
    path = Path(edited)
    if not path.is_absolute():
        path = root / path
    try:
        findings = [f for f in scan_file(root, path) if f.severity >= min_severity]
    except ScanError as error:
        print(f"vibecheck-scan hook: {error}", file=sys.stderr)
        return 1
    if findings:
        print(json.dumps({"decision": "block", "reason": describe(findings)}))
    return 0
