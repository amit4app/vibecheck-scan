from __future__ import annotations

import textwrap
from collections.abc import Callable

from vibecheck_scan.findings import Finding, Severity, score
from vibecheck_scan.scanner import ScanResult

COLORS = {
    Severity.CRITICAL: "\x1b[1;37;41m",
    Severity.HIGH: "\x1b[1;31m",
    Severity.MEDIUM: "\x1b[1;33m",
    Severity.LOW: "\x1b[1;36m",
}
DIM = "\x1b[2m"
BOLD = "\x1b[1m"
RESET = "\x1b[0m"
WIDTH = 88


def _wrap(text: str, indent: str = "    ") -> str:
    return textwrap.fill(text, width=WIDTH, initial_indent=indent, subsequent_indent=indent)


def render_text(result: ScanResult, *, color: bool) -> str:
    def paint(code: str, text: str) -> str:
        return f"{code}{text}{RESET}" if color else text

    lines: list[str] = []
    findings = result.findings
    for finding in findings:
        lines.extend(_finding(finding, paint))

    total = len(findings)
    points = score(f.severity for f in findings)
    if total == 0:
        lines.append(paint(BOLD, "No problems found.") + f"  Score {points}/10")
    else:
        counts = ", ".join(
            f"{sum(f.severity is s for f in findings)} {s.label}"
            for s in sorted(Severity, reverse=True)
            if any(f.severity is s for f in findings)
        )
        noun = "problem" if total == 1 else "problems"
        lines.append(paint(BOLD, f"{total} {noun} ({counts}).") + f"  Score {points}/10")
    scanned = f"Scanned {result.files_scanned} files"
    if result.files_skipped:
        scanned += f", skipped {result.files_skipped} (binary or over 1 MB)"
    if result.truncated:
        scanned += ". Stopped early: too many files, scan a smaller folder"
    lines.append(paint(DIM, scanned + "."))
    lines.append(paint(DIM, "This catches common mistakes; it is not a full security review."))
    return "\n".join(lines) + "\n"


def _finding(finding: Finding, paint: Callable[[str, str], str]) -> list[str]:
    label = f"{finding.severity.label.upper():<8}"
    head = f"{paint(COLORS[finding.severity], label)}  {finding.rule_id}  {finding.title}"
    where = f"  {finding.path}:{finding.line}  {finding.message}"
    if finding.confidence.value != "high":
        where += f"  ({finding.confidence.value} confidence, please review)"
    out = [head, where]
    if finding.snippet:
        out.append(paint(DIM, "    > " + finding.snippet))
    out.append("  Why it matters:")
    out.append(_wrap(finding.why))
    out.append("  How to fix:")
    out.append(_wrap(finding.fix))
    out.append("  Ask your coding assistant:")
    out.append(_wrap('"' + finding.fix_prompt + '"'))
    out.append("")
    return out
