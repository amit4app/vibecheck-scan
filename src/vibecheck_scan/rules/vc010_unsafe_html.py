from __future__ import annotations

import re
from collections.abc import Iterator

from vibecheck_scan.files import SourceFile
from vibecheck_scan.findings import Confidence, Severity
from vibecheck_scan.rules.base import Hit, Rule

SANITIZED = re.compile(r"\b(?:DOMPurify\.sanitize|sanitize(?:Html)?|xss)\s*\(")
LITERAL = re.compile(r"""^\s*(?:"[^"$]*"|'[^']*'|`[^`$]*`)\s*[;,)}]*\s*$""")

JS_SINKS: list[tuple[str, re.Pattern[str]]] = [
    (
        "dangerouslySetInnerHTML",
        re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*(.{1,300})"),
    ),
    ("innerHTML", re.compile(r"\.(?:inner|outer)HTML\s*\+?=\s*(.{1,300})")),
    ("insertAdjacentHTML", re.compile(r"\.insertAdjacentHTML\s*\([^,]{1,40},\s*(.{1,300})")),
    ("document.write", re.compile(r"\bdocument\.write(?:ln)?\s*\(\s*(.{1,300})")),
    ("v-html", re.compile(r"""\bv-html\s*=\s*["']([^"']{1,300})""")),
    ("eval", re.compile(r"(?<![\w.])eval\s*\(\s*(.{1,300})")),
    ("new Function", re.compile(r"\bnew\s+Function\s*\(\s*(.{1,300})")),
]
PY_SINKS: list[tuple[str, re.Pattern[str]]] = [
    ("eval", re.compile(r"(?<![\w.])eval\s*\(\s*(.{1,300})")),
    ("exec", re.compile(r"(?<![\w.])exec\s*\(\s*(.{1,300})")),
]


def _is_constant(value: str) -> bool:
    return bool(LITERAL.match(value))


def check(file: SourceFile) -> Iterator[Hit]:
    sinks = PY_SINKS if file.suffix == ".py" else JS_SINKS
    for number, line in enumerate(file.lines, start=1):
        stripped = line.lstrip()
        if stripped.startswith(("//", "#", "*", "/*")):
            continue
        for name, pattern in sinks:
            m = pattern.search(line)
            if not m or _is_constant(m.group(1)) or SANITIZED.search(m.group(1)):
                continue
            code_exec = name in {"eval", "exec", "new Function"}
            yield Hit(
                line=number,
                column=m.start() + 1,
                detail=f"{name} with a value that isn't a fixed string",
                confidence=Confidence.MEDIUM,
                severity=Severity.HIGH if code_exec and file.kind == "server" else None,
            )


RULE = Rule(
    id="VC010",
    title="Unsafe HTML or code built from data",
    severity=Severity.MEDIUM,
    why=(
        "If any part of this value comes from a user, a URL or the database, an attacker can "
        "inject their own script or code. In the browser that can steal sessions or act as the "
        "user; on the server it can run commands."
    ),
    fix=(
        "Render text as text (textContent, or normal JSX {value}) instead of HTML. If you really "
        "need HTML, clean it with a sanitizer such as DOMPurify first. Never pass data to eval, "
        "exec or new Function."
    ),
    prompt=(
        "In {path} at line {line} there is {detail}. Change it so user-controlled data is never "
        "treated as HTML or code: render it as plain text, or sanitize it with DOMPurify before "
        "inserting HTML. Replace any eval/exec/new Function with explicit logic."
    ),
    kinds=frozenset({"client", "server", "other"}),
    check_file=check,
)
