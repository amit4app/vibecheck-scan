from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import PurePosixPath

from vibecheck_scan.files import SourceFile
from vibecheck_scan.findings import Severity
from vibecheck_scan.rules.base import Hit, Rule

PY_PATTERNS = [
    (re.compile(r"^\s*DEBUG\s*=\s*True\b"), "DEBUG is switched on in the settings"),
    (re.compile(r"\.run\s*\([^)]{0,200}\bdebug\s*=\s*True"), "the app is started in debug mode"),
]
ENV_DEBUG = re.compile(
    r"""^\s*(?:export\s+)?(?:FLASK_DEBUG|DJANGO_DEBUG|APP_DEBUG|DEBUG)\s*=\s*["']?(?:1|true|yes|on)\b""",
    re.IGNORECASE,
)


def _development_only(file: SourceFile) -> bool:
    parts = PurePosixPath(file.rel.lower()).parts
    name = parts[-1]
    return (
        any(p in {"scripts", "dev", "local", "examples"} for p in parts[:-1])
        or name.startswith(("dev", "local", "debug"))
        or "_dev" in name
        or ".dev." in name
    )


def check(file: SourceFile) -> Iterator[Hit]:
    if file.kind == "env":
        if "prod" not in file.name.lower():
            return
        for number, line in enumerate(file.lines, start=1):
            if m := ENV_DEBUG.search(line):
                yield Hit(number, m.start() + 1, "debug mode switched on in production settings")
        return
    if file.suffix != ".py" or _development_only(file):
        return
    settings_file = "settings" in file.name or "config" in file.name
    for number, line in enumerate(file.lines, start=1):
        for index, (pattern, detail) in enumerate(PY_PATTERNS):
            if index == 0 and not settings_file:
                continue
            if m := pattern.search(line):
                yield Hit(number, m.start() + 1, detail)


RULE = Rule(
    id="VC008",
    title="Debug mode left on",
    severity=Severity.MEDIUM,
    why=(
        "Debug mode shows detailed error pages with your code, settings and sometimes secrets to "
        "anyone who triggers an error. Some debuggers even let visitors run code on the server."
    ),
    fix=(
        "Turn debug mode on only through an environment variable that is off in production, "
        "for example DEBUG = os.environ.get('DEBUG') == '1'."
    ),
    prompt=(
        "In {path} at line {line}: {detail}. Make debug mode depend on an environment variable "
        "that defaults to off, and make sure production never sets it."
    ),
    kinds=frozenset({"server", "other", "env"}),
    check_file=check,
)
