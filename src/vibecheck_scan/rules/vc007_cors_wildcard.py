from __future__ import annotations

import re
from collections.abc import Iterator

from vibecheck_scan.files import SourceFile
from vibecheck_scan.findings import Severity
from vibecheck_scan.rules.base import Hit, Rule

WILDCARD = [
    re.compile(r"""\ballow_origins\s*=\s*\[\s*["']\*["']\s*\]"""),
    re.compile(r"""\borigins\s*=\s*(?:\[\s*)?["']\*["']"""),
    re.compile(r"\bCORS\s*\(\s*app\s*(?:\)|,\s*supports_credentials)"),
    re.compile(r"\bcors\s*\(\s*\)"),
    re.compile(r"""\borigin\s*:\s*(?:["']\*["']|true\b)"""),
    re.compile(r"""Access-Control-Allow-Origin["']\s*,\s*["']\*["']"""),
    re.compile(r"""\bCORS_(?:ORIGIN_)?ALLOW_ALL(?:_ORIGINS)?\s*=\s*True"""),
]
CREDENTIALS = re.compile(
    r"""allow_credentials\s*=\s*True|supports_credentials\s*=\s*True|\bcredentials\s*:\s*true\b"""
    r"""|Access-Control-Allow-Credentials["']\s*,\s*["']true|CORS_ALLOW_CREDENTIALS\s*=\s*True"""
)


def check(file: SourceFile) -> Iterator[Hit]:
    with_credentials = bool(CREDENTIALS.search(file.text))
    for number, line in enumerate(file.lines, start=1):
        if line.lstrip().startswith(("#", "//", "*")):
            continue
        for pattern in WILDCARD:
            if m := pattern.search(line):
                if with_credentials:
                    yield Hit(
                        number,
                        m.start() + 1,
                        "any website may call this API with your users' logins",
                        severity=Severity.HIGH,
                    )
                else:
                    yield Hit(
                        number,
                        m.start() + 1,
                        "any website may call this API",
                        severity=Severity.LOW,
                    )
                break


RULE = Rule(
    id="VC007",
    title="CORS open to every website",
    severity=Severity.HIGH,
    why=(
        "CORS decides which websites may call your API from a browser. Allowing every origin is "
        "fine for a fully public, read-only API, but together with cookies or logins it lets any "
        "website make requests as your signed-in users."
    ),
    fix=(
        "List the exact origins that need access (for example https://yourapp.com) instead of * "
        "or 'reflect any origin', especially when credentials are allowed."
    ),
    prompt=(
        "In {path} at line {line} the CORS settings allow {detail}. Replace the wildcard with an "
        "explicit list of allowed origins read from configuration, and keep credentials enabled "
        "only if the app really needs cookies across origins."
    ),
    kinds=frozenset({"server", "other"}),
    check_file=check,
)
