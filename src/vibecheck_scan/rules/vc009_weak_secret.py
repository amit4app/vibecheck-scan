from __future__ import annotations

import re
from collections.abc import Iterator

from vibecheck_scan.files import SourceFile
from vibecheck_scan.findings import Severity
from vibecheck_scan.rules.base import Hit, Rule

WEAK = {
    "secret", "changeme", "change-me", "changethis", "password", "passw0rd", "123456",
    "12345678", "admin", "test", "dev", "development", "default", "supersecret", "super-secret",
    "mysecret", "my-secret", "secretkey", "secret-key", "your-secret", "your-secret-key",
    "jwt-secret", "jwtsecret", "jwt_secret", "keyboard cat", "shhhhh", "s3cr3t", "qwerty",
    "letmein", "dev-secret", "secret123", "topsecret",
}  # fmt: skip
NAME = r"(?:[A-Za-z0-9_]*(?:SECRET|Secret|secret|JWT_KEY|SIGNING_KEY|SESSION_KEY)[A-Za-z0-9_]*)"
ASSIGNED = re.compile(r"""\b(""" + NAME + r""")\s*[:=]\s*["']([^"'\n]{0,200})["']""")
JWT_SIGN = re.compile(
    r"""\bjwt\.(?:sign|verify|encode)\s*\([^,()]{1,200},\s*["']([^"'\n]{0,200})["']"""
)
JS_FALLBACK = re.compile(
    r"""process\.env\.[A-Z0-9_]*(?:SECRET|KEY)[A-Z0-9_]*\s*(?:\|\||\?\?)\s*["']([^"'\n]{1,200})["']"""
)
PY_FALLBACK = re.compile(
    r"""(?:getenv|environ\.get)\s*\(\s*["'][A-Z0-9_]*(?:SECRET|KEY)[A-Z0-9_]*["']\s*,\s*["']([^"'\n]{1,200})["']"""
)
NO_VERIFY = re.compile(
    r"""algorithms\s*=\s*\[[^\]]{0,100}["']none["']|\balgorithm\s*:\s*["']none["']"""
    r"""|verify_signature["']\s*:\s*False|\bverify\s*=\s*False"""
)
ENV_LINE = re.compile(r"""^\s*(?:export\s+)?(""" + NAME + r""")\s*=\s*["']?([^"'\s#]*)""")


def is_weak(value: str) -> bool:
    lowered = value.lower()
    return bool(value) and (
        lowered in WEAK or len(value) < 16 or lowered.startswith("django-insecure-")
    )


def check(file: SourceFile) -> Iterator[Hit]:
    for number, line in enumerate(file.lines, start=1):
        stripped = line.lstrip()
        if stripped.startswith(("#", "//", "*")):
            continue
        if file.kind == "env":
            m = ENV_LINE.match(line)
            if m and is_weak(m.group(2)):
                yield Hit(number, 1, f"{m.group(1)} is set to a weak value")
            continue
        if m := (JS_FALLBACK.search(line) or PY_FALLBACK.search(line)):
            yield Hit(number, m.start() + 1, "a secret falls back to a hard-coded value when unset")
        elif (m := JWT_SIGN.search(line)) and is_weak(m.group(1)):
            yield Hit(number, m.start() + 1, "tokens are signed with a weak, hard-coded secret")
        elif (m := ASSIGNED.search(line)) and is_weak(m.group(2)):
            yield Hit(number, m.start() + 1, f"{m.group(1)} is set to a weak, hard-coded value")
        elif m := NO_VERIFY.search(line):
            yield Hit(
                number,
                m.start() + 1,
                "token signatures are not checked",
                severity=Severity.CRITICAL,
            )


RULE = Rule(
    id="VC009",
    title="Weak or default secret",
    severity=Severity.HIGH,
    why=(
        "Login tokens and sessions are only as safe as the secret that signs them. A short, "
        "common or default secret can be guessed, and then anyone can create a valid login as "
        "any user. A fallback value means production silently uses it if the variable is missing."
    ),
    fix=(
        'Generate a long random secret (for example: python -c "import secrets; '
        'print(secrets.token_urlsafe(48))"), keep it in an environment variable, and make the '
        "app refuse to start if it is missing. Always verify token signatures."
    ),
    prompt=(
        "In {path} at line {line}: {detail}. Read the secret from an environment variable with "
        "no fallback, stop the app with a clear error if it is missing, and make sure tokens are "
        "always verified with a fixed algorithm such as HS256."
    ),
    kinds=frozenset({"server", "client", "other", "env"}),
    check_file=check,
)
