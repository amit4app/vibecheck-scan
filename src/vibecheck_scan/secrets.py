"""Recognising secret keys, and making sure they are never printed."""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass


@dataclass(frozen=True)
class SecretMatch:
    kind: str
    value: str
    start: int


# Each pattern is anchored on a fixed prefix and uses bounded character classes,
# so matching stays linear in the length of the line.
PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,200}")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,200}")),
    ("Stripe secret key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,200}")),
    ("Stripe test secret key", re.compile(r"\b(?:sk|rk)_test_[A-Za-z0-9]{16,200}")),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    (
        "GitHub token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})"),
    ),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,200}")),
    ("Groq API key", re.compile(r"\bgsk_[A-Za-z0-9]{40,100}")),
    (
        "Private key",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"),
    ),
]

JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,2000}\.(eyJ[A-Za-z0-9_-]{8,4000})\.[A-Za-z0-9_-]{8,2000}")

PLACEHOLDER_HINTS = (
    "xxxx", "your", "example", "dummy", "placeholder", "changeme", "replace", "insert",
    "redacted", "fake", "sample", "0000000000", "1234567890",
)  # fmt: skip


def looks_like_placeholder(value: str) -> bool:
    lowered = value.lower()
    if any(hint in lowered for hint in PLACEHOLDER_HINTS):
        return True
    if "..." in value or "<" in value or "*" in value:
        return True
    return len(set(value)) <= 8


def _jwt_role(payload: str) -> str | None:
    padded = payload + "=" * (-len(payload) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode(padded))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    role = data.get("role") if isinstance(data, dict) else None
    return role if isinstance(role, str) else None


def find_secrets(line: str) -> Iterator[SecretMatch]:
    """Real-looking secret keys in one line of text (placeholders are left out)."""
    taken: list[tuple[int, int]] = []
    for kind, pattern in PATTERNS:
        for m in pattern.finditer(line):
            if any(a <= m.start() < b for a, b in taken):
                continue
            if kind != "Private key" and looks_like_placeholder(m.group(0)):
                continue
            taken.append((m.start(), m.end()))
            yield SecretMatch(kind, m.group(0), m.start())
    for m in JWT.finditer(line):
        if _jwt_role(m.group(1)) == "service_role":
            yield SecretMatch("Supabase service role key", m.group(0), m.start())


def mask(value: str) -> str:
    if len(value) <= 8:
        return "•" * len(value)
    return value[:5] + "…••••"


def redact(text: str) -> str:
    """Replace every recognisable secret in `text` with its masked form."""
    for kind, pattern in PATTERNS:
        if kind == "Private key":
            continue
        text = pattern.sub(lambda m: mask(m.group(0)), text)
    return JWT.sub(lambda m: mask(m.group(0)), text)
