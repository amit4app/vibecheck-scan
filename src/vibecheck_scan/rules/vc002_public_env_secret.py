from __future__ import annotations

import re
from collections.abc import Iterator

from vibecheck_scan.files import SourceFile
from vibecheck_scan.findings import Severity
from vibecheck_scan.rules.base import Hit, Rule

PUBLIC_VAR = re.compile(
    r"\b(NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_|GATSBY_|PUBLIC_)([A-Z0-9_]{2,80})\b"
)
SECRET_WORDS = (
    "SECRET",
    "PRIVATE",
    "SERVICE_ROLE",
    "SERVICE_KEY",
    "PASSWORD",
    "PASSWD",
    "DATABASE_URL",
)
PAID_APIS = (
    "OPENAI", "ANTHROPIC", "CLAUDE", "GROQ", "MISTRAL", "COHERE", "REPLICATE", "HUGGINGFACE",
    "HF_TOKEN", "PERPLEXITY", "DEEPSEEK", "TOGETHER", "ELEVENLABS", "RESEND", "SENDGRID",
    "TWILIO", "RAZORPAY_KEY_SECRET", "AWS_SECRET", "GITHUB_TOKEN", "SLACK_BOT",
)  # fmt: skip
PUBLIC_WORDS = ("ANON", "PUBLISHABLE")


def is_secret_name(name: str) -> bool:
    if any(word in name for word in PUBLIC_WORDS):
        return False
    return any(word in name for word in SECRET_WORDS) or name.startswith(PAID_APIS)


def check(file: SourceFile) -> Iterator[Hit]:
    for number, line in enumerate(file.lines, start=1):
        if file.kind == "env" and line.lstrip().startswith("#"):
            continue
        for m in PUBLIC_VAR.finditer(line):
            if is_secret_name(m.group(2)):
                yield Hit(
                    line=number,
                    column=m.start() + 1,
                    detail=f"{m.group(0)} is a secret, but the {m.group(1)} prefix makes it public",
                )
                break


RULE = Rule(
    id="VC002",
    title="Secret exposed through a public environment variable",
    severity=Severity.CRITICAL,
    why=(
        "Variables starting with NEXT_PUBLIC_, VITE_, REACT_APP_ or EXPO_PUBLIC_ are copied into "
        "the JavaScript sent to every visitor. Putting a secret in one publishes it, even though "
        "it lives in an .env file."
    ),
    fix=(
        "Rename the variable without the public prefix so it stays on the server, use it only "
        "in server code, and rotate the key because it may already have been exposed."
    ),
    prompt=(
        "In {path} at line {line}: {detail}. Rename it without the public prefix, use it only in "
        "server-side code (an API route or server action), and update every place that reads it."
    ),
    kinds=frozenset({"env", "client", "server", "other"}),
    check_file=check,
)
