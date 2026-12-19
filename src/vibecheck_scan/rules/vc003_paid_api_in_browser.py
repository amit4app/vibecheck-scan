from __future__ import annotations

import re
from collections.abc import Iterator

from vibecheck_scan.files import SourceFile
from vibecheck_scan.findings import Severity
from vibecheck_scan.rules.base import Hit, Rule

SERVER_SDKS = (
    "openai", "@anthropic-ai/sdk", "groq-sdk", "@mistralai/mistralai", "cohere-ai", "replicate",
    "stripe", "twilio", "resend", "@sendgrid/mail", "razorpay", "@google/generative-ai",
    "@google/genai",
)  # fmt: skip
SDK_IMPORT = re.compile(
    r"""(?:\bfrom\s+|\brequire\s*\(\s*|\bimport\s*\(\s*|^\s*import\s+)["']("""
    + "|".join(re.escape(s) for s in SERVER_SDKS)
    + r""")["']"""
)
API_HOSTS = re.compile(
    r"https://(api\.openai\.com|api\.anthropic\.com|api\.groq\.com|api\.mistral\.ai"
    r"|api\.stripe\.com|generativelanguage\.googleapis\.com|api\.razorpay\.com)"
)
BROWSER_FLAG = re.compile(r"\bdangerouslyAllowBrowser\s*:\s*true\b")


def check(file: SourceFile) -> Iterator[Hit]:
    for number, line in enumerate(file.lines, start=1):
        if line.lstrip().startswith(("//", "*", "/*")):
            continue
        if m := SDK_IMPORT.search(line):
            yield Hit(
                number, m.start() + 1, f'the "{m.group(1)}" server SDK imported in browser code'
            )
        elif m := BROWSER_FLAG.search(line):
            yield Hit(number, m.start() + 1, "an AI SDK forced to run in the browser")
        elif m := API_HOSTS.search(line):
            yield Hit(number, m.start() + 1, f"{m.group(1)} called directly from the browser")


RULE = Rule(
    id="VC003",
    title="Paid API called straight from the browser",
    severity=Severity.HIGH,
    why=(
        "To call these APIs the browser needs your secret key, so every visitor can read it in "
        "their developer tools and use your account. Anyone can also call the API as often as "
        "they like, at your cost."
    ),
    fix=(
        "Move the call into a server route (for example an API route or server action) that "
        "keeps the key in a server-only environment variable. Have the browser call that route, "
        "and add a login check and rate limit there."
    ),
    prompt=(
        "In {path} at line {line} there is {detail}. Move this API call into a server-side route "
        "that reads the key from a server-only environment variable, call that route from the "
        "browser instead, and add authentication and a rate limit to the route."
    ),
    kinds=frozenset({"client"}),
    check_file=check,
)
