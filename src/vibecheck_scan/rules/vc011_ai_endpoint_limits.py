from __future__ import annotations

import re
from collections.abc import Iterator

from vibecheck_scan.files import SourceFile
from vibecheck_scan.findings import Confidence, Severity
from vibecheck_scan.rules.base import Hit, Rule

LLM_CALL = re.compile(
    r"\b(?:chat\.completions\.create|completions\.create|responses\.create|messages\.create"
    r"|messages\.stream|generateText|streamText|generateObject|streamObject|generate_content"
    r"|generateContent)\s*\("
)
ROUTE = re.compile(
    r"@(?:app|router|bp|api|blueprint)\.(?:get|post|put|patch|route|websocket)\b"
    r"|export\s+(?:async\s+)?function\s+(?:POST|GET|PUT|PATCH)\b"
    r"|export\s+const\s+(?:POST|GET|PUT|PATCH)\b"
    r"|\b(?:app|router)\.(?:post|get|put|all)\s*\("
)
AUTH = re.compile(
    r"\bauth\s*\(|getServerSession|currentUser|current_user|get_current_user|verify_?token"
    r"|jwt\.verify|require_?auth|login_required|clerk|supabase\.auth|getSession|get_session"
    r"|isAuthenticated|Authorization|api_key_header|HTTPBearer|Depends\(\s*get_user",
    re.IGNORECASE,
)
LIMITS = re.compile(
    r"max_tokens|max_output_tokens|max_completion_tokens|maxTokens|maxOutputTokens"
    r"|rate_?limit|ratelimit|limiter",
    re.IGNORECASE,
)


def check(file: SourceFile) -> Iterator[Hit]:
    if not ROUTE.search(file.text) or AUTH.search(file.text) or LIMITS.search(file.text):
        return
    for number, line in enumerate(file.lines, start=1):
        if m := LLM_CALL.search(line):
            yield Hit(
                number,
                m.start() + 1,
                "a public route calls an AI model with no login check and no token limit",
                confidence=Confidence.LOW,
            )
            return


RULE = Rule(
    id="VC011",
    title="AI endpoint without limits",
    severity=Severity.MEDIUM,
    why=(
        "Every call to an AI model costs money. A route that anyone can call, with no login, rate "
        "limit or cap on the answer length, lets a bot or a curious visitor run up a large bill "
        "overnight. This is a best guess from the code: check whether limits live elsewhere."
    ),
    fix=(
        "Require a signed-in user (or a verified email) before calling the model, add a rate "
        "limit per user and per IP, cap the output length, and set a spending limit with the "
        "AI provider."
    ),
    prompt=(
        "In {path} at line {line} {detail}. Add an authentication check at the start of the "
        "route, a per-user and per-IP rate limit, a maximum output token setting on the model "
        "call, and a clear error response when a limit is hit."
    ),
    kinds=frozenset({"server"}),
    check_file=check,
)
