"""Regenerate docs/rules.md from the rules themselves: python scripts/rules_doc.py"""

from __future__ import annotations

from pathlib import Path

from vibecheck_scan.rules import ALL_RULES

EXAMPLES = {
    "VC001": (
        'const openai = new OpenAI({ apiKey: "sk-proj-…" });',
        "const openai = new OpenAI(); // key read on the server from OPENAI_API_KEY",
    ),
    "VC002": (
        "NEXT_PUBLIC_OPENAI_API_KEY=…",
        "OPENAI_API_KEY=…   # no public prefix, used only in server code",
    ),
    "VC003": (
        'import OpenAI from "openai"; // in a React component',
        'await fetch("/api/chat", { method: "POST", body })',
    ),
    "VC004": (
        ".env committed, or missing from .gitignore",
        ".gitignore contains `.env*` and `!.env.example`",
    ),
    "VC005": ("allow read, write: if true;", "allow read, write: if request.auth.uid == userId;"),
    "VC006": (
        'cur.execute(f"SELECT * FROM users WHERE id = {user_id}")',
        'cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
    ),
    "VC007": (
        "app.use(cors({ origin: true, credentials: true }))",
        'app.use(cors({ origin: ["https://yourapp.com"], credentials: true }))',
    ),
    "VC008": ("DEBUG = True", 'DEBUG = os.environ.get("DEBUG") == "1"'),
    "VC009": (
        'jwt.sign(payload, "secret")',
        "jwt.sign(payload, process.env.JWT_SECRET) // long random value, no fallback",
    ),
    "VC010": ("<div dangerouslySetInnerHTML={{ __html: comment }} />", "<div>{comment}</div>"),
    "VC011": (
        "export async function POST(req) { … openai.chat.completions.create(…) }",
        "check the session, rate-limit, and set max_tokens before calling the model",
    ),
}


def render() -> str:
    out = [
        "# Rules",
        "",
        "Every finding links here. Each rule says what it looks for, why it matters and how to fix",
        "it. To silence a finding you have checked, add `vibecheck-scan: ignore <id> <reason>` on",
        "that line or the line above.",
        "",
    ]
    for rule in ALL_RULES:
        bad, good = EXAMPLES[rule.id]
        out += [
            f"## {rule.id}",
            "",
            f"**{rule.title}** · default severity: {rule.severity.label}",
            "",
            rule.why,
            "",
            f"**How to fix:** {rule.fix}",
            "",
            "```text",
            f"Risky:  {bad}",
            f"Safer:  {good}",
            "```",
            "",
        ]
    return "\n".join(out)


if __name__ == "__main__":
    Path(__file__).resolve().parent.parent.joinpath("docs", "rules.md").write_text(
        render(), encoding="utf-8"
    )
