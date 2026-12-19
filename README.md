# vibecheck-scan

[![CI](https://github.com/amit4app/vibecheck-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/amit4app/vibecheck-scan/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/vibecheck-scan)](https://pypi.org/project/vibecheck-scan/)
[![Python](https://img.shields.io/pypi/pyversions/vibecheck-scan)](https://pypi.org/project/vibecheck-scan/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Catch the security mistakes that slip into fast-built apps, while your coding assistant is still writing them.**

Secret keys in browser code. `.env` files on their way into Git. Databases left open to everyone. SQL glued together from user input. These mistakes turn up again and again in apps built quickly with coding assistants, and they're easy to miss when the code wasn't written line by line by a person.

vibecheck-scan finds them, explains each one in plain language, and gives you a ready-made prompt to paste into your assistant to fix it. Better still, hook it into your assistant and it checks every file the moment it's written, so the assistant fixes its own mistake before you ever see it.

```
pipx install vibecheck-scan
vibecheck-scan scan .
```

Or with uv: `uvx vibecheck-scan scan .`

```
CRITICAL  VC001  Secret key written into the code
  src/lib/supabase.ts:6  Supabase service role key in code that ships to the browser
    > "eyJhb…••••",
  Why it matters:
    Anyone who can see this code can copy the key and use it. In browser code that is
    every visitor; in a repository it is everyone with access ...
  How to fix:
    Revoke this key in the provider's dashboard now and create a new one. Put the new
    key in an environment variable on the server only, and call the API from a server
    route.
  Ask your coding assistant:
    "In src/lib/supabase.ts at line 6: Supabase service role key in code that ships to
    the browser. Remove the key from the code. Read it from a server-side environment ..."

14 problems (4 critical, 7 high, 3 medium).  Score 0/10
```

Try it on the deliberately broken demo app: `vibecheck-scan scan examples/broken-todo-app`.

## What it catches

| Rule | Finds |
|---|---|
| [VC001](docs/rules.md#vc001) | Secret keys (OpenAI, Anthropic, Stripe, AWS, GitHub, Slack, Groq, Supabase service role, private keys) written into code or docs |
| [VC002](docs/rules.md#vc002) | Secrets behind `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_` or `EXPO_PUBLIC_`, which publishes them |
| [VC003](docs/rules.md#vc003) | Paid AI or payment APIs called straight from the browser |
| [VC004](docs/rules.md#vc004) | `.env` files committed to Git, or not covered by `.gitignore` |
| [VC005](docs/rules.md#vc005) | Firebase rules open to everyone, Supabase tables without row level security |
| [VC006](docs/rules.md#vc006) | SQL built by inserting values into text (SQL injection) |
| [VC007](docs/rules.md#vc007) | CORS open to every website, especially with credentials |
| [VC008](docs/rules.md#vc008) | Debug mode left on |
| [VC009](docs/rules.md#vc009) | Weak, default or fallback secrets, and JWTs that aren't verified |
| [VC010](docs/rules.md#vc010) | `dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `eval` with data |
| [VC011](docs/rules.md#vc011) | Public AI endpoints with no login check and no token limit |

It reads JavaScript, TypeScript (React, Next.js, Vite, Vue, Svelte, Astro, Node), Python (FastAPI, Flask, Django), `.env` files, Firebase rules and Supabase migrations.

## Check every file while your assistant writes it

**Claude Code.** Add this to `.claude/settings.json` in your project:

```json
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Write|Edit|MultiEdit",
        "hooks": [{ "type": "command", "command": "vibecheck-scan hook" }]
      }
    ]
  }
}
```

After each edit, the changed file is checked. If something is found, the findings go straight back to the assistant with instructions to fix them.

**Cursor, Windsurf, Claude Desktop and other MCP clients.** Add vibecheck-scan as an MCP server, so the assistant can call `scan_file` and `scan_project`:

```json
{
  "mcpServers": {
    "vibecheck-scan": { "command": "vibecheck-scan", "args": ["mcp"] }
  }
}
```

More detail in [docs/integrations.md](docs/integrations.md).

## Before a commit, and on every pull request

**pre-commit**

```yaml
repos:
  - repo: https://github.com/amit4app/vibecheck-scan
    rev: v0.1.0
    hooks:
      - id: vibecheck-scan
```

**GitHub Actions.** Findings appear on the changed lines of a pull request:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: amit4app/vibecheck-scan@v0.1.0
    with:
      fail-on: high
```

## Options

```
vibecheck-scan scan [PATH] [--format text|json|sarif] [--output FILE]
                           [--fail-on low|medium|high|critical|none] [--no-git] [--no-color]
vibecheck-scan rules      list the rules
vibecheck-scan hook       coding-assistant hook (reads the event as JSON on stdin)
vibecheck-scan mcp        MCP server over stdio
```

Exit codes: `0` nothing at or above `--fail-on`, `1` findings, `2` a usage problem.

**Settings** go in `.vibecheck-scan.toml` or under `[tool.vibecheck-scan]` in `pyproject.toml`:

```toml
exclude = ["fixtures/**", "legacy/**"]
disable = ["VC008"]
```

**Silence one finding** you've checked, with a reason, on the line or the line above:

```js
el.innerHTML = trustedMarkup; // vibecheck-scan: ignore VC010 built from constants only
```

## Safe to run on any project

A security tool reads code you may not trust, so it holds itself to strict rules. Each one is covered by tests.

- **It never runs the code it scans.** Files are read as text. Nothing is imported, executed or installed.
- **It never uses the network.** No uploads, no telemetry, no update checks. Your code stays on your machine.
- **It stays inside the folder you point it at.** Symbolic links are not followed.
- **Git settings in a scanned repository can't make it run programs.** When it asks Git which files are tracked, hooks and fsmonitor are switched off.
- **Crafted files can't make it hang.** Every pattern is tested against hostile input.
- **Secrets are never printed in full**, in any output format.
- **No runtime dependencies**, so there's nothing in the supply chain to compromise.

On every change, CI runs the tests on Linux, macOS and Windows with Python 3.11 to 3.14, scans this repository with vibecheck-scan itself, and runs gitleaks, Bandit and Semgrep. A set of correct code must produce zero findings, so the tool doesn't cry wolf.

## Limits

vibecheck-scan catches common, recognisable mistakes. It is not a full security review: it doesn't understand your app's logic, check dependencies for known vulnerabilities (use `pip-audit` or `npm audit` for that), or test a running site. Some rules are best guesses and say so ("low confidence, please review").

## Contributing

New rules are welcome, especially for mistakes you've seen in real projects. See [CONTRIBUTING.md](CONTRIBUTING.md). Found a security problem in vibecheck-scan itself? Please report it privately, as described in [SECURITY.md](SECURITY.md).

## License

MIT
