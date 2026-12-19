# Integrations

## Claude Code hook

vibecheck-scan can run after every file your assistant writes or edits. Add to `.claude/settings.json` (shared with your team) or `.claude/settings.local.json` (just you):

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

How it works:

1. After an edit, Claude Code sends the event as JSON on stdin, including the edited file's path.
2. `vibecheck-scan hook` checks that one file, judged by where it sits in the project (`src/` is browser code, `app/api/` is server code, and so on). It reads `.vibecheck-scan.toml` for excluded paths and disabled rules.
3. If it finds something at medium severity or above, it replies with `{"decision": "block", "reason": "..."}`. The reason lists each finding with a fix instruction, and the assistant fixes it before carrying on.
4. If nothing is found, it prints nothing and the assistant continues as normal.

Options: `vibecheck-scan hook --min-severity high` reports only high and critical findings.

The hook only reads files inside the project folder (`CLAUDE_PROJECT_DIR`, or the event's `cwd`). Project-wide checks such as committed `.env` files (VC004) and Supabase row level security (VC005) need the whole project, so they run in `scan`, the MCP `scan_project` tool, pre-commit and CI.

Other tools that run a command after each edit can use the same hook: send `{"file_path": "..."}` on stdin.

## MCP server

Any assistant that supports the Model Context Protocol can call vibecheck-scan as a tool:

```json
{
  "mcpServers": {
    "vibecheck-scan": { "command": "vibecheck-scan", "args": ["mcp"] }
  }
}
```

- Cursor: `.cursor/mcp.json` in the project, or the global settings.
- Claude Code: `claude mcp add vibecheck-scan -- vibecheck-scan mcp`
- Claude Desktop, Windsurf and others: their MCP settings file.

Tools:

- `scan_file` with `{"path": "src/App.tsx"}`: one file.
- `scan_project` with `{}` or `{"path": "apps/web"}`: a folder, including project-wide checks.

The server only reads inside the folder it was started in, and refuses paths outside it.

A tip for rules files (`AGENTS.md`, `.cursorrules`, `CLAUDE.md`): add a line such as *"After changing a file, call the vibecheck-scan `scan_file` tool and fix anything it reports."*

## pre-commit

```yaml
repos:
  - repo: https://github.com/amit4app/vibecheck-scan
    rev: v0.1.0
    hooks:
      - id: vibecheck-scan
```

The hook scans the repository and blocks the commit on high or critical findings.

## GitHub Actions

```yaml
name: vibecheck-scan
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: amit4app/vibecheck-scan@v0.1.0
        with:
          path: "."
          fail-on: high
          upload-sarif: "true"
```

Findings are uploaded to GitHub code scanning (SARIF), so they show on the changed lines of the pull request. Set `upload-sarif: "false"` if code scanning isn't enabled for the repository.

## JSON and SARIF

`vibecheck-scan scan --format json` prints a summary (score, counts by severity) and every finding. `--format sarif` writes SARIF 2.1.0 for any tool that reads it.
