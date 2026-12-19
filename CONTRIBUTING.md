# Contributing

Thanks for helping. The most useful contributions are rules for mistakes you've seen in real projects, and reports of false alarms.

## Set up

```
git clone https://github.com/amit4app/vibecheck-scan
cd vibecheck-scan
uv sync
uv run pytest
```

## Adding a rule

1. Write the tests first, in `tests/rules/test_rules.py`: examples the rule **must** catch, and correct code it **must not** flag. Real-world snippets are best.
2. Add the rule in `src/vibecheck_scan/rules/vcNNN_short_name.py`, following an existing rule: a `check` function that yields `Hit`s, and a `RULE` with a plain-language `why`, `fix` and assistant `prompt`.
3. Register it in `src/vibecheck_scan/rules/__init__.py`.
4. Add a line to `tests/corpus/clean/` if there's a safe pattern that looks similar, and a matching mistake to `examples/broken-todo-app/`.
5. Add an example to `scripts/rules_doc.py` and run `uv run python scripts/rules_doc.py`.

Rules must:

- read files as text only, never import or run them;
- use regular expressions that can't backtrack badly (bounded repeats, no nested quantifiers), which `tests/safety` checks against hostile input;
- never put a secret into `Hit.detail`; pass it as `Hit.secret` so it's masked;
- explain the problem the way you'd explain it to someone who has never heard of it.

## Before opening a pull request

```
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run pytest
uv run vibecheck-scan scan .
```
