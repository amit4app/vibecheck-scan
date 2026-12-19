"""Whole-project checks: the demo app trips every rule, safe code trips none."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from vibecheck_scan.rules import ALL_RULES
from vibecheck_scan.scanner import scan_path

REPO = Path(__file__).resolve().parent.parent


def test_the_demo_app_shows_every_rule() -> None:
    found = {(f.rule_id, f.path) for f in scan_path(REPO / "examples" / "broken-todo-app").findings}
    assert found == {
        ("VC001", "src/lib/supabase.ts"),
        ("VC002", ".env.local"),
        ("VC002", "src/components/Chat.tsx"),
        ("VC003", "src/components/Chat.tsx"),
        ("VC004", ".env.local"),
        ("VC005", "firestore.rules"),
        ("VC006", "app/api/todos/route.ts"),
        ("VC007", "server/index.js"),
        ("VC008", "api/settings.py"),
        ("VC009", "server/index.js"),
        ("VC009", "api/settings.py"),
        ("VC010", "src/components/Chat.tsx"),
        ("VC011", "app/api/todos/route.ts"),
    }
    assert {rule_id for rule_id, _ in found} == {rule.id for rule in ALL_RULES}


def test_safe_code_raises_no_false_alarms() -> None:
    result = scan_path(REPO / "tests" / "corpus" / "clean", use_git=False)
    assert result.files_scanned >= 9
    assert result.findings == []


def test_this_repository_passes_its_own_scan() -> None:
    assert scan_path(REPO, use_git=False).findings == []


def test_rules_doc_is_up_to_date() -> None:
    spec = importlib.util.spec_from_file_location("rules_doc", REPO / "scripts" / "rules_doc.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    current = (REPO / "docs" / "rules.md").read_text(encoding="utf-8")
    assert current == module.render(), "run: python scripts/rules_doc.py"
