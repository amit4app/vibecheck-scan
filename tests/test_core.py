from __future__ import annotations

import sys
from pathlib import Path

import pytest

from tests.conftest import MakeProject, scan_files
from vibecheck_scan.files import classify
from vibecheck_scan.findings import Severity, mask, score
from vibecheck_scan.scanner import MAX_FILE_BYTES, ScanError, scan_path

OPENAI = "sk-proj-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"


@pytest.mark.parametrize(
    ("rel", "kind"),
    [
        ("src/App.tsx", "client"),
        ("src/lib/api.ts", "client"),
        ("components/Chat.jsx", "client"),
        ("app/page.tsx", "client"),
        ("public/main.js", "client"),
        ("src/components/Form.vue", "client"),
        ("app/api/chat/route.ts", "server"),
        ("pages/api/chat.ts", "server"),
        ("server/index.js", "server"),
        ("src/server/db.ts", "server"),
        ("backend/main.py", "server"),
        ("api.py", "server"),
        (".env", "env"),
        (".env.local", "env"),
        ("firestore.rules", "config"),
        ("supabase/migrations/001_init.sql", "sql"),
        ("README.md", "docs"),
        ("docs/setup.mdx", "docs"),
        ("notes.txt", "docs"),
        ("package.json", "other"),
    ],
)
def test_classifies_where_code_runs(rel: str, kind: str) -> None:
    assert classify(rel, "") == kind


def test_a_use_server_file_counts_as_server_code() -> None:
    assert classify("app/actions.ts", '"use server";\nexport async function save() {}') == "server"


def test_masks_secrets_keeping_only_a_short_prefix() -> None:
    assert mask(OPENAI) == "sk-pr…••••"
    assert OPENAI[6:] not in mask(OPENAI)
    assert mask("abc") == "•••"


def test_score_starts_at_ten_and_never_goes_below_zero() -> None:
    assert score([]) == 10
    assert score([Severity.CRITICAL]) == 7
    assert score([Severity.CRITICAL] * 10) == 0
    assert score([Severity.LOW, Severity.LOW]) == 9


def test_skips_dependency_and_build_folders(project: MakeProject) -> None:
    line = f'const key = "{OPENAI}";\n'
    root = project(
        {
            "node_modules/pkg/index.js": line,
            ".venv/lib/x.py": line,
            "dist/app.js": line,
            ".git/hooks/x.js": line,
            "src/app.min.js": line,
            "src/App.tsx": line,
        }
    )
    result = scan_path(root, use_git=False)
    assert [f.path for f in result.findings] == ["src/App.tsx"]


def test_skips_binary_and_oversized_files(project: MakeProject) -> None:
    root = project({"src/App.tsx": "ok"})
    (root / "src" / "logo.js").write_bytes(b"\x00\x01binary" + OPENAI.encode())
    (root / "src" / "big.js").write_text(
        f'const k = "{OPENAI}";' + " " * MAX_FILE_BYTES, encoding="utf-8"
    )
    result = scan_path(root, use_git=False)
    assert result.findings == []
    assert result.files_scanned == 1
    assert result.files_skipped == 2


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need admin rights on Windows")
def test_does_not_follow_links_out_of_the_project(project: MakeProject, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.ts").write_text(f'const k = "{OPENAI}";', encoding="utf-8")
    root = project({"src/App.tsx": "ok"})
    (root / "src" / "linked").symlink_to(outside, target_is_directory=True)
    (root / "src" / "linked-file.ts").symlink_to(outside / "secret.ts")
    assert scan_path(root, use_git=False).findings == []


def test_ignore_comment_silences_one_rule_on_that_line(project: MakeProject) -> None:
    findings = scan_files(
        project,
        {
            "src/a.ts": f'const k = "{OPENAI}"; // vibecheck-scan: ignore VC001 test fixture\n',
            "src/b.ts": f'// vibecheck-scan: ignore VC001 docs\nconst k = "{OPENAI}";\n',
            "src/c.ts": f'const k = "{OPENAI}"; // vibecheck-scan: ignore VC010 wrong rule\n',
        },
    )
    assert [f.path for f in findings] == ["src/c.ts"]


def test_config_can_skip_paths_and_turn_off_rules(project: MakeProject) -> None:
    root = project(
        {
            "fixtures/keys.ts": f'const k = "{OPENAI}";\n',
            "src/a.ts": "el.innerHTML = userInput;\n",
            "src/b.ts": f'const k = "{OPENAI}";\n',
            ".vibecheck-scan.toml": 'exclude = ["fixtures/**"]\ndisable = ["VC010"]\n',
        }
    )
    assert [(f.path, f.rule_id) for f in scan_path(root, use_git=False).findings] == [
        ("src/b.ts", "VC001")
    ]


def test_config_in_pyproject_is_read_too(project: MakeProject) -> None:
    root = project(
        {
            "src/a.ts": "el.innerHTML = userInput;\n",
            "pyproject.toml": '[tool.vibecheck-scan]\ndisable = ["VC010"]\n',
        }
    )
    assert scan_path(root, use_git=False).findings == []


def test_bad_config_is_a_clear_error(project: MakeProject) -> None:
    root = project({".vibecheck-scan.toml": "disable = [\n"})
    with pytest.raises(ScanError, match=r"vibecheck-scan\.toml"):
        scan_path(root, use_git=False)


def test_unknown_rule_in_config_is_a_clear_error(project: MakeProject) -> None:
    root = project({".vibecheck-scan.toml": 'disable = ["VC999"]\n'})
    with pytest.raises(ScanError, match="VC999"):
        scan_path(root, use_git=False)


def test_a_missing_folder_is_a_clear_error(tmp_path: Path) -> None:
    with pytest.raises(ScanError, match="not found"):
        scan_path(tmp_path / "nope", use_git=False)


def test_can_scan_a_single_file(project: MakeProject) -> None:
    root = project({"src/App.tsx": f'const k = "{OPENAI}";\n', "src/other.ts": "x"})
    result = scan_path(root / "src" / "App.tsx", use_git=False)
    assert [f.path for f in result.findings] == ["App.tsx"]


def test_findings_are_sorted_most_serious_first(project: MakeProject) -> None:
    findings = scan_files(
        project,
        {"src/a.ts": "el.innerHTML = userInput;\n", "src/b.ts": f'const k = "{OPENAI}";\n'},
    )
    assert [f.rule_id for f in findings] == ["VC001", "VC010"]


def test_secrets_never_appear_in_findings(project: MakeProject) -> None:
    (finding,) = scan_files(project, {"src/App.tsx": f'const key = "{OPENAI}";\n'})
    for text in (finding.message, finding.snippet, finding.fix_prompt):
        assert OPENAI not in text
        assert OPENAI[8:20] not in text
    assert "sk-pr…••••" in finding.snippet


def test_docs_are_only_checked_for_leaked_secrets(project: MakeProject) -> None:
    findings = scan_files(
        project,
        {
            "README.md": (
                "Never write `el.innerHTML = input` or `eval(code)`.\n"
                'Avoid `allow_origins=["*"]` and `jwt.decode(t, algorithms=["none"])`.\n'
                f"Oops, a real key: {OPENAI}\n"
            )
        },
    )
    assert [(f.rule_id, f.line) for f in findings] == [("VC001", 3)]
