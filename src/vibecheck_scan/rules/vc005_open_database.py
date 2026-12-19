from __future__ import annotations

import re
from collections.abc import Iterator

from vibecheck_scan.files import SourceFile
from vibecheck_scan.findings import Severity
from vibecheck_scan.rules.base import Hit, Project, Rule

ALLOW_IF_TRUE = re.compile(r"\ballow\s+([a-z ,]{1,60}?)\s*:\s*if\s+true\s*;")
TEST_MODE = re.compile(r"\ballow\s+([a-z ,]{1,60}?)\s*:\s*if\s+request\.time\s*<\s*timestamp\.date")
RTDB_OPEN = re.compile(r"""["']\.(read|write)["']\s*:\s*(?:true|["']true["'])""")

TABLE = r"((?:\"?\w{1,63}\"?\.)?\"?\w{1,63}\"?)"
CREATE_TABLE = re.compile(r"\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?" + TABLE, re.IGNORECASE)
ENABLE_RLS = re.compile(
    r"\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?"
    + TABLE
    + r"\s+enable\s+row\s+level\s+security",
    re.IGNORECASE,
)


def _table_key(name: str) -> tuple[str, str]:
    parts = name.replace('"', "").lower().split(".")
    return (parts[0], parts[1]) if len(parts) == 2 else ("public", parts[0])


def check_rules_file(file: SourceFile) -> Iterator[Hit]:
    for number, line in enumerate(file.lines, start=1):
        if line.lstrip().startswith("//"):
            continue
        for pattern, why in (
            (ALLOW_IF_TRUE, "allowed for everyone"),
            (TEST_MODE, "open until a date (test mode)"),
        ):
            if m := pattern.search(line):
                writes = "write" in m.group(1) or "create" in m.group(1) or "delete" in m.group(1)
                yield Hit(
                    number,
                    m.start() + 1,
                    f"Firebase {m.group(1).strip()} {why}",
                    severity=Severity.CRITICAL if writes else Severity.HIGH,
                )
        for m in RTDB_OPEN.finditer(line):
            yield Hit(
                number,
                m.start() + 1,
                f"Realtime Database .{m.group(1)} open to everyone",
                severity=Severity.CRITICAL if m.group(1) == "write" else Severity.HIGH,
            )


def check_supabase(project: Project) -> Iterator[tuple[str, Hit]]:
    if not any(f.rel.startswith("supabase/") for f in project.files):
        return
    sql_files = [f for f in project.files if f.kind == "sql" and f.rel.startswith("supabase/")]
    protected = {_table_key(m.group(1)) for f in sql_files for m in ENABLE_RLS.finditer(f.text)}
    for file in sql_files:
        for number, line in enumerate(file.lines, start=1):
            for m in CREATE_TABLE.finditer(line):
                schema, table = _table_key(m.group(1))
                if schema == "public" and (schema, table) not in protected:
                    yield (
                        file.rel,
                        Hit(
                            number,
                            m.start() + 1,
                            f'Supabase table "{table}" has no row level security',
                        ),
                    )


RULE = Rule(
    id="VC005",
    title="Database open to everyone",
    severity=Severity.CRITICAL,
    why=(
        "Firebase and Supabase let the browser talk to the database directly. These rules are "
        "the only thing deciding who can read or change data, and here they let anyone, without "
        "logging in, read, change or delete everything."
    ),
    fix=(
        "Firebase: allow access only when request.auth != null, and only to the user's own "
        "documents. Supabase: enable row level security on every table and add policies that "
        "check auth.uid()."
    ),
    prompt=(
        "In {path} at line {line}: {detail}. Replace it with rules that only let signed-in users "
        "read and write their own data (Firebase: check request.auth.uid; Supabase: enable row "
        "level security and add policies using auth.uid()). Explain each rule you add."
    ),
    kinds=frozenset({"config"}),
    check_file=check_rules_file,
    check_project=check_supabase,
)
