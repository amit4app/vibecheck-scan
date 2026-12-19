from __future__ import annotations

import re
from collections.abc import Iterator

from vibecheck_scan.files import SourceFile
from vibecheck_scan.findings import Severity
from vibecheck_scan.rules.base import Hit, Rule

SQL_WORD = re.compile(
    r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|MERGE|TRUNCATE)\b", re.IGNORECASE
)
PY_CALL = re.compile(
    r"\b(?:execute|executemany|executescript|exec_driver_sql|raw|text|read_sql|read_sql_query)\s*\("
)
JS_CALL = re.compile(
    r"(?:\.|\b)(?:query|execute|raw|unsafe|prepare|exec|all|get|run|\$queryRawUnsafe|\$executeRawUnsafe)\s*\("
)
# String literals with escapes; each branch is disjoint, so matching is linear.
LITERAL = re.compile(
    r"""(?P<prefix>[rRbBfFuU]{0,2})(?P<q>"(?:[^"\\\n]|\\.){0,2000}"|'(?:[^'\\\n]|\\.){0,2000}'|`(?:[^`\\]|\\.){0,4000}`)"""
)
JOINED = re.compile(r"^\s*(?:%|\+|\.format\s*\()")


def _unsafe_call(rest: str) -> bool:
    previous_end = 0
    for m in LITERAL.finditer(rest):
        between = rest[previous_end : m.start()]
        previous_end = m.end()
        body = m.group("q")
        has_sql = bool(SQL_WORD.search(body))
        if body.startswith("`"):
            if has_sql and "${" in body:
                return True
        elif "f" in m.group("prefix").lower():
            if has_sql and re.search(r"\{[^}]", body):
                return True
        elif has_sql and JOINED.match(rest[m.end() :]):
            return True
        if between.strip().endswith("+") and has_sql:
            return True
        if ")" in between:
            break
    return False


def check(file: SourceFile) -> Iterator[Hit]:
    call = PY_CALL if file.suffix == ".py" else JS_CALL
    for number, line in enumerate(file.lines, start=1):
        if line.lstrip().startswith(("#", "//", "*")):
            continue
        for m in call.finditer(line):
            if _unsafe_call(line[m.end() :]):
                yield Hit(number, m.start() + 1, "an SQL query built by inserting values into text")
                break


RULE = Rule(
    id="VC006",
    title="SQL query built from strings",
    severity=Severity.HIGH,
    why=(
        "When values are pasted into the SQL text, someone can send a value that changes the "
        "query itself (SQL injection) and read, change or delete data they should never reach."
    ),
    fix=(
        "Pass values as query parameters, never by joining or formatting text: placeholders "
        "like %s, ? or $1 with a separate list of values, or your ORM's query builder."
    ),
    prompt=(
        "In {path} at line {line} there is {detail}. Rewrite it as a parameterised query: keep "
        "the SQL text fixed with placeholders and pass the values separately, the way this "
        "project's database library expects. Check the rest of the file for the same pattern."
    ),
    kinds=frozenset({"server", "other"}),
    check_file=check,
)
