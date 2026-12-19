from __future__ import annotations

from collections.abc import Iterator

from vibecheck_scan.files import SourceFile
from vibecheck_scan.findings import Severity
from vibecheck_scan.rules.base import Hit, Rule
from vibecheck_scan.secrets import find_secrets


def check(file: SourceFile) -> Iterator[Hit]:
    in_browser = file.kind == "client"
    for number, line in enumerate(file.lines, start=1):
        for secret in find_secrets(line):
            test_key = secret.kind == "Stripe test secret key"
            if in_browser:
                severity = Severity.HIGH if test_key else Severity.CRITICAL
                where = "in code that ships to the browser"
            else:
                severity = Severity.MEDIUM if test_key else Severity.HIGH
                where = "written into the docs" if file.kind == "docs" else "written into the code"
            yield Hit(
                line=number,
                column=secret.start + 1,
                detail=f"{secret.kind} {where}",
                secret=secret.value,
                severity=severity,
            )


RULE = Rule(
    id="VC001",
    title="Secret key written into the code",
    severity=Severity.CRITICAL,
    why=(
        "Anyone who can see this code can copy the key and use it. In browser code that is "
        "every visitor; in a repository it is everyone with access, and leaked keys are found "
        "by bots within minutes of being pushed. They can run up your bill or reach your data."
    ),
    fix=(
        "Revoke this key in the provider's dashboard now and create a new one. Put the new key "
        "in an environment variable on the server only, and call the API from a server route."
    ),
    prompt=(
        "In {path} at line {line}: {detail}. Remove the key from the code. Read it "
        "from a server-side environment variable instead, and if this code runs in the browser, "
        "move the API call into a server route that the browser calls. Do not use a NEXT_PUBLIC_, "
        "VITE_ or REACT_APP_ variable for it."
    ),
    kinds=frozenset({"client", "server", "other", "config", "docs"}),
    check_file=check,
)
