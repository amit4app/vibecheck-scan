"""SARIF 2.1.0, the format GitHub code scanning reads."""

from __future__ import annotations

import json
from typing import Any

from vibecheck_scan import __version__
from vibecheck_scan.findings import Severity
from vibecheck_scan.rules import ALL_RULES
from vibecheck_scan.scanner import ScanResult

SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
}
LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}
HOME = "https://github.com/amit4app/vibecheck-scan"


def render_sarif(result: ScanResult) -> str:
    rules: list[dict[str, Any]] = [
        {
            "id": rule.id,
            "name": rule.title.title().replace(" ", "").replace(".", ""),
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.why},
            "help": {"text": rule.fix, "markdown": f"**How to fix:** {rule.fix}"},
            "helpUri": f"{HOME}/blob/main/docs/rules.md#{rule.id.lower()}",
            "properties": {
                "security-severity": SECURITY_SEVERITY[rule.severity],
                "tags": ["security"],
            },
        }
        for rule in ALL_RULES
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": LEVEL[f.severity],
            "message": {"text": f"{f.message}. {f.fix}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.path, "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": f.line, "startColumn": f.column},
                    }
                }
            ],
            "properties": {
                "severity": f.severity.label,
                "confidence": f.confidence.value,
                "security-severity": SECURITY_SEVERITY[f.severity],
            },
        }
        for f in result.findings
    ]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "vibecheck-scan",
                        "version": __version__,
                        "informationUri": HOME,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"
