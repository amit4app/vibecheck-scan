from __future__ import annotations

import json

from vibecheck_scan import __version__
from vibecheck_scan.findings import Severity, score
from vibecheck_scan.scanner import ScanResult


def render_json(result: ScanResult) -> str:
    findings = result.findings
    data = {
        "tool": {"name": "vibecheck-scan", "version": __version__},
        "summary": {
            "score": score(f.severity for f in findings),
            "total": len(findings),
            "by_severity": {
                s.label: sum(f.severity is s for f in findings)
                for s in sorted(Severity, reverse=True)
            },
            "files_scanned": result.files_scanned,
            "files_skipped": result.files_skipped,
            "truncated": result.truncated,
        },
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"
