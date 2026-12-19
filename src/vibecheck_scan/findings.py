"""Findings, severities and the overall score."""

from __future__ import annotations

import enum
import math
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from typing import Any

from vibecheck_scan.secrets import mask, redact

__all__ = ["Confidence", "Finding", "Severity", "mask", "redact", "score"]


class Severity(enum.IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> Severity:
        return cls[value.upper()]


class Confidence(enum.Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


PENALTY = {Severity.CRITICAL: 3.0, Severity.HIGH: 2.0, Severity.MEDIUM: 1.0, Severity.LOW: 0.5}


def score(severities: Iterable[Severity]) -> int:
    """10 for a clean project, minus a penalty per finding, never below 0."""
    return max(0, math.floor(10 - sum(PENALTY[s] for s in severities)))


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    path: str
    line: int
    column: int
    message: str
    why: str
    fix: str
    fix_prompt: str
    snippet: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.label
        data["confidence"] = self.confidence.value
        return data
