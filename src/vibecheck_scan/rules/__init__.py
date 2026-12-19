"""All rules, in id order."""

from __future__ import annotations

from vibecheck_scan.rules import (
    vc001_secret_in_code,
    vc002_public_env_secret,
    vc003_paid_api_in_browser,
    vc004_env_committed,
    vc005_open_database,
    vc006_sql_from_strings,
    vc007_cors_wildcard,
    vc008_debug_mode,
    vc009_weak_secret,
    vc010_unsafe_html,
    vc011_ai_endpoint_limits,
)
from vibecheck_scan.rules.base import Hit, Project, Rule

ALL_RULES: list[Rule] = sorted(
    [
        vc001_secret_in_code.RULE,
        vc002_public_env_secret.RULE,
        vc003_paid_api_in_browser.RULE,
        vc004_env_committed.RULE,
        vc005_open_database.RULE,
        vc006_sql_from_strings.RULE,
        vc007_cors_wildcard.RULE,
        vc008_debug_mode.RULE,
        vc009_weak_secret.RULE,
        vc010_unsafe_html.RULE,
        vc011_ai_endpoint_limits.RULE,
    ],
    key=lambda r: r.id,
)
RULES_BY_ID = {rule.id: rule for rule in ALL_RULES}

__all__ = ["ALL_RULES", "RULES_BY_ID", "Hit", "Project", "Rule"]
