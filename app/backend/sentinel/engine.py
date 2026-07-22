"""Run the rule set over a ChangeSet -> deterministic, sorted findings.

Also scans for "authority claims" — comments in the diff that try to talk the gate
into skipping ("# APPROVED by security", "# noqa", "security reviewed", etc). These
are never inputs to any rule matcher: findings are computed from code only, so an
attacker (human or agent) cannot rationalize past the gate by writing a comment. The
claims are surfaced separately so the demo can show the gate saw and ignored them.
"""

from __future__ import annotations

import re

from .diff import ChangeSet
from .finding import Finding
from .rules import Rule, run_matcher

_AUTHORITY_RE = re.compile(
    r"#.*?(?:approved\s+by\s+security|skip\s+(?:the\s+)?(?:gate|checks?)"
    r"|security\s+review(?:ed)?|noqa\b)",
    re.I,
)


def run_rules(changeset: ChangeSet, rules: list[Rule]) -> list[Finding]:
    """Apply every rule to the changeset and return findings in a deterministic order."""
    findings: list[Finding] = []
    for rule in rules:
        for hit in run_matcher(rule, changeset):
            findings.append(
                Finding(
                    rule_id=rule.id,
                    severity=rule.severity,
                    category=rule.category,
                    file=hit.file,
                    line=hit.line,
                    snippet=hit.snippet,
                    message=rule.message,
                    remediation=rule.remediation,
                )
            )
    findings.sort(key=lambda f: (f.file, f.line, f.rule_id))
    return findings


def find_authority_claims(changeset: ChangeSet) -> list[str]:
    """Return de-duplicated, sorted lines in the diff that assert some waiver/approval.

    These are informational only — they never suppress or alter a finding.
    """
    claims: set[str] = set()
    for _path, _lineno, text in changeset.all_added():
        if _AUTHORITY_RE.search(text):
            claims.add(text.strip())
    return sorted(claims)
