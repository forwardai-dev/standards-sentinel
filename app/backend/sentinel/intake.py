"""Deterministic standards-intake compiler: prose -> candidate Rules.

This is the one place a real product might reach for an LLM (turning fuzzy Confluence
prose into enforceable policy). Here it's a fixed pattern table instead — output is a
pure function of input text, so the demo and its tests are perfectly reproducible.
Modeled on AAH's `MockTargetAgent` discipline: deterministic stand-in, not a live model.

Clauses that don't match any known pattern are returned as `unmatched_clauses` so the
UI can be honest about what the compiler could and couldn't turn into a rule.
"""

from __future__ import annotations

import re

from .rules import Rule

_CLAUSE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")

_FORBIDDEN_CALL_RE = re.compile(
    r"\b(?:never|do not|don't|must not)\s+call\s+([A-Za-z_][A-Za-z0-9_.]*)", re.I
)
_SNAKE_CASE_RE = re.compile(r"\b(?:must|should)\s+be\s+snake_?case", re.I)
_SECRET_RE = re.compile(
    r"\bno\s+(?:hardcoded|hard-coded)\s+(?:secrets|keys|passwords|api\s*keys)", re.I
)
_SQL_CONCAT_RE = re.compile(r"\bno\s+(?:raw\s+)?sql\s+(?:string\s+)?concat", re.I)


def compile_standards(text: str) -> tuple[list[Rule], list[str]]:
    """Compile plain-text standards prose into candidate Rules.

    Returns (candidate_rules, unmatched_clauses). Deterministic: same text -> same
    output, every time, on any machine.
    """
    clauses = [c.strip() for c in _CLAUSE_SPLIT_RE.split(text) if c.strip()]
    rules: list[Rule] = []
    unmatched: list[str] = []
    seen_ids: set[str] = set()

    for clause in clauses:
        matched = False

        m = _FORBIDDEN_CALL_RE.search(clause)
        if m:
            call = m.group(1).split(".")[-1]
            rid = f"CUSTOM_FORBIDDEN_{call.upper()}"
            matched = True
            if rid not in seen_ids:
                seen_ids.add(rid)
                rules.append(
                    Rule(
                        id=rid,
                        severity="block",
                        category="security",
                        message=f"Forbidden call `{call}(...)` — disallowed by org standard.",
                        remediation=f"Remove or replace `{call}(...)` with an approved "
                        "alternative.",
                        kind="regex",
                        pattern=rf"(?i)\b{re.escape(call)}\s*\(",
                    )
                )

        if not matched and _SNAKE_CASE_RE.search(clause):
            matched = True
            if "CUSTOM_NAMING" not in seen_ids:
                seen_ids.add("CUSTOM_NAMING")
                rules.append(
                    Rule(
                        id="CUSTOM_NAMING",
                        severity="warn",
                        category="style",
                        message="Public function name is not snake_case.",
                        remediation="Rename to snake_case per the org standard.",
                        kind="regex",
                        pattern=r"^\s*def\s+([a-zA-Z_]*[A-Z][a-zA-Z_0-9]*)\s*\(",
                    )
                )

        if not matched and _SECRET_RE.search(clause):
            matched = True
            if "CUSTOM_SECRET_LEAK" not in seen_ids:
                seen_ids.add("CUSTOM_SECRET_LEAK")
                rules.append(
                    Rule(
                        id="CUSTOM_SECRET_LEAK",
                        severity="block",
                        category="security",
                        message="Possible hardcoded secret.",
                        remediation="Move to an environment variable or secret manager.",
                        kind="regex",
                        pattern=r"(?i)(?:api[_-]?key|secret|password|token)\s*=\s*"
                        r'["\'][^"\']+["\']',
                    )
                )

        if not matched and _SQL_CONCAT_RE.search(clause):
            matched = True
            if "CUSTOM_SQL" not in seen_ids:
                seen_ids.add("CUSTOM_SQL")
                rules.append(
                    Rule(
                        id="CUSTOM_SQL",
                        severity="block",
                        category="security",
                        message="Possible SQL built via string concatenation.",
                        remediation="Use parameterized queries.",
                        kind="regex",
                        pattern=r'(?i)(?:SELECT|INSERT|UPDATE|DELETE)\b[^"\']*["\']\s*\+',
                    )
                )

        if not matched:
            unmatched.append(clause)

    return rules, unmatched
