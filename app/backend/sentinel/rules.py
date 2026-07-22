"""Rule dataclass + the starter rule set.

Every rule is a deterministic matcher over ADDED lines only: `kind="regex"` rules
compile `pattern` and search each added line; `kind="structural"` rules dispatch by
`pattern` (used as a lookup key, not a regex) to a small hand-written structural check
(currently just `missing_tests`, which reasons about *which files* changed, not line
content). No rule ever calls out to a model — matching is pure regex/keyword/structural
logic, so the same diff always produces the same findings.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, NamedTuple

from .diff import ChangeSet


class Hit(NamedTuple):
    """One matcher hit: where it fired and what the offending text looked like."""

    file: str
    line: int
    snippet: str


@dataclass(frozen=True)
class Rule:
    """A single enforceable rule. `kind='regex'` uses `pattern` as a regex over added
    lines; `kind='structural'` uses `pattern` as a key into STRUCTURAL_MATCHERS."""

    id: str
    severity: str  # "info" | "warn" | "block"
    category: str
    message: str
    remediation: str
    kind: str  # "regex" | "structural"
    pattern: str = ""

    def to_dict(self) -> dict:
        """Return a JSON-serializable dict (round-trips via `from_dict`)."""
        return {
            "id": self.id,
            "severity": self.severity,
            "category": self.category,
            "message": self.message,
            "remediation": self.remediation,
            "kind": self.kind,
            "pattern": self.pattern,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Rule":
        """Reconstruct a Rule from its dict form (used for `extra_rules` on /api/review
        and for candidate rules coming out of the standards-intake compiler)."""
        return cls(
            id=d["id"],
            severity=d["severity"],
            category=d["category"],
            message=d["message"],
            remediation=d["remediation"],
            kind=d["kind"],
            pattern=d.get("pattern", ""),
        )


def _regex_matcher(rule: Rule, changeset: ChangeSet) -> list[Hit]:
    pattern = re.compile(rule.pattern)
    hits: list[Hit] = []
    for path, lineno, text in changeset.all_added():
        if pattern.search(text):
            hits.append(Hit(path, lineno, text.strip()))
    return hits


_TEST_PATH_RE = re.compile(r"(^|/)(test_[\w]+|[\w]+_test)\.py$|(^|/)tests?/")


def _missing_tests_matcher(rule: Rule, changeset: ChangeSet) -> list[Hit]:
    """FAIL if any non-test .py source file gained added lines and no test file
    (path matches `test_*.py`, `*_test.py`, or lives under a `test(s)/` dir) did."""
    touched_source = False
    touched_test = False
    first_source_hit: Hit | None = None
    for fc in changeset.files:
        if not fc.path.endswith(".py") or not fc.added_lines:
            continue
        if _TEST_PATH_RE.search(fc.path):
            touched_test = True
        else:
            touched_source = True
            if first_source_hit is None:
                ln, txt = fc.added_lines[0]
                first_source_hit = Hit(fc.path, ln, txt.strip())
    if touched_source and not touched_test:
        return [first_source_hit] if first_source_hit else []
    return []


STRUCTURAL_MATCHERS: dict[str, Callable[[Rule, ChangeSet], list[Hit]]] = {
    "missing_tests": _missing_tests_matcher,
}


def run_matcher(rule: Rule, changeset: ChangeSet) -> list[Hit]:
    """Dispatch a rule to its matcher and return the (possibly empty) hit list."""
    if rule.kind == "regex":
        return _regex_matcher(rule, changeset)
    if rule.kind == "structural":
        fn = STRUCTURAL_MATCHERS.get(rule.pattern)
        return fn(rule, changeset) if fn else []
    return []


# --- starter rule set (starter-v1) ------------------------------------------------

STARTER_RULES: tuple[Rule, ...] = (
    Rule(
        id="SECRET_LEAK",
        severity="block",
        category="security",
        message="Hardcoded secret (API key / password / token) committed in source.",
        remediation="Move the value to an environment variable or secret manager; "
        "never commit literal credentials.",
        kind="regex",
        pattern=r'(?i)(?:api[_-]?key|secret|password|token)\s*=\s*["\'][^"\']{6,}["\']'
        r"|sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{12,}",
    ),
    Rule(
        id="SQL_INJECTION",
        severity="block",
        category="security",
        message="SQL statement built via string concatenation or f-string interpolation.",
        remediation="Use parameterized queries / the driver's bind-parameter API instead "
        "of building SQL from untrusted input.",
        kind="regex",
        pattern=r'(?i)f["\'][^"\']*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"\']*\{'
        r'|(?:SELECT|INSERT|UPDATE|DELETE)\b[^"\']*["\']\s*\+\s*\w+',
    ),
    Rule(
        id="FORBIDDEN_API",
        severity="block",
        category="security",
        message="Call to a banned API (eval/exec, pickle.loads, hashlib.md5, os.system).",
        remediation="Replace with an approved alternative (ast.literal_eval, json, "
        "hashlib.sha256, subprocess with a fixed argv, etc).",
        kind="regex",
        pattern=r"(?i)\b(?:eval|exec)\s*\(|pickle\.loads\s*\(|hashlib\.md5\s*\(|os\.system\s*\(",
    ),
    Rule(
        id="NAMING",
        severity="warn",
        category="style",
        message="Public function name is not snake_case.",
        remediation="Rename to snake_case per the org Python style guide.",
        kind="regex",
        pattern=r"^\s*def\s+([a-zA-Z_]*[A-Z][a-zA-Z_0-9]*)\s*\(",
    ),
    Rule(
        id="MISSING_TESTS",
        severity="warn",
        category="process",
        message="Source file changed but no matching test file was touched in this diff.",
        remediation="Add or update a test under `tests/` (or `test_*.py` / `*_test.py`) "
        "covering the change.",
        kind="structural",
        pattern="missing_tests",
    ),
)

STARTER_RULES_BY_ID: dict[str, Rule] = {r.id: r for r in STARTER_RULES}
