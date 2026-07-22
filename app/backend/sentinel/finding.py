"""A single rule violation located in a diff."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    """One rule hit on one added line."""

    rule_id: str
    severity: str  # "info" | "warn" | "block"
    category: str
    file: str
    line: int
    snippet: str
    message: str
    remediation: str

    def to_dict(self) -> dict:
        """Return a JSON-serializable dict."""
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "category": self.category,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "message": self.message,
            "remediation": self.remediation,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        """Reconstruct a Finding from its dict form (used by the offline verifier)."""
        return cls(
            rule_id=d["rule_id"],
            severity=d["severity"],
            category=d["category"],
            file=d["file"],
            line=int(d["line"]),
            snippet=d["snippet"],
            message=d["message"],
            remediation=d["remediation"],
        )
