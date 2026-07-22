"""The deterministic policy-as-code gate — the money-path.

`evaluate_gate()` is a PURE function of (findings, policy): no LLM, no I/O, no clock,
no randomness. The same findings + policy always produce the same verdict, which is
exactly what the offline verifier replays to catch a tampered evidence record.
"""

from __future__ import annotations

from dataclasses import dataclass

from .finding import Finding

SEVERITY_RANK = {"info": 0, "warn": 1, "block": 2}


@dataclass(frozen=True)
class Policy:
    """Declarative gate policy. FAIL iff a finding's severity rank >= block_severity's."""

    block_severity: str = "block"

    def to_dict(self) -> dict:
        """Return a JSON-serializable dict."""
        return {"block_severity": self.block_severity}

    @classmethod
    def from_dict(cls, d: dict) -> "Policy":
        """Reconstruct a Policy from its dict form."""
        return cls(block_severity=d.get("block_severity", "block"))


@dataclass(frozen=True)
class Decision:
    """The gate's deterministic verdict."""

    verdict: str  # "PASS" | "FAIL"
    blocking_rule_ids: tuple[str, ...]
    counts: dict  # {"block": n, "warn": n, "info": n}

    def to_dict(self) -> dict:
        """Return a JSON-serializable dict."""
        return {
            "verdict": self.verdict,
            "blocking_rule_ids": list(self.blocking_rule_ids),
            "counts": self.counts,
        }


def evaluate_gate(findings: list[Finding], policy: Policy) -> Decision:
    """FAIL iff any finding's severity is at/above `policy.block_severity`. Pure function."""
    threshold = SEVERITY_RANK[policy.block_severity]
    counts = {"block": 0, "warn": 0, "info": 0}
    blocking: list[str] = []

    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        if SEVERITY_RANK.get(f.severity, 0) >= threshold:
            blocking.append(f.rule_id)

    blocking_ids = tuple(sorted(set(blocking)))
    verdict = "FAIL" if blocking_ids else "PASS"
    return Decision(verdict=verdict, blocking_rule_ids=blocking_ids, counts=counts)
