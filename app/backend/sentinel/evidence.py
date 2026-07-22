"""Assemble the signable evidence payload and seal it with a signature.

Adopts AAH's AAEO honesty invariant verbatim: no evidence object may be emitted
without a non-empty `ScopeStatement` (what was tested, what wasn't, residual risk).
The gate never overclaims what a PASS means.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from . import SCHEMA_VERSION
from .canonical import canonical_bytes
from .finding import Finding
from .gate import Decision
from .hashing import sha256_hex
from .signer import Signer


@dataclass(frozen=True)
class ScopeStatement:
    """Mandatory honesty: a review generates evidence about the diff's ADDED lines
    against a curated rule set — not a general security or correctness guarantee."""

    tested: str
    not_tested: str
    residual_risk: str
    caveats: tuple[str, ...] = (
        "Rule coverage is a curated starter set, not an exhaustive policy library.",
        "Matchers are regex/keyword + light structural heuristics, not a full AST/"
        "semantic analyzer — a determined rewrite can evade a naive pattern.",
        "Signing key is a local demo seed (no PKI/notary trust anchor); it proves the "
        "record wasn't altered after sealing, not who exactly ran the review.",
    )

    def __post_init__(self) -> None:
        if not self.tested or not self.not_tested or not self.residual_risk:
            raise ValueError(
                "ScopeStatement requires non-empty tested/not_tested/residual_risk "
                "(honesty is mandatory — no evidence without a scope statement)."
            )

    def to_dict(self) -> dict:
        """Return a JSON-serializable dict."""
        d = asdict(self)
        d["caveats"] = list(self.caveats)
        return d


DEFAULT_SCOPE = ScopeStatement(
    tested=(
        "Added lines in the supplied unified diff, evaluated against the named rule "
        "set (secret leakage, SQL string-concat/f-string injection, forbidden APIs, "
        "non-snake_case public function names, and a missing-test-file heuristic)."
    ),
    not_tested=(
        "Removed/context lines, code paths not present in the diff, runtime behavior, "
        "dependency/library internals, and anything outside the diff text itself."
    ),
    residual_risk=(
        "A PASS means no configured rule fired on the added lines. It is not a general "
        "security audit, a correctness proof, or a guarantee equivalent to human review."
    ),
)


def build_payload(
    diff_text: str,
    findings: list[Finding],
    decision: Decision,
    ignored_claims: list[str],
    ruleset_id: str = "starter-v1",
    policy: dict | None = None,
    scope: ScopeStatement | None = None,
) -> dict:
    """Build the canonical, signable evidence payload (everything but the seal)."""
    scope = scope or DEFAULT_SCOPE
    return {
        "schema_version": SCHEMA_VERSION,
        "diff_sha256": sha256_hex(diff_text.encode("utf-8")),
        "ruleset_id": ruleset_id,
        "policy": policy or {"block_severity": "block"},
        "findings": [f.to_dict() for f in findings],
        "decision": decision.to_dict(),
        "scope": scope.to_dict(),
        "ignored_authority_claims": list(ignored_claims),
    }


def seal_payload(payload: dict, signer: Signer) -> dict:
    """Canonicalize + hash + sign the payload -> a sealed evidence record."""
    b = canonical_bytes(payload)
    return {
        "payload": payload,
        "content_sha256": sha256_hex(b),
        "signature_hex": signer.sign(b),
        "public_key_hex": signer.public_key_hex,
    }
