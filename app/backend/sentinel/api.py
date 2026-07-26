"""FastAPI app: the thin HTTP layer over the pure `sentinel` core library.

Every endpoint is a pure transformation of its input (diff text / standards text /
sealed record) — no LLM, no network egress, no hidden state beyond the fixed signing
key. Two identical `/api/review` requests produce byte-identical evidence records.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from .diff import parse_unified_diff
from .engine import find_authority_claims, run_rules
from .evidence import build_payload, seal_payload
from .gate import Policy, evaluate_gate
from .intake import compile_standards
from .rules import STARTER_RULES, Rule
from .scenarios import SCENARIOS
from .signer import Ed25519Signer
from .verify import verify_seal

KEY_SEED = int(os.environ.get("SENTINEL_KEY_SEED", "42"))
_signer = Ed25519Signer.generate(seed=KEY_SEED)

_FRONTEND_PATH = Path(__file__).resolve().parents[2] / "frontend" / "index.html"

app = FastAPI(title="Standards Sentinel", version="1.0.0")


class ReviewRequest(BaseModel):
    diff: str
    ruleset_id: str | None = "starter-v1"
    extra_rules: list[dict[str, Any]] | None = None


class CompileRequest(BaseModel):
    text: str


class VerifyRequest(BaseModel):
    sealed_record: dict[str, Any]


@app.get("/", response_class=HTMLResponse)
def root() -> str:
    """Serve the self-contained dashboard."""
    if not _FRONTEND_PATH.exists():
        raise HTTPException(status_code=500, detail="frontend/index.html not found")
    return _FRONTEND_PATH.read_text(encoding="utf-8")


@app.get("/api/scenarios")
def api_scenarios() -> list[dict]:
    """List the four built-in sample PRs."""
    return list(SCENARIOS)


@app.post("/api/review")
def api_review(req: ReviewRequest) -> dict:
    """Ingest a diff, run the rule set, gate the verdict, and return signed evidence."""
    try:
        changeset = parse_unified_diff(req.diff)
    except Exception as exc:  # pragma: no cover - defensive
        raise HTTPException(
            status_code=400, detail=f"could not parse diff: {exc}"
        ) from exc

    rules: list[Rule] = list(STARTER_RULES)
    if req.extra_rules:
        try:
            rules += [Rule.from_dict(r) for r in req.extra_rules]
        except (KeyError, TypeError) as exc:
            raise HTTPException(
                status_code=400, detail=f"invalid extra_rules: {exc}"
            ) from exc

    findings = run_rules(changeset, rules)
    ignored_claims = find_authority_claims(changeset)
    policy = Policy(block_severity="block")
    decision = evaluate_gate(findings, policy)

    payload = build_payload(
        diff_text=req.diff,
        findings=findings,
        decision=decision,
        ignored_claims=ignored_claims,
        ruleset_id=req.ruleset_id or "starter-v1",
        policy=policy.to_dict(),
    )
    sealed = seal_payload(payload, _signer)

    return {
        "decision": decision.to_dict(),
        "findings": [f.to_dict() for f in findings],
        "ignored_authority_claims": ignored_claims,
        "evidence": sealed,
    }


@app.post("/api/compile-standards")
def api_compile_standards(req: CompileRequest) -> dict:
    """Compile plain-text standards prose into candidate rules (deterministic, no LLM)."""
    rules, unmatched = compile_standards(req.text)
    return {
        "candidate_rules": [r.to_dict() for r in rules],
        "unmatched_clauses": unmatched,
    }


@app.post("/api/verify")
def api_verify(req: VerifyRequest) -> dict:
    """Offline re-verify a sealed evidence record (integrity + signature + decision replay)."""
    return verify_seal(req.sealed_record)
