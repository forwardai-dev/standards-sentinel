"""Offline, air-gapped re-verification of a sealed evidence record.

Given ONLY the sealed JSON (no network, no trust in the producer's tooling):
  1. INTEGRITY  — recompute the content hash of the payload and compare to the
                  recorded `content_sha256`.
  2. SIGNATURE  — verify the Ed25519 signature over the payload bytes.
  3. DECISION   — replay the deterministic gate over the recorded findings + the
                  embedded policy, and confirm it matches the recorded verdict.
Any byte mutated in `payload` breaks (1); a signature over anything else breaks (2);
tampering a finding's severity to flip the verdict without breaking (1)/(2) is exactly
what (3) catches. Run as a CLI:

    python -m sentinel.verify out/evidence.json
"""

from __future__ import annotations

import json
import sys

from .canonical import canonical_bytes
from .finding import Finding
from .gate import Policy, evaluate_gate
from .hashing import sha256_hex
from .signer import Ed25519Verifier


def verify_seal(sealed: dict) -> dict:
    """Re-verify a sealed evidence record. Returns a tri-state result dict."""
    reasons: list[str] = []

    payload = sealed.get("payload")
    if not isinstance(payload, dict):
        return {
            "integrity_ok": False,
            "signature_ok": False,
            "decision_ok": False,
            "ok": False,
            "recorded_verdict": "UNKNOWN",
            "replayed_verdict": "UNKNOWN",
            "reasons": ["malformed record: no `payload` object"],
        }

    b = canonical_bytes(payload)

    integrity_ok = sealed.get("content_sha256") == sha256_hex(b)
    if not integrity_ok:
        reasons.append("content hash mismatch: the payload bytes changed after sealing")

    signature_ok = Ed25519Verifier().verify(
        b, sealed.get("signature_hex", ""), sealed.get("public_key_hex", "")
    )
    if not signature_ok:
        reasons.append(
            "signature invalid: not signed by the recorded key, or the payload was tampered"
        )

    recorded_verdict = (payload.get("decision") or {}).get("verdict", "UNKNOWN")
    replayed_verdict = recorded_verdict
    decision_ok: bool
    try:
        findings = [Finding.from_dict(f) for f in payload.get("findings", [])]
        policy = Policy.from_dict(payload.get("policy") or {})
        replayed_verdict = evaluate_gate(findings, policy).verdict
        decision_ok = replayed_verdict == recorded_verdict
        if not decision_ok:
            reasons.append(
                f"decision replay mismatch: recorded={recorded_verdict} "
                f"replayed={replayed_verdict}"
            )
    except Exception as exc:  # malformed findings/policy after tampering
        decision_ok = False
        reasons.append(f"could not replay decision: {exc}")

    ok = integrity_ok and signature_ok and decision_ok
    return {
        "integrity_ok": integrity_ok,
        "signature_ok": signature_ok,
        "decision_ok": decision_ok,
        "ok": ok,
        "recorded_verdict": recorded_verdict,
        "replayed_verdict": replayed_verdict,
        "reasons": reasons,
    }


def _main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python -m sentinel.verify <evidence.json>")
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        sealed = json.load(fh)

    result = verify_seal(sealed)
    print(json.dumps(result, indent=2))
    print()
    if result["ok"]:
        print(
            f"VERIFY OK — recorded={result['recorded_verdict']} "
            f"replayed={result['replayed_verdict']}"
        )
        return 0
    print(f"VERIFY FAILED: {'; '.join(result['reasons']) or 'unknown'}")
    return 1


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
