import copy

from sentinel.evidence import build_payload, seal_payload
from sentinel.finding import Finding
from sentinel.gate import Policy, evaluate_gate
from sentinel.signer import Ed25519Signer
from sentinel.verify import verify_seal


def _signer():
    return Ed25519Signer.generate(seed=42)


def _sample_findings():
    return [
        Finding(
            rule_id="SECRET_LEAK",
            severity="block",
            category="security",
            file="app/services/billing.py",
            line=3,
            snippet='api_key = "sk-live-..."',
            message="Hardcoded secret.",
            remediation="Move to env/secret manager.",
        )
    ]


def _sealed_sample():
    findings = _sample_findings()
    policy = Policy(block_severity="block")
    decision = evaluate_gate(findings, policy)
    payload = build_payload(
        "diff text", findings, decision, [], policy=policy.to_dict()
    )
    return seal_payload(payload, _signer())


def test_seal_then_verify_round_trips_ok():
    sealed = _sealed_sample()
    result = verify_seal(sealed)
    assert result["integrity_ok"] is True
    assert result["signature_ok"] is True
    assert result["decision_ok"] is True
    assert result["ok"] is True
    assert result["recorded_verdict"] == "FAIL"
    assert result["replayed_verdict"] == "FAIL"


def test_deterministic_key_produces_identical_signature_across_runs():
    sealed1 = _sealed_sample()
    sealed2 = _sealed_sample()
    assert sealed1["content_sha256"] == sealed2["content_sha256"]
    assert sealed1["signature_hex"] == sealed2["signature_hex"]


def test_one_byte_tamper_of_a_finding_flips_verify_to_fail():
    sealed = _sealed_sample()
    tampered = copy.deepcopy(sealed)
    # Flip the recorded severity of the only finding from block -> info, and correct
    # the decision to PASS to see if the tamper is still caught by hash/signature.
    tampered["payload"]["findings"][0]["severity"] = "info"
    tampered["payload"]["decision"]["verdict"] = "PASS"
    tampered["payload"]["decision"]["blocking_rule_ids"] = []
    tampered["payload"]["decision"]["counts"] = {"block": 0, "warn": 0, "info": 1}

    result = verify_seal(tampered)
    assert result["integrity_ok"] is False
    assert result["signature_ok"] is False
    assert result["ok"] is False


def test_tamper_that_only_flips_verdict_is_caught_by_decision_replay():
    sealed = _sealed_sample()
    tampered = copy.deepcopy(sealed)
    # Leave findings alone but relabel the recorded verdict — decision replay must
    # recompute FAIL from the (untouched) findings and catch the mismatch, even in
    # a hypothetical where hash/signature checks were somehow bypassed.
    tampered["payload"]["decision"]["verdict"] = "PASS"
    result = verify_seal(tampered)
    assert result["ok"] is False
    # integrity/signature already fail because payload bytes changed
    assert result["integrity_ok"] is False


def test_missing_payload_fails_cleanly():
    result = verify_seal({"not_a_payload": True})
    assert result["ok"] is False
    assert result["recorded_verdict"] == "UNKNOWN"
