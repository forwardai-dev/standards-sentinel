import pytest

from sentinel.canonical import canonical_bytes
from sentinel.evidence import ScopeStatement, build_payload
from sentinel.finding import Finding
from sentinel.gate import Decision


def _decision():
    return Decision(
        verdict="PASS", blocking_rule_ids=(), counts={"block": 0, "warn": 0, "info": 0}
    )


def test_scope_statement_requires_all_fields():
    with pytest.raises(ValueError):
        ScopeStatement(tested="", not_tested="x", residual_risk="y")
    with pytest.raises(ValueError):
        ScopeStatement(tested="x", not_tested="", residual_risk="y")
    with pytest.raises(ValueError):
        ScopeStatement(tested="x", not_tested="y", residual_risk="")


def test_payload_canonicalizes_stably_across_calls():
    findings: list[Finding] = []
    p1 = build_payload("diff text", findings, _decision(), [])
    p2 = build_payload("diff text", findings, _decision(), [])
    assert canonical_bytes(p1) == canonical_bytes(p2)


def test_payload_diff_hash_changes_with_diff_text():
    findings: list[Finding] = []
    p1 = build_payload("diff A", findings, _decision(), [])
    p2 = build_payload("diff B", findings, _decision(), [])
    assert p1["diff_sha256"] != p2["diff_sha256"]


def test_payload_includes_mandatory_scope():
    payload = build_payload("diff text", [], _decision(), [])
    assert payload["scope"]["tested"]
    assert payload["scope"]["not_tested"]
    assert payload["scope"]["residual_risk"]
