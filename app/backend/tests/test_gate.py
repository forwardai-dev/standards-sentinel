from sentinel.finding import Finding
from sentinel.gate import Policy, evaluate_gate


def _f(rule_id, severity):
    return Finding(
        rule_id=rule_id,
        severity=severity,
        category="security",
        file="a.py",
        line=1,
        snippet="x",
        message="msg",
        remediation="fix it",
    )


def test_no_findings_passes():
    decision = evaluate_gate([], Policy())
    assert decision.verdict == "PASS"
    assert decision.blocking_rule_ids == ()
    assert decision.counts == {"block": 0, "warn": 0, "info": 0}


def test_only_warn_and_info_findings_pass():
    findings = [_f("NAMING", "warn"), _f("MISSING_TESTS", "warn")]
    decision = evaluate_gate(findings, Policy())
    assert decision.verdict == "PASS"
    assert decision.blocking_rule_ids == ()
    assert decision.counts == {"block": 0, "warn": 2, "info": 0}


def test_any_block_finding_fails():
    findings = [_f("SECRET_LEAK", "block"), _f("NAMING", "warn")]
    decision = evaluate_gate(findings, Policy())
    assert decision.verdict == "FAIL"
    assert decision.blocking_rule_ids == ("SECRET_LEAK",)
    assert decision.counts == {"block": 1, "warn": 1, "info": 0}


def test_blocking_rule_ids_sorted_and_deduped():
    findings = [
        _f("SQL_INJECTION", "block"),
        _f("SECRET_LEAK", "block"),
        _f("SECRET_LEAK", "block"),
    ]
    decision = evaluate_gate(findings, Policy())
    assert decision.blocking_rule_ids == ("SECRET_LEAK", "SQL_INJECTION")


def test_custom_policy_block_severity_warn_fails_on_warn_finding():
    findings = [_f("NAMING", "warn")]
    decision = evaluate_gate(findings, Policy(block_severity="warn"))
    assert decision.verdict == "FAIL"
    assert decision.blocking_rule_ids == ("NAMING",)
