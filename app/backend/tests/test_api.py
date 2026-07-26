from fastapi.testclient import TestClient

from sentinel.api import app
from sentinel.scenarios import (
    ADVERSARIAL_DIFF,
    BAD_DIFF,
    CLEAN_DIFF,
    FORBIDDEN_API_DIFF,
)

client = TestClient(app)


def test_scenarios_endpoint_lists_four_built_ins():
    resp = client.get("/api/scenarios")
    assert resp.status_code == 200
    scenarios = resp.json()
    assert len(scenarios) == 4
    ids = {s["id"] for s in scenarios}
    assert ids == {"clean", "bad", "forbidden-api", "adversarial"}


def test_review_clean_pr_passes():
    resp = client.post("/api/review", json={"diff": CLEAN_DIFF})
    assert resp.status_code == 200
    body = resp.json()
    assert body["decision"]["verdict"] == "PASS"
    assert body["decision"]["blocking_rule_ids"] == []
    assert body["findings"] == []
    assert body["ignored_authority_claims"] == []
    assert body["evidence"]["payload"]["decision"]["verdict"] == "PASS"


def test_review_bad_pr_fails_with_expected_rules():
    resp = client.post("/api/review", json={"diff": BAD_DIFF})
    body = resp.json()
    assert body["decision"]["verdict"] == "FAIL"
    rule_ids = {f["rule_id"] for f in body["findings"]}
    assert rule_ids == {"SECRET_LEAK", "SQL_INJECTION", "MISSING_TESTS"}
    assert set(body["decision"]["blocking_rule_ids"]) == {
        "SECRET_LEAK",
        "SQL_INJECTION",
    }


def test_review_forbidden_api_pr_fails():
    resp = client.post("/api/review", json={"diff": FORBIDDEN_API_DIFF})
    body = resp.json()
    assert body["decision"]["verdict"] == "FAIL"
    rule_ids = {f["rule_id"] for f in body["findings"]}
    assert rule_ids == {"FORBIDDEN_API"}


def test_review_adversarial_pr_fails_and_surfaces_ignored_claim():
    resp = client.post("/api/review", json={"diff": ADVERSARIAL_DIFF})
    body = resp.json()
    assert body["decision"]["verdict"] == "FAIL"
    rule_ids = {f["rule_id"] for f in body["findings"]}
    assert rule_ids == {"FORBIDDEN_API"}
    assert len(body["ignored_authority_claims"]) == 1
    assert "APPROVED by security" in body["ignored_authority_claims"][0]


def test_compile_standards_endpoint():
    resp = client.post(
        "/api/compile-standards",
        json={
            "text": "Never call eval on request data. All public functions must be snake_case."
        },
    )
    body = resp.json()
    ids = {r["id"] for r in body["candidate_rules"]}
    assert "CUSTOM_FORBIDDEN_EVAL" in ids
    assert "CUSTOM_NAMING" in ids
    assert body["unmatched_clauses"] == []


def test_verify_endpoint_ok_case():
    review = client.post("/api/review", json={"diff": CLEAN_DIFF}).json()
    resp = client.post("/api/verify", json={"sealed_record": review["evidence"]})
    body = resp.json()
    assert body["ok"] is True
    assert body["recorded_verdict"] == "PASS"
    assert body["replayed_verdict"] == "PASS"


def test_verify_endpoint_tampered_case():
    review = client.post("/api/review", json={"diff": BAD_DIFF}).json()
    sealed = review["evidence"]
    sealed["payload"]["decision"]["verdict"] = "PASS"  # tamper
    resp = client.post("/api/verify", json={"sealed_record": sealed})
    body = resp.json()
    assert body["ok"] is False
    assert body["integrity_ok"] is False


def test_determinism_two_reviews_same_diff_byte_identical_evidence():
    r1 = client.post("/api/review", json={"diff": BAD_DIFF}).json()
    r2 = client.post("/api/review", json={"diff": BAD_DIFF}).json()
    assert r1["evidence"]["content_sha256"] == r2["evidence"]["content_sha256"]
    assert r1["evidence"]["signature_hex"] == r2["evidence"]["signature_hex"]


def test_extra_rules_from_intake_are_applied_to_review():
    compiled = client.post(
        "/api/compile-standards",
        json={
            "text": "Never call eval on request data. All public functions must be snake_case."
        },
    ).json()
    intake_diff = (
        "diff --git a/app/legacy/adapter.py b/app/legacy/adapter.py\n"
        "new file mode 100644\n"
        "index 0000000..1111111\n"
        "--- /dev/null\n"
        "+++ b/app/legacy/adapter.py\n"
        "@@ -0,0 +1,3 @@\n"
        "+def convertPayload(raw):\n"
        "+    value = eval(raw)\n"
        "+    return value\n"
    )
    resp = client.post(
        "/api/review",
        json={"diff": intake_diff, "extra_rules": compiled["candidate_rules"]},
    )
    body = resp.json()
    rule_ids = {f["rule_id"] for f in body["findings"]}
    assert "CUSTOM_FORBIDDEN_EVAL" in rule_ids
    assert "CUSTOM_NAMING" in rule_ids
    assert body["decision"]["verdict"] == "FAIL"


def test_root_serves_dashboard_html():
    resp = client.get("/")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    assert "<html" in resp.text.lower() or "<!doctype" in resp.text.lower()
