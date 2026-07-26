"""Lock the in-UI tamper flourish: the controls exist AND the exact forge the page's
JS performs is caught three ways by /api/verify (no terminal needed for the demo)."""

import copy
from pathlib import Path

from fastapi.testclient import TestClient

from sentinel.api import app

INDEX = Path(__file__).resolve().parents[2] / "frontend" / "index.html"
client = TestClient(app)


def test_frontend_has_tamper_and_restore_controls():
    html = INDEX.read_text(encoding="utf-8")
    for marker in (
        'id="tamper-btn"',
        'id="restore-btn"',
        'id="verify-result"',
        "verifyRecord",
        "/api/verify",
    ):
        assert marker in html, f"missing frontend marker: {marker}"


def _sealed_bad_evidence():
    bad = [s for s in client.get("/api/scenarios").json() if s["id"] != "clean"][0]
    return client.post("/api/review", json={"diff": bad["diff"]}).json()["evidence"]


def test_in_ui_forge_is_caught_three_ways():
    ev = _sealed_bad_evidence()
    # clean record verifies
    ok = client.post("/api/verify", json={"sealed_record": ev}).json()
    assert ok["integrity_ok"] and ok["signature_ok"] and ok["decision_ok"]

    # replicate exactly what tamper-btn does in the browser: flip a blocking finding
    # to "passed"/info and rewrite the recorded verdict to PASS, WITHOUT re-sealing.
    forged = copy.deepcopy(ev)
    findings = forged["payload"]["findings"]
    target = next((f for f in findings if f["severity"] == "block"), findings[0])
    target["passed"] = True
    target["severity"] = "info"
    forged["payload"]["decision"]["verdict"] = "PASS"

    res = client.post("/api/verify", json={"sealed_record": forged}).json()
    assert res["ok"] is False
    assert res["integrity_ok"] is False  # content hash no longer matches
    assert res["signature_ok"] is False  # signature over the sealed bytes fails
    assert res["decision_ok"] is False  # replay from real findings != forged PASS
