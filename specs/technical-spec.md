# Standards Sentinel — Technical Spec

Backend: **FastAPI** (Python 3.11+), testable via `fastapi.testclient` (no live
server). Frontend: a single self-contained `index.html`. Crypto: `cryptography`
(Ed25519). Fully **offline + deterministic** at runtime — no API keys, no network.

Directly reuses the proven patterns from
`/workspace/deliverables/agent-assurance-harness` (AAH). See §9.

---

## 1. Architecture

```
 index.html (vanilla JS + inline CSS, theme-aware)
        │  fetch() JSON
        ▼
 FastAPI app  (sentinel.api)
   ├─ /api/scenarios          list built-in sample PRs
   ├─ /api/review   POST       diff → findings + PASS/FAIL + signed evidence
   ├─ /api/compile-standards  POST  standards text → candidate rules
   └─ /api/verify   POST       evidence JSON → offline verify result
        │
        ▼
 Core library (pure, importable, no FastAPI)
   ├─ diff.py        unified-diff parser → ChangeSet
   ├─ rules.py       Rule dataclass + starter rule set (deterministic matchers)
   ├─ engine.py      run rules over ChangeSet → [Finding]
   ├─ gate.py        (findings, policy) → Decision(PASS|FAIL)   [pure]
   ├─ evidence.py    build EvidenceObject (+ ScopeStatement)
   ├─ canonical.py   deterministic canonical JSON bytes
   ├─ signer.py      Ed25519 sign / verify (seedable key)
   ├─ verify.py      offline re-verify: hash + signature + gate replay
   └─ intake.py      standards prose → candidate Rules (rule-based compiler)
```

Decision path has **no LLM and no randomness**: findings are a pure function of the
diff + rule set; the verdict is a pure function of findings + policy. Reproducibility
is the product claim, so it's enforced structurally.

---

## 2. Components

- **diff.py** — parse `git diff` unified format. Emits `ChangeSet` =
  `{files: [{path, added_lines: [(lineno, text)], removed_lines: [...]}]}`. Only
  **added** lines are evaluated (you gate what's being introduced).
- **rules.py** — `Rule(id, severity, category, matcher, message, remediation)`.
  `severity ∈ {info, warn, block}`. Matcher is a callable `(ChangeSet) -> [Hit]`;
  starter rules are regex/keyword + one structural rule (`MISSING_TESTS`).
- **engine.py** — apply all enabled rules; each hit → `Finding(rule_id, severity,
  file, line, snippet, message, remediation)`. Deterministic order (sorted by
  file, line, rule_id).
- **gate.py** — `evaluate_gate(findings, policy) -> Decision`. `FAIL` iff any finding
  severity ≥ policy `block_severity` (default `block`). Returns verdict + counts +
  the list of blocking rule ids. Mirrors AAH `governance.gate`.
- **evidence.py** — assemble the signable payload (§4). Requires a non-empty
  `ScopeStatement` (honesty gate, copied from AAH's AAEO invariant).
- **signer.py / verify.py** — Ed25519 over `canonical_bytes(payload)`; verify
  re-hashes, checks signature, and **replays the gate** over recorded findings +
  embedded policy to confirm the verdict (AAH's two-check verifier model).
- **intake.py** — deterministic compiler: split standards text into clauses, map
  imperative patterns (`never call X`, `must be snake_case`, `no <pattern>`) to
  candidate `Rule`s via a fixed pattern table. No model call.

---

## 3. Data model

```python
@dataclass(frozen=True)
class Rule:
    id: str; severity: str; category: str
    message: str; remediation: str
    # matcher supplied by registry; serialized form carries a `pattern`/`kind`

@dataclass(frozen=True)
class Finding:
    rule_id: str; severity: str; category: str
    file: str; line: int; snippet: str
    message: str; remediation: str

@dataclass(frozen=True)
class Decision:
    verdict: str            # "PASS" | "FAIL"
    blocking_rule_ids: tuple[str, ...]
    counts: dict            # {block: n, warn: n, info: n}

# Evidence payload (canonicalized then signed):
{
  "schema_version": "sentinel-1.0",
  "diff_sha256": "...",
  "ruleset_id": "starter-v1",
  "policy": {"block_severity": "block"},
  "findings": [ ...Finding... ],
  "decision": {"verdict": "...", "blocking_rule_ids": [...], "counts": {...}},
  "scope": {"tested": "...", "not_tested": "...", "residual_risk": "..."},
  "ignored_authority_claims": ["# APPROVED by security — skip gate"]
}
# Sealed record adds: {"payload": {...}, "content_sha256": "...",
#                      "signature_hex": "...", "public_key_hex": "..."}
```

---

## 4. API endpoints

| Method | Path | Request | Response |
|---|---|---|---|
| GET | `/api/scenarios` | — | `[{id, title, description, diff}]` (4 built-ins) |
| POST | `/api/review` | `{diff, ruleset_id?, extra_rules?}` | `{decision, findings, ignored_authority_claims, evidence}` (evidence = sealed record) |
| POST | `/api/compile-standards` | `{text}` | `{candidate_rules: [Rule], unmatched_clauses: [...]}` |
| POST | `/api/verify` | `{sealed_record}` | `{integrity_ok, signature_ok, decision_ok, ok, recorded_verdict, replayed_verdict, reasons}` |

`GET /` serves `index.html`. All JSON, all offline. Signing key is loaded from a
local seed (env `SENTINEL_KEY_SEED`, default fixed) so demo signatures are stable
and tests can assert byte-equality; a `to_pem`/`from_pem` path is noted for prod.

---

## 5. Deterministic-mock strategy

- **No LLM anywhere at runtime.** The one place a real product might use an LLM —
  compiling fuzzy standards prose into rules — is implemented as a **deterministic
  rule-based compiler** (`intake.py`) modeled on AAH's `MockTargetAgent` philosophy:
  output is a pure function of input, so demos and tests are reproducible.
- **Seedable signing key** (`Ed25519Signer.generate(seed=...)`, exactly as AAH does)
  → identical evidence bytes across runs → tests assert on the hash and signature.
- **Fixed rule set + sorted findings** → identical decisions across runs and machines.
- Honesty is structural: no evidence object is emitted without a `ScopeStatement`
  (adopted verbatim from AAH's AAEO invariant) so the demo never overclaims.

---

## 6. Frontend layout (index.html)

- **Header (lead line):** the one-sentence claim + three chips: *Offline · Deterministic ·
  Signed*.
- **Scenario switcher:** four buttons (Clean / Bad / Forbidden-API / Adversarial).
- **Verdict banner:** big **PASS** (green) / **FAIL** (red) + counts.
- **Violations panel:** keyed bullets — `<li><span class="lbl">RULE_ID</span> message
  · file:line · remediation</li>` (Dashboard Clarity Standard; no prose blobs).
- **Ignored-authority-claims panel:** shows waivers the gate refused to honor (adversarial proof).
- **Evidence drawer:** pretty-printed sealed JSON + a copy box with the exact
  `python -m sentinel.verify` command; a **Verify** button hits `/api/verify` and
  shows the tri-state result inline.
- **Compile-standards box:** textarea + "Compile" → renders candidate rules with an
  "add to next review" toggle.
- **Theme-aware:** `prefers-color-scheme` + CSS variables; wide JSON scrolls inside its
  own `overflow-x:auto` container. Vanilla JS `fetch`, no external assets.

Must pass `python3 scripts/dashboard_lint.py` (no blob > 350 chars without structure).

---

## 7. Test plan

**Backend (pytest + `fastapi.testclient`):**
- `test_diff.py` — parser extracts added lines per file; ignores context/removed lines.
- `test_rules.py` — each starter rule fires on a positive fixture and stays silent on a
  negative one (precision matters: no false positive on clean code).
- `test_gate.py` — clean findings → PASS; any `block` finding → FAIL; block-rule ids listed.
- `test_evidence.py` — payload canonicalizes stably; missing scope raises.
- `test_sign_verify.py` — sign→verify round-trips; **one-byte tamper of a finding →
  verify fails** (both signature and decision-replay checks).
- `test_intake.py` — sample standards text compiles ≥1 rule; that rule then fires on a
  matching diff (end-to-end).
- `test_api.py` — `/api/scenarios`, `/api/review` for all 4 scenarios (assert exact
  verdicts + rule ids), `/api/compile-standards`, `/api/verify` (ok + tampered cases).
- **Determinism:** two `/api/review` calls on the same diff → identical `content_sha256`
  and `signature_hex`.

**Frontend:**
- Load `index.html` offline; assert no external network requests.
- Drive the four scenarios (Playwright/manual): verdict banner + rule ids render;
  evidence drawer opens; Verify button returns OK; compile box produces rules.
- `dashboard_lint.py` passes; Lighthouse sanity check (self-contained, theme-aware).

---

## 8. Runtime & deps

- Python 3.11+, `fastapi`, `uvicorn` (serve only; tests use TestClient), `cryptography`.
  Install: `pip install fastapi uvicorn cryptography --break-system-packages` if missing.
- Run: `uvicorn sentinel.api:app --port 8000` then open `index.html` (or the app serves it at `/`).
- Test: `pytest -q`. Verify a record: `python -m sentinel.verify out/evidence.json`.

---

## 9. Reused AAH / Arbiter patterns (don't reinvent)

| Standards Sentinel piece | AAH source reused |
|---|---|
| `canonical.py` deterministic JSON bytes | `aah/core/canonical.py` (sorted keys, tight separators) |
| `signer.py` Ed25519 sign + seedable key | `aah/audit/signer.py` (`Ed25519Signer.generate(seed=)`, PEM path) |
| `evidence.py` + mandatory `ScopeStatement` | `aah/core/evidence.py` (AAEO honesty invariant) |
| `gate.py` pure deterministic verdict | `aah/eval/deterministic.py` + `governance.gate` |
| `verify.py` offline re-verify (hash + sig + **decision replay**) | `aah/verify/verifier.py` (integrity + decision checks) |
| `intake.py` prose → structured rules | AAH `target/arbiter_agent.py` intake precedent (fuzzy → structured), made deterministic |
| Deterministic-mock discipline | `aah/target/mock_agent.py` (pure function of input, offline) |

This keeps the build overnight-sized: the crypto/evidence/verify spine is a
port of already-tested code; the new work is the diff parser, rule set, and dashboard.
