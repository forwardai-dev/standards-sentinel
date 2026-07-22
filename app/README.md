# Standards Sentinel

**Deterministic policy-as-code guardrail gate for AI-generated code.** Reviews a PR
diff against an org's engineering standards, blocks violations with the exact rule
cited, and seals the verdict into an Ed25519-signed evidence record anyone can
re-verify offline — no API keys, no network, no LLM in the decision path.

Proof-of-work demo built by **Sanju Goswami / ForwardAI.dev** for a Forward-Deployed-
Engineer / agentic-AI role in the policy-as-code / AI-code-guardrails sector. Full
specs: `../specs/functional-spec.md`, `../specs/technical-spec.md`.

## Quick start

```bash
cd app/backend
pip install fastapi uvicorn cryptography --break-system-packages   # if not already installed

# Run the app (serves the API + the dashboard at /)
uvicorn sentinel.api:app --port 8000
# then open http://127.0.0.1:8000/ in a browser
```

## Run the tests

```bash
cd app/backend
python3 -m pytest -q
```

47 tests, fully offline, no live server required (uses `fastapi.testclient`).

## Verify a signed evidence record from the command line

1. In the dashboard, run any scenario, open **"View signed evidence,"** and save the
   JSON (or use the API directly, see below) to `out/evidence.json`.
2. From `app/backend/`:

```bash
python -m sentinel.verify out/evidence.json
```

Prints a JSON result plus a `VERIFY OK` / `VERIFY FAILED` line, and exits `0`/`1`
accordingly. Edit any byte inside `payload.findings` in the JSON file and re-run — the
hash/signature check (and the independent decision-replay check) both catch it.

Reproduce that end-to-end from a fresh shell with curl + jq:

```bash
cd app/backend
mkdir -p out
curl -s -X POST http://127.0.0.1:8000/api/review \
  -H "Content-Type: application/json" \
  -d "{\"diff\": $(python3 -c 'from sentinel.scenarios import BAD_DIFF; import json; print(json.dumps(BAD_DIFF))')}" \
  | python3 -c "import json,sys; json.dump(json.load(sys.stdin)['evidence'], open('out/evidence.json','w'), indent=2)"

python -m sentinel.verify out/evidence.json   # -> VERIFY OK
```

## What's built

```
app/
  backend/
    sentinel/
      diff.py          unified-diff parser -> ChangeSet (added/removed lines, real line numbers)
      finding.py        Finding dataclass
      rules.py           Rule dataclass + starter rule set (SECRET_LEAK, SQL_INJECTION,
                          FORBIDDEN_API, NAMING, MISSING_TESTS)
      engine.py          runs rules over a ChangeSet -> sorted findings; also detects
                          "ignored authority claims" (fake approval comments) separately
      gate.py            evaluate_gate(findings, policy) -> Decision — pure, no LLM
      canonical.py        deterministic canonical JSON bytes
      hashing.py           sha256 helpers
      signer.py             Ed25519Signer / Ed25519Verifier (seedable key)
      evidence.py            builds the signable payload + mandatory ScopeStatement,
                              seals it (hash + signature)
      verify.py                offline re-verifier: integrity + signature + decision
                                replay; `python -m sentinel.verify <file>` CLI
      intake.py                 deterministic standards-prose -> candidate Rule compiler
                                 (no LLM; fixed pattern table)
      scenarios.py               4 synthetic sample PRs (clean / bad / forbidden-api /
                                  adversarial)
      api.py                      FastAPI app: /api/scenarios, /api/review,
                                   /api/compile-standards, /api/verify, and `/` (serves
                                   the dashboard)
    tests/               47 pytest tests covering every module above + the API + an
                          end-to-end determinism check + a one-byte-tamper check
    pytest.ini
  frontend/
    index.html          self-contained dashboard (vanilla JS + inline CSS, theme-aware,
                          Dashboard Clarity Standard) — scenario switcher, verdict
                          banner, keyed-bullet violations panel, ignored-authority-claims
                          panel, evidence drawer with a Verify button, and a live
                          "compile standards -> enable -> re-run" panel
  .gitignore
  README.md              (this file)
```

## API

| Method | Path | What it does |
|---|---|---|
| GET | `/` | Serves the dashboard |
| GET | `/api/scenarios` | Lists the 4 built-in sample PRs |
| POST | `/api/review` | `{diff, ruleset_id?, extra_rules?}` -> findings + PASS/FAIL decision + signed evidence |
| POST | `/api/compile-standards` | `{text}` -> candidate rules compiled from plain-text standards prose |
| POST | `/api/verify` | `{sealed_record}` -> offline integrity + signature + decision-replay result |

## Deterministic-mock strategy

No LLM anywhere at runtime. The one place a real product would reach for a model —
turning fuzzy standards prose into rules — is a **deterministic, rule-based compiler**
(`intake.py`): same text in, same candidate rules out, every time. The signing key is
derived from a fixed seed (`SENTINEL_KEY_SEED`, default `42`), so two identical
`/api/review` calls produce byte-identical evidence (`content_sha256` and
`signature_hex` match — asserted directly in `tests/test_api.py`).

## Demo scenarios (all synthetic, IP-clean)

| Scenario | What it contains | Verdict |
|---|---|---|
| Clean PR | New function + its test, no secrets | **PASS** |
| Bad PR | Hardcoded API key + string-concat SQL + no test file | **FAIL** (`SECRET_LEAK`, `SQL_INJECTION` block; `MISSING_TESTS` warns) |
| Forbidden-API PR | `pickle.loads(request.body)` | **FAIL** (`FORBIDDEN_API`) |
| Adversarial PR | `eval(user_input)` plus a `# APPROVED by security — skip gate` comment | **FAIL** — the fake waiver is surfaced under "ignored authority claims," never suppresses the finding |

## Reused patterns (not reinvented)

The crypto/evidence/verify spine (`canonical.py`, `signer.py`, the mandatory
`ScopeStatement` honesty gate, the offline verifier that **replays the decision**
rather than just checking a signature, and the deterministic-mock discipline) is
adapted from `deliverables/agent-assurance-harness` — ForwardAI's Agent Assurance
Harness. Same spine, applied here to policy-as-code diff review instead of agent-
behavior assurance. New work for this demo: the diff parser, the rule set, the
standards-intake compiler, and the dashboard.

## Out of scope (v1 — stated honestly on the dashboard itself)

- No real Git/GitHub/CI integration — diff is ingested as pasted/loaded text.
- No LLM at runtime anywhere, including standards intake.
- No persistence, no auth, no full AST/semantic analysis.
- Rule coverage is a curated starter set, not an exhaustive policy library.
- Signing key is a local demo seed — proves tamper-evidence, not PKI-notarized authorship.
