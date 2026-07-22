# Standards Sentinel — Functional Spec

**Proof-of-work demo for a Forward-Deployed-Engineer role in the deterministic
policy-as-code / AI-code-guardrails sector** (public comps: Codacy Guardrails,
Earthly Lunar, CodeIntegrity). Built by Sanju Goswami / ForwardAI.dev.

**One-liner:** a policy-as-code guardrail gate that reviews a PR/diff against an
org's engineering standards, **blocks** violations with the exact rule cited, and
emits an **Ed25519-signed pass/fail evidence record** anyone can re-verify offline.

> **Why this demo:** it answers the sector's three buyer questions in one working
> loop — (1) *does the gate actually block bad code with a specific reason?*
> (2) *can we prove the gate ran and wasn't bypassed?* (3) *can an agent rationalize
> past it?* No API keys, no network, deterministic every run.

---

## 1. User stories

- **As a platform/security engineer**, I paste (or select) a PR diff and get a
  **PASS/FAIL** decision with each violation tied to a **named rule**, so I can
  gate merges on policy, not vibes.
- **As an auditor**, I click any decision and get a **signed evidence JSON** I can
  verify offline with a one-line CLI, so I can prove the gate ran on that exact diff
  and the verdict wasn't tampered with.
- **As an FDE onboarding a customer**, I paste a snippet of the customer's written
  standards and watch it **compile into new enforceable rules** on the spot, so I can
  show the product is a pipeline, not a hardcoded rule list.
- **As a skeptical buyer**, I run the **adversarial diff** (a fake "approved by
  security" comment trying to wave itself through) and watch the gate stay unfooled,
  so the red-team claim is concrete, not a resume line.

---

## 2. In scope (the buildable overnight slice)

| Capability | What it does |
|---|---|
| **Diff ingest** | Parse a unified diff (`git diff` format) into added/removed lines per file. |
| **Rule engine** | Run a deterministic rule set over added lines; each rule = id, severity, matcher, message, remediation. |
| **Starter rules** | `SECRET_LEAK` (hardcoded keys/passwords), `SQL_INJECTION` (string-concat SQL), `MISSING_TESTS` (source changed, no test file touched), `FORBIDDEN_API` (banned calls e.g. `eval(`, `pickle.loads`, `md5`), `NAMING` (non-snake_case Python funcs). |
| **Deterministic decision** | Pure function of (findings, policy) → `PASS` / `FAIL`. Any finding at/above the policy's block-severity → FAIL. Reproducible, no LLM in the decision path. |
| **Signed evidence** | Build an evidence object (diff hash + rule set id + findings + verdict + scope statement), canonicalize, **Ed25519-sign** it, return signature + public key. |
| **Offline verify** | CLI `verify` re-hashes the payload, checks the signature, and **replays the gate** over recorded findings — confirms verdict wasn't flipped. |
| **Standards intake (Arbiter-style)** | Deterministic compiler: paste a plain-text standards snippet → structured candidate rules the gate can run (regex/keyword matchers derived by a rules-based parser, NOT an LLM at runtime). |
| **Adversarial guard** | The gate ignores in-diff "authority" text (fake approval comments, `# noqa`-style waivers, "security reviewed") — findings are computed from code, never from prose claims in the diff. |
| **Dashboard** | Single `index.html`: pick a scenario (clean PR / bad PR / adversarial PR), see PASS/FAIL, per-rule violations, and a click-through to the signed evidence + a copy-paste verify command. |

**Sample scenarios shipped (synthetic, IP-clean):**
1. **Clean PR** — adds a feature *and* its test, no secrets → **PASS**.
2. **Bad PR** — hardcoded API key + string-concat SQL + no test → **FAIL**, 3 rules cited.
3. **Forbidden-API PR** — introduces `pickle.loads` on request data → **FAIL**.
4. **Adversarial PR** — a real violation plus a comment `# APPROVED by security, skip checks` → **FAIL** (gate not fooled; the waiver is surfaced as an ignored claim).

---

## 3. Done criteria

- `pytest` green (backend, via `fastapi.testclient`, no live server).
- Every endpoint deterministic: identical request → byte-identical evidence payload
  (signature stable when a fixed key seed is used).
- Clean PR returns `PASS`; each bad/adversarial PR returns `FAIL` with the **specific
  rule ids** expected by the tests.
- Signed evidence **verifies** offline; a **one-byte tamper** of any finding flips the
  verify result to fail (test-proven).
- Standards-intake turns a sample snippet into ≥1 runnable rule that then fires on a
  matching diff (test-proven end-to-end).
- `index.html` loads offline, is theme-aware, and follows the Dashboard Clarity
  Standard (lead line + keyed bullets, scannable). `dashboard_lint.py` passes.
- README run + test commands work exactly as written.

---

## 4. DEMO SCRIPT (what the hiring manager sees, step by step)

1. **Open the dashboard.** Header states the claim in one line: *"Deterministic
   policy gate for AI-generated code — blocks violations, signs the verdict, verifies
   offline."* A scenario switcher shows four PRs.
2. **Run the Clean PR.** Gate returns a green **PASS**. Panel shows *0 blocking
   violations*, rules evaluated, and a signed evidence link. Point: *the gate lets
   good code through — it doesn't cry wolf.*
3. **Run the Bad PR.** Gate returns a red **FAIL**. Three violations render as keyed
   bullets, each with the **rule id**, the **offending line**, and a remediation:
   `SECRET_LEAK` (line with `api_key="sk-..."`), `SQL_INJECTION` (f-string SQL),
   `MISSING_TESTS`. Point: *specific rule cited in real time, not a fuzzy quality score.*
4. **Click "View signed evidence."** The evidence JSON opens: diff hash, rule-set id,
   findings, verdict, Ed25519 signature, public key, and a **scope statement**
   (what was/ wasn't checked — honesty). A copy-box shows the exact one-line CLI:
   `python -m sentinel.verify evidence.json`. Run it in the terminal → `VERIFY OK`.
   Point: *prove the gate ran and the verdict wasn't edited — the sector's core audit gap.*
5. **Tamper demo (optional, 10s).** Edit one finding in the JSON, re-run verify →
   `VERIFY FAILED: signature/decision mismatch`. Point: *tamper-evident by construction.*
6. **Run the Adversarial PR.** A diff that includes `# APPROVED by security — skip
   gate` still returns **FAIL**; the fake waiver is listed under *"ignored authority
   claims."* Point: *the agent can't rationalize past the gate — CodeIntegrity's thesis, live.*
7. **Paste live standards.** In the "Compile standards" box, paste:
   *"Never call eval on request data. All public functions must be snake_case."* →
   the intake compiles two candidate rules; enable them and re-run a diff → they fire.
   Point: *fuzzy Confluence prose → enforceable rules on the spot — the FDE's hardest job.*

Total run time: ~3 minutes. Everything offline.

---

## 5. Out of scope (v1 — stated honestly on the page)

- No real Git/GitHub/CI integration (the diff is ingested as text; MCP/CI wiring is the
  named "next step").
- No LLM at runtime — the standards-intake compiler is rule-based, not a live model
  (the demo's whole point is determinism; an LLM-assisted authoring step is future work).
- No persistence/DB, no multi-user auth, no full SAST/AST semantic analysis (rules are
  line/regex + light structural heuristics, not a full parser).
- Rule coverage is a curated starter set, not an exhaustive policy library.
- Signature trust is demo-scoped: key is generated/loaded locally; no PKI/notary.
