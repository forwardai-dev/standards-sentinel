"""Standards Sentinel — deterministic policy-as-code guardrail gate for AI-generated code.

Fully offline, fully deterministic at runtime: no API keys, no network calls, no LLM in
the decision path. Reviews a unified diff against a rule set, blocks violations with a
named rule + remediation, and seals the verdict into an Ed25519-signed evidence record
anyone can re-verify offline (see `sentinel.verify`).

Architecture note: this package deliberately mirrors the proven pattern in ForwardAI's
Agent Assurance Harness (canonical JSON -> content hash -> Ed25519 seal -> offline
verifier that replays the decision, not just checks the signature). Same spine, applied
to policy-as-code code review instead of agent-behavior assurance.
"""

SCHEMA_VERSION = "sentinel-1.0"
