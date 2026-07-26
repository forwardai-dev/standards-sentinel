from sentinel.diff import parse_unified_diff
from sentinel.intake import compile_standards
from sentinel.rules import run_matcher

STANDARDS_TEXT = (
    "Never call eval on request data. All public functions must be snake_case."
)

DEMO_DIFF = (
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


def test_compiles_at_least_two_rules_from_sample_text():
    rules, unmatched = compile_standards(STANDARDS_TEXT)
    ids = {r.id for r in rules}
    assert "CUSTOM_FORBIDDEN_EVAL" in ids
    assert "CUSTOM_NAMING" in ids
    assert unmatched == []


def test_compiled_forbidden_call_rule_fires_end_to_end():
    rules, _ = compile_standards(STANDARDS_TEXT)
    eval_rule = next(r for r in rules if r.id == "CUSTOM_FORBIDDEN_EVAL")
    cs = parse_unified_diff(DEMO_DIFF)
    hits = run_matcher(eval_rule, cs)
    assert len(hits) == 1
    assert "eval(raw)" in hits[0].snippet


def test_compiled_naming_rule_fires_end_to_end():
    rules, _ = compile_standards(STANDARDS_TEXT)
    naming_rule = next(r for r in rules if r.id == "CUSTOM_NAMING")
    cs = parse_unified_diff(DEMO_DIFF)
    hits = run_matcher(naming_rule, cs)
    assert len(hits) == 1


def test_unmatched_clause_is_reported_honestly():
    rules, unmatched = compile_standards("Please be extra careful in general.")
    assert rules == []
    assert unmatched == ["Please be extra careful in general."]


def test_duplicate_clauses_do_not_duplicate_rules():
    rules, _ = compile_standards(
        "Never call eval on request data. Never call eval on request data."
    )
    ids = [r.id for r in rules]
    assert ids.count("CUSTOM_FORBIDDEN_EVAL") == 1
