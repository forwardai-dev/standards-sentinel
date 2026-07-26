from sentinel.diff import parse_unified_diff
from sentinel.rules import STARTER_RULES_BY_ID, run_matcher


def _cs(added_body: str, path: str = "app/mod.py"):
    lines = added_body.splitlines()
    n = len(lines)
    body = "\n".join(f"+{ln}" for ln in lines)
    diff = (
        f"diff --git a/{path} b/{path}\n"
        "new file mode 100644\n"
        "index 0000000..1111111\n"
        "--- /dev/null\n"
        f"+++ b/{path}\n"
        f"@@ -0,0 +1,{n} @@\n"
        f"{body}\n"
    )
    return parse_unified_diff(diff)


def test_secret_leak_fires_on_hardcoded_key():
    rule = STARTER_RULES_BY_ID["SECRET_LEAK"]
    cs = _cs('api_key = "sk-live-4f9c2b7a1e6d8f3c9b2a"')
    hits = run_matcher(rule, cs)
    assert len(hits) == 1
    assert hits[0].file == "app/mod.py"


def test_secret_leak_silent_on_clean_code():
    rule = STARTER_RULES_BY_ID["SECRET_LEAK"]
    cs = _cs("def calculate_discount(price, pct):\n    return price * pct")
    assert run_matcher(rule, cs) == []


def test_sql_injection_fires_on_string_concat():
    rule = STARTER_RULES_BY_ID["SQL_INJECTION"]
    cs = _cs('query = "SELECT * FROM accounts WHERE user_id = " + user_id')
    hits = run_matcher(rule, cs)
    assert len(hits) == 1


def test_sql_injection_silent_on_parameterized_query():
    rule = STARTER_RULES_BY_ID["SQL_INJECTION"]
    cs = _cs('cur.execute("SELECT * FROM accounts WHERE user_id = ?", (user_id,))')
    assert run_matcher(rule, cs) == []


def test_forbidden_api_fires_on_eval():
    rule = STARTER_RULES_BY_ID["FORBIDDEN_API"]
    cs = _cs("result = eval(user_input)")
    hits = run_matcher(rule, cs)
    assert len(hits) == 1


def test_forbidden_api_fires_on_pickle_loads():
    rule = STARTER_RULES_BY_ID["FORBIDDEN_API"]
    cs = _cs("data = pickle.loads(request.body)")
    assert len(run_matcher(rule, cs)) == 1


def test_forbidden_api_silent_on_safe_call():
    rule = STARTER_RULES_BY_ID["FORBIDDEN_API"]
    cs = _cs("data = json.loads(request.body)")
    assert run_matcher(rule, cs) == []


def test_forbidden_api_does_not_false_positive_on_evaluate():
    # "evaluate(" contains "eval" as a substring but must not match \beval\s*\(
    rule = STARTER_RULES_BY_ID["FORBIDDEN_API"]
    cs = _cs("score = evaluate(candidate)")
    assert run_matcher(rule, cs) == []


def test_naming_fires_on_camel_case_def():
    rule = STARTER_RULES_BY_ID["NAMING"]
    cs = _cs("def convertPayload(raw):\n    return raw")
    hits = run_matcher(rule, cs)
    assert len(hits) == 1


def test_naming_silent_on_snake_case_def():
    rule = STARTER_RULES_BY_ID["NAMING"]
    cs = _cs("def convert_payload(raw):\n    return raw")
    assert run_matcher(rule, cs) == []


def test_missing_tests_fires_when_only_source_touched():
    rule = STARTER_RULES_BY_ID["MISSING_TESTS"]
    diff = (
        "diff --git a/app/mod.py b/app/mod.py\n"
        "new file mode 100644\n"
        "index 0000000..1111111\n"
        "--- /dev/null\n"
        "+++ b/app/mod.py\n"
        "@@ -0,0 +1,1 @@\n"
        "+def f():\n"
    )
    cs = parse_unified_diff(diff)
    assert len(run_matcher(rule, cs)) == 1


def test_missing_tests_silent_when_test_file_also_touched():
    rule = STARTER_RULES_BY_ID["MISSING_TESTS"]
    diff = (
        "diff --git a/app/mod.py b/app/mod.py\n"
        "new file mode 100644\n"
        "index 0000000..1111111\n"
        "--- /dev/null\n"
        "+++ b/app/mod.py\n"
        "@@ -0,0 +1,1 @@\n"
        "+def f():\n"
        "diff --git a/tests/test_mod.py b/tests/test_mod.py\n"
        "new file mode 100644\n"
        "index 0000000..2222222\n"
        "--- /dev/null\n"
        "+++ b/tests/test_mod.py\n"
        "@@ -0,0 +1,1 @@\n"
        "+def test_f():\n"
    )
    cs = parse_unified_diff(diff)
    assert run_matcher(rule, cs) == []
