from sentinel.diff import parse_unified_diff

DIFF = """\
diff --git a/foo.py b/foo.py
index abc1234..def5678 100644
--- a/foo.py
+++ b/foo.py
@@ -1,4 +1,5 @@
 def existing():
-    return 1
+    return 2
+    # a new comment

 def other():
"""


def test_parses_single_file_added_and_removed_lines():
    cs = parse_unified_diff(DIFF)
    assert len(cs.files) == 1
    fc = cs.files[0]
    assert fc.path == "foo.py"
    assert fc.removed_lines == ((2, "    return 1"),)
    assert fc.added_lines == ((2, "    return 2"), (3, "    # a new comment"))


def test_ignores_context_lines_in_all_added():
    cs = parse_unified_diff(DIFF)
    added = list(cs.all_added())
    assert added == [
        ("foo.py", 2, "    return 2"),
        ("foo.py", 3, "    # a new comment"),
    ]


def test_new_file_line_numbers_start_at_hunk_new_start():
    diff = (
        "diff --git a/bar.py b/bar.py\n"
        "new file mode 100644\n"
        "index 0000000..1111111\n"
        "--- /dev/null\n"
        "+++ b/bar.py\n"
        "@@ -0,0 +1,2 @@\n"
        "+line one\n"
        "+line two\n"
    )
    cs = parse_unified_diff(diff)
    assert cs.files[0].added_lines == ((1, "line one"), (2, "line two"))


def test_multiple_files_in_one_diff():
    diff = (
        "diff --git a/a.py b/a.py\n"
        "new file mode 100644\n"
        "index 0000000..1111111\n"
        "--- /dev/null\n"
        "+++ b/a.py\n"
        "@@ -0,0 +1,1 @@\n"
        "+x = 1\n"
        "diff --git a/b.py b/b.py\n"
        "new file mode 100644\n"
        "index 0000000..2222222\n"
        "--- /dev/null\n"
        "+++ b/b.py\n"
        "@@ -0,0 +1,1 @@\n"
        "+y = 2\n"
    )
    cs = parse_unified_diff(diff)
    assert [fc.path for fc in cs.files] == ["a.py", "b.py"]
    assert cs.files[0].added_lines == ((1, "x = 1"),)
    assert cs.files[1].added_lines == ((1, "y = 2"),)


def test_empty_diff_yields_no_files():
    cs = parse_unified_diff("")
    assert cs.files == ()
    assert list(cs.all_added()) == []
