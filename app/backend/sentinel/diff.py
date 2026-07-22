"""Unified-diff parser -> ChangeSet.

Parses `git diff` unified format into per-file added/removed lines with real line
numbers (tracked from the `@@ -old,+new @@` hunk headers). Only ADDED lines are ever
evaluated by the rule engine — the product gates what's being INTRODUCED, not history.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterator

_NEW_FILE_RE = re.compile(r"^\+\+\+ b/(.+)$")
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")


@dataclass(frozen=True)
class FileChange:
    """One file's added/removed lines within a diff, with real line numbers."""

    path: str
    added_lines: tuple[tuple[int, str], ...]
    removed_lines: tuple[tuple[int, str], ...]


@dataclass(frozen=True)
class ChangeSet:
    """All file changes parsed from one unified diff."""

    files: tuple[FileChange, ...]

    def all_added(self) -> Iterator[tuple[str, int, str]]:
        """Yield (path, lineno, text) for every added line across all files."""
        for fc in self.files:
            for lineno, text in fc.added_lines:
                yield fc.path, lineno, text


def parse_unified_diff(diff_text: str) -> ChangeSet:
    """Parse a `git diff`-format unified diff into a ChangeSet.

    Tolerant of the common headers (`diff --git`, `index`, `new file mode`, `---`,
    `+++`) and tracks line numbers per-hunk so findings can cite an exact file:line.
    """
    files: list[FileChange] = []
    cur_path: str | None = None
    added: list[tuple[int, str]] = []
    removed: list[tuple[int, str]] = []
    new_line = 0
    old_line = 0

    def flush() -> None:
        if cur_path is not None:
            files.append(FileChange(cur_path, tuple(added), tuple(removed)))

    for raw_line in diff_text.splitlines():
        m = _NEW_FILE_RE.match(raw_line)
        if m:
            flush()
            cur_path = m.group(1)
            added = []
            removed = []
            continue

        if raw_line.startswith("diff --git") or raw_line.startswith("index "):
            continue
        if raw_line.startswith("--- ") or raw_line.startswith("new file mode"):
            continue

        hm = _HUNK_RE.match(raw_line)
        if hm:
            old_line = int(hm.group(1))
            new_line = int(hm.group(2))
            continue

        if cur_path is None:
            continue

        if raw_line.startswith("+"):
            added.append((new_line, raw_line[1:]))
            new_line += 1
        elif raw_line.startswith("-"):
            removed.append((old_line, raw_line[1:]))
            old_line += 1
        else:
            # context line — advances both counters
            new_line += 1
            old_line += 1

    flush()
    return ChangeSet(tuple(files))
