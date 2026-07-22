"""Deterministic canonical JSON bytes — the basis for content-addressing.

Sorted keys, tight separators, UTF-8, no NaN: the same logical object always
serializes to the same bytes, on any machine, on any run. This is what gets hashed
and signed. (Same discipline as ForwardAI's Agent Assurance Harness `core/canonical.py`.)
"""

from __future__ import annotations

import json
from typing import Any


def canonical_bytes(obj: Any) -> bytes:
    """Serialize obj to canonical, deterministic UTF-8 bytes."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
