"""The one writer for the text report.

Names and values from an input file reach report lines. Shown raw, a line break
in one could print a forged verdict line, a terminal escape could hide text,
and a lone surrogate could stop the report before its verdict. Every text line
is written here, and each character in one of these categories is shown as a
backslash escape instead: control (Cc), format (Cf), line and paragraph
separators (Zl, Zp) and surrogates (Cs). All other text is written unchanged.
"""
from __future__ import annotations

import sys
import unicodedata

_UNSAFE = frozenset(("Cc", "Cf", "Zl", "Zp", "Cs"))
_SHORT = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _escaped(c: str) -> str:
    n = ord(c)
    if c in _SHORT:
        return _SHORT[c]
    if n < 0x100:
        return f"\\x{n:02x}"
    if n < 0x10000:
        return f"\\u{n:04x}"
    return f"\\U{n:08x}"


def escape(text: str) -> str:
    """`text` with every unsafe character shown as a backslash escape."""
    return "".join(_escaped(c) if unicodedata.category(c) in _UNSAFE else c for c in text)


def emit(text: str = "") -> None:
    """Write one report line, escaped, followed by a line break."""
    sys.stdout.write(escape(str(text)) + "\n")
