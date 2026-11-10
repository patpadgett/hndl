"""Small formatting helpers shared by the TUI and the CLI."""

from __future__ import annotations

import math

_UNITS = ("B", "kB", "MB", "GB", "TB", "PB")


def human_bytes(
    value: float | None,
    *,
    rate: bool = False,
    precision: int | None = None,
    dash: str = "—",
) -> str:
    """Format a byte count (or bytes/second) using binary multiples.

    ``1024`` becomes ``1.0 kB``; rates get a ``/s`` suffix.
    """
    if value is None or not math.isfinite(value) or value < 0:
        return dash

    amount = float(value)
    unit_index = 0
    while amount >= 1024 and unit_index < len(_UNITS) - 1:
        amount /= 1024
        unit_index += 1

    if unit_index == 0:
        digits = 0 if precision is None else precision
    else:
        digits = 1 if precision is None else precision

    number = f"{amount:.{digits}f}"
    suffix = _UNITS[unit_index] + ("/s" if rate else "")
    return f"{number} {suffix}"


def human_size(value: int | float | None) -> str:
    """Format a file size, or an em dash when unknown."""
    if value is None:
        return "—"
    return human_bytes(float(value))


def human_count(value: int | None, dash: str = "—") -> str:
    if value is None:
        return dash
    return f"{value:,}"


def shorten(text: str, limit: int, ellipsis: str = "…") -> str:
    """Truncate ``text`` to at most ``limit`` characters."""
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    if limit == 1:
        return ellipsis
    return text[: limit - 1] + ellipsis


def clean_text(text: str) -> str:
    """Make control characters visible so one value can't break a table row."""
    out: list[str] = []
    for char in text:
        if char in "\n\r\t":
            out.append({"\n": "\\n", "\r": "\\r", "\t": "\\t"}[char])
        elif char.isprintable() or char == " ":
            out.append(char)
        else:
            out.append(f"\\x{ord(char):02x}")
    return "".join(out)


def plural(count: int, singular: str, plural_form: str | None = None) -> str:
    word = singular if count == 1 else (plural_form or singular + "s")
    return f"{count:,} {word}"
