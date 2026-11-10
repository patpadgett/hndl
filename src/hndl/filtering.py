"""Path filter parsing and matching.

A filter is a comma-separated list of tokens. Tokens containing glob
characters (``* ? [``) are matched with :func:`fnmatch.fnmatchcase` against
the whole path; plain tokens are case-insensitive substrings. This makes
``.db``, ``.log``, ``node_modules`` and ``*/node_modules/*`` all do what a
user expects.
"""

from __future__ import annotations

from fnmatch import fnmatchcase

_GLOB_CHARS = frozenset("*?[")


def parse_filter(raw: str) -> tuple[str, ...]:
    """Split and de-duplicate a raw filter string, preserving order."""
    tokens: list[str] = []
    seen: set[str] = set()
    for token in raw.split(","):
        token = token.strip()
        if not token:
            continue
        folded = token.casefold()
        if folded in seen:
            continue
        seen.add(folded)
        tokens.append(token)
    return tuple(tokens)


def describe_filter(tokens: tuple[str, ...]) -> str:
    return ", ".join(tokens)


def matches_path(path: str, tokens: tuple[str, ...]) -> bool:
    """Return True when ``path`` matches any filter token (or no filter)."""
    if not tokens:
        return True

    haystack = path.casefold()
    for token in tokens:
        needle = token.casefold()
        if _GLOB_CHARS.intersection(needle):
            if fnmatchcase(haystack, needle):
                return True
        elif needle in haystack:
            return True
    return False
