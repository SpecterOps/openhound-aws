"""Exact intersection of two IAM resource patterns (``*``/``?`` globs).

IAM resource ARNs are matched as case-sensitive globs where ``*`` matches any
sequence (including empty) and ``?`` matches exactly one character. When a
permission boundary or SCP acts as a ceiling, an identity grant survives only on
the resources permitted by *both*, so we need the intersection of two patterns —
and, crucially, the *exact* one: the previous approximation treated any two
patterns where neither contained the other as disjoint, silently dropping grants
whose resources partially overlap (e.g. ``a/b*`` and ``a/*c`` share ``a/b*c``).

``intersect`` returns a single glob whose language is the exact intersection when
that is representable as one glob — which it is for every realistic ARN shape
(prefix wildcards, mid-string region/account wildcards, prefix+suffix anchoring,
exact ARNs). For the rare pair whose intersection is a non-empty *union* of globs
(only constructible with leading-``*`` patterns that do not occur in anchored
ARNs), it returns :data:`DISJOINT` — the conservative direction for a ceiling
(drop rather than invent). Use :func:`overlaps` for an exact non-emptiness test.

This module imports nothing from AWSHound; it is part of the extraction-ready
engine package.
"""

from __future__ import annotations

import re

# Sentinel: the two patterns share no concrete resource (or their intersection
# is not representable as a single glob).
DISJOINT = object()

_STARS = re.compile(r"\*+")


def _collapse(pattern: str) -> str:
    """Collapse runs of ``*`` into a single ``*`` (``a**b`` and ``a*b`` are equal)."""
    return _STARS.sub("*", pattern)


def _all_stars(s: str) -> bool:
    return len(s) > 0 and all(c == "*" for c in s)


def _char_intersect(x: str, y: str) -> str | None:
    """Intersect two single non-``*`` pattern chars (literals or ``?``)."""
    if x == "?":
        return y
    if y == "?":
        return x
    return x if x == y else None


def overlaps(a: str, b: str) -> bool:
    """Whether the two patterns share at least one concrete string (exact)."""
    a, b = _collapse(a), _collapse(b)
    memo: dict[tuple[int, int], bool] = {}

    def go(i: int, j: int) -> bool:
        key = (i, j)
        cached = memo.get(key)
        if cached is not None:
            return cached
        if i == len(a):
            result = j == len(b) or _all_stars(b[j:])
        elif j == len(b):
            result = _all_stars(a[i:])
        else:
            ca, cb = a[i], b[j]
            if ca == "*":
                result = go(i + 1, j) or go(i, j + 1)
            elif cb == "*":
                result = go(i, j + 1) or go(i + 1, j)
            else:
                result = _char_intersect(ca, cb) is not None and go(i + 1, j + 1)
        memo[key] = result
        return result

    return go(0, 0)


def intersect(a: str, b: str) -> str | object:
    """Return the exact intersection glob of *a* and *b*, or :data:`DISJOINT`.

    Returns :data:`DISJOINT` when the patterns share no string, or (rarely) when
    their intersection is non-empty but not expressible as a single glob.
    """
    a, b = _collapse(a), _collapse(b)
    memo: dict[tuple[int, int], str | None] = {}

    def go(i: int, j: int) -> str | None:
        key = (i, j)
        if key in memo:
            return memo[key]
        ra, rb = a[i:], b[j:]
        result: str | None
        if i == len(a):
            result = "" if (j == len(b) or _all_stars(rb)) else None
        elif j == len(b):
            result = "" if _all_stars(ra) else None
        elif _all_stars(ra):
            # a matches anything from here -> intersection is b's remainder.
            result = rb
        elif _all_stars(rb):
            result = ra
        else:
            ca, cb = a[i], b[j]
            if ca == "*" and cb == "*":
                sub = go(i + 1, j + 1)
                result = ("*" + sub) if sub is not None else None
            elif ca == "*":
                # a-star matches empty, or absorbs b's next char (cb concrete).
                empty = go(i + 1, j)
                if empty is not None:
                    result = empty
                else:
                    absorbed = go(i, j + 1)
                    result = (cb + absorbed) if absorbed is not None else None
            elif cb == "*":
                empty = go(i, j + 1)
                if empty is not None:
                    result = empty
                else:
                    absorbed = go(i + 1, j)
                    result = (ca + absorbed) if absorbed is not None else None
            else:
                m = _char_intersect(ca, cb)
                if m is None:
                    result = None
                else:
                    sub = go(i + 1, j + 1)
                    result = (m + sub) if sub is not None else None
        memo[key] = result
        return result

    out = go(0, 0)
    return DISJOINT if out is None else _collapse(out)
