"""The member-pattern lookup of ``placement._member_hits``: which signatures' member lists name a file.

A signature's member list is a list of regular expressions over the last ``k + 1`` path parts of a file (``k`` the
slash count of the pattern). Most are literal names (``libfoo\\.so``), and most others start with a literal
(``libaudit\\.so(?:\\.[\\d.]+)?``). Matching every pattern against every unowned file is the cost; this index keeps the
patterns in tables so that a file is tried only against the patterns that can match it:

* a literal pattern (only letters, digits, ``_``, ``-``, ``/`` and escaped punctuation, no ignore-case flag) matches
  exactly one string: a dictionary lookup per slash count;
* any other pattern whose start is a fixed literal of two or more characters (no alternation at its top level, no
  quantifier on the literal's last character) can match only a string beginning with it: bucketed by the first two
  characters, then ``startswith`` and the pattern itself;
* the rest are tried one by one, as before.

The matches are put back in (signature, pattern) order, so the result is the plain loop's.
"""

from __future__ import annotations

import re

_LITERAL_ESCAPES = frozenset(".+-_/")  # an escaped one of these is that character
_META = frozenset(".[(*+?{|^$\\)")
_QUANT = frozenset("*+?{")


def literal_of(rx: re.Pattern) -> str | None:
    """The one string the pattern fullmatches, or None when it is not a plain literal."""
    if rx.flags & (re.I | re.X | re.M | re.S | re.A | re.L):
        return None
    p, out, i = rx.pattern, [], 0
    while i < len(p):
        c = p[i]
        if c == "\\":
            if i + 1 >= len(p) or p[i + 1] not in _LITERAL_ESCAPES:
                return None
            out.append(p[i + 1])
            i += 2
        elif c in _META:
            return None
        else:
            out.append(c)
            i += 1
    return "".join(out)


def prefix_of(rx: re.Pattern) -> str:
    """A literal every fullmatch of the pattern starts with ("" when none is known)."""
    if rx.flags & (re.I | re.X | re.M | re.S | re.A | re.L):
        return ""
    p = rx.pattern
    if _top_level_alternation(p):
        return ""
    out, i = [], 0
    while i < len(p):
        c = p[i]
        if c == "\\":
            if i + 1 >= len(p) or p[i + 1] not in _LITERAL_ESCAPES:
                break
            out.append(p[i + 1])
            i += 2
        elif c in _META:
            break
        else:
            out.append(c)
            i += 1
    if i < len(p) and p[i] in _QUANT and out:
        out.pop()  # the quantifier applies to the literal's last character
    return "".join(out)


def _top_level_alternation(p: str) -> bool:
    depth, i, in_class = 0, 0, False
    while i < len(p):
        c = p[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
            if p[i + 1:i + 2] == "^":
                i += 1
            if p[i + 1:i + 2] == "]":
                i += 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "|" and depth == 0:
            return True
        i += 1
    return False


class MemberIndex:
    """The tables for one signature list (``[(signature, components)]``, as ``placement._member_index`` returns)."""

    def __init__(self, index):
        self.index = index
        # slash count -> literal string -> [(sig position, pattern position)]
        self.literal: dict[int, dict[str, list[tuple[int, int]]]] = {}
        # slash count -> two characters -> [(sig position, pattern position, prefix, pattern)]
        self.bucket: dict[int, dict[str, list[tuple[int, int, str, re.Pattern]]]] = {}
        self.rest: dict[int, list[tuple[int, int, re.Pattern]]] = {}
        for si, (sig, _comps) in enumerate(index):
            for ri, rx in enumerate(sig.members):
                k = rx.pattern.count("/")
                lit = literal_of(rx)
                if lit is not None:
                    self.literal.setdefault(k, {}).setdefault(lit, []).append((si, ri))
                    continue
                pre = prefix_of(rx)
                if len(pre) >= 2:
                    self.bucket.setdefault(k, {}).setdefault(pre[:2], []).append((si, ri, pre, rx))
                else:
                    self.rest.setdefault(k, []).append((si, ri, rx))
        self.slashes = sorted(set(self.literal) | set(self.bucket) | set(self.rest))

    def hits(self, parts: list[str], plugin_dir: bool, slash_count) -> list:
        """``(signature, components, most specific matching pattern)`` per signature the file is a member of."""
        found: list[tuple[int, int]] = []
        for k in self.slashes:
            if plugin_dir and not k:
                continue
            tail = "/".join(parts[-(k + 1):])
            found.extend(self.literal.get(k, {}).get(tail, ()))
            for si, ri, pre, rx in self.bucket.get(k, {}).get(tail[:2], ()):
                if tail.startswith(pre) and rx.fullmatch(tail):
                    found.append((si, ri))
            for si, ri, rx in self.rest.get(k, ()):
                if rx.fullmatch(tail):
                    found.append((si, ri))
        found.sort()
        hits: list = []
        i = 0
        while i < len(found):
            si = found[i][0]
            own = []
            while i < len(found) and found[i][0] == si:
                own.append(self.index[si][0].members[found[i][1]])
                i += 1
            sig, comps = self.index[si]
            hits.append((sig, comps, max(own, key=slash_count)))
        return hits
