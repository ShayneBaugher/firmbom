"""Linear scanning of tagged blocks in untrusted text.

``re.finditer(r"<x>(.*?)</x>", text, re.S)`` is quadratic on a file of unclosed opening tags: every opening
tag scans to the end of the text. :func:`blocks` gives the same matches (an opening tag, then the first
closing tag after it; scanning resumes after that closing tag) in linear time: each closing-tag search starts
after the previous block, so the searches cover disjoint stretches, and the first opening tag left without a
closing tag ends the scan (no later opening tag could close either).
"""

from __future__ import annotations

import re
from collections.abc import Iterator


def blocks(text: str, open_rx: re.Pattern[str], close_rx: re.Pattern[str] | str, pos: int = 0
           ) -> Iterator[tuple[re.Match[str], str, int]]:
    """(opening match, body, end of the closing tag) for each closed block, in order. ``open_rx`` must be
    bounded (no unbounded repetition) to keep the opening-tag search itself linear."""
    if isinstance(close_rx, str):
        close_rx = re.compile(re.escape(close_rx))
    while True:
        m = open_rx.search(text, pos)
        if not m:
            return
        close = close_rx.search(text, m.end())
        if close is None:
            return
        yield m, text[m.end():close.start()], close.end()
        pos = close.end()


def strip_c_comments(text: str) -> str:
    """Remove /* */ and // comments outside strings, in one linear pass (a regex is quadratic on a file full of
    unterminated comments)."""
    out: list[str] = []
    i, n = 0, len(text)
    nxt = {'"': -1, "/*": -1, "//": -1}  # next occurrence of each token, searched again only once passed

    def ahead(tok: str) -> int:
        if nxt[tok] < i:
            k = text.find(tok, i)
            nxt[tok] = n if k < 0 else k
        return nxt[tok]
    while i < n:
        j = min(ahead('"'), ahead("/*"), ahead("//"))
        out.append(text[i:j])
        if j >= n:
            break
        if text.startswith('"', j):
            k = j + 1
            while True:
                k = text.find('"', k)
                if k < 0 or text[k - 1] != "\\":
                    break
                k += 1
            k = n if k < 0 else k + 1
            out.append(text[j:k])
            i = k
        elif text.startswith("/*", j):
            k = text.find("*/", j + 2)
            out.append(" ")
            i = n if k < 0 else k + 2
        else:
            k = text.find("\n", j)
            i = n if k < 0 else k
    return "".join(out)


# a build template's slot no build filled in: "%D" "%C" (OpenWrt), "@VERSION@" (autoconf, CMake), "${VERSION}",
# "$(VERSION)", "{{version}}"; a value made only of such slots states nothing
_SLOT = r"(?:%[A-Za-z]|@[A-Za-z_]\w*@|\$\{[^}]*\}|\$\([^)]*\)|\$[A-Za-z_]\w*|\{\{[^}]*\}\})"
_UNFILLED = re.compile(rf"{_SLOT}(?:[\s._+~-]*{_SLOT})*")


def parse_kv(text: str) -> dict[str, str]:
    """KEY=VALUE lines (os-release, build.prop, openwrt_release). First occurrence wins. A value that is only
    unfilled template slots reads as empty."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, _, v = s.partition("=")
        k, v = k.strip(), v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        if k and k not in out:
            out[k] = "" if _UNFILLED.fullmatch(v) else v
    return out


def parse_paragraphs(text: str) -> list[dict[str, str]]:
    """RFC822-style paragraphs (opkg/dpkg status, control files, Java manifests).

    Continuation lines (starting with whitespace) are appended to the field with a newline.
    Duplicate fields keep their first value.
    """
    out: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    last: str | None = None
    more: list[str] = []  # the open field's continuation lines, joined once (appending each one is quadratic)

    def close_field() -> None:
        if more:
            cur[last] = "\n".join([cur[last], *more])
            more.clear()
    for raw in text.replace("\r\n", "\n").split("\n"):
        if not raw.strip():
            close_field()
            if cur:
                out.append(cur)
            cur, last = {}, None
            continue
        if raw[0] in " \t":
            if last is not None:
                more.append(raw.strip())
            continue
        close_field()
        if ":" not in raw:
            last = None
            continue
        k, _, v = raw.partition(":")
        k = k.strip()
        if not k or k in cur:
            last = None
            continue
        cur[k] = v.strip()
        last = k
    close_field()
    if cur:
        out.append(cur)
    return out
