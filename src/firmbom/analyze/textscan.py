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


def blocks(text: str, open_rx: re.Pattern, close_rx: re.Pattern | str, pos: int = 0
           ) -> Iterator[tuple[re.Match, str, int]]:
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
