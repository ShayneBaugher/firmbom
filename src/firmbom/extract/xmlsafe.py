"""Bounded XML parsing for the listing handlers (FIBEX, CDD).

``xml.etree.ElementTree.fromstring`` has no depth or size limit, and the listing code walks subtrees per element, so a
document that nests ``FRAME`` or ``PDU`` elements 100,000 deep costs the square of that. ``parse_bounded`` reads the
document in chunks through the incremental parser and refuses nesting deeper than ``max_depth`` or more elements than
``max_elements`` (a typed ``NotThisFormat``). Entity expansion is limited by the C parser itself (expat 2.4.1 and later
stop an amplification attack); the handlers also refuse a DOCTYPE in the head of the file.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

from .base import NotThisFormat

MAX_DEPTH = 256
MAX_ELEMENTS = 4_000_000
CHUNK = 1 << 20


def parse_bounded(raw: bytes, *, check=None, max_depth: int = MAX_DEPTH, max_elements: int = MAX_ELEMENTS) -> ET.Element:
    """The root element of ``raw``; ``check`` (the context's budget check) is called once per chunk."""
    parser = ET.XMLPullParser(events=("start", "end"))
    depth = count = 0
    root = None
    try:
        for pos in range(0, max(len(raw), 1), CHUNK):
            if check is not None:
                check()
            parser.feed(raw[pos:pos + CHUNK])
            for event, el in parser.read_events():
                if event == "start":
                    if root is None:
                        root = el
                    depth += 1
                    count += 1
                    if depth > max_depth:
                        raise NotThisFormat(f"XML nested deeper than {max_depth} levels")
                    if count > max_elements:
                        raise NotThisFormat(f"XML with more than {max_elements} elements")
                else:
                    depth -= 1
        parser.close()
    except (ET.ParseError, ValueError) as ex:
        raise NotThisFormat(f"not well-formed XML: {ex}") from ex
    if root is None:
        raise NotThisFormat("no root element")
    return root
