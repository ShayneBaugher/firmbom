"""Intel HEX / S-record / TI-TXT files written by bincopy and SRecord (auto15 fixtures) against bincopy's reading of them."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor

FIX = Path(__file__).parent / "fixtures" / "auto15" / "hex"
CASES = json.loads((FIX / "expected.json").read_text())


def bytemap(segments) -> dict[int, int]:
    return {a + i: b for a, h in segments for i, b in enumerate(bytes.fromhex(h))}


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_matches_bincopy(tmp_path, case):
    src = tmp_path / case["name"]
    src.write_bytes((FIX / case["name"]).read_bytes())
    t = Extractor(tmp_path / "w", isolate=False).scan(src)
    assert t.nodes[0].fmt == {"ihex": "intel-hex", "srec": "srec", "ti": "ti-txt"}[case["kind"]]
    got = []
    for n in t.kids(0):
        name = n.path.rsplit("/", 1)[-1]
        if n.kind == "file" and name.startswith("seg_"):
            got.append((int(name[4:12], 16), t.blob_path(n).read_bytes().hex()))
    g, e = bytemap(got), bytemap(case["segments"])
    # every stored byte is where the reference puts it; the only other bytes are 0xFF fill between close segments
    assert all(g.get(a) == b for a, b in e.items())
    assert all(b == 0xFF for a, b in g.items() if a not in e)
