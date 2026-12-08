"""Full-text matching of SPDX licence texts.

The index (``data/license_index.json.xz``, built by ``tools/build_license_index.py`` from the official
license-list-data release) holds, for each non-deprecated SPDX licence, the CRC-32 hashes of its word 8-grams.
Words are the SPDX matching-guideline view of a text: lower case, letters and digits only, copyright and SPDX
tag lines removed (comment markers and line wrapping disappear with the punctuation and whitespace).

``match_licences(text)`` returns the licences whose text is contained in ``text``: a licence counts only when at
least ``MIN_COVER`` of its 8-grams occur in the text. Licences are then chosen greedily: first the one whose whole
text is present (cover), then the one that adds the most evidence not yet explained. So a text of BSD-3-Clause
is reported as BSD-3-Clause and not BSD-2-Clause (wholly inside it), BSD-3-Clause-Attribution (which adds a
clause) loses on cover, and a Debian copyright file with several licence paragraphs reports each of them.

The index is kept as two sorted arrays (hash, licence position) and one flat array of each licence's hashes,
a few megabytes resident; it is loaded on first use. Everything is deterministic: CRC-32 hashing, sorted index,
fixed tie-breaks.
"""

from __future__ import annotations

import bisect
import json
import lzma
import re
import zlib
from array import array
from functools import lru_cache
from itertools import accumulate
from pathlib import Path

DATA_FILE = Path(__file__).resolve().parent.parent / "data" / "license_index.json.xz"

K = 8  # words per shingle
MIN_COVER = 0.9  # share of a licence's shingles that must occur in the text
MIN_NEW = 4  # shingles a licence must add to the text's cover to be reported
MIN_NEW_SHARE = 0.05  # ... and this share of its own shingles: stray 8-grams of a reworded text are no licence
MIN_TOKENS = 12  # shorter texts are left to the phrase rules

_COPY_LINE = re.compile(r"(?im)^[^\w\n]*(?:copyright\b|\(c\)|©|spdx-[a-z]+:).*$")
_WORD = re.compile(r"[^\W_]+")
_FAMILY = re.compile(r"^((?:A|L)?GPL-\d\.\d|GFDL-\d\.\d)(?:-(?:no-)?invariants)?-(?:only|or-later)$")
_POS_BITS = 10  # licence positions are packed under the hash in one integer (708 licences; room for 1024)


def tokens(text: str) -> list[str]:
    """SPDX-normalised words of a text: lower case, copyright and SPDX tag lines dropped."""
    return _WORD.findall(_COPY_LINE.sub(" ", text).lower())


def shingle_hashes(runs) -> set[int]:
    """CRC-32 hashes of the K-word shingles inside each run (a run is a list of words)."""
    out: set[int] = set()
    for run in runs:
        for i in range(len(run) - K + 1):
            out.add(zlib.crc32(" ".join(run[i:i + K]).encode("utf-8")))
    return out


def family(spdx_id: str) -> str:
    """Licence family of an id. GPL, LGPL and GFDL ids differ only in the "-only" / "-or-later" (and GFDL
    invariants) choice that the notice wording decides, and their texts are identical in the SPDX data, so
    "GPL-2.0-only" and "GPL-2.0-or-later" are both family "GPL-2.0". Other ids are their own family."""
    m = _FAMILY.match(spdx_id)
    return m.group(1) if m else spdx_id


class _Index:
    """ids; hashes sorted with their licence positions (``hashes``, ``owners``); each licence's own hashes in
    ``own`` between ``offsets[pos]`` and ``offsets[pos + 1]``."""

    def __init__(self, doc: dict) -> None:
        self.ids = tuple(sorted(doc["licences"]))
        own = array("I")
        offsets = array("I", [0])
        packed: list[int] = []
        for pos, lid in enumerate(self.ids):
            value = 0
            for delta in doc["licences"][lid]:  # hashes are delta-coded
                value += delta
                own.append(value)
                packed.append((value << _POS_BITS) | pos)
            offsets.append(len(own))
        packed.sort()
        self.hashes = array("I", (p >> _POS_BITS for p in packed))
        self.owners = array("H", (p & ((1 << _POS_BITS) - 1) for p in packed))
        self.own = own
        self.offsets = offsets

    def licences_with(self, h: int) -> range:
        """Positions in ``owners`` of the licences that contain hash ``h``."""
        lo = bisect.bisect_left(self.hashes, h)
        hi = bisect.bisect_right(self.hashes, h, lo)
        return range(lo, hi)

    def size(self, pos: int) -> int:
        return self.offsets[pos + 1] - self.offsets[pos]

    def hashes_of(self, pos: int):
        return self.own[self.offsets[pos]:self.offsets[pos + 1]]


@lru_cache(maxsize=1)
def _index() -> _Index:
    return _Index(json.loads(lzma.decompress(DATA_FILE.read_bytes()).decode("utf-8")))


def match_licences(text: str) -> list[str]:
    """SPDX ids of the licence texts that ``text`` contains, in the order they were chosen (cover first)."""
    if not text or not DATA_FILE.exists():
        return []
    words = tokens(text)
    if len(words) < MIN_TOKENS:
        return []
    query = shingle_hashes([words])
    if not query:
        return []
    index = _index()
    hits: dict[int, int] = {}
    for h in query:
        for i in index.licences_with(h):
            pos = index.owners[i]
            hits[pos] = hits.get(pos, 0) + 1
    cands = {pos: n for pos, n in hits.items()
             if n >= MIN_NEW and n >= MIN_COVER * index.size(pos)}
    remaining = set(query)
    out: list[str] = []
    while cands:
        # The licence whose whole text is in the text comes first (cover), then the one that adds the most
        # not-yet-explained evidence: BSD-2-Clause is wholly inside BSD-3-Clause, so BSD-3-Clause wins on
        # evidence, while BSD-3-Clause-Attribution, which adds a clause, loses on cover. Licences whose texts
        # are identical after normalisation (GPL-2.0-only and -or-later, OFL-1.0 and OFL-1.0-RFN) tie on all
        # of that; the shorter, plainer id wins, and the GPL family is settled by the notice (see licenses.py).
        best: tuple[float, int, int, int] | None = None
        pos = -1
        for cand, n in cands.items():
            size = index.size(cand)
            new = sum(1 for h in index.hashes_of(cand) if h in remaining)
            if new < max(MIN_NEW, MIN_NEW_SHARE * size):  # a stray 8-gram of a reworded text is no licence
                continue
            key = (n / size, new, -len(index.ids[cand]), -cand)
            if best is None or key > best:
                best, pos = key, cand
        if best is None:
            break
        out.append(index.ids[pos])
        remaining.difference_update(index.hashes_of(pos))
        del cands[pos]
    return out
