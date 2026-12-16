"""LZMA-alone (.lzma) files whose properties byte is not one of the usual four (lc/lp/pb other than 3/0/2 and kin).

``compression.LzmaAlone`` finds the common files by their first three bytes, which also lets it carve them out of blobs.
The properties byte has 225 valid values; the others are accepted here only at the start of a file (the decode check is
the same), so a stray three-byte pattern inside a firmware blob cannot start a stream. Same layout, same decoder.
"""

from __future__ import annotations

from .compression import LzmaAlone

_USUAL = {0x5D, 0x6D, 0x6C, 0x5E}


class LzmaAloneAnyProps(LzmaAlone):
    name = "lzma-props"
    magics = [(0, bytes([p, 0, 0])) for p in range(225) if p not in _USUAL]
    carvable = False
    priority = 19


HANDLERS = [LzmaAloneAnyProps]
