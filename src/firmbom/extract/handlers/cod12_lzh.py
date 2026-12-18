"""LHA/LArc archives that use the older methods ``-lh1-``, ``-lzs-`` or ``-lz5-``.

The round-1 ``lzh`` handler (``legacy_archives.py``) reads headers of levels 0-3 and the methods ``-lh0-``, ``-lh4-`` to
``-lh7-``; it lists the other methods and reports them unread. This handler takes an archive when at least one member uses
``-lh1-`` (adaptive Huffman), ``-lzs-`` or ``-lz5-`` (LArc), or ``-lhx-`` (UnLHA32; the ``-lh7-`` coder with a 1 MiB window), decodes those members with ``codecs/lzh_old.py`` and gives every
other member back to the older code, so a mixed archive opens whole. A member is stored only when its header CRC-16 agrees;
``-lh2-``, ``-lh3-`` and the PMarc methods stay reported unread (no producer, no public sample).
"""

from __future__ import annotations

import io
import struct

from ..base import ExtractContext, Match, NotThisFormat, read_at
from ..codecs import CodecError, lzh_old
from ..rarlz import RarError
from .legacy_archives import Lzh, lh_decode, lha_entries


def _lhx(data, size, progress=None):
    """UnLHA32's ``-lhx-``: the ``-lh7-`` coder with a 2^20 window (20 distance-slot bits, 5-bit slot code)."""
    try:
        return lh_decode(data, size, 20, 5)
    except (RarError, IndexError, struct.error) as ex:
        raise CodecError(str(ex)) from ex


NEW = {b"-lh1-": lzh_old.lh1, b"-lzs-": lzh_old.lzs, b"-lz5-": lzh_old.lz5, b"-lhx-": _lhx}
MAX_MEMBER = 64 << 20


class LzhOld(Lzh):
    name = "lzh-old-methods"
    priority = 58  # above the round-1 handler (55) for the archives it can finish
    magics = [(2, m) for m in (b"-lh1-", b"-lzs-", b"-lz5-", b"-lz4-", b"-lhx-")]

    def probe(self, f, offset, size):
        try:
            ents, end = lha_entries(f, offset, size)
        except (NotThisFormat, struct.error):
            return None
        if not any(e["method"] in NEW or e["method"] == b"-lz4-" for e in ents):
            return None
        return self.match(offset, end - offset, entries=len(ents), old_methods=True)

    @staticmethod
    def _one(f, e: dict, ctx: ExtractContext) -> None:
        dec = NEW.get(e["method"])
        if dec is None or e.get("truncated") or e["orig"] > ctx.budget.file_room()[0]:
            Lzh._one(f, e, ctx)
            return
        name = e["name"] or "member"
        if e["orig"] > MAX_MEMBER:
            Lzh._one(f, e, ctx)
            return
        raw = read_at(f, e["data"], e["packed"])
        try:
            data = dec(raw, e["orig"], progress=ctx.check)
        except CodecError as ex:
            ctx.add_other(name, "lzh-unread")
            ctx.warn(f"{name}: not decoded ({e['method'].decode('latin-1')}): {ex}")
            return
        # hand the decoded bytes to the shared tail (path, mode, time, CRC-16, budget) as a stored member
        e2 = dict(e, method=b"-lh0-", data=0, packed=len(data), orig=len(data))
        Lzh._one(io.BytesIO(data), e2, ctx)


HANDLERS = [LzhOld]
