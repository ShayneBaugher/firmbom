"""Compact DEX (``cdex001``), reported with the reason it is not read.

ART's ``dex2oat`` rewrites the dex files of an app into the compact form for ``.vdex`` and ``.oat`` files
(Android 9 and later). Its header is the standard dex header followed by six more words (feature flags and the
debug-info table), but the string, type and method data are shared between the files of one vdex and encoded
differently, so the class list that the Java-package detector reads from a plain ``classes.dex`` is not in the
bytes of one compact file. They are not decoded: each one that validates (magic ``cdex`` and a three digit
version, the little-endian tag, a header size of at least 0x70 and a file size that fits) is one unread
container, named in a warning with its version and size, so that the libraries it holds are known to be
unlisted rather than absent. Plain ``dex\\n0NN`` files are read (``dex_embedded.py``).
"""

from __future__ import annotations

import re
import struct

from ..base import ExtractContext, Handler, Match, NotThisFormat, read_at

HEADER = 0x70
ENDIAN = 0x12345678
MAX_CDEX = 256 << 20
_VERSION = re.compile(rb"cdex(\d{3})\x00")


class CdexUnread(Handler):
    name = "cdex-unread"
    fmt = "cdex-unread"
    magics = [(0, b"cdex")]
    is_filesystem = False
    priority = 40

    def probe(self, f, offset, size):
        hdr = read_at(f, offset, HEADER)
        if len(hdr) < HEADER:
            return None
        v = _VERSION.match(hdr)
        if v is None:
            return None
        file_size, header_size, endian = struct.unpack_from("<III", hdr, 32)
        if endian != ENDIAN or header_size < HEADER or not header_size < file_size <= min(MAX_CDEX, size - offset):
            return None
        return self.match(offset, file_size, version=v.group(1).decode(), file_size=file_size)

    def extract(self, src, offset, length, ctx: ExtractContext, m: Match):
        info = m.info
        if not info.get("version"):
            raise NotThisFormat("no compact dex header to report")
        ctx.meta.setdefault("cdex_unread", []).append({"version": info["version"], "size": info["file_size"]})
        ctx.add_other("cdex-unread", "cdex-unread")
        ctx.warn(f"compact dex {info['version']} ({info['file_size']} bytes) is not decoded: its classes are not "
                 "listed, so the libraries compiled into it are not reported (unsupported format)")
        ctx.consumed = info["file_size"]


HANDLERS = [CdexUnread]
