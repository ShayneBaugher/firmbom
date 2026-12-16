"""GNU ar thin archives (``!<thin>\\n``): a table of member names; the member data lives in separate files.

Layout: the GNU binutils ``ar`` format (``libiberty/arscan``, the "thin archive" notes in ``ar(1)``): the usual 60-byte
member headers, but a member's data is not stored after its header; its name (from the ``//`` long-name table, with a
``/N`` reference) is the path of the file that holds it. Only the symbol table (``/``) and the name table (``//``)
carry data. The members are listed as links to files the archive does not hold; nothing else can be recovered, so the
archive is named and its member paths are reported.
"""

from __future__ import annotations

import re

from ..base import Handler, read_at

MAGIC = b"!<thin>\n"
MAX_MEMBERS = 1 << 20


class ArThin(Handler):
    name = "ar-thin"
    magics = [(0, MAGIC)]
    priority = 60

    def probe(self, f, offset, size):
        hdr = read_at(f, offset + 8, 60)
        if len(hdr) < 60 or hdr[58:60] != b"`\n" or not re.fullmatch(rb"[ 0-9]{10}", hdr[48:58]):
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = (f.seek(0, 2) if length is None else offset + length)
            pos = offset + 8
            names = b""
            members: list[bytes] = []
            while pos + 60 <= end and len(members) < MAX_MEMBERS:
                ctx.check()
                h = read_at(f, pos, 60)
                if h[58:60] != b"`\n":
                    break
                raw = h[:16].rstrip(b" ")
                try:
                    size = int(h[48:58])
                except ValueError:
                    break
                pos += 60
                if raw == b"//":  # long-name table: data present
                    names = read_at(f, pos, min(size, 1 << 24))
                    pos += size + (size & 1)
                    continue
                if raw == b"/":  # symbol table: data present
                    pos += size + (size & 1)
                    continue
                if raw.startswith(b"/") and raw[1:].isdigit():
                    i = int(raw[1:])
                    j = names.find(b"/\n", i)
                    raw = names[i:j if j >= 0 else None]
                members.append(raw.rstrip(b"/"))
        for i, n in enumerate(members):
            ctx.add_other(n.decode("utf-8", "replace") or f"member{i}", "thin-member")
        ctx.warn(f"thin ar archive: {len(members)} members are references to separate files that the archive does not hold")
        ctx.consumed = pos - offset


HANDLERS = [ArThin]
