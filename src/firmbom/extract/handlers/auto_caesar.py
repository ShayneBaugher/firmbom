"""Caesar diagnostic containers (CBF diagnostic descriptions, CFF flash files): named, not opened.

Recognised by the stub header every such file starts with: the 28-byte text ``CBF-TRANSLATOR-VERSION:NN.NN`` at
offset 0 in a 0x410-byte stub, a 0x41x header block and a trailing 4-byte file checksum (see the community parser
``CaesarSuite``, https://github.com/jglim/CaesarSuite, MIT, whose ``StubHeader.cs`` and ``CaesarFlashContainer.cs``
this probe is taken from).

Closed on purpose: there is no public specification. The only description is that parser, which was reverse
engineered from a proprietary library, labels many header fields "unknown" or "probably", reads flash segments only
"when embedded and unprotected", and has never been checked here against a real sample. Whether a CFF's segments
are plain, compressed or encrypted is decided by fields nobody has documented, so none are emitted: a wrong guess
would put wrong bytes in front of the analysers. One "other" entry names the container and a warning gives the reason.
"""

from __future__ import annotations

import re

from ..base import Handler, read_at

STUB_SIZE = 0x410
_VERSION = re.compile(rb"CBF-TRANSLATOR-VERSION:(\d\d\.\d\d)")


class CaesarContainer(Handler):
    name = "caesar-container"
    magics = [(0, b"CBF-TRANSLATOR-VERSION:")]
    carvable = False  # the stub is at the start of the file by construction
    priority = 40

    def probe(self, f, offset, size):
        if size - offset < STUB_SIZE + 8:
            return None
        head = read_at(f, offset, 32)
        m = _VERSION.match(head)
        if not m:
            return None
        if read_at(f, offset + 0x401, 1) != b"\x03":  # the second identifier the reference parser checks
            return None
        return self.match(offset, size - offset, translator=m.group(1).decode())

    def extract(self, src, offset, length, ctx, m):
        ctx.add_other("caesar-container", "caesar-container")
        ctx.warn("caesar: CBF/CFF container (translator version "
                 f"{m.info.get('translator')}) is named, not opened: no public layout, so no content is read")
        ctx.meta["caesar_translator_version"] = m.info.get("translator")


HANDLERS = [CaesarContainer]
