"""A file system that the reader accepts but lists nothing from is not a complete extraction: the node is recorded
as unextracted with the reason class of an unread layout (unknown format). Invented input; the reader is
replaced for the test so that it accepts the bytes and lists no entries."""

from __future__ import annotations

from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs_a


def test_accepted_but_empty_filesystem_is_unextracted_not_complete(tmp_path: Path, monkeypatch):
    # the ext magic sits at 0x438 of the image (superblock at 1024, magic at its offset 0x38)
    data = b"\x00" * 0x438 + b"\x53\xef" + b"\x00" * 4096
    p = tmp_path / "acme-fs.img"
    p.write_bytes(data)

    def probe(self, f, offset, size):
        return self.match(offset, size - offset, block_size=1024, blocks=8, inodes=8, revision=0, journal=False)

    def extract(self, src, offset, length, ctx, m):  # the reader lists no file
        ctx.consumed = length

    monkeypatch.setattr(fs_a.Ext, "probe", probe)
    monkeypatch.setattr(fs_a.Ext, "extract", extract)
    tree = Extractor(tmp_path / "w", isolate=False).scan(p)
    node = [n for n in tree.nodes if n.fmt == "ext2"]
    assert node, [n.fmt for n in tree.nodes]
    assert not node[0].extracted
    reasons = [u["reason"] for u in tree.stats.unextracted_containers if u["format"] == "ext2"]
    assert reasons and reasons[0].startswith("unknown format"), reasons
