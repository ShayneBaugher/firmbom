"""btrfs send streams (handlers/fs3_btrfs_send.py). Streams from btrfs-progs 6.6.3 `btrfs send` (full, and
incremental against the first snapshot) of a subvolume holding a hard link, a symlink, a fifo, a sparse file and a
200 KB random file; see fixtures/fs3/README.md."""

from __future__ import annotations

import hashlib
import lzma
import struct
import time
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs3_btrfs_send as B

FIX = Path(__file__).parent / "fixtures" / "fs3"


def _stream(tmp_path, name, data=None) -> Path:
    p = tmp_path / name
    p.write_bytes(data if data is not None else lzma.decompress((FIX / f"{name}.xz").read_bytes()))
    return p


def _got(tree):
    got = {}
    for n in tree.nodes:
        if n.rel is None:
            continue
        rel = n.rel.lstrip("/")
        if n.kind == "file":
            got[rel] = ("file", hashlib.sha256(tree.blob_path(n).read_bytes()).hexdigest())
        elif n.kind == "symlink":
            got[rel] = ("link", n.link_target)
        else:
            got[rel] = (n.kind, "-")
    return got


def test_full_stream_rebuilds_the_snapshot(tmp_path):
    tree = Extractor(tmp_path / "w").scan(_stream(tmp_path, "bsend_full.send"))
    man = {}
    for line in (FIX / "bsend_manifest.txt").read_text().splitlines():
        rel, kind, x = line.split(" ", 2)
        man[rel] = (kind, x)
    assert tree.nodes[0].fmt == "btrfs-send"
    assert _got(tree) == man
    info = tree.nodes[0].meta["format_info"]["btrfs_send"]
    assert info["version"] == 1 and info["subvolumes"][0]["name"] == "s1"


def test_incremental_stream_lists_the_changes_and_names_the_parent(tmp_path):
    tree = Extractor(tmp_path / "w").scan(_stream(tmp_path, "bsend_incr.send"))
    got = _got(tree)
    assert got["etc/added.txt"][0] == "file"
    assert hashlib.sha256(b"more\n").hexdigest() == got["etc/added.txt"][1]
    assert any("parent snapshot" in str(w) for w in tree.nodes[0].meta["warnings"])
    assert tree.nodes[0].meta["format_info"]["btrfs_send"]["subvolumes"][0]["parent_uuid"]


def test_truncated_stream_keeps_what_was_replayed(tmp_path):
    data = lzma.decompress((FIX / "bsend_full.send.xz").read_bytes())
    tree = Extractor(tmp_path / "w").scan(_stream(tmp_path, "cut.send", data[: len(data) // 2]))
    assert tree.nodes[0].fmt == "btrfs-send"
    assert any("btrfs send stream" in str(w) for w in tree.nodes[0].meta["warnings"])


def test_absurd_lengths_and_offsets_are_refused_fast(tmp_path):
    def cmd(c, attrs):
        body = b"".join(struct.pack("<HH", t, len(v)) + v for t, v in attrs)
        return struct.pack("<IHI", len(body), c, 0) + body

    head = B.MAGIC + struct.pack("<I", 1)
    evil = head + cmd(B.MKFILE, [(B.A_PATH, b"f")]) + cmd(B.WRITE, [(B.A_PATH, b"f"),
                                                                   (B.A_OFFSET, struct.pack("<Q", 1 << 50)),
                                                                   (B.A_DATA, b"x")])
    evil += struct.pack("<IHI", 0x7FFFFFFF, B.WRITE, 0)  # a command longer than the file
    t0 = time.monotonic()
    tree = Extractor(tmp_path / "w").scan(_stream(tmp_path, "evil.send", evil + cmd(B.END, [])))
    assert time.monotonic() - t0 < 30
    assert not any(n.kind == "file" and n.size > 1 << 30 for n in tree.nodes)


def test_paths_cannot_leave_the_subvolume(tmp_path):
    def cmd(c, attrs):
        body = b"".join(struct.pack("<HH", t, len(v)) + v for t, v in attrs)
        return struct.pack("<IHI", len(body), c, 0) + body

    data = (B.MAGIC + struct.pack("<I", 1) + cmd(B.MKFILE, [(B.A_PATH, b"../escape")]) + cmd(B.END, []))
    tree = Extractor(tmp_path / "w").scan(_stream(tmp_path, "esc.send", data))
    assert not any(n.rel and "escape" in n.rel for n in tree.nodes)
