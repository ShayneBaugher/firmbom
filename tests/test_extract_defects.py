"""Regression tests for unpacking defects found by corpus G: squashfs 4 lz4/lzma blocks, cpio newc/crc hard links,
7z branch filters over LZMA (the last bytes were held back), JFFS2 node magic right after a magic-like byte pair,
and zip names without the UTF-8 flag.

Every fixture is built at run time from invented "Acme" content: no image is committed.
"""

from __future__ import annotations

import binascii
import io
import lzma
import stat
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs_b
from firmbom.extract.handlers import sevenzip as sz
from firmbom.extract.handlers import squashfs_legacy as sl


def _files(tree) -> dict[str, object]:
    return {n.rel.lstrip("/"): n for n in tree.nodes if n.kind == "file" and n.rel is not None}


def _read(tree, node) -> bytes:
    return tree.blob_path(node).read_bytes()


def _scan(tmp_path: Path, img: Path):
    return Extractor(tmp_path / "work").scan(img)


def _pad4(b: bytes) -> bytes:
    return b + b"\0" * ((-len(b)) % 4)


# --------------------------------------------------------------------------- 1. squashfs 4 lz4 and lzma blocks

def test_squashfs_v4_lzma_block_is_header_plus_raw_lzma1():
    data = b"Acme squashfs block of text. " * 300
    raw = lzma.compress(data, format=lzma.FORMAT_RAW,
                        filters=[{"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 2, "dict_size": 1 << 16}])
    payload = bytes([0x5D]) + struct.pack("<I", 1 << 16) + struct.pack("<Q", len(data)) + raw
    assert sl._lzma_v4_decode(payload, 1 << 17, None) == data
    assert sl._lzma_v4_decode(payload, 1 << 17, len(data)) == data


def test_squashfs_v4_lzma_rejects_bad_properties():
    with pytest.raises(sl._Bad):
        sl._lzma_v4_decode(bytes([0xFF]) + bytes(12) + b"\0" * 8, 4096, None)


def test_squashfs_v4_lz4_block_decodes_through_codec():
    lz4_block = pytest.importorskip("lz4.block")
    data = b"Acme lz4 block payload " * 200
    comp = lz4_block.compress(data, store_size=False)
    assert sl._v4_codec(5)(comp, 1 << 17, None) == data


# --------------------------------------------------------------------------- 2. cpio newc/crc hard links

def _cpio_entry(magic: bytes, name: bytes, data: bytes, mode: int, ino: int, nlink: int) -> bytes:
    fields = [ino, mode, 0, 0, nlink, 0, len(data), 0, 0, 0, 0, len(name) + 1, 0]
    hdr = magic + b"".join(b"%08X" % v for v in fields)
    return _pad4(hdr + name + b"\0") + _pad4(data)


def test_cpio_newc_hard_links_get_the_shared_content(tmp_path: Path):
    body = b"Acme tool body, stored once for the group\n"
    reg = stat.S_IFREG | 0o755
    blob = b"".join([
        _cpio_entry(b"070701", b"Acme/bin/tool-alias", b"", reg, 7, 2),  # earlier name: filesize 0
        _cpio_entry(b"070701", b"Acme/bin/tool", body, reg, 7, 2),       # last name carries the data
        _cpio_entry(b"070701", b"Acme/etc/motd", b"Welcome to Acme\n", stat.S_IFREG | 0o644, 8, 1),
        _cpio_entry(b"070701", b"Acme/etc/empty-a", b"", stat.S_IFREG | 0o644, 9, 2),  # group with no data
        _cpio_entry(b"070701", b"Acme/etc/empty-b", b"", stat.S_IFREG | 0o644, 9, 2),
        _cpio_entry(b"070701", b"TRAILER!!!", b"", 0, 0, 1),
    ])
    img = tmp_path / "acme.cpio"
    img.write_bytes(blob)
    tree = _scan(tmp_path, img)
    files = _files(tree)
    assert _read(tree, files["Acme/bin/tool-alias"]) == body
    assert _read(tree, files["Acme/bin/tool"]) == body
    assert _read(tree, files["Acme/etc/motd"]) == b"Welcome to Acme\n"
    assert files["Acme/etc/empty-a"].size == 0
    assert files["Acme/etc/empty-b"].size == 0


def test_cpio_crc_hard_link_uses_the_same_rule(tmp_path: Path):
    body = b"crc format Acme payload\n"
    blob = b"".join([
        _cpio_entry(b"070702", b"Acme/sbin/init-alias", b"", stat.S_IFREG | 0o755, 3, 2),
        _cpio_entry(b"070702", b"Acme/sbin/init", body, stat.S_IFREG | 0o755, 3, 2),
        _cpio_entry(b"070702", b"TRAILER!!!", b"", 0, 0, 1),
    ])
    img = tmp_path / "acme-crc.cpio"
    img.write_bytes(blob)
    tree = _scan(tmp_path, img)
    files = _files(tree)
    assert _read(tree, files["Acme/sbin/init-alias"]) == body
    assert _read(tree, files["Acme/sbin/init"]) == body


def test_carved_cpio_is_not_cut_at_its_own_next_member(tmp_path: Path):
    """Every newc member starts with the magic: a carved archive (inside a larger blob, as a kernel's built-in
    initramfs is) must end at its TRAILER!!!, not at its second member's header."""
    reg = stat.S_IFREG | 0o644
    archive = b"".join([
        _cpio_entry(b"070701", b"dev", b"", stat.S_IFDIR | 0o755, 1, 2),
        _cpio_entry(b"070701", b"etc", b"", stat.S_IFDIR | 0o755, 2, 2),
        _cpio_entry(b"070701", b"etc/acme.conf", b"mode=quiet\n", reg, 3, 1),
        _cpio_entry(b"070701", b"etc/acme.id", b"acme-0001\n", reg, 4, 1),
        _cpio_entry(b"070701", b"TRAILER!!!", b"", 0, 0, 1),
    ])
    img = tmp_path / "acme-kernel.bin"
    img.write_bytes(bytes(range(1, 251)) * 40 + archive + bytes(range(250, 0, -1)) * 40)
    tree = _scan(tmp_path, img)
    carves = [n for n in tree.nodes if n.path.endswith(".cpio")]
    assert len(carves) == 1, [n.path for n in carves]
    files = _files(tree)
    assert _read(tree, files["etc/acme.conf"]) == b"mode=quiet\n"
    assert _read(tree, files["etc/acme.id"]) == b"acme-0001\n"
    assert not any("TRAILER" in str(e.get("error")) for e in tree.stats.errors), tree.stats.errors


# --------------------------------------------------------------------------- 3. 7z: branch filter over LZMA

def test_7z_bcj_over_lzma_returns_every_byte():
    # Round trip through the branch-filter path. The short-output bug needs an LZMA1 folder without an end
    # marker (7-Zip's usual output), which the lzma module cannot write; corpus G item 7z-lzma-s1 covers that.
    data =(b"Acme firmware block, plain text. " * 120
            + b"\xe8\x10\x00\x00\x00" * 4 + b"\x90\x90\x90")
    enc = lzma.compress(data, format=lzma.FORMAT_RAW,
                        filters=[{"id": lzma.FILTER_X86},
                                 {"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 2, "dict_size": 1 << 16}])
    lzma_props = bytes([0x5D]) + struct.pack("<I", 1 << 16)
    folder = sz._Folder(
        # coder 0 is the BCJ filter (output: the folder's), coder 1 is LZMA fed by the pack stream
        coders=[sz._Coder(cid=bytes.fromhex("03030103"), n_in=1, n_out=1, props=b""),
                sz._Coder(cid=sz.LZMA1, n_in=1, n_out=1, props=lzma_props)],
        binds=[(0, 1)],
        packed=[1],
        unpack_sizes=[len(data)],
    )
    out = io.BytesIO()
    got = sz._decode_folder(io.BytesIO(enc), 0, folder, 0, len(enc), out, 1 << 30)
    assert got == len(data)
    assert out.getvalue() == data


# --------------------------------------------------------------------------- 4. JFFS2: magic after a magic-pair

def _j_inode(ino: int, version: int, data: bytes) -> bytes:
    # big-endian inode node: header fields as in fs_b._J_INODE_FMT; hdr_crc at 8, data_crc at 60, node_crc at 64
    hdr = struct.pack(">HHIIIIIHHIIIIIIIBBHII", 0x1985, 0xE002, 68 + len(data), 0, ino, version,
                      stat.S_IFREG | 0o644, 0, 0, len(data), 0, 0, 0, 0, len(data), len(data), 0, 0, 0,
                      fs_b._j_crc(data), 0)
    hdr = hdr[:8] + struct.pack(">I", fs_b._j_crc(hdr[:8])) + hdr[12:]
    hdr = hdr[:64] + struct.pack(">I", fs_b._j_crc(hdr[:60])) + hdr[68:]
    return hdr + data


def _j_dirent(pino: int, version: int, ino: int, name: bytes) -> bytes:
    body = struct.pack(">HHIIIIIIBB2s", 0x1985, 0xE001, 40 + len(name), 0, pino, version, ino, 0, len(name), 8,
                       b"\0\0")
    body = body[:8] + struct.pack(">I", fs_b._j_crc(body[:8])) + body[12:]
    body = body[:32] + struct.pack(">I", fs_b._j_crc(body[:32])) + struct.pack(">I", fs_b._j_crc(name))
    return body + name


def test_jffs2_node_right_after_a_magic_pair_is_found(tmp_path: Path):
    # The first inode's last data byte is 0x85 and the next node starts with 0x19 0x85. The pair 85 19 at the
    # end of the previous node used to consume the match, so the real magic one byte later was never reported.
    first = b"x" * 15 + b"\x85"
    second = b"Beta body text!!"
    d2 = _j_dirent(1, 1, 3, b"Beta")
    blob = b"".join([
        _j_dirent(1, 1, 2, b"Acme"),
        _j_inode(2, 1, first),
        d2,
        _j_inode(3, 1, second),
    ])
    img = tmp_path / "acme.jffs2"
    img.write_bytes(blob)
    d2_off = len(blob) - len(_j_inode(3, 1, second)) - len(d2)
    assert d2_off in list(fs_b._j_candidates(io.BytesIO(blob), 0, len(blob)))
    tree = _scan(tmp_path, img)
    files = _files(tree)
    assert _read(tree, files["Acme"]) == first
    assert _read(tree, files["Beta"]) == second


# --------------------------------------------------------------------------- 5. zip names without the UTF-8 flag

def _two_member_zip(n1: bytes, d1: bytes, n2: bytes, d2: bytes) -> bytes:
    """A stored two-member zip whose names carry no UTF-8 flag (bit 11)."""
    parts, central, offset = [], [], 0
    for name, data in ((n1, d1), (n2, d2)):
        crc = binascii.crc32(data) & 0xFFFFFFFF
        local = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 0, 0, 0, crc, len(data), len(data), len(name), 0)
        parts.append(local + name + data)
        central.append(struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 0, 0, 0, crc, len(data), len(data),
                                   len(name), 0, 0, 0, 0, 0, offset) + name)
        offset += len(local) + len(name) + len(data)
    cd = b"".join(central)
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 2, 2, len(cd), offset, 0)
    return b"".join(parts) + cd + eocd


def test_zip_names_without_utf8_flag_prefer_valid_utf8(tmp_path: Path):
    utf8_name = "Acme/ünïcode/notes.txt".encode("utf-8")  # valid UTF-8, flag not set
    cp437_name = b"Acme/caf\x82.txt"  # 0x82 is e-acute in CP437 and is not valid UTF-8
    img = tmp_path / "acme.zip"
    img.write_bytes(_two_member_zip(utf8_name, b"utf-8 member\n", cp437_name, b"cp437 member\n"))
    tree = _scan(tmp_path, img)
    files = _files(tree)
    assert _read(tree, files["Acme/ünïcode/notes.txt"]) == b"utf-8 member\n"
    assert _read(tree, files["Acme/café.txt"]) == b"cp437 member\n"
