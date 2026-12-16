"""Builds the ZOO fixtures. Run:  python make_zoo.py <repo>/tests/fixtures/lzh <out dir>

No ZOO writer is packaged for Linux, so the archives are assembled here from the layout in zoo.h. The -lh5- member
streams come from archives made by LHA (libarchive's test files), the stored members are literal text. The result is checked
with The Unarchiver (`unar`, `lsar`) in WSL: it must list and extract the same bytes (see README.md).
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "src"))
from firmbom.extract.handlers.legacy_archives import crc16, lha_entries  # noqa: E402

TAG = 0xFDC4A7DC


def entry(nxt, data_off, method, crc, orig, size, short, longname=b"", dirname=b"", deleted=0, date=0x5A21, tm=0x6000):
    typ = 2 if (longname or dirname) else 1
    var = b""
    if typ == 2:
        ln = longname + b"\x00" if longname else b""
        dn = dirname + b"\x00" if dirname else b""
        var = bytes([len(ln), len(dn)]) + ln + dn + struct.pack("<HBBH", 0, 0, 0, 0)[:0]
    head = struct.pack("<IBBIIHHHIIBBBBIH", TAG, typ, method, nxt, data_off, date, tm, crc, orig, size, 2, 1, deleted, 0,
                       0, 0) + short.ljust(13, b"\x00")[:13]
    if typ == 2:
        head += struct.pack("<HBH", len(var), 0, 0)
    return head + var


def build(members):
    """members: list of (short, longname, dirname, method, raw, orig, crc, deleted)."""
    hdr_len = 34
    # sizes of directory entries are fixed once built; two passes to place the data after the directory
    def entries(offsets, data_offs):
        out = []
        for i, m in enumerate(members):
            short, ln, dn, method, raw, orig, crc, deleted = m
            nxt = offsets[i + 1]
            out.append(entry(nxt, data_offs[i], method, crc, orig, len(raw), short, ln, dn, deleted))
        out.append(entry(0, 0, 0, 0, 0, 0, b""))
        return out
    sizes = [len(e) for e in entries([0] * (len(members) + 1), [0] * len(members))]
    offsets = [hdr_len]
    for s in sizes:
        offsets.append(offsets[-1] + s)
    data_start = offsets[-1]
    data_offs = []
    pos = data_start
    for m in members:
        data_offs.append(pos)
        pos += len(m[4])
    es = entries(offsets, data_offs)
    header = (b"ZOO 2.10 Archive.\x1a\x00\x00" + struct.pack("<III", TAG, hdr_len, (-hdr_len) & 0xFFFFFFFF)
              + bytes([2, 1]))
    return header + b"".join(es) + b"".join(m[4] for m in members)


def main():
    lzh_dir, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    members = []
    with open(lzh_dir / "test_read_format_lha_bugfix_0.lzh", "rb") as f:
        size = f.seek(0, 2)
        ents, _ = lha_entries(f, 0, size)
        for e in ents:
            if e["method"] != b"-lh5-":
                continue
            f.seek(e["data"])
            raw = f.read(e["packed"])
            members.append((b"LHFIVE.DAT", e["name"].encode()[:40], b"lh5dir", 2, raw, e["orig"], e["crc"], 0))
    text = b"Acme Widget ZOO sample\r\n" * 10
    members.insert(0, (b"README.TXT", b"", b"", 0, text, len(text), crc16(text), 0))
    gone = b"deleted member\n"
    members.append((b"GONE.TXT", b"", b"", 0, gone, len(gone), crc16(gone), 1))
    (out / "acme.zoo").write_bytes(build(members))
    bad = list(members)
    bad[0] = (b"README.TXT", b"", b"", 0, text, len(text), crc16(text) ^ 1, 0)
    (out / "badcrc.zoo").write_bytes(build(bad))
    print([m[0] for m in members], text and len(text))


main()
