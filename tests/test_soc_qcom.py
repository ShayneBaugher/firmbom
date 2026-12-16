"""Qualcomm MBN images (handlers/soc_qcom.py): three real firmware images (one per header generation), plus built ones
for the cases real files do not offer (version 5, flat images, a split image, tampering, hostile fields)."""

from __future__ import annotations

import hashlib
import io
import os
import random
import struct
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.soc_qcom import QcomMbnElf, QcomMbnFlat

FIX = Path(__file__).parent / "fixtures" / "soc" / "qcom"


def scan(tmp_path: Path, data: bytes, name: str = "fw.mbn"):
    img = tmp_path / name
    img.write_bytes(data)
    tree = Extractor(tmp_path / "w").scan(img)
    prefix = img.name + "/"
    out = {}
    for n in tree.nodes:
        if n.parent is None or not n.path.startswith(prefix):
            continue
        out[n.path[len(prefix):]] = (tree.blob_path(n).read_bytes() if n.kind == "file" else None, n.meta)
    root = next(n for n in tree.nodes if n.parent is None)
    return tree, root.meta.get("format_info", {}), out


def warns(tree):
    return [w for n in tree.nodes for w in n.meta.get("warnings", [])]


def elf_phdrs(d: bytes):
    off, = struct.unpack_from("<I", d, 28)
    n, = struct.unpack_from("<H", d, 44)
    return [struct.unpack_from("<8I", d, off + 32 * i) for i in range(n)]  # type off va pa filesz memsz flags align


def test_real_images_open_and_every_segment_hash_verifies(tmp_path):
    for name, ver, algo, chain_len in (("v3_zap.mbn", 3, "sha256", 3), ("v6_zap.mbn", 6, "sha384", 3),
                                       ("v7_zap.mbn", 7, "sha384", 3)):
        data = (FIX / name).read_bytes()
        (tmp_path / name).mkdir()
        tree, info, out = scan(tmp_path / name, data, name)
        assert info["qcom_mbn_version"] == ver, name
        assert info["qcom_digest"] == algo
        assert info["qcom_hash_check"] == "verified", (name, info)
        assert info["qcom_signed"] is True
        assert info["qcom_certs"] == chain_len
        assert " <- " in info["qcom_chain"]
        # each emitted segment is the ELF's own byte range
        ph = elf_phdrs(data)
        segs = {k: v for k, v in out.items() if k.startswith("segments/") and v[0] is not None}
        assert segs, name
        for k, (blob, meta) in segs.items():
            i = meta["segment_index"]
            assert blob == data[ph[i][1]:ph[i][1] + ph[i][4]]
            assert meta["qcom_hash_check"] == "verified"
        assert not [w for w in warns(tree) if "qcom-mbn" in w]
        certs = sorted(k for k in out if k.startswith("hash_segment/certs/") and k.endswith(".der"))
        assert len(certs) == chain_len
        assert all(out[c][0][:2] == b"\x30\x82" for c in certs)


def test_header_versions_lay_out_the_blocks(tmp_path):
    (tmp_path / "a").mkdir()
    _t, _i, out = scan(tmp_path / "a", (FIX / "v7_zap.mbn").read_bytes())
    assert out["hash_segment/header.bin"][0][4:8] == struct.pack("<I", 7)
    assert {"common_metadata.bin", "oem_metadata.bin", "hash_table.bin", "oem_signature.bin",
            "oem_cert_chain.bin"} <= {k.split("/")[-1] for k in out if k.startswith("hash_segment/")}
    (tmp_path / "b").mkdir()
    _t, _i, out = scan(tmp_path / "b", (FIX / "v6_zap.mbn").read_bytes())
    assert len(out["hash_segment/header.bin"][0]) == 168  # the 40-byte header plus its 128-byte extension


# ---- built images ------------------------------------------------------------------------------------------------

def der_cert(cn: str, issuer: str) -> bytes:
    def tlv(tag, body):
        n = len(body)
        ln = bytes([n]) if n < 128 else bytes([0x82]) + n.to_bytes(2, "big")
        return bytes([tag]) + ln + body

    def name(cn_):
        return tlv(0x30, tlv(0x31, tlv(0x30, tlv(6, b"\x55\x04\x03") + tlv(0x0C, cn_.encode()))))

    tbs = tlv(0x30, tlv(0xA0, tlv(2, b"\x02")) + tlv(2, b"\x01") + tlv(0x30, tlv(6, b"\x2a\x03")) + name(issuer)
              + tlv(0x30, tlv(0x17, b"250101000000Z") + tlv(0x17, b"350101000000Z")) + name(cn)
              + tlv(0x30, tlv(0x30, tlv(6, b"\x2a\x04")) + tlv(3, b"\x00" + b"k" * 300)))
    return tlv(0x30, tbs + tlv(0x30, tlv(6, b"\x2a\x03")) + tlv(3, b"\x00" + b"s" * 64))


CHAIN = der_cert("Acme Leaf", "Acme CA") + der_cert("Acme CA", "Acme Root") + der_cert("Acme Root", "Acme Root")


def build_elf_mbn(version: int, segs: list[bytes], *, split: bool = False, tamper: int | None = None,
                  bad_table: bool = False) -> bytes:
    """ELF32 LE: program header 0 holds the ELF header, 1 the hash segment (type 2), the rest the given segments."""
    dsize, algo = (32, hashlib.sha256) if version in (3, 5) else (48, hashlib.sha384)
    n = 2 + len(segs)
    phoff, es = 52, 32
    hdr_end = phoff + n * es
    sig = b"\x5a" * 256
    table_len = (n - 1 if bad_table else n) * dsize  # a table one digest short of the program header count
    if version == 7:
        pre = struct.pack("<10I", 0, 7, 0, 0, 0, table_len, 0, 0, len(sig), len(CHAIN))
        hs_len = 40 + table_len + len(sig) + len(CHAIN)
    else:
        head = struct.pack("<10I", 0, version, 0, 0, table_len + len(sig) + len(CHAIN), table_len, 0, len(sig), 0,
                           len(CHAIN))
        pre = head + (b"\0" * 128 if version == 6 else b"")
        hs_len = len(pre) + table_len + len(sig) + len(CHAIN)
    hs_off = 0x1000
    pos = (hs_off + hs_len + 0xFFF) & ~0xFFF
    placed = []
    for s in segs:
        placed.append((pos, s))
        pos = (pos + len(s) + 0xFFF) & ~0xFFF
    ph = [(0, 0, 0, 0, hdr_end, 0, 0x07000000, 0), (0, hs_off, 0, 0, hs_len, 0, 0x02200000, 0x1000)]
    ph += [(1, o, 0x80000000 + o, 0x80000000 + o, len(s), len(s), 0x08000005, 0x1000) for o, s in placed]
    eh = bytearray(52)
    eh[:7] = b"\x7fELF\x01\x01\x01"
    struct.pack_into("<HHIIIIIHHHHHH", eh, 16, 2, 164, 1, 0, phoff, 0, 0, 52, es, n, 0, 0, 0)
    phb = b"".join(struct.pack("<8I", *p) for p in ph)
    elf_head = bytes(eh) + phb
    digests = [algo(elf_head).digest(), bytes(dsize)] + [algo(s).digest() for _o, s in placed]
    if bad_table:
        digests = digests[:-1]
    if tamper is not None:
        digests[2 + tamper] = bytes(dsize)
    table = b"".join(digests)
    seg = pre + table + sig + CHAIN
    seg_out = bytearray(seg)
    out = bytearray(elf_head).ljust(hs_off, b"\0") + seg_out
    if not split:
        for o, s in placed:
            out = out.ljust(o, b"\0") + s
    return bytes(out)


SEG_A = bytes(random.Random(1).randrange(256) for _ in range(5000))
SEG_B = b"hexagon-code-" * 400


def test_version5_built_image(tmp_path):
    _t, info, out = scan(tmp_path, build_elf_mbn(5, [SEG_A, SEG_B]))
    assert info["qcom_mbn_version"] == 5 and info["qcom_hash_check"] == "verified"
    assert [v[0] for k, v in sorted(out.items()) if k.startswith("segments/")] == [SEG_A, SEG_B] or \
        {v[0] for k, v in out.items() if k.startswith("segments/")} >= {SEG_A, SEG_B}
    assert "Acme Root" in info["qcom_chain"] and info["qcom_chain"].startswith("Acme Leaf")


def test_tampered_segment_is_reported_and_kept(tmp_path):
    img = bytearray(build_elf_mbn(3, [SEG_A, SEG_B]))
    i = img.find(SEG_B[:64])
    img[i + 10] ^= 0xFF
    tree, info, out = scan(tmp_path, bytes(img))
    assert info["qcom_hash_check"] == "mismatch"
    bad = [m["qcom_hash_check"] for k, (b, m) in out.items() if k.startswith("segments/")]
    assert "mismatch" in bad and "verified" in bad
    assert any("do not match" in w for w in warns(tree))
    assert any(b is not None and b[10] == SEG_B[10] ^ 0xFF for k, (b, m) in out.items() if k.startswith("segments/"))


def test_split_image_is_named_and_says_where_the_data_is(tmp_path):
    tree, info, out = scan(tmp_path, build_elf_mbn(3, [SEG_A, SEG_B], split=True), "fw.mdt")
    assert info["qcom_hash_check"] == "partly checked (split image)"  # only the ELF header digest can be computed
    assert not [k for k in out if k.startswith("segments/") and k != "segments/seg_00_00000000.bin"]
    assert any("split image" in w for w in warns(tree))
    assert "hash_segment/cert_chain.bin" in out


def test_hash_table_that_does_not_fit_the_program_headers_is_not_mbn(tmp_path):
    data = build_elf_mbn(3, [SEG_A, SEG_B], bad_table=True)
    assert QcomMbnElf().probe(io.BytesIO(data), 0, len(data)) is None
    _t, info, _o = scan(tmp_path, data)
    assert "qcom_mbn_version" not in info


def build_flat(version: int = 3, code: bytes = b"\x13\x37" * 600, sig: bytes = b"\xa5" * 256, chain: bytes = CHAIN,
               dest: int = 0x08006000) -> bytes:
    size = len(code) + len(sig) + len(chain)
    head = struct.pack("<10I", 5, version, 0, dest, size, len(code), dest + len(code), len(sig),
                       dest + len(code) + len(sig), len(chain))
    return head + code + sig + chain


def test_flat_image_is_opened(tmp_path):
    code = bytes(random.Random(2).randrange(256) for _ in range(3000))
    tree, info, out = scan(tmp_path, build_flat(code=code) + b"\xff" * 100, "sbl1.mbn")
    assert info["qcom_mbn_version"] == 3 and info["qcom_signed"] is True and info["qcom_certs"] == 3
    assert out["code.bin"][0] == code
    assert out["signature.bin"][0] == b"\xa5" * 256
    assert out["cert_chain.bin"][0] == CHAIN
    assert out["header.bin"][1]["load_address"] == "0x8006000"


def test_flat_rejects_inconsistent_headers():
    p = QcomMbnFlat().probe
    good = build_flat()
    assert p(io.BytesIO(good), 0, len(good)) is not None
    for tweak in (lambda b: b[:16] + struct.pack("<I", 9999) + b[20:],  # image_size
                  lambda b: b[:24] + struct.pack("<I", 0x1234) + b[28:],  # signature pointer
                  lambda b: b[:4] + struct.pack("<I", 4) + b[8:],  # version
                  lambda b: b[:-len(CHAIN) - 256 - 1] + b"\0" * (len(CHAIN) + 257)):  # chain is not DER
        bad = tweak(good)
        assert p(io.BytesIO(bad), 0, len(bad)) is None
    assert p(io.BytesIO(good[:200]), 0, 200) is None


def test_random_and_plain_elf_do_not_match():
    rnd = random.Random(7).randbytes(70000)
    for h in (QcomMbnElf(), QcomMbnFlat()):
        assert h.probe(io.BytesIO(rnd), 0, len(rnd)) is None
        assert h.probe(io.BytesIO(b"\x7fELF" + os.urandom(0) + rnd[:2000]), 0, 2004) is None
    # a real ELF without a hash segment stays a plain ELF
    plain = bytearray(build_elf_mbn(3, [SEG_A]))
    struct.pack_into("<I", plain, 52 + 32 + 24, 0x08000005)  # hash segment flags -> an ordinary load segment
    assert QcomMbnElf().probe(io.BytesIO(bytes(plain)), 0, len(plain)) is None


def test_hostile_header_fields():
    d = bytearray(build_elf_mbn(6, [SEG_A, SEG_B]))
    p = QcomMbnElf().probe
    cases = {
        "phnum 65535": lambda b: struct.pack_into("<H", b, 44, 65535),
        "phoff beyond file": lambda b: struct.pack_into("<I", b, 28, 0x7FFFFFF0),
        "hash segment size huge": lambda b: struct.pack_into("<I", b, 52 + 32 + 16, 0xFFFFFFF0),
        "image_size wrong": lambda b: struct.pack_into("<I", b, 0x1000 + 16, 1),
        "version 9": lambda b: struct.pack_into("<I", b, 0x1000 + 4, 9),
        "table size zero": lambda b: struct.pack_into("<I", b, 0x1000 + 20, 0),
    }
    for name, fn in cases.items():
        b = bytearray(d)
        fn(b)
        assert p(io.BytesIO(bytes(b)), 0, len(b)) is None, name
    for cut in (10, 60, 0x1000 + 30, 0x1000 + 400):
        assert p(io.BytesIO(bytes(d[:cut])), 0, cut) is None


def test_truncated_real_image_still_names_what_is_left(tmp_path):
    data = (FIX / "v3_zap.mbn").read_bytes()
    # cut inside the last segment: the hash segment is whole, so the image is still an MBN with a split verdict
    tree, info, out = scan(tmp_path, data[:len(data) - 100])
    assert info["qcom_mbn_version"] == 3
    assert info["qcom_hash_check"] in ("partly checked (split image)", "not checked (split image)")
    assert any("split image" in w for w in warns(tree))
