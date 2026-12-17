"""Round 6, u6/aaos: a volume followed by a large tail, and a vbmeta image that holds no member."""

from __future__ import annotations

import gzip
import hashlib
import struct
import zlib
from pathlib import Path

from firmbom.scan import scan

FIX = Path(__file__).parent / "fixtures" / "aaos6"


def _ext2() -> bytes:
    return gzip.decompress((FIX / "ext2-512k.img.gz").read_bytes())


def _nodes(tmp_path: Path, data: bytes, name: str = "part.img"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    p = tmp_path / name
    p.write_bytes(data)
    r = scan(p, tmp_path / "w", isolate=False)
    return r, {n.path.split("/", 1)[1]: n for n in r.tree.nodes if "/" in n.path}


def _verity_like(n_blocks: int) -> bytes:
    """A hash tree: sha256 digests, nothing in it that is a format."""
    return b"".join(hashlib.sha256(b"block%d" % i).digest() for i in range(n_blocks * 128))


def test_ext2_with_a_hash_tree_tail_is_opened_in_place_and_the_tail_is_carved(tmp_path: Path):
    volume = _ext2()
    blob = gzip.compress(b"acme firmware\n" * 400, mtime=0)
    data = volume + _verity_like(8) + blob + bytes(64)
    r, nodes = _nodes(tmp_path, data)
    root = r.tree.nodes[0]
    assert root.fmt == "ext2" and root.extracted
    assert "hello.txt" in nodes  # a direct member: not under a carved "@0x0.ext2" child
    assert not any("@0x0." in p for p in nodes)
    carved = [n for n in nodes.values() if n.fmt == "gzip"]
    assert len(carved) == 1 and carved[0].meta["offset"] == len(volume) + 8 * 4096
    assert not r.tree.stats.limits_hit
    # the tail is a recorded gap, not a silent one
    assert root.meta.get("gaps")


def test_ext2_with_a_tail_of_noise_spends_no_probes_on_the_volume(tmp_path: Path):
    volume = _ext2()
    data = volume + _verity_like(16)
    r, nodes = _nodes(tmp_path, data)
    assert r.tree.nodes[0].fmt == "ext2" and "hello.txt" in nodes
    assert not r.tree.stats.limits_hit and not r.tree.stats.carve_failures


def _vbmeta_without_key() -> bytes:
    """A vbmeta image of algorithm NONE: header, no signature, no key, no descriptors."""
    head = bytearray(256)
    head[:4] = b"AVB0"
    struct.pack_into(">IIQQI", head, 4, 1, 0, 0, 0, 0)  # version 1.0, auth size 0, aux size 0, algorithm NONE
    return bytes(head)


def test_vbmeta_without_a_key_is_opened_empty_not_reported_as_yielding_nothing(tmp_path: Path):
    r, _nodes_ = _nodes(tmp_path, _vbmeta_without_key(), "vbmeta.img")
    root = r.tree.nodes[0]
    assert root.fmt == "avb-vbmeta" and root.extracted
    assert root.meta["format_info"]["opened_empty"] is True
    assert not root.meta.get("warnings")
    assert not r.tree.stats.unextracted_containers


# ---- carve: a handler's header test keeps zero-filled data from spending the probe budget -------------------------------

import lzma  # noqa: E402


def test_zero_heavy_data_does_not_exhaust_the_probe_budget_and_a_real_lzma_stream_is_still_found(tmp_path: Path):
    # a model file: tens of thousands of "6d 00 00" (LZMA properties and the low bytes of a dictionary size) in zeros
    noise = (b"\x6d\x00\x00" + bytes(13)) * 60000  # 960,000 bytes, 60,000 hits of one 3-byte magic
    text = b"".join(b"line %d of the model\n" % i for i in range(3000))
    stream = lzma.compress(text, format=lzma.FORMAT_ALONE, filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 20}])
    data = noise + stream + b"\xa5" * 3000
    r, nodes = _nodes(tmp_path, data, "model.bin")
    assert not r.tree.stats.limits_hit, r.tree.stats.limits_hit
    found = [n for n in nodes.values() if n.fmt == "lzma"]
    assert len(found) == 1 and found[0].meta["offset"] == len(noise)
    assert any(n.sha256 == hashlib.sha256(text).hexdigest() for n in r.tree.nodes)


# ---- leaf formats that state their own size -----------------------------------------------------------------------

from firmbom.extract.identify import leaf_format  # noqa: E402


def _chunked(head: bytes, size: int, pool_at: int) -> bytes:
    body = bytearray(size)
    body[:len(head)] = head
    struct.pack_into("<I", body, 4, size)
    body[pool_at:pool_at + 4] = b"\x01\x00\x1c\x00"
    return bytes(body)


def test_android_binary_xml_and_resource_table_are_named_by_their_own_size():
    axml = _chunked(b"\x03\x00\x08\x00", 464, 8)
    arsc = _chunked(b"\x02\x00\x0c\x00", 2048, 12)
    assert leaf_format(axml[:4096], len(axml)) == "android-axml"
    assert leaf_format(arsc[:4096], len(arsc)) == "android-arsc"
    # the length field must be the file's length, and a string pool must follow the header
    assert leaf_format(axml, len(axml) + 1) is None
    assert leaf_format(arsc, len(arsc) - 4) is None
    assert leaf_format(bytes(axml[:8]) + bytes(100), len(axml)) is None
    assert leaf_format(axml[:4096]) != "android-axml"  # no size, no claim


def test_der_whole_file_and_java_serialization_and_ttc():
    inner = b"\x30\x82\x01\x00" + bytes(256)
    cert = b"\x30\x82" + struct.pack(">H", len(inner)) + inner
    assert leaf_format(cert, len(cert)) == "asn1-der"
    assert leaf_format(cert + b"\0", len(cert) + 1) is None  # trailing bytes: not the whole file
    assert leaf_format(b"\x30\x82" + struct.pack(">H", 300) + bytes(300), 304) is None  # first element is no DER tag
    assert leaf_format(b"\xac\xed\x00\x05\x7a" + bytes(40), 45) == "java-serialized"
    assert leaf_format(b"\xac\xed\x00\x05\x01" + bytes(40), 45) is None
    assert leaf_format(b"ttcf\x00\x02\x00\x00\x00\x00\x00\x03" + bytes(40), 52) == "font"
    assert leaf_format(b"ttcf\x00\x09\x00\x00\x00\x00\x00\x03" + bytes(40), 52) is None
    assert leaf_format(b"ttcf\x00\x01\x00\x00\x00\x00\x00\x00" + bytes(40), 52) is None


def test_ubifs_magic_without_a_valid_superblock_is_rejected_before_ubi_reader_is_imported():
    # a file that starts with the four UBIFS magic bytes must not cost the import of ubi_reader (and with it the
    # cryptography package: seconds under a virus scanner); run in a fresh interpreter to see what gets imported
    import subprocess
    import sys

    code = (
        "import io, sys\n"
        "from firmbom.extract.handlers.fs_b import Ubifs, UBIFS_MAGIC\n"
        "bad_type = UBIFS_MAGIC + bytes(4) + bytes(8) + bytes(4) + bytes([0, 0, 0, 0]) + bytes(8192)\n"
        "assert Ubifs().probe(io.BytesIO(UBIFS_MAGIC + bytes(9000)), 0, 9000) is None\n"
        "assert Ubifs().probe(io.BytesIO(bad_type), 0, len(bad_type)) is None\n"
        "print('ubireader' in sys.modules)\n")
    src = str(Path(__file__).resolve().parents[1] / "src")
    out = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, %r)\n%s" % (src, code)],
                         capture_output=True, text=True, check=True).stdout.strip()
    assert out == "False"


def test_a_named_leaf_is_not_carved_and_keeps_its_name(tmp_path: Path):
    axml = _chunked(b"\x03\x00\x08\x00", 5000, 8)
    # a whole zlib stream inside the file: a leaf of an unknown format is carved for it, a named one is not
    z = zlib.compress(b"inside" * 400)
    body = bytearray(axml)
    body[300:300 + len(z)] = z
    r, nodes = _nodes(tmp_path, bytes(body), "AndroidManifest.xml")
    assert r.tree.nodes[0].fmt == "android-axml"
    assert not nodes and not r.tree.stats.limits_hit


# ---- images inside a blob that is not an image ---------------------------------------------------------------------


def _png(width: int = 3, height: int = 2, extra: bytes = b"") -> bytes:
    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    raw = b"".join(b"\x00" + b"\x7f" * (width * 3) for _ in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) + extra
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def test_png_and_jpeg_inside_a_protobuf_are_carved_as_images(tmp_path: Path):
    # the geoid height tile of an Android system image (public AOSP asset frameworks/base/core/res/assets/geoid_height_map):
    # a protobuf message with a JPEG and then a PNG; the zlib stream of the PNG used to be carved instead
    data = (FIX / "geoid-tile.pb").read_bytes()
    r, nodes = _nodes(tmp_path, data, "tile-1.pb")
    kinds = {p: n for p, n in nodes.items() if "@0x" in p}
    assert {p.split("/")[-1] for p in kinds} == {"@0x6.image", "@0x2d6a.image"}
    jpeg, png = kinds["@0x6.image"], kinds["@0x2d6a.image"]
    assert (jpeg.size, png.size) == (11617, 618)
    assert r.tree.blob_path(jpeg).read_bytes() == data[6:6 + 11617] and r.tree.blob_path(png).read_bytes() == data[11626:]
    assert jpeg.fmt == png.fmt == "image"
    root = r.tree.nodes[0]
    assert not any("zlib" in p for p in kinds)
    assert sum(ln for _o, ln in root.meta.get("gaps", [])) < 16  # only the protobuf's own tag and length bytes are left


def test_a_png_carved_from_noise_must_parse_to_iend_with_every_crc(tmp_path: Path):
    png = _png()
    noise = bytes(range(1, 200)) * 8
    r, nodes = _nodes(tmp_path / "a", noise + png + noise)
    found = [n for n in nodes.values() if n.fmt == "image"]
    assert len(found) == 1 and found[0].size == len(png) and found[0].meta["offset"] == len(noise)
    bad = bytearray(png)
    bad[40] ^= 1  # a byte of IDAT: its CRC no longer agrees
    cases = {
        "crc": bytes(bad),
        "cut": png[:-12],
        "iend with data": png[:-12] + struct.pack(">I", 1) + b"IEND" + b"x" + struct.pack(">I", zlib.crc32(b"IENDx")),
        "ihdr depth": _png(extra=b"")[:24] + b"\x07" + _png()[25:],
        "no ihdr first": png[:8] + png[33:],
    }
    for name, blob in cases.items():
        d = tmp_path / name.replace(" ", "_")
        r, nodes = _nodes(d, noise + blob + noise)
        assert not any(n.fmt == "image" for n in nodes.values()), name


def test_a_jpeg_carved_from_noise_must_reach_eoi_after_a_frame_header_and_a_scan(tmp_path: Path):
    tile = (FIX / "geoid-tile.pb").read_bytes()
    jpeg = tile[6:6 + 11617]
    noise = bytes(range(1, 200)) * 8
    r, nodes = _nodes(tmp_path / "a", noise + jpeg + noise)
    found = [n for n in nodes.values() if n.fmt == "image"]
    assert len(found) == 1 and found[0].size == len(jpeg)
    sof = jpeg.index(b"\xff\xc0")
    cases = {
        "cut before eoi": jpeg[:-2] + b"\x00\x00",
        "no scan": jpeg[:jpeg.index(b"\xff\xda")] + b"\xff\xd9",
        "segment beyond file": jpeg[:2] + b"\xff\xe0\xff\xff" + jpeg[4:],
        "zero width": jpeg[:sof + 7] + b"\x00\x00" + jpeg[sof + 9:],
        "bad precision": jpeg[:sof + 4] + b"\x03" + jpeg[sof + 5:],
        "soi only": b"\xff\xd8\xff\xe0" + bytes(60),
    }
    for name, blob in cases.items():
        d = tmp_path / name.replace(" ", "_")
        r, nodes = _nodes(d, noise + blob + noise)
        assert not any(n.fmt == "image" for n in nodes.values()), name


def test_a_file_that_is_an_image_keeps_its_own_name_and_is_not_carved_for_itself(tmp_path: Path):
    r, nodes = _nodes(tmp_path, _png(), "icon.png")
    assert r.tree.nodes[0].fmt == "image" and not nodes