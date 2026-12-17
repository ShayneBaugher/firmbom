"""Round 5, u5/real: a volume that ends a little short of its partition is one file system, not a flash dump."""

from __future__ import annotations

import gzip
import zlib
from pathlib import Path

from firmbom.scan import scan

FIX = Path(__file__).parent / "fixtures" / "real5"


def _fat() -> bytes:
    return gzip.decompress((FIX / "fat-with-tail.img.gz").read_bytes())


def _nodes(tmp_path: Path, data: bytes):
    p = tmp_path / "part.img"
    p.write_bytes(data)
    r = scan(p, tmp_path / "w", isolate=False)
    return r, {n.path.split("/", 1)[1]: n for n in r.tree.nodes if "/" in n.path}


def test_fat_volume_with_a_partition_tail_is_opened_in_place(tmp_path: Path):
    data = _fat()
    assert len(data) == 8016 * 1024  # volume 8,192,000 bytes, then 16,384 bytes of alignment padding
    r, nodes = _nodes(tmp_path, data)
    assert "HELLO.TXT" in nodes  # a direct member, not under a carved "@0x0.fat" child
    assert not any("@0x" in p for p in nodes)
    assert not r.tree.stats.limits_hit


def _scan_stats(tmp_path: Path, data: bytes):
    p = tmp_path / "esp.img"
    p.write_bytes(data)
    r = scan(p, tmp_path / "w", isolate=False)
    return r, r.tree.nodes[0]


def test_empty_fat_volume_is_opened_not_reported_unreadable(tmp_path: Path):
    data = gzip.decompress((FIX / "fat16-empty.img.gz").read_bytes())  # mkfs.vfat -F 16, nothing copied in
    r, root = _scan_stats(tmp_path, data)
    assert root.fmt == "fat" and root.extracted
    assert root.meta["format_info"]["empty_volume"] is True
    assert not r.tree.stats.unextracted_containers


def test_fat_with_a_wiped_root_directory_is_still_reported(tmp_path: Path):
    # the directory is zeroed but the allocation table still has the file's cluster chain: not an empty volume
    data = bytearray(_fat())
    reserved, nfats = int.from_bytes(data[14:16], "little"), data[16]
    fat_size, bps = int.from_bytes(data[22:24], "little"), int.from_bytes(data[11:13], "little")
    root_off = (reserved + nfats * fat_size) * bps
    root_len = int.from_bytes(data[17:19], "little") * 32
    data[root_off:root_off + root_len] = bytes(root_len)
    r, root = _scan_stats(tmp_path, bytes(data))
    assert any("no file could be read" in u["reason"] for u in r.tree.stats.unextracted_containers)


def test_a_tail_larger_than_alignment_is_still_carved(tmp_path: Path):
    data = _fat()
    blob = gzip.compress(bytes(range(256)) * 600, mtime=0)
    data = data + b"\0" * 4096 + blob + b"\0" * 64
    # 150 KiB of tail on a 8.2 MB image is more than 1/256 of it: the image is a dump with something after the volume
    data += zlib.compress(b"x")  # keep the tail from being all padding
    data = data + bytes(150 * 1024)
    r, nodes = _nodes(tmp_path, data)
    assert any(n.fmt == "gzip" for n in nodes.values())


def test_firmware_vblock_is_named_not_read_as_a_kernel(tmp_path: Path):
    # VBLOCK_A cut from a public Chrome OS recovery image's firmware (bios-elm.ro-8438-140-0.rw-8438-257-0.bin @0x200000)
    p = tmp_path / "vblock.bin"
    p.write_bytes((FIX / "cros-fw-vblock.bin").read_bytes())
    r = scan(p, tmp_path / "w", isolate=False)
    root = r.tree.nodes[0]
    info = root.meta["format_info"]["chromeos_kernel"]
    assert info["kind"] == "firmware vblock" and info["firmware_version"] == 3
    assert info["subkey_algorithm"] == "RSA4096-sha256"
    assert not root.meta.get("warnings")
    assert {n.path.rsplit("/", 1)[-1] for n in r.tree.nodes[1:]} == {"keyblock.bin", "preamble.bin"}


# ---- Chromium data packs -------------------------------------------------------------------------------------------

import hashlib  # noqa: E402
import struct  # noqa: E402

import pytest  # noqa: E402


def _pak(resources: dict[int, bytes], aliases: dict[int, int] | None = None, version: int = 5) -> bytes:
    """A data pack as ``tools/grit/grit/format/data_pack.py`` WriteDataPackToString writes it."""
    ids = sorted(resources)
    aliases = aliases or {}
    if version == 4:
        head = struct.pack("<IIB", 4, len(ids), 1)
    else:
        head = struct.pack("<IBxxxHH", 5, 1, len(ids), len(aliases))
    off = len(head) + (len(ids) + 1) * 6 + len(aliases) * 4
    table, body = b"", b""
    for rid in ids:
        table += struct.pack("<HI", rid, off + len(body))
        body += resources[rid]
    table += struct.pack("<HI", 0, off + len(body))
    for rid, target in sorted(aliases.items()):
        table += struct.pack("<HH", rid, ids.index(target))
    return head + table + body


def _pak_nodes(tmp_path: Path, data: bytes):
    p = tmp_path / "x.pak"
    p.write_bytes(data)
    r = scan(p, tmp_path / "w", isolate=False)
    return r, {n.path.split("/", 1)[1]: n for n in r.tree.nodes if "/" in n.path}


def test_pak_v5_members_aliases_and_a_gzip_resource(tmp_path: Path):
    png = b"\x89PNG\r\n\x1a\n" + bytes(40)
    res = {10: b"<html>acme</html>", 11: png, 12: gzip.compress(b"hello pak", mtime=0), 300: b"plain text"}
    r, nodes = _pak_nodes(tmp_path, _pak(res, {301: 300}))
    root = r.tree.nodes[0]
    assert root.fmt == "chromium-pak" and root.meta["format_info"]["resources"] == 4
    assert nodes["10.html"].sha256 == hashlib.sha256(res[10]).hexdigest()
    assert nodes["11.png"].size == len(png)
    assert nodes["300"].sha256 == hashlib.sha256(res[300]).hexdigest()
    assert nodes["alias-301"].link_target == "300"
    assert nodes["12.gz"].fmt == "gzip" and nodes["12.gz"].extracted  # opened by the engine: "hello pak" inside


def test_pak_v4_is_read(tmp_path: Path):
    _r, nodes = _pak_nodes(tmp_path, _pak({1: b"one", 2: b"two"}, version=4))
    assert set(nodes) == {"1", "2"}


def test_pak_brotli_resource_is_decoded_only_when_the_size_agrees(tmp_path: Path):
    brotli = pytest.importorskip("brotli")
    text = b"console.log('acme');\n" * 150000  # 3 MB: more than one output chunk of the decoder
    good = b"\x1e\x9b" + len(text).to_bytes(6, "little") + brotli.compress(text)
    bad = b"\x1e\x9b" + (len(text) + 1).to_bytes(6, "little") + brotli.compress(text)
    r, nodes = _pak_nodes(tmp_path, _pak({5: good, 6: bad}))
    assert nodes["5"].sha256 == hashlib.sha256(text).hexdigest()
    assert "6.br" in nodes and nodes["6.br"].size == len(bad)
    assert r.tree.nodes[0].meta["warnings"]


def test_pak_hostile_input_is_not_claimed(tmp_path: Path):
    good = _pak({1: b"one", 2: b"two"})
    bad_first = bytearray(good)
    struct.pack_into("<I", bad_first, 14, 99)  # the first offset is not the end of the tables
    unsorted = _pak({2: b"x", 1: b"y"})
    swapped = bytearray(unsorted)
    swapped[12:14], swapped[18:20] = swapped[18:20], swapped[12:14]  # ids no longer ascending
    for name, data in (("offset", bytes(bad_first)), ("ids", bytes(swapped)), ("cut", good[:20]),
                       ("zeros", b"\x05\x00\x00\x00" + bytes(100)), ("huge", struct.pack("<IBxxxHH", 5, 1, 60000, 0) + bytes(64))):
        _r, nodes = _pak_nodes(tmp_path / name if (tmp_path / name).mkdir() is None else tmp_path, data)
        assert not any(n.fmt == "chromium-pak" for n in _r.tree.nodes), name


def test_te_with_the_data_a_header_later_is_rebuilt(tmp_path: Path):
    # an x64 PEI module (x64, MSVC style: .text/.data/.xdata) cut from a public UEFI firmware capsule: its section data
    # sits at ptr - StrippedSize + 40 (the PI specification), where the aarch64 module of round 4 has ptr - StrippedSize
    import pefile

    raw = (FIX / "pei-x64.te").read_bytes()
    p = tmp_path / "m.te"
    p.write_bytes(raw)
    r = scan(p, tmp_path / "w", isolate=False)
    pe_node = next(n for n in r.tree.nodes if n.path.endswith("image.efi"))
    assert pe_node.fmt == "pe"
    pe_bytes = (r.tree.blob_path(pe_node)).read_bytes()
    pe = pefile.PE(data=pe_bytes)
    stripped = struct.unpack_from("<H", raw, 6)[0]
    assert pe.FILE_HEADER.Machine == 0x8664 and len(pe.sections) == 4
    for s in pe.sections:
        if s.SizeOfRawData:
            src = s.PointerToRawData - stripped + 40
            assert raw[src:src + s.SizeOfRawData] == pe_bytes[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]


def test_fmp_authenticated_image_splits_signature_and_firmware(tmp_path: Path):
    head = (FIX / "fmp-auth-head.bin").read_bytes()
    firmware = bytes(range(256)) * 40
    r, nodes = _nodes(tmp_path, head + firmware)
    assert r.tree.nodes[0].fmt == "fmp-auth-image"
    assert nodes["payload.bin"].sha256 == hashlib.sha256(firmware).hexdigest()
    sig = nodes["signature.p7s"]
    assert sig.size == len(head) - 32 and r.tree.blob_path(sig).read_bytes() == head[32:]


def test_fmp_authenticated_image_hostile_input_is_not_claimed(tmp_path: Path):
    head = (FIX / "fmp-auth-head.bin").read_bytes()
    cases = {
        "no payload": head,
        "cut signature": head[:2000],
        "wrong length": head[:8] + struct.pack("<I", 100) + head[12:] + bytes(500),
        "not der": head[:32] + b"\x31" + head[33:] + bytes(500),
    }
    for name, data in cases.items():
        d = tmp_path / name.replace(" ", "_")
        d.mkdir()
        r, _nodes_ = _nodes(d, data)
        assert r.tree.nodes[0].fmt != "fmp-auth-image", name


def _fpt(partitions: dict[str, bytes], wrapper: bool = False) -> bytes:
    """An ME region: 16 bytes of 0xFF, the Flash Partition Table at 0x10, partitions 0x1000 apart."""
    region = bytearray(b"\xff" * 0x1000)
    region[0x10:0x30] = struct.pack("<4sIBBB", b"$FPT", len(partitions), 0x20, 0x10, 0x20).ljust(0x20, b"\0")
    table = b""
    for name, data in partitions.items():
        table += struct.pack("<4s4sIIIIII", name.encode(), b"\0" * 4, len(region), len(data), 0, 0, 0, 0)
        region += data + bytes(-len(data) % 0x1000)
    region[0x30:0x30 + len(table)] = table
    return (b"MSS1\x10\x00\x00\x00" + bytes(8) if wrapper else b"") + bytes(region)


def test_intel_cpd_modules_and_manifest_version(tmp_path: Path):
    _r, nodes = _nodes(tmp_path, (FIX / "me-pchc.cpd").read_bytes())
    root = _r.tree.nodes[0]
    assert root.fmt == "intel-cpd" and root.meta["format_info"]["firmware_version"] == "16.1.0.1014"
    assert root.meta["format_info"]["partition"] == "PCHC"
    assert any(n.endswith(".man") for n in nodes)


@pytest.mark.parametrize("wrapper", [False, True])
def test_intel_fpt_partitions_are_opened(tmp_path: Path, wrapper: bool):
    cpd = (FIX / "me-pchc.cpd").read_bytes()
    r, nodes = _nodes(tmp_path, _fpt({"PCHC": cpd, "IVBP": bytes(100)}, wrapper=wrapper))
    assert r.tree.nodes[0].fmt == "intel-fpt"
    assert nodes["PCHC.bin"].fmt == "intel-cpd" and nodes["PCHC.bin"].size == len(cpd)
    assert nodes["IVBP.bin"].size == 100


def test_intel_me_hostile_input_is_not_claimed(tmp_path: Path):
    cpd = (FIX / "me-pchc.cpd").read_bytes()
    good = _fpt({"PCHC": cpd})
    cases = {
        "count": good[:0x14] + struct.pack("<I", 100000) + good[0x18:],
        "version": good[:0x18] + b"\x99" + good[0x19:],
        "name": good[:0x30] + b"../x" + good[0x34:],
        "beyond": good[:0x38] + struct.pack("<I", 1 << 30) + good[0x3C:],
        "cpd-count": b"$CPD" + struct.pack("<I", 1 << 20) + cpd[8:],
        "cpd-cut": cpd[:64],
    }
    for name, data in cases.items():
        d = tmp_path / name
        d.mkdir()
        r, _n = _nodes(d, data)
        assert r.tree.nodes[0].fmt not in ("intel-fpt", "intel-cpd"), name


def test_uefi_gzip_guided_section_is_decoded(tmp_path: Path):
    # 1D301FE9-... : a gzip member as a GUID-defined section (Qualcomm XBL's inner volume)
    from test_uefi import _scan as uefi_scan
    from test_uefi import ffs, guided, section, ui, volume

    pe = b"MZ" + bytes(58) + struct.pack("<I", 64) + b"PE\0\0" + bytes(200)
    inner = section(0x10, pe) + ui("AcmeDxe")
    packed = guided("1D301FE9-BE79-4353-91C2-D23BC959AE0C", gzip.compress(inner, mtime=0))
    tree, nodes = uefi_scan(tmp_path, volume([ffs("11111111-2222-3333-4444-555555555555", 7, packed)]))
    assert any(p.endswith("AcmeDxe.efi") for p in nodes), sorted(nodes)
    assert not any("not decoded" in str(n.meta.get("warnings")) for n in tree.nodes)


def test_uefi_gzip_section_damaged_is_not_decoded_silently(tmp_path: Path):
    from test_uefi import _scan as uefi_scan
    from test_uefi import ffs, guided, volume

    bad = gzip.compress(b"x" * 1000, mtime=0)[:-12]
    tree, _n = uefi_scan(tmp_path, volume([ffs("11111111-2222-3333-4444-555555555555", 7,
                                               guided("1D301FE9-BE79-4353-91C2-D23BC959AE0C", bad))]))
    assert any("gzip" in str(n.meta.get("warnings")) for n in tree.nodes)
