"""Bootconfig on an initrd and vendor_boot details (and3_boot.py)."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import and3_boot as ab

FX = Path(__file__).parent / "fixtures" / "and3"


def _scan(tmp_path: Path, data: bytes, name: str):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w").scan(src)


def _listing(params: dict[str, list[str]]) -> list[str]:
    """The format of `bootconfig -l`: key = "v1", "v2"."""
    return [f"{k} = " + ", ".join(f'"{v}"' for v in vs) for k, vs in params.items()]


def _footer(data: bytes, pad: int = 0, csum_delta: int = 0) -> bytes:
    data = data + b"\x00" * pad
    return data + struct.pack("<II", len(data), (sum(data) + csum_delta) & 0xFFFFFFFF) + ab.MAGIC


def test_initrd_with_bootconfig_matches_the_kernel_tool_listing(tmp_path):
    tree = _scan(tmp_path, (FX / "acme_initrd_bootconfig.gz").read_bytes(), "initrd.img")
    assert tree.nodes[0].fmt == "bootconfig-initrd"
    bc = tree.nodes[0].meta["format_info"]["bootconfig"]
    assert bc["checksum_verified"] is True
    # `bootconfig -l` of the same file (kernel tools/bootconfig, built from the 6.x tree)
    assert _listing(bc["params"]) == [
        'kernel.console = "ttyS0,115200"', 'kernel.loglevel = "7"', 'init.debug = "1"',
        'androidboot.hardware = "acme_ivi"', 'androidboot.serialno = "ABC 123"', 'feature.list = "a", "b", "c d"']
    names = {n.path.split("/", 1)[1]: n for n in tree.nodes[1:]}
    assert "bootconfig.txt" in names and names["initrd"].fmt == "gzip"
    assert any(p.endswith("/init") for p in names)  # the ramdisk itself still opens
    assert tree.blob_path(names["bootconfig.txt"]).read_bytes() == (FX / "acme_bootconfig.conf").read_bytes()


def test_tricky_syntax_matches_the_reference_listing():
    text = ('# comment line\na { b = 1; c { d = "x, y" ; e } }   # trailing comment\na.f = 2\nlist = one,\n'
            "   two ,'three'\nlist += four\nover = old\nover := new\nflag.only\nk1 = v1; k2 = v2\n")
    got = ab.parse_bootconfig(text)["params"]
    assert _listing(got) == ['a.b = "1"', 'a.c.d = "x, y"', 'a.c.e = ""', 'a.f = "2"',
                             'list = "one", "two", "three", "four"', 'over = "new"', 'flag.only = ""',
                             'k1 = "v1"', 'k2 = "v2"']


@pytest.mark.parametrize("text", ["a = 1\nb {\n", "a b = 1\n", "}\n", "a = 'open\n", "a = 1 2\n", "x = {\n"])
def test_syntax_errors_are_reported(text):
    with pytest.raises(ValueError):
        ab.parse_bootconfig(text)


def test_empty_value_and_limits():
    assert ab.parse_bootconfig("a =\n")["params"] == {"a": [""]}
    deep = "".join(f"k{i} {{\n" for i in range(20)) + "x = 1\n" + "}\n" * 20
    with pytest.raises(ValueError):
        ab.parse_bootconfig(deep)
    with pytest.raises(ValueError):
        ab.parse_bootconfig("".join(f"k{i} = 1\n" for i in range(1100)))


def test_bad_footers_are_not_bootconfig(tmp_path):
    base = b"\x1f\x8b" + b"\x00" * 40
    text = b"a = 1\n\x00"
    for i, data in enumerate((base + _footer(text, csum_delta=1),               # checksum differs
                              base + text + struct.pack("<II", 1 << 31, 0) + ab.MAGIC,  # absurd size
                              base + text + struct.pack("<II", 0, 0) + ab.MAGIC,        # zero size
                              ab.MAGIC)):                                              # footer cut short
        tree = _scan(tmp_path / str(i), data, "x.bin")
        assert tree.nodes[0].fmt != "bootconfig-initrd"


def test_padded_text_and_bad_syntax_still_open(tmp_path):
    good = b"\x00" * 16 + _footer(b"a = 1\n\x00", pad=2)
    tree = _scan(tmp_path / "a", good, "x.bin")
    assert tree.nodes[0].fmt == "bootconfig-initrd"
    assert tree.nodes[0].meta["format_info"]["bootconfig"]["params"] == {"a": ["1"]}
    bad = _footer(b"a b c = {\n\x00")
    tree = _scan(tmp_path / "b", bad, "y.bin")
    assert tree.nodes[0].fmt == "bootconfig-initrd" and "error" in tree.nodes[0].meta["format_info"]["bootconfig"]
    assert tree.nodes[0].meta["warnings"]


def test_vendor_boot_table_and_bootconfig(tmp_path):
    tree = _scan(tmp_path, (FX / "acme_vendor_boot_v4.img").read_bytes(), "vendor_boot.img")
    fi = tree.nodes[0].meta["format_info"]
    assert tree.nodes[0].fmt == "vendor-boot" and fi["header_version"] == 4
    # values of mkbootimg's unpack_bootimg.py for this image
    assert [(e["name"], e["type"], e["size"]) for e in fi["ramdisk_table"]] == [("platform", "platform", 122),
                                                                               ("dlkm", "dlkm", 122)]
    assert fi["bootconfig"]["params"] == {"androidboot.hardware": ["acme_ivi"],
                                          "androidboot.boot_devices": ["soc/acme.ufs"],
                                          "androidboot.force_normal_boot": ["1"]}
    assert any(n.path.endswith("ramdisk00") for n in tree.nodes)


def test_vendor_boot_truncated_is_not_claimed(tmp_path):
    data = (FX / "acme_vendor_boot_v4.img").read_bytes()
    tree = _scan(tmp_path, data[:1000], "vb.img")
    assert tree.nodes[0].fmt != "vendor-boot"
