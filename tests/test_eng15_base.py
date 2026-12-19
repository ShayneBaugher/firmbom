"""Round 15 engine lane: ``Limits.base_paths``, fat64 in ``identify``, and warnings without object addresses."""

from __future__ import annotations

import shutil
import struct
import zipfile
from pathlib import Path

from firmbom.extract.base import Limits
from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import fs_a
from firmbom.extract.identify import leaf_format
from firmbom.extract.salvage import siblings, trailing

FIX = Path(__file__).parent / "fixtures" / "eng13"


def _zip(tmp: Path) -> Path:
    with zipfile.ZipFile(tmp / "ota.zip", "w") as z:
        z.write(FIX / "acme_delta_payload.bin", "payload.bin")
    return tmp / "ota.zip"


def _closed(tree) -> bool:
    return bool([n for n in tree.nodes if n.fmt == "android-ota"][0].meta["format_info"]["ota"]["closed"])


def test_limits_field_carries_the_base(tmp_path, monkeypatch):
    monkeypatch.delenv(siblings.BASE_ENV, raising=False)
    shutil.copy(FIX / "acme_base_system.img", tmp_path / "b.img")
    z = _zip(tmp_path)
    assert _closed(Extractor(tmp_path / "w1", isolate=False).scan(z))
    t = Extractor(tmp_path / "w2", limits=Limits(base_paths=(str(tmp_path / "b.img"),)), isolate=False).scan(z)
    assert not _closed(t)


def test_argument_wins_over_limits_and_environment(tmp_path, monkeypatch):
    shutil.copy(FIX / "acme_base_system.img", tmp_path / "b.img")
    monkeypatch.setenv(siblings.BASE_ENV, str(tmp_path / "b.img"))
    ex = Extractor(tmp_path / "w", limits=Limits(base_paths=(str(tmp_path / "b.img"),)), isolate=False, base_paths=[])
    assert ex.base_paths == []
    assert Extractor(tmp_path / "w", isolate=False).base_paths == [str((tmp_path / "b.img").resolve())]  # fallback


def test_command_line_does_not_use_the_environment(tmp_path, monkeypatch):
    from firmbom import cli
    monkeypatch.delenv(siblings.BASE_ENV, raising=False)
    shutil.copy(FIX / "acme_base_system.img", tmp_path / "b.img")
    z = _zip(tmp_path)
    cli.main(["scan", str(z), "-o", str(tmp_path / "o"), "-f", "json", "--no-isolate", "--keep-work", "-w",
              str(tmp_path / "w"), "--base", str(tmp_path / "b.img")])
    import os
    assert siblings.BASE_ENV not in os.environ
    assert "which is not in the payload" not in (tmp_path / "o" / "scan.json").read_text(encoding="utf-8")


def _fat64(n: int = 1) -> bytes:
    return b"\xca\xfe\xba\xbf" + struct.pack(">I", n) + bytes(64)


def test_fat64_is_named_and_followed_by_the_tail_rule():
    assert leaf_format(_fat64()) == "macho-fat"
    assert leaf_format(_fat64(0)) != "macho-fat" and leaf_format(_fat64(1000)) != "macho-fat"
    assert leaf_format(b"\xca\xfe\xba\xbe" + struct.pack(">I", 1) + bytes(8)) == "macho-fat"  # unchanged
    assert leaf_format(b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + bytes(8)) == "java-class"  # unchanged
    assert "macho-fat" in trailing.OTHER_EXECUTABLES  # the tail rule keys on the name


def test_fat64_with_a_slice_and_a_tar_behind(tmp_path):
    """A fat64 file (one slice: a minimal Mach-O header) followed by a tar: the tar is carved as a member."""
    import io
    import tarfile
    macho = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 1, 0, 0, 0, 0)  # header only, no load commands
    slice_off = 64
    fat = b"\xca\xfe\xba\xbf" + struct.pack(">I", 1) + struct.pack(">iiQQII", 0x0100000C, 0, slice_off, len(macho), 3, 0)
    fat = fat.ljust(slice_off, b"\0") + macho
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo("a.txt")
        info.size = 5
        tf.addfile(info, io.BytesIO(b"hello"))
    blob = tmp_path / "x.bin"
    blob.write_bytes(fat + buf.getvalue())
    t = Extractor(tmp_path / "w", isolate=False).scan(blob)
    assert [n for n in t.nodes if n.fmt == "tar"], [(n.path, n.fmt) for n in t.nodes]


def test_warning_text_has_no_object_address():
    ex = ValueError("<ext4.extent.ExtentHeader object at 0x0000022E151C2CA0> magic bytes do not match!")
    assert fs_a._why(ex) == "ValueError: <ext4.extent.ExtentHeader> magic bytes do not match!"
    assert fs_a._why(KeyError("k")) == "KeyError: 'k'"
