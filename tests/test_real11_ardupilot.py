"""Round 11, lane u11/real: ArduPilot .apj and .abin packages."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import zlib

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers import real11_ardupilot as ap
from firmbom.extract.registry import by_name

IMG = b"".join(os.urandom(0) or bytes([i % 251, (i * 7) % 256, (i >> 8) & 255, 0x08]) for i in range(1500))


def _apj(image: bytes = IMG, **kw) -> bytes:  # kw "image" replaces the encoded field
    obj = {"board_id": 140, "magic": "APJFWv1", "description": "Firmware for an Acme board",
           "image": base64.b64encode(zlib.compress(image)).decode(), "version": "0.1", "image_size": len(image),
           "git_identity": "d9c5097c", "USBID": "0x2dae/0x1016"}
    if "IMAGE" in kw:
        obj["image"] = kw.pop("IMAGE")
    obj.update(kw)
    return json.dumps(obj, indent=4).encode()


def _abin(image: bytes = IMG, md5: str | None = None) -> bytes:
    return b"git version: 1a2b3c4d\nMD5: " + (md5 or hashlib.md5(image).hexdigest()).encode() + b"\n--\n" + image


def _scan(tmp_path, data: bytes, name: str = "fw.bin"):
    p = tmp_path / name
    p.write_bytes(data)
    return Extractor(tmp_path / ("w-" + name), isolate=False).scan(p)


def _members(tree):
    return [n for n in tree.nodes if n.kind == "file" and n.id != 0]


def test_apj_opens_to_its_image_and_records_the_check(tmp_path):
    t = _scan(tmp_path, _apj())
    root = t.nodes[0]
    assert root.fmt == "ardupilot-apj" and root.extracted
    assert root.meta["format_info"]["board_id"] == 140 and root.meta["format_info"]["image_check"].startswith("inflated length")
    m = _members(t)
    assert len(m) == 1 and m[0].path.endswith("/image.bin") and m[0].size == len(IMG)
    assert m[0].sha256 == hashlib.sha256(IMG).hexdigest()


def test_apj_external_flash_part_is_a_second_member(tmp_path):
    ext = bytes(range(256)) * 5
    t = _scan(tmp_path, _apj(extf_image=base64.b64encode(zlib.compress(ext)).decode(), extf_image_size=len(ext)))
    assert sorted(n.path.rsplit("/", 1)[1] for n in _members(t)) == ["extf_image.bin", "image.bin"]


@pytest.mark.parametrize("what,kw", [("size too big", {"image_size": len(IMG) + 1}),
                                     ("size too small", {"image_size": len(IMG) - 1}),
                                     ("not base64", {"IMAGE": "!!notbase64!!"}),
                                     ("not zlib", {"IMAGE": base64.b64encode(b"plain bytes").decode()})])
def test_apj_with_a_wrong_image_emits_nothing_and_warns(tmp_path, what, kw):
    t = _scan(tmp_path, _apj(**kw))
    # named and closed: reported as unextracted with the reason, never opened
    assert not _members(t) and t.nodes[0].meta["warnings"] and t.nodes[0].meta["unextracted"], what


def test_apj_near_misses_are_not_apj(tmp_path):
    for name, d in (("magic", _apj(magic="APJFWv2")), ("board", _apj(board_id="x")), ("size", _apj(image_size=0)),
                    ("array", b"[" + _apj()[1:]), ("cut", _apj()[:200])):
        assert _scan(tmp_path, d, name).nodes[0].fmt != "ardupilot-apj", name


def test_abin_verified_by_md5(tmp_path):
    t = _scan(tmp_path, _abin())
    root = t.nodes[0]
    assert root.fmt == "ardupilot-abin" and root.meta["format_info"]["image_check"] == "md5 verified"
    assert root.meta["format_info"]["git_version"] == "1a2b3c4d"
    m = _members(t)
    assert len(m) == 1 and m[0].sha256 == hashlib.sha256(IMG).hexdigest()


def test_abin_with_a_wrong_md5_emits_nothing(tmp_path):
    t = _scan(tmp_path, _abin(md5="0" * 32))
    assert not _members(t) and "MD5" in t.nodes[0].meta["warnings"][0] and t.nodes[0].meta["unextracted"]


def test_abin_near_misses(tmp_path):
    assert _scan(tmp_path, _abin()[:60], "short").nodes[0].fmt != "ardupilot-abin"  # header without payload
    assert _scan(tmp_path, b"git version: x\nMD5: nothex\n--\n" + IMG, "badmd5").nodes[0].fmt != "ardupilot-abin"


def test_the_apj_bomb_is_bounded(tmp_path):
    big = bytes(40 << 20)  # inflates 40 MiB from a few KiB; image_size lies (small): refused without inflating it all
    t = _scan(tmp_path, _apj(big, image_size=1000), "bomb")
    assert not _members(t)


def test_random_and_compressed_data_do_not_match(tmp_path):
    rnd = os.urandom(5000)
    for name in ("ardupilot-apj", "ardupilot-abin"):
        h = by_name(name)
        for blob in (rnd, zlib.compress(rnd), b"{" + rnd, b"{ }"):
            try:
                assert h.probe(io.BytesIO(blob), 0, len(blob)) is None
            except ap.NotThisFormat:
                pass


def test_handlers_are_not_carvable():
    assert not by_name("ardupilot-apj").carvable and not by_name("ardupilot-abin").carvable
