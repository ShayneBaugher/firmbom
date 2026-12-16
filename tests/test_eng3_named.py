"""Named, closed vendor containers (``handlers/eng3_named.py``): recognised on the unblob project's inputs, never decoded."""

from __future__ import annotations

import io
import random
import struct
from pathlib import Path

import pytest

from firmbom.extract.engine import Extractor
from firmbom.extract.registry import by_name

FIX = Path(__file__).parent / "fixtures" / "eng3" / "unblob"


def scan_bytes(tmp: Path, data: bytes):
    src = tmp / "src"
    src.mkdir(parents=True, exist_ok=True)
    (src / "in.bin").write_bytes(data)
    return Extractor(tmp / "work", isolate=False).scan(src / "in.bin")


CASES = [("qnap_nas.img", "qnap-encrypted"), ("qnap_net.img", "qnap-encrypted"), ("alpha_v2.bin", "alpha-wrgg03"),
         ("autel_ecc.bin", "autel-ecc")]


@pytest.mark.parametrize("name,fmt", CASES)
def test_named_with_reason_and_no_content(tmp_path, name, fmt):
    tree = Extractor(tmp_path / "work", isolate=False).scan(FIX / name)
    root = tree.nodes[0]
    assert root.fmt == fmt
    assert root.meta.get("warnings") and "not" in root.meta["warnings"][0]
    assert [n.meta.get("type") for n in tree.nodes[1:]] and all(n.kind == "other" for n in tree.nodes[1:])


def test_qnap_footer_fields_are_kept(tmp_path):
    root = Extractor(tmp_path / "work", isolate=False).scan(FIX / "qnap_net.img").nodes[0]
    info = root.meta["format_info"]["qnap_encrypted_firmware"]
    assert info["device_id"] == "HORA" and info["file_version"] == "1.0.0" and info["firmware_date"] == "20250101"


def test_damaged_named_containers_are_not_claimed(tmp_path):
    q = bytearray((FIX / "qnap_net.img").read_bytes())
    struct.pack_into("<I", q, len(q) - 74 + 6, 10 ** 6)  # encrypted length past the file
    assert scan_bytes(tmp_path / "q", bytes(q)).nodes[0].fmt != "qnap-encrypted"
    q2 = bytearray((FIX / "qnap_net.img").read_bytes())
    q2[len(q2) - 60] = 0x01  # a control byte in a text field
    assert scan_bytes(tmp_path / "q2", bytes(q2)).nodes[0].fmt != "qnap-encrypted"
    a = bytearray((FIX / "autel_ecc.bin").read_bytes())
    struct.pack_into("<I", a, 8, len(a))  # payload would run past the end
    assert scan_bytes(tmp_path / "a", bytes(a)).nodes[0].fmt != "autel-ecc"
    w = (FIX / "alpha_v2.bin").read_bytes()
    assert scan_bytes(tmp_path / "w", w[:100]).nodes[0].fmt != "alpha-wrgg03"


def test_noise_never_matches():
    rnd = random.Random(9)
    for _ in range(300):
        blob = bytes(rnd.randrange(256) for _ in range(rnd.choice([100, 500, 4000])))
        blob = blob[:100] + b"icpnas" + blob[106:] if rnd.random() < 0.3 else blob
        for name in ("qnap-encrypted", "alpha-wrgg03", "autel-ecc"):
            assert by_name(name).probe(io.BytesIO(blob), 0, len(blob)) is None
