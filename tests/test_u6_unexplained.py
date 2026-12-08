"""U6: an image is "complete" only when its unexplained (non-padding) bytes stay under the threshold.

Every input is invented at run time: an "Acme" vendor header, a gzip-compressed payload, and a tail that is
either unexplained data, flash padding, or the structure of a known format (a PDF around its zlib streams).
"""

import gzip
import json
import random
import zlib

from firmbom.cli import main


def _scan(tmp_path, name: str, data: bytes) -> tuple[int, dict]:
    img = tmp_path / name
    img.write_bytes(data)
    out = tmp_path / "out"
    code = main(["scan", str(img), "-o", str(out), "-f", "json"])
    return code, json.loads((out / "scan.json").read_text(encoding="utf-8"))


def _payload() -> bytes:
    return gzip.compress(b"acme firmware payload\n" * 4000, mtime=0)


def _noise(n: int) -> bytes:
    rng = random.Random(1234)
    return bytes(rng.getrandbits(8) for _ in range(n))


def test_unexplained_tail_makes_the_image_partial(tmp_path):
    data = b"ACMEFW01" + _noise(504) + _payload() + _noise(64 * 1024)
    code, doc = _scan(tmp_path, "acme.bin", data)
    assert code == 4
    assert doc["info"]["scan_status"] == "partial"
    # the tail is reported where it lies: after the carved gzip stream (or in the blob, if not carved)
    flagged = [i for i in doc["images"] if any("not explained by any format" in w for w in i["warnings"])]
    assert flagged and all(i["status"] == "partial" for i in flagged)
    assert sum(i["unexplained_bytes"] for i in flagged) >= 64 * 1024


def test_flash_padding_is_explained(tmp_path):
    data = b"ACMEFW01" + b"\x00" * 504 + _payload() + b"\xff" * (256 * 1024)
    code, doc = _scan(tmp_path, "acme.bin", data)
    root = doc["images"][0]
    assert root["status"] == "complete", root
    assert doc["info"]["scan_status"] == "complete"
    assert code == 0


def test_streams_carved_from_a_known_format_are_not_unexplained(tmp_path):
    obj = zlib.compress(b"BT /F1 12 Tf (Acme manual) Tj ET\n" * 200)
    body = (b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Length " + str(len(obj)).encode()
            + b" /Filter /FlateDecode >>\nstream\n" + obj + b"\nendstream\nendobj\n" + _noise(32 * 1024) + b"\n%%EOF\n")
    code, doc = _scan(tmp_path, "acme-manual.pdf", body)
    assert all(not any("not explained" in w for w in i["warnings"]) for i in doc["images"]), doc["images"]
