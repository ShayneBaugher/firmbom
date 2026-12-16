"""SWUpdate packages and TUF/Uptane metadata (auto2_ota)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.handlers.auto2_ota import parse_sw_description

FIX = Path(__file__).parent / "fixtures" / "auto2"
ROOTFS = b"Acme rootfs 1.2.3 " * 200
APP = bytes((i * 13 + 5) & 255 for i in range(3000))


def run(tmp_path: Path, data: bytes, name: str):
    tmp_path.mkdir(parents=True, exist_ok=True)
    src = tmp_path / name
    src.write_bytes(data)
    return Extractor(tmp_path / "w", isolate=False).scan(src)


def kid(t, name: str):
    return next(n for n in t.nodes if n.path.rsplit("/", 1)[-1] == name)


def newc(members: list[tuple[str, bytes]]) -> bytes:
    out = b""
    for i, (name, data) in enumerate(members):
        nm = name.encode() + b"\0"
        hdr = "070701" + "".join(f"{v:08X}" for v in (i + 1, 0o100644, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(nm), 0))
        blob = hdr.encode() + nm
        blob += b"\0" * (-len(blob) % 4) + data
        out += blob + b"\0" * (-len(blob) % 4)
    tail = "070701" + "".join(f"{v:08X}" for v in (0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 11, 0)) + "TRAILER!!!\0"
    t = tail.encode()
    return out + t + b"\0" * (-len(t) % 4)


def desc(images: list[dict], extra: str = "") -> bytes:
    rows = ",".join("{" + "".join(f'{k} = "{v}";' for k, v in im.items()) + "}" for im in images)
    return (f'software = {{ version = "2.0.1"; hardware-compatibility: [ "1.0" ]; {extra} images: ( {rows} ); }}').encode()


# -- SWUpdate -------------------------------------------------------------------------------------------------------

def test_real_swu_digests_are_verified(tmp_path):
    t = run(tmp_path, (FIX / "ok.swu").read_bytes(), "update.swu")
    info = t.nodes[0].meta["format_info"]
    assert t.nodes[0].fmt == "swupdate" and info["swu_version"] == "1.2.3" and info["swu_hardware_compat"] == ["1.0", "1.2"]
    assert info["swu_images"] == ["rootfs.img", "app.bin"] and "swu_missing_images" not in info
    r, a = kid(t, "rootfs.img"), kid(t, "app.bin")
    assert t.blob_path(r).read_bytes() == ROOTFS and t.blob_path(a).read_bytes() == APP
    assert r.meta["swu_sha256"] == a.meta["swu_sha256"] == "verified"
    assert a.meta["swu_compressed"] == "zlib" and r.meta["swu_device"] == "/dev/mmcblk0p2"


def test_swu_with_a_wrong_digest_is_flagged(tmp_path):
    t = run(tmp_path, (FIX / "badhash.swu").read_bytes(), "update.swu")
    assert kid(t, "rootfs.img").meta["swu_sha256"] == "verified"
    assert kid(t, "app.bin").meta["swu_sha256"].startswith("mismatch")
    assert any("does not match" in w for w in t.nodes[0].meta["warnings"])


def test_swu_encrypted_missing_signed_and_absent_digest(tmp_path):
    h = hashlib.sha256(b"x" * 64).hexdigest()
    sw = desc([{"filename": "enc.bin", "encrypted": "true", "sha256": h}, {"filename": "gone.bin", "sha256": h},
               {"filename": "nodigest.bin"}])
    t = run(tmp_path, newc([("sw-description", sw), ("sw-description.sig", b"sig"), ("enc.bin", b"x" * 64),
                            ("nodigest.bin", b"y" * 10)]), "u.swu")
    info = t.nodes[0].meta["format_info"]
    assert "not verified" in info["swu_signed"] and info["swu_missing_images"] == ["gone.bin"]
    assert kid(t, "enc.bin").meta["swu_closed"].startswith("encrypted")
    assert kid(t, "nodigest.bin").meta["swu_sha256"] == "absent"
    assert any("not in the archive" in w for w in t.nodes[0].meta["warnings"])


def test_cpio_without_sw_description_stays_plain_cpio(tmp_path):
    t = run(tmp_path, newc([("a.txt", b"hello world" * 20), ("b.txt", b"x")]), "plain.cpio")
    assert t.nodes[0].fmt == "cpio"
    t = run(tmp_path / "b", newc([("sw-description-old", b"x"), ("a", b"y")]), "near.cpio")
    assert t.nodes[0].fmt == "cpio"


def test_sw_description_parser_json_and_garbage():
    j = json.dumps({"software": {"version": "3", "images": [{"filename": "a.img", "sha256": "ab" * 32, "type": "raw"}]}})
    d = parse_sw_description(j)
    assert d["version"] == "3" and d["images"][0]["filename"] == "a.img" and d["images"][0]["type"] == "raw"
    assert parse_sw_description("}{" * 5000 + "filename") == {"version": None, "hardware": [], "images": []}


def test_truncated_swu_does_not_raise(tmp_path):
    good = (FIX / "ok.swu").read_bytes()
    for k, cut in enumerate((200, 700, 3000, len(good) - 100)):
        run(tmp_path / str(k), good[:cut], "t.swu")


# -- TUF / Uptane ---------------------------------------------------------------------------------------------------

def test_real_tuf_metadata_is_listed(tmp_path):
    t = run(tmp_path, (FIX / "tuf_targets.json").read_bytes(), "targets.json")
    info = t.nodes[0].meta["format_info"]
    assert t.nodes[0].fmt == "tuf-metadata" and info["tuf_role"] == "targets" and info["tuf_targets"] == 2
    assert info["tuf_signatures"] == 1 and info["tuf_spec_version"] == "1.0.0"
    rows = t.blob_path(kid(t, "targets.txt")).read_text().splitlines()
    assert rows == ["file1.txt\t31\t65b8c67f51c993d898250f40aa57a317d854900b3a04895464313e48785440da",
                    "file2.txt\t39\t452ce8308500d83ef44248d8e6062359211992fd837ea9e370e561efb1a4ca99"]
    r = run(tmp_path / "r", (FIX / "tuf_root.json").read_bytes(), "root.json").nodes[0].meta["format_info"]
    assert r["tuf_role"] == "root" and r["tuf_roles"] == ["root", "snapshot", "targets", "timestamp"]
    s = run(tmp_path / "s", (FIX / "tuf_snapshot.json").read_bytes(), "snapshot.json").nodes[0].meta["format_info"]
    assert s["tuf_role"] == "snapshot" and s["tuf_meta_files"] >= 1


def test_uptane_custom_hardware_ids_and_hostile_json(tmp_path):
    doc = {"signatures": [], "signed": {"_type": "Targets", "version": 4, "targets": {
        "fw/ecu1.bin": {"length": 10, "hashes": {"sha256": "ab" * 32}, "custom": {"hardwareIds": ["acme-ecu-1"],
                                                                              "releaseCounter": 3}}}}}
    t = run(tmp_path, json.dumps(doc).encode(), "targets.json")
    assert t.nodes[0].meta["format_info"]["uptane_hardware_ids"] == ["acme-ecu-1"]
    for k, bad in enumerate((b'{"signed": 1, "signatures": 2, "_type": 3}', b'{"signed": {"_type": 5}, "signatures": []}',
                             b'{"signed":' * 400 + b'"signatures" "_type"', b'{"signatures":[],"signed":{"_type":"targets",'
                             b'"targets":{"a":1,"b":{"hashes":5,"custom":{"hardwareIds":7}}}}}')):
        t = run(tmp_path / f"h{k}", bad, "x.json")
        assert "tuf_role" in t.nodes[0].meta.get("format_info", {}) or "unextracted" in t.nodes[0].meta or t.nodes[0].fmt != "tuf-metadata"
