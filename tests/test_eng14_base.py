"""Round 14 engine lane: ``--base`` names where the base image of a delta payload may be (a file or a directory)."""

from __future__ import annotations

import shutil
import zipfile
from pathlib import Path

from firmbom.extract.engine import Extractor
from firmbom.extract.salvage import siblings

FIX = Path(__file__).parent / "fixtures" / "eng13"
NEW_SHA = "9bf6f37edaf7b2cceaab9c783504082ee05ad6a2eb4f604c6ff3bb600280f073"


def _zip(tmp: Path) -> Path:
    with zipfile.ZipFile(tmp / "ota.zip", "w") as z:
        z.write(FIX / "acme_delta_payload.bin", "payload.bin")
    return tmp / "ota.zip"


def _ota(tree) -> dict:
    return [n for n in tree.nodes if n.fmt == "android-ota"][0].meta["format_info"]["ota"]


def _scan(tmp: Path, inp: Path, **kw):
    return Extractor(tmp / "work", isolate=False, **kw).scan(inp)


def test_base_file_for_a_payload_inside_a_zip(tmp_path):
    base = tmp_path / "old" / "previous-build.bin"
    base.parent.mkdir()
    shutil.copy(FIX / "acme_base_system.img", base)
    t = _scan(tmp_path, _zip(tmp_path), base_paths=[base])
    ota = _ota(t)
    assert not ota["closed"] and ota["partitions"][0]["base_image"] == "previous-build.bin"
    assert ota["partitions"][0]["verified"]
    assert [n.sha256 for n in t.nodes if n.path.endswith("system.img")] == [NEW_SHA]


def test_base_directory_with_other_files(tmp_path):
    d = tmp_path / "old"
    d.mkdir()
    (d / "notes.txt").write_text("not an image")
    (d / "wrong.img").write_bytes(b"\1" * 70000)  # long enough, wrong hash
    shutil.copy(FIX / "acme_base_system.img", d / "zz.bin")
    (d / "sub").mkdir()
    shutil.copy(FIX / "acme_base_system.img", d / "sub" / "deeper.bin")  # not looked into
    t = _scan(tmp_path, _zip(tmp_path), base_paths=[d])
    assert _ota(t)["partitions"][0]["base_image"] == "zz.bin"


def test_no_base_given_stays_closed(tmp_path):
    t = _scan(tmp_path, _zip(tmp_path), base_paths=[])
    assert _ota(t)["closed"] and not _ota(t)["partitions"]


def test_wrong_base_is_not_used(tmp_path):
    base = bytearray((FIX / "acme_base_system.img").read_bytes())
    base[5] ^= 1
    (tmp_path / "b.img").write_bytes(bytes(base))
    t = _scan(tmp_path, _zip(tmp_path), base_paths=[tmp_path / "b.img"])
    (c,) = _ota(t)["closed"]
    assert "1 hashed" in c["reason"]


def test_base_in_a_directory_scan(tmp_path):
    d = tmp_path / "ota"
    d.mkdir()
    shutil.copy(FIX / "acme_delta_payload.bin", d / "payload.bin")
    shutil.copy(FIX / "acme_base_system.img", tmp_path / "base.img")
    t = Extractor(tmp_path / "work", isolate=False, base_paths=[tmp_path / "base.img"]).scan_dir(d)
    assert not _ota(t)["closed"]


def test_environment_is_the_command_lines_channel(tmp_path, monkeypatch):
    shutil.copy(FIX / "acme_base_system.img", tmp_path / "b.img")
    monkeypatch.setenv(siblings.BASE_ENV, str(tmp_path / "b.img"))
    t = _scan(tmp_path, _zip(tmp_path))
    assert not _ota(t)["closed"]


def test_base_files_expansion_is_bounded_and_plain(tmp_path):
    (tmp_path / "a").write_bytes(b"x")
    (tmp_path / "b").write_bytes(b"y")
    assert siblings.base_files([tmp_path, tmp_path / "a", tmp_path / "missing"]) == sorted(
        {str((tmp_path / "a").resolve()), str((tmp_path / "b").resolve())})
    assert siblings.base_files(None) == []


def test_other_handlers_do_not_receive_base_paths(tmp_path):
    # a base file is offered only to the handlers that take one: a RAR set sees the files beside the input only
    assert siblings.BASE_HANDLERS == {"android-payload"}


def test_command_line_option(tmp_path, monkeypatch, capsys):
    import json
    from firmbom import cli
    monkeypatch.setenv(siblings.BASE_ENV, "")  # (the command line sets it; the fixture restores it)
    shutil.copy(FIX / "acme_base_system.img", tmp_path / "b.img")
    z = _zip(tmp_path)
    for extra, closed in (([], True), (["--base", str(tmp_path / "b.img")], False)):
        out = tmp_path / ("o1" if closed else "o2")
        monkeypatch.setenv(siblings.BASE_ENV, "")  # (the command line sets it; the fixture restores it)
        cli.main(["scan", str(z), "-o", str(out), "-f", "json", "--no-isolate", "--keep-work", "-w",
                  str(tmp_path / ("w1" if closed else "w2")), *extra])
        text = (out / "scan.json").read_text(encoding="utf-8")
        assert ("which is not in the payload" in text) == closed, extra
    monkeypatch.setenv(siblings.BASE_ENV, "")  # (the command line sets it; the fixture restores it)
    assert cli.main(["scan", str(z), "-o", str(tmp_path / "o3"), "--base", str(tmp_path / "nope")]) == 2
    capsys.readouterr()
