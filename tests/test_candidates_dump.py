"""``--dump-candidates``: the sightings the labeler received, written as ``firmbom-candidates/1`` and read back."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from firmbom.cli import main
from firmbom.model import Candidate, Evidence
from firmbom.output.candidates import FORMAT, read_candidates, write_candidates
from firmbom.scan import scan


def _rootfs(tmp_path: Path) -> Path:
    root = tmp_path / "rootfs"
    (root / "usr/lib/opkg/info").mkdir(parents=True)
    (root / "usr/bin").mkdir(parents=True)
    (root / "usr/lib/opkg/status").write_bytes(b"Package: foo\nVersion: 1.2.3-1\nStatus: install user installed\n"
                                               b"Architecture: mips_24kc\n\n")
    (root / "usr/lib/opkg/info/foo.list").write_bytes(b"/usr/bin/foo\n")
    (root / "usr/bin/foo").write_bytes(b"\x7fELF" + b"\x00" * 60)
    return root


def test_a_scan_writes_the_candidates_the_labeler_received(tmp_path):
    dump = tmp_path / "cands.json"
    res = scan(_rootfs(tmp_path), tmp_path / "w", isolate=False, no_packs=True, dump_candidates=dump)
    doc = json.loads(dump.read_text(encoding="utf-8"))
    assert doc["format"] == FORMAT and doc["input"]["name"] == "rootfs"
    names = [c["name"] for c in doc["candidates"]]
    assert "foo" in names
    foo = next(c for c in doc["candidates"] if c["name"] == "foo")
    assert foo["version"] == "1.2.3-1" and foo["owns_files"] is True
    assert any(f.endswith("/usr/bin/foo") for f in foo["files"])
    assert any(c.name == "foo" for c in res.components)
    # the dump reads back as the same Candidate objects
    back = read_candidates(dump)
    assert [c.name for c in back] == names
    assert all(isinstance(e, Evidence) for c in back for e in c.evidence)


def test_candidates_round_trip_and_unknown_fields_are_refused(tmp_path):
    c = Candidate(name="acme", version="2.0", files=["/a"], evidence=[Evidence("signature:acme", "banner", "/a",
                                                                                "acme 2.0", 0.9)],
                  properties={"firmbom:signature": "acme"}, owns_files=False)
    p = write_candidates(tmp_path / "c.json", [c], "img", "00" * 32)
    assert read_candidates(p) == [c]
    doc = json.loads(p.read_text(encoding="utf-8"))
    doc["candidates"][0]["surprise"] = 1
    p.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown fields"):
        read_candidates(p)


def test_the_cli_option(tmp_path):
    root = _rootfs(tmp_path)
    dump = tmp_path / "cands.json"
    code = main(["scan", str(root), "-o", str(tmp_path / "out"), "--no-isolate", "--no-packs",
                 "--dump-candidates", str(dump)])
    assert code in (0, 4)
    assert json.loads(dump.read_text(encoding="utf-8"))["format"] == FORMAT


def _components(out: Path) -> list[tuple]:
    doc = json.loads((out / "scan.json").read_text(encoding="utf-8"))
    return sorted((c["name"], c.get("version"), tuple(sorted(c.get("files") or ()))) for c in doc["components"])


def test_dev_compose_labels_a_dump_as_the_scan_did(tmp_path):
    root = _rootfs(tmp_path)
    dump = tmp_path / "cands.json"
    main(["scan", str(root), "-o", str(tmp_path / "a"), "--no-isolate", "--no-packs", "--dump-candidates", str(dump)])
    assert main(["dev", "compose", str(root), str(dump), "-o", str(tmp_path / "b")]) in (0, 4)
    assert _components(tmp_path / "b") == _components(tmp_path / "a")
    # an edited dump is what the labeler then sees
    doc = json.loads(dump.read_text(encoding="utf-8"))
    for c in doc["candidates"]:
        if c["name"] == "foo":
            c["version"] = "9.9.9"
    edited = tmp_path / "edited.json"
    edited.write_text(json.dumps(doc), encoding="utf-8")
    main(["dev", "compose", str(root), str(edited), "-o", str(tmp_path / "c")])
    assert ("foo", "9.9.9") in {c[:2] for c in _components(tmp_path / "c")}


def test_dev_diff_candidates(tmp_path, capsys):
    a = write_candidates(tmp_path / "a.json", [Candidate(name="acme", version="1.0", files=["/a"]),
                                               Candidate(name="zed", version=None, files=["/z"])])
    b = write_candidates(tmp_path / "b.json", [Candidate(name="acme", version="1.0", files=["/a", "/b"]),
                                               Candidate(name="new", version="2", files=["/n"])])
    assert main(["dev", "diff-candidates", str(a), str(a)]) == 0
    assert "same sightings" in capsys.readouterr().out
    assert main(["dev", "diff-candidates", str(b), str(b), "--json"]) == 0
    capsys.readouterr()
    assert main(["dev", "diff-candidates", str(a), str(b)]) == 1
    out = capsys.readouterr().out.splitlines()
    assert out == ["- zed", "+ new 2", "~ acme 1.0: 1 -> 2 files"]