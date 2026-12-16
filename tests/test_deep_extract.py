"""Exercise the external extraction protocols through firmbom scan."""

import gzip
import io
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from firmbom.cli import main
from firmbom.extract import external
from firmbom.extract.base import Limits
from firmbom.extract.engine import Extractor
from firmbom.extract.salvage import endrecord as salvage_endrecord
from firmbom.scan import scan

from test_review_regressions import _root, _tar


HELPER = """
import json
import sys
import time
from pathlib import Path

name, *args = sys.argv[1:]
source = Path(args[-1])
data = source.read_bytes()
if name == "binwalk":
    assert "--extract" not in args
    hits = [{"offset": 2, "size": 0, "name": "unknown"}]
    if data.startswith(b"\\x00" * 512):
        hits.append({"offset": 512, "size": len(data) - 512, "name": "squashfs"})
    Path(args[args.index("--log") + 1]).write_text(json.dumps([{"Analysis": {"file_map": hits}}]))
    sys.exit(0)

assert args[args.index("--depth") + 1] == "1"
report = Path(args[args.index("--report") + 1])
if data.startswith(b"broken"):
    report.write_text("unreadable")
    sys.exit(1)
if data.startswith(b"slow"):
    time.sleep(5)
    sys.exit(0)
if data.startswith(b"large"):
    Path("oversize").write_bytes(b"X" * 100000)
    time.sleep(5)
    sys.exit(0)
task = {"task": {"depth": 0, "path": str(source)}, "reports": [], "subtasks": []}
start = data.find(b"vendor")
if start >= 0:
    out = Path(args[args.index("--extract-dir") + 1]) / "real_payload"
    out.mkdir(parents=True)
    (out / "inner.zip").write_bytes(data[start + 6:])
    (out / "unchanged.bin").write_bytes(data)
    (out.parent / "scratch.txt").write_text("not firmware")
    task["reports"].append({"id": "a", "start_offset": start, "end_offset": len(data),
                            "handler_name": "vendor", "extraction_reports": []})
    task["subtasks"].append({"blob_id": "a", "path": str(out)})
report.write_text(json.dumps([{"task": {"depth": 1}, "reports": [], "subtasks": []}, task]))
"""


def _helpers(tmp_path, monkeypatch, *names):
    helper = tmp_path / "helper.py"
    helper.write_text(HELPER, encoding="utf-8")
    tools = {n: external.Tool((sys.executable, str(helper), n), "test 3.1.0") for n in names}
    monkeypatch.setattr(external, "discover", lambda: (tools, {}))


def _zip(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w") as out:
        for k, v in entries.items():
            out.writestr(k, v)
    return buf.getvalue()


def test_unblob_recovers_nested_slots(tmp_path, monkeypatch):
    _helpers(tmp_path, monkeypatch, "unblob")
    vendor = bytes(16) + b"vendor" + _zip({"root.img": _tar(_root("2.4"))})
    release = _zip({"a/image": vendor, "b/image": vendor, "c/broken": b"broken" + bytes(400)})
    src = tmp_path / "release.tar.gz"
    src.write_bytes(gzip.compress(_tar({"nested/release.zip": release})))
    original = Extractor.carve
    # the engine also finds a zip behind a short header from its end record; keep this vendor blob opaque to it
    monkeypatch.setattr(salvage_endrecord, "find", lambda *a, **k: [])

    def opaque_vendor(self, path, size, start=0):
        with path.open("rb") as f:
            if f.read(22).endswith(b"vendor"):
                return []
        return original(self, path, size, start)

    monkeypatch.setattr(Extractor, "carve", opaque_vendor)
    out = tmp_path / "out"
    # c/broken cannot be extracted: the scan is partial (exit 4) and says so
    assert main(["scan", str(src), "--deep-extract", "-o", str(out)]) == 4
    doc = json.loads((out / "scan.json").read_bytes())
    assert doc["info"]["scan_status"] == "partial"
    agents = [c for c in doc["components"] if c["name"] == "release-agent"]
    assert [c["version"] for c in agents] == ["2.4", "2.4"]
    copies = [i for i in doc["images"] if i.get("extraction_tool") == "unblob"]
    assert len(copies) == 2
    assert [i["offset"] for i in copies] == [16, 16]
    assert all(any(part in i["path"] for part in ("/a/image/", "/b/image/")) for i in copies)
    images = {i["path"].rsplit("/", 2)[-2]: i for i in doc["images"] if i["path"].endswith("/image")}
    assert images["b"]["deep_extraction"][0]["reused"]
    assert any(i["path"].endswith("/broken") and i["deep_extraction"][0]["status"] == "failed"
               for i in doc["images"])
    assert doc["info"]["deep_extraction"]["filesystems_recovered"] == 2
    assert doc["info"]["deep_extraction"]["package_versions_recovered"] == 1
    tree = (out / "tree.jsonl").read_bytes()
    assert b"unchanged.bin" not in tree and b"scratch.txt" not in tree


def test_binwalk_signature_needs_native_extraction(tmp_path, monkeypatch):
    _helpers(tmp_path, monkeypatch, "binwalk")
    fixture = Path(__file__).parent / "fixtures/fs_a/squashfs-gzip.sqsh"
    image = tmp_path / "board.bin"
    image.write_bytes(bytes(512) + fixture.read_bytes())
    monkeypatch.setattr(Extractor, "carve", lambda *args: [])
    result = scan(image, tmp_path / "work", isolate=False, deep_extract=True)
    hits = result.images[0]["deep_extraction"][0]["observations"]
    assert [(hit["offset"], hit["status"]) for hit in hits] == [(2, "unverified"), (512, "recovered")]
    assert any(i.get("extraction_tool") == "binwalk" and i["offset"] == 512 for i in result.images)
    assert len(result.tree.roots()) == 1


@pytest.mark.parametrize(("prefix", "timeout", "message"), [
    (b"slow", 0.4, "timed out"),
    (b"large", 4, "scratch budget"),
])
def test_helper_limits_are_reported(tmp_path, monkeypatch, prefix, timeout, message):
    _helpers(tmp_path, monkeypatch, "unblob")
    src = tmp_path / "image"
    src.write_bytes(prefix + bytes(512))
    limits = Limits(max_total_bytes=10000, container_timeout_s=timeout)
    result = scan(src, tmp_path / "work", limits=limits, deep_extract=True)
    attempt = result.images[0]["deep_extraction"][0]
    assert attempt["status"] == "limited" and message in attempt["reason"]
    assert not list((tmp_path / "work").glob("deep-*"))


def test_missing_helpers_keep_native_results(tmp_path, monkeypatch):
    monkeypatch.setattr(external.shutil, "which", lambda name: None)
    src = tmp_path / "image"
    src.write_bytes(_tar(_root("2.4")))
    deep = scan(src, tmp_path / "deep", deep_extract=True, isolate=False)
    native = scan(src, tmp_path / "native", isolate=False)
    assert deep.images == native.images
    assert deep.components == native.components
    assert deep.info["deep_extraction"]["unavailable"] == {"unblob": "not on PATH", "binwalk": "not on PATH"}


def test_slow_unblob_version_probe_does_not_disable_extraction(monkeypatch):
    monkeypatch.setattr(external.shutil, "which", lambda name: name)

    def timeout(args, **kwargs):
        raise subprocess.TimeoutExpired(args, kwargs["timeout"])

    monkeypatch.setattr(external.subprocess, "run", timeout)
    tools, unavailable = external.discover()
    assert tools["unblob"].version == "version unavailable"
    assert unavailable == {"binwalk": "version check timed out"}
