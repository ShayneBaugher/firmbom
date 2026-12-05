"""An OCI image index lists manifests by digest, and a multi-arch index lists further manifests. The walk queued
every entry of every index it read and remembered only the images it had reported, so an index blob listing its
own digest (or two indexes listing each other) was queued again on every pass: the scan never finished, and with
two self-references the queue doubled each pass. Each blob is now walked once."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from _timing import budget
from firmbom.analyze.detectors import containers
from test_pkgdb import run, scan_dir

LAYOUT = {"img/oci-layout": '{"imageLayoutVersion": "1.0.0"}'}


def _d(ch: str) -> str:
    return "sha256:" + ch * 64


def _blob(digest: str) -> str:
    return "img/blobs/sha256/" + digest.split(":", 1)[1]


def _detect(tmp_path: Path, files: dict[str, str]):
    tree = scan_dir(tmp_path, {**LAYOUT, **files})
    t = time.monotonic()
    out = run(containers, tree)
    return out, time.monotonic() - t


def test_an_index_that_lists_itself_ends(tmp_path: Path):
    a = _d("a")
    out, dt = _detect(tmp_path, {"img/index.json": json.dumps({"manifests": [{"digest": a}]}),
                                 _blob(a): json.dumps({"manifests": [{"digest": a}, {"digest": a}]})})
    assert out == [] and dt < budget(5)                                   # was: never returned


def test_indexes_that_list_each_other_still_report_their_image(tmp_path: Path):
    a, b = _d("a"), _d("b")
    cfg = json.dumps({"architecture": "arm64", "os": "linux"})
    c = "sha256:" + hashlib.sha256(cfg.encode()).hexdigest()
    m = _d("e")
    files = {"img/index.json": json.dumps({"manifests": [
                 {"digest": a, "annotations": {"org.opencontainers.image.ref.name": "acme/app:1.0"}}]}),
             _blob(a): json.dumps({"manifests": [{"digest": b}]}),
             _blob(b): json.dumps({"manifests": [{"digest": a}, {"digest": m}]}),
             _blob(m): json.dumps({"schemaVersion": 2, "config": {"digest": c}, "layers": []}),
             _blob(c): cfg}
    out, dt = _detect(tmp_path, files)
    assert [(x.name, x.version) for x in out] == [("acme/app", "1.0")] and dt < budget(5)
    assert out[0].properties["firmbom:image_digest"] == m


def test_a_manifest_listed_under_two_tags_is_reported_once_as_before(tmp_path: Path):
    m = _d("e")
    files = {"img/index.json": json.dumps({"manifests": [
                 {"digest": m, "annotations": {"org.opencontainers.image.ref.name": "acme/app:1.0"}},
                 {"digest": m, "annotations": {"org.opencontainers.image.ref.name": "acme/app:latest"}}]}),
             _blob(m): json.dumps({"schemaVersion": 2, "config": {}, "layers": []})}
    out, _ = _detect(tmp_path, files)
    assert [(x.name, x.version) for x in out] == [("acme/app", "1.0")]
