"""Alpine distribution file lists (firmbom.analyze.alpine_index): packs are invented and built at run time."""

from __future__ import annotations

import hashlib
import io
import json
import lzma
import tarfile
from pathlib import Path

import pytest

from firmbom.scan import scan

# the compiler's note in every Alpine binary is another project's release: it must not block the assignment
LIBREADLINE = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + b"readline library build A\0GCC: (Alpine 14.2.0) 14.2.0\0"
OTHER_BUILD = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + b"readline library build B"


def _tar(path: Path, files: dict[str, bytes]) -> None:
    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name.lstrip("/"))
            ti.size = len(data)
            ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(data))


def _pack(path: Path, branch: str = "v3.22", content: bytes = LIBREADLINE) -> Path:
    digest = hashlib.sha256(content).hexdigest()[:32]
    doc = {"format": "firmbom-alpine-index/1", "pack_sha256": "test",
           "packs": {f"{branch}|x86_64": {"packages": [["readline", "8.2.13-r1", "readline", "main"]],
                                          "files": {"/usr/lib/libreadline.so.8.2": [[0, digest]]}}}}
    with lzma.open(path, "wt", encoding="utf-8") as f:
        json.dump(doc, f)
    return path


@pytest.fixture
def pack(tmp_path, monkeypatch):
    p = _pack(tmp_path / "alpine.json.xz")
    monkeypatch.delenv("FIRMBOM_ALPINE_INDEX", raising=False)
    monkeypatch.setattr("firmbom.analyze.alpine_index.BUNDLED", p)  # the invented pack is the bundled default
    return p


def _comp(res, path):
    return [c for c in res.components if any(f.endswith(path) for f in c.files)]


def test_a_file_with_the_listed_content_is_that_build(tmp_path, pack):
    img = tmp_path / "img.tar"
    _tar(img, {"/etc/alpine-release": b"3.22.8\n", "/usr/lib/libreadline.so.8.2": LIBREADLINE})
    res = scan(img, tmp_path / "w", isolate=False)
    (c,) = _comp(res, "/usr/lib/libreadline.so.8.2")
    assert (c.name, c.version) == ("readline", "8.2.13-r1") and c.purl.startswith("pkg:apk/alpine/readline@")
    assert c.properties["firmbom:identity_basis"].startswith("distribution file list for Alpine v3.22")


def test_another_build_at_the_listed_path_is_the_package_without_its_version(tmp_path, pack):
    img = tmp_path / "img.tar"
    _tar(img, {"/etc/alpine-release": b"3.22.1\n", "/usr/lib/libreadline.so.8.2": OTHER_BUILD})
    res = scan(img, tmp_path / "w", isolate=False)
    (c,) = _comp(res, "/usr/lib/libreadline.so.8.2")
    assert (c.name, c.version) == ("readline", None)
    assert c.properties.get("firmbom:alpine_index_versions") == "8.2.13-r1"


def test_another_release_or_no_release_file_fires_nothing(tmp_path, pack):
    for i, files in enumerate(({"/etc/alpine-release": b"3.20.3\n"}, {})):
        img = tmp_path / f"img{i}.tar"
        _tar(img, {**files, "/usr/lib/libreadline.so.8.2": LIBREADLINE})
        res = scan(img, tmp_path / f"w{i}", isolate=False)
        assert all(c.properties.get("firmbom:alpine_index_list") is None for c in res.components)
