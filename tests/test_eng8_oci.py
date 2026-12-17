"""Round 8, lane u8/engine: docker and OCI image archives, layers kept and an optional merged view."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path

from firmbom.extract.base import Limits
from firmbom.extract.engine import Extractor


def _layer(members: list[tuple]) -> bytes:
    """A layer tar. Members: (name, bytes) a file, (name, None) a directory, (name, ("link", target)) a symlink,
    (name, ("hard", target)) a hard link."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, what in members:
            ti = tarfile.TarInfo(name)
            ti.mtime = 1700000000
            ti.mode = 0o644
            if what is None:
                ti.type = tarfile.DIRTYPE
                ti.mode = 0o755
                tf.addfile(ti)
            elif isinstance(what, tuple):
                ti.type = tarfile.SYMTYPE if what[0] == "link" else tarfile.LNKTYPE
                ti.linkname = what[1]
                tf.addfile(ti)
            else:
                ti.size = len(what)
                tf.addfile(ti, io.BytesIO(what))
    return buf.getvalue()


LAYERS = [
    _layer([("etc/", None), ("etc/os-release", b"ID=acme\n"), ("etc/conf.d/", None), ("etc/conf.d/a", b"one\n"),
            ("etc/conf.d/b", b"two\n"), ("usr/", None), ("usr/lib/", None), ("usr/lib/libacme.so", b"v1\n"),
            ("tmp/", None), ("tmp/junk", b"junk\n")]),
    _layer([("etc/os-release", b"ID=acme2\n"), (".wh.tmp", b""), ("usr/lib/.wh.libacme.so", b""),
            ("usr/lib/libacme.so.2", b"v2\n"), ("usr/lib/libacme.so.1", ("hard", "usr/lib/libacme.so.2")),
            ("usr/lib/latest", ("link", "libacme.so.2"))]),
    _layer([("etc/conf.d/.wh..wh..opq", b""), ("etc/conf.d/c", b"three\n"), ("tmp/", None), ("tmp/new", b"new\n")]),
]
EXPECTED = {"etc/os-release": b"ID=acme2\n", "etc/conf.d/c": b"three\n", "usr/lib/libacme.so.2": b"v2\n",
            "usr/lib/libacme.so.1": b"v2\n", "tmp/new": b"new\n"}


def _docker_save(path: Path, layers: list[bytes], compress: bool = True) -> Path:
    members: dict[str, bytes] = {}
    names = []
    for i, data in enumerate(layers):
        name = f"{hashlib.sha256(data).hexdigest()}/layer.tar"
        members[name] = gzip.compress(data, mtime=0) if compress and i == 1 else data
        names.append(name)
    members["config.json"] = b"{}"
    members["manifest.json"] = json.dumps([{"Config": "config.json", "RepoTags": ["acme/app:1"], "Layers": names}]).encode()
    members["repositories"] = b"{}"
    path.write_bytes(_layer(list(members.items())))
    return path


def _oci_layout(path: Path, layers: list[bytes]) -> Path:
    blobs: dict[str, bytes] = {}
    descs = []
    for i, data in enumerate(layers):
        blob = gzip.compress(data, mtime=0) if i == 0 else data
        d = hashlib.sha256(blob).hexdigest()
        blobs[f"blobs/sha256/{d}"] = blob
        descs.append({"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": f"sha256:{d}", "size": len(blob)})
    manifest = json.dumps({"schemaVersion": 2, "layers": descs}).encode()
    md = hashlib.sha256(manifest).hexdigest()
    blobs[f"blobs/sha256/{md}"] = manifest
    members = {"oci-layout": b'{"imageLayoutVersion": "1.0.0"}',
               "index.json": json.dumps({"schemaVersion": 2, "manifests": [{
                   "mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": f"sha256:{md}",
                   "size": len(manifest), "annotations": {"org.opencontainers.image.ref.name": "app"}}]}).encode(),
               **blobs}
    path.write_bytes(_layer(list(members.items())))
    return path


def _files(tree, under: str) -> dict[str, bytes]:
    out = {}
    for n in tree.nodes:
        if n.kind == "file" and f"/{under}/" in n.path + "/":
            rel = n.path.split(f"/{under}/", 1)[1]
            out[rel] = Path(tree.blob_path(n)).read_bytes()
    return out


def _scan(p: Path, work: Path, merged: bool, isolate: bool = False):
    ex = Extractor(work, Limits(oci_merged_view=merged), isolate=isolate)
    return ex.scan(p)


def test_docker_save_merged_view_applies_whiteouts_opaque_dirs_and_links(tmp_path):
    p = _docker_save(tmp_path / "acme.tar", LAYERS)
    tree = _scan(p, tmp_path / "w", True)
    assert _files(tree, "merged/0") == EXPECTED
    paths = [n.path for n in tree.nodes]
    assert not any("merged/0/tmp/junk" in x or "merged/0/etc/conf.d/a" in x for x in paths)  # whited out / emptied
    link = next(n for n in tree.nodes if n.path.endswith("merged/0/usr/lib/latest"))
    assert link.kind == "symlink"
    info = tree.nodes[0].meta["format_info"]["oci_merged"][0]
    assert info["tags"] == ["acme/app:1"] and info["layers"] == 3 and info["whiteouts"] == 2 and info["opaque_dirs"] == 1


def test_layers_stay_as_they_are_and_the_default_adds_nothing(tmp_path):
    p = _docker_save(tmp_path / "acme.tar", LAYERS)
    tree = _scan(p, tmp_path / "w", False)
    paths = [n.path for n in tree.nodes]
    assert not any("/merged/" in x for x in paths)
    assert sum(1 for x in paths if x.endswith("/layer.tar")) == 3
    assert any(x.endswith("/layer.tar/etc/os-release") for x in paths)  # each layer is opened on its own
    on = _scan(p, tmp_path / "w2", True)
    layer_paths = {x for x in (n.path for n in on.nodes) if "/merged/" not in x and not x.endswith("merged")}
    assert layer_paths == set(paths)  # with the view on, everything else is unchanged


def test_oci_layout_merged_view(tmp_path):
    p = _oci_layout(tmp_path / "acme-oci.tar", LAYERS)
    tree = _scan(p, tmp_path / "w", True, isolate=True)
    assert _files(tree, "merged/0") == EXPECTED
    assert tree.nodes[0].meta["format_info"]["oci_merged"][0]["tags"] == ["app"]


def test_a_layer_that_cannot_be_read_gives_no_partial_view(tmp_path):
    p = tmp_path / "bad.tar"
    names = ["l0/layer.tar", "l1/layer.tar"]
    p.write_bytes(_layer([("l0/layer.tar", LAYERS[0]), ("l1/layer.tar", gzip.compress(LAYERS[1], mtime=0)[:-40]),
                          ("manifest.json", json.dumps([{"Layers": names}]).encode()), ("repositories", b"{}")]))
    tree = _scan(p, tmp_path / "w", True)
    assert not any("/merged/" in n.path for n in tree.nodes)
    assert any("no merged view" in w for w in tree.nodes[0].meta.get("warnings", []))


def test_an_ordinary_tar_is_not_an_image(tmp_path):
    p = tmp_path / "plain.tar"
    p.write_bytes(_layer([("manifest.json", b"[]"), ("a/b.txt", b"x")]))  # a manifest.json alone is not enough
    tree = _scan(p, tmp_path / "w", True)
    assert "oci_merged" not in tree.nodes[0].meta.get("format_info", {})
    assert tree.nodes[0].fmt == "tar"


def test_a_layer_bomb_stops_at_the_budget(tmp_path):
    bomb = _layer([("big", bytes(8 << 20))])
    p = tmp_path / "bomb.tar"
    p.write_bytes(_layer([("l0/layer.tar", gzip.compress(bomb, 9)),
                          ("manifest.json", json.dumps([{"Layers": ["l0/layer.tar"]}]).encode()),
                          ("repositories", b"{}")]))
    ex = Extractor(tmp_path / "w", Limits(oci_merged_view=True, max_container_bytes=1 << 20), isolate=False)
    tree = ex.scan(p)
    assert not any("/merged/0/big" in n.path for n in tree.nodes)
