"""Container images inside an image: OCI layouts and docker save archives."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar


def _layer(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name.lstrip("/"))
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


CONFIG = json.dumps({"architecture": "arm64", "variant": "v8", "os": "linux", "config": {"Labels": {
    "org.opencontainers.image.vendor": "Acme Robotics", "org.opencontainers.image.licenses": "Apache-2.0",
    "org.opencontainers.image.source": "https://example.com/acme/planner"}}}).encode()
LAYER = _layer({"/etc/os-release": b"ID=alpine\nVERSION_ID=3.20.3\n",
                "/lib/apk/db/installed": b"P:musl\nV:1.2.5-r0\nL:MIT\n\n"})


def test_oci_layout(tmp_path: Path):
    manifest = json.dumps({"schemaVersion": 2, "config": {"digest": f"sha256:{_sha(CONFIG)}"},
                           "layers": [{"digest": f"sha256:{_sha(LAYER)}"}]}).encode()
    index = json.dumps({"schemaVersion": 2, "manifests": [{"digest": f"sha256:{_sha(manifest)}", "annotations": {
        "org.opencontainers.image.ref.name": "registry.example.com/acme/planner:2.4.1"}}]}).encode()
    img = tmp_path / "fw.tar"
    _tar(img, {"/var/lib/images/planner/oci-layout": b'{"imageLayoutVersion": "1.0.0"}',
               "/var/lib/images/planner/index.json": index,
               f"/var/lib/images/planner/blobs/sha256/{_sha(manifest)}": manifest,
               f"/var/lib/images/planner/blobs/sha256/{_sha(CONFIG)}": CONFIG,
               f"/var/lib/images/planner/blobs/sha256/{_sha(LAYER)}": LAYER})
    r = scan(img, tmp_path / "w", isolate=False)
    c = next(c for c in r.components if c.type == "container")
    assert (c.name, c.version) == ("registry.example.com/acme/planner", "2.4.1")
    assert c.purl == (f"pkg:oci/planner@sha256%3A{_sha(manifest)}?arch=arm64%2Fv8"
                      "&repository_url=registry.example.com/acme/planner&tag=2.4.1")
    assert c.supplier == "Acme Robotics" and c.licenses == ["Apache-2.0"] and c.origin == "open-source"
    assert c.properties["firmbom:source_url"] == "https://example.com/acme/planner"
    assert any(x.name == "musl" and x.version == "1.2.5-r0" for x in r.components)  # packages inside the layer


def test_docker_save(tmp_path: Path):
    cfg_name = _sha(CONFIG)
    man = json.dumps([{"Config": f"{cfg_name}.json", "RepoTags": ["planner:2.4.1"],
                       "Layers": ["abc/layer.tar"]}]).encode()
    img = tmp_path / "fw.tar"
    _tar(img, {"/data/planner/manifest.json": man, f"/data/planner/{cfg_name}.json": CONFIG,
               "/data/planner/abc/layer.tar": LAYER, "/app/manifest.json": b'{"name": "web app manifest"}'})
    r = scan(img, tmp_path / "w", isolate=False)
    cs = [c for c in r.components if c.type == "container"]
    assert len(cs) == 1 and (cs[0].name, cs[0].version) == ("planner", "2.4.1")
    assert cs[0].purl.startswith(f"pkg:oci/planner@sha256%3A{cfg_name}?arch=arm64%2Fv8")


def test_container_spdx_purpose(tmp_path: Path):
    from firmbom.model import Component
    from firmbom.output.spdx import to_spdx
    root = Component(bom_ref="firmware-image", name="fw", version=None, type="firmware", origin="unknown")
    c = Component(bom_ref="pkg:oci/planner@sha256%3Aab", name="planner", version="2.4.1", type="container",
                  origin="unknown")
    doc = to_spdx([c], root, {}, "fw")
    assert doc["packages"][1]["primaryPackagePurpose"] == "CONTAINER"
