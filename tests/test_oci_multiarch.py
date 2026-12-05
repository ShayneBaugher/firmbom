"""An OCI layout whose index names a multi-arch image: one container component per platform. Every platform image
shares the index's location, repository and tag, which were its whole group key, so the arm64 image merged into
the amd64 one and its digest and architecture were lost."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path

from firmbom.scan import scan


def _tar_bytes(files: dict[str, bytes]) -> bytes:
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        for n, d in files.items():
            ti = tarfile.TarInfo(n.lstrip("/"))
            ti.size = len(d)
            t.addfile(ti, io.BytesIO(d))
    return b.getvalue()


def _layout(path: Path) -> dict[str, str]:
    blobs: dict[str, bytes] = {}

    def put(data: bytes) -> dict:
        h = hashlib.sha256(data).hexdigest()
        blobs[h] = data
        return {"digest": f"sha256:{h}", "size": len(data)}

    digests = {}
    plats = []
    for arch, ver in (("amd64", "1.0-1"), ("arm64", "1.0-2")):
        layer = put(gzip.compress(_tar_bytes({
            "/etc/os-release": b"ID=debian\nVERSION_ID=12\n",
            "/var/lib/dpkg/status": f"Package: acme-tool\nStatus: install ok installed\nVersion: {ver}\n"
                                    f"Architecture: {arch}\n\n".encode(),
            "/var/lib/dpkg/info/acme-tool.list": b"/usr/bin/acme-tool\n",
            "/usr/bin/acme-tool": f"acme tool {arch}".encode() * 20}), mtime=0))
        cfg = put(json.dumps({"architecture": arch, "os": "linux", "config": {}}).encode())
        man = put(json.dumps({"schemaVersion": 2, "config": cfg, "layers": [layer]}).encode())
        digests[arch] = man["digest"]
        plats.append({**man, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                      "platform": {"architecture": arch, "os": "linux"}})
    idx = put(json.dumps({"schemaVersion": 2, "manifests": plats}).encode())
    top = {"schemaVersion": 2, "manifests": [{**idx, "annotations": {
        "io.containerd.image.name": "docker.io/acme/tool:1.0", "org.opencontainers.image.ref.name": "1.0"}}]}
    files = {"/oci-layout": b'{"imageLayoutVersion": "1.0.0"}', "/index.json": json.dumps(top).encode()}
    files.update({f"/blobs/sha256/{h}": d for h, d in blobs.items()})
    path.write_bytes(_tar_bytes(files))
    return digests


def test_each_platform_of_a_multi_arch_index_is_a_container(tmp_path: Path):
    img = tmp_path / "image.tar"
    digests = _layout(img)
    comps = scan(img, tmp_path / "w", isolate=False).components
    images = sorted((c.properties.get("firmbom:image_digest"), c.purl) for c in comps if c.type == "container")
    assert [d for d, _ in images] == sorted(digests.values())
    by_digest = dict(images)
    assert "arch=amd64" in by_digest[digests["amd64"]] and "arch=arm64" in by_digest[digests["arm64"]]
    assert all(c.name == "docker.io/acme/tool" and c.version == "1.0" for c in comps if c.type == "container")
    assert sorted(c.version for c in comps if c.name == "acme-tool") == ["1.0-1", "1.0-2"]
