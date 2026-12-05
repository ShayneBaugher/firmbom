"""In an OCI image layout, ``org.opencontainers.image.ref.name`` is often the tag alone: the image-layout spec's
own example is "v1.0", skopeo writes the tag it was given, and ``docker save`` (Docker 25+) / containerd write
``"org.opencontainers.image.ref.name": "3.19"`` beside ``"io.containerd.image.name":
"docker.io/library/alpine:3.19"``. ref.name was preferred and split as a full reference, so such an image was
named "3.19" with no tag. The containerd name now comes first, and a bare ref.name (no "/" or ":") is a tag."""

from __future__ import annotations

from firmbom.analyze.detectors import containers as ct

from container_view import _View, _by_name


def _layout(ann: dict, labels: dict | None = None) -> dict:
    return {
        "/oci/oci-layout": b'{"imageLayoutVersion":"1.0.0"}',
        "/oci/index.json": {"manifests": [{"digest": "sha256:m1", "annotations": ann}]},
        "/oci/blobs/sha256/m1": {"config": {"digest": "sha256:c1"}, "layers": []},
        "/oci/blobs/sha256/c1": {"architecture": "arm64", "config": {"Labels": labels or {}}},
    }


def test_docker_save_writes_both_annotations():
    files = _layout({"io.containerd.image.name": "docker.io/library/alpine:3.19", ct.LABEL + "ref.name": "3.19"})
    (c,) = ct.detect_containers(_View(files), None)
    assert (c.name, c.version) == ("docker.io/library/alpine", "3.19")
    # main's oci purl encoding (digest ":" as %3A, repository_url slashes literal)
    assert c.properties["firmbom:purl"] == ("pkg:oci/alpine@sha256%3Am1?arch=arm64"
                                            "&repository_url=docker.io/library/alpine&tag=3.19")


def test_bare_ref_name_is_a_tag():
    (c,) = ct.detect_containers(_View(_layout({ct.LABEL + "ref.name": "v1.0"},
                                              {ct.LABEL + "title": "acme-gateway"})), None)
    assert (c.name, c.version) == ("acme-gateway", "v1.0")
    (c,) = ct.detect_containers(_View(_layout({ct.LABEL + "ref.name": "latest"})), None)
    assert (c.name, c.version) == ("container-image", "latest")


def test_bare_tag_reaches_platform_manifests():
    files = _layout({ct.LABEL + "ref.name": "2.1"})
    files["/oci/index.json"] = {"manifests": [{"digest": "sha256:idx", "annotations": {ct.LABEL + "ref.name": "2.1"}}]}
    files["/oci/blobs/sha256/idx"] = {"manifests": [{"digest": "sha256:m1"}]}
    (c,) = ct.detect_containers(_View(files), None)
    assert (c.name, c.version) == ("container-image", "2.1")


def test_full_ref_name_unchanged():
    by = _by_name(ct.detect_containers(_View(_layout({ct.LABEL + "ref.name": "registry.example.com/acme/app:2.0"})),
                                       None))
    assert set(by) == {("registry.example.com/acme/app", "2.0")}
