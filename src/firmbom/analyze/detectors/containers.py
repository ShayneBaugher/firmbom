"""Container images shipped inside an image: OCI image layouts and ``docker save`` archives.

- OCI layout: ``oci-layout`` + ``index.json`` (manifests[] with digest and the
  ``org.opencontainers.image.ref.name`` annotation), manifests and configs under ``blobs/<alg>/<hex>``.
- docker save: ``manifest.json`` = [{"Config": "<config>.json", "RepoTags": ["repo:tag"], "Layers": [...]}].

Each image is a CycloneDX ``container`` component: name = repository, version = tag, purl
``pkg:oci/<name>@<manifest or config digest>?repository_url=<repo>&tag=<tag>&arch=<arch>``, supplier /
licences / source / version from the OCI annotation labels of the image config. The packages inside its
layers are found by the package detectors on each layer's tree.
"""

from __future__ import annotations

import json
import logging
import posixpath
from collections import deque
from typing import Any
from urllib.parse import quote

from ...model import Candidate, Evidence, Node
from ._util import classify_origin

log = logging.getLogger("firmbom.detect.containers")

MAX_JSON = 4 << 20
MAX_IMAGES = 500
LABEL = "org.opencontainers.image."


def _json(view, node: Node | None):
    if node is None or node.kind != "file" or (node.size or 0) > MAX_JSON:
        return None
    try:
        return json.loads(view.read(node).decode("utf-8"))
    except (ValueError, UnicodeError, OSError):
        return None


def _split_ref(ref: str) -> tuple[str, str | None]:
    """"registry:5000/team/app:1.2" -> ("registry:5000/team/app", "1.2"); a digest reference keeps no tag."""
    ref = ref.split("@", 1)[0]
    head, sep, tag = ref.rpartition(":")
    if sep and "/" not in tag and head:
        return head, tag
    return ref, None


def _purl(repo: str, tag: str | None, digest: str | None, arch: str | None) -> str:
    name = repo.rsplit("/", 1)[-1].lower()
    s = f"pkg:oci/{quote(name, safe='')}"
    if digest:
        s += "@" + quote(digest, safe="")
    q = []
    if arch:
        q.append(f"arch={quote(arch, safe='')}")
    if "/" in repo:
        q.append(f"repository_url={quote(repo.lower(), safe='/:')}")
    if tag:
        q.append(f"tag={quote(tag, safe='')}")
    return s + ("?" + "&".join(q) if q else "")


def _image(view, *, ref: str | None, digest: str | None, config: dict | None, location: str, quote_: str,
           method: str, files: list[str], tag_only: str | None = None) -> Candidate:
    """``tag_only``: a reference that names only the tag (an OCI layout's bare ``ref.name``)."""
    labels = ((config or {}).get("config") or {}).get("Labels") or {}
    if not isinstance(labels, dict):
        labels = {}
    repo, tag = _split_ref(ref) if ref else (labels.get(LABEL + "title") or "container-image", tag_only)
    version = tag or labels.get(LABEL + "version") or None
    arch = (config or {}).get("architecture") if isinstance((config or {}).get("architecture"), str) else None
    variant = (config or {}).get("variant")
    if arch and isinstance(variant, str) and variant:
        arch = f"{arch}/{variant}"
    lic = [labels[LABEL + "licenses"]] if isinstance(labels.get(LABEL + "licenses"), str) else []
    props = {"firmbom:purl": _purl(repo, tag, digest, arch)}
    for key, prop in (("source", "firmbom:source_url"), ("revision", "firmbom:source_revision"),
                      ("created", "firmbom:build_date"), ("base.name", "firmbom:base_image")):
        v = labels.get(LABEL + key)
        if isinstance(v, str) and v:
            props[prop] = v
    if digest:
        props["firmbom:image_digest"] = digest
    os_ = (config or {}).get("os")
    if isinstance(os_, str) and os_:
        props["firmbom:image_os"] = os_
    vendor = labels.get(LABEL + "vendor") or labels.get(LABEL + "authors")
    return Candidate(
        name=repo, version=version, type="container", supplier=vendor if isinstance(vendor, str) else None,
        origin=classify_origin(lic), licenses=lic, purl_type="oci", files=files,
        evidence=[Evidence(method, f"container image {repo}{':' + tag if tag else ''}", location, quote_, 0.9)],
        # the digest too: the platform images of one multi-arch index share its location, repository and tag
        properties=props, group_key=f"oci:{location}:{repo}:{tag}:{digest or ''}",
        description=labels.get(LABEL + "description")
        if isinstance(labels.get(LABEL + "description"), str) else None)


def detect_containers(view, facts) -> list[Candidate]:
    index: dict[str, Node] = {}
    layouts: list[str] = []
    saves: list[str] = []
    for n in view.tree.nodes:
        if n.kind != "file":
            continue
        index[n.path] = n
        base = posixpath.basename(n.path)
        if base == "oci-layout":
            layouts.append(posixpath.dirname(n.path))
        elif base == "manifest.json":
            saves.append(posixpath.dirname(n.path))
    out: list[Candidate] = []
    done: set[str] = set()
    for d in sorted(layouts):
        try:
            out.extend(_oci_layout(view, d, index, done))
        except Exception:  # noqa: BLE001
            log.debug("oci layout %s failed", d, exc_info=True)
    for d in sorted(saves):
        try:
            out.extend(_docker_save(view, d, index, done))
        except Exception:  # noqa: BLE001
            log.debug("docker save %s failed", d, exc_info=True)
    return out[:MAX_IMAGES]


def _blob(d: str, digest: str) -> str:
    alg, _, hexd = digest.partition(":")
    return f"{d}/blobs/{alg}/{hexd}"


def _oci_layout(view, d: str, index: dict[str, Node], done: set[str]) -> list[Candidate]:
    idx = _json(view, index.get(f"{d}/index.json"))
    if not isinstance(idx, dict):
        return []
    out: list[Candidate] = []
    todo = deque((m, None) for m in idx.get("manifests") or [] if isinstance(m, dict))
    # each blob is walked once: an index that lists itself (or two that list each other) was queued again on
    # every pass, a scan that never ended (and a queue that doubled per pass with two self-references)
    seen: set[str] = set()
    while todo and len(out) < MAX_IMAGES:
        m, parent_ref = todo.popleft()
        digest = m.get("digest")
        if not isinstance(digest, str) or digest in seen:
            continue
        seen.add(digest)
        raw_ann = m.get("annotations")
        ann: dict[str, Any] = raw_ann if isinstance(raw_ann, dict) else {}
        # containerd and docker save (25+) write the full name beside a ref.name that is only the tag ("3.19");
        # the image-layout spec's example ref.name is a tag too ("v1.0"): a bare one names no repository
        ref = ann.get("io.containerd.image.name") or ann.get(LABEL + "ref.name") or parent_ref
        if isinstance(ref, str) and ref == ann.get(LABEL + "ref.name") and "/" not in ref and ":" not in ref:
            ref = ("", ref)  # (no repository, tag): passed on to a multi-arch index's platform manifests too
        doc = _json(view, index.get(_blob(d, digest)))
        if not isinstance(doc, dict):
            continue
        if isinstance(doc.get("manifests"), list):  # an index (multi-arch): one image per platform
            todo.extend((x, ref) for x in doc["manifests"] if isinstance(x, dict))
            continue
        cfg_desc = doc.get("config") if isinstance(doc.get("config"), dict) else {}
        cfg = _json(view, index.get(_blob(d, cfg_desc.get("digest", ""))) if cfg_desc.get("digest") else None)
        layers = [_blob(d, x["digest"]) for x in doc.get("layers") or [] if isinstance(x, dict)
                  and isinstance(x.get("digest"), str)]
        key = f"{d}:{digest}"
        if key in done:
            continue
        done.add(key)
        done.add(f"layout:{d}")
        tag_only = ref[1] if isinstance(ref, tuple) else None
        out.append(_image(view, ref=ref if isinstance(ref, str) else None, digest=digest,
                          config=cfg if isinstance(cfg, dict) else None, location=f"{d}/index.json",
                          quote_=f"{tag_only or ref or ''} {digest}".strip(), method="manifest:oci",
                          tag_only=tag_only,
                          files=[p for p in [_blob(d, digest)] + layers if p in index]))
    return out


def _docker_save(view, d: str, index: dict[str, Node], done: set[str]) -> list[Candidate]:
    if f"layout:{d}" in done:
        return []  # docker >= 25 writes both: the OCI index already named every image
    man = _json(view, index.get(f"{d}/manifest.json"))
    if not isinstance(man, list):
        return []
    out = []
    for entry in man[:MAX_IMAGES]:
        if not isinstance(entry, dict) or not isinstance(entry.get("Config"), str):
            continue
        cfg_path = posixpath.normpath(f"{d}/{entry['Config']}")
        cfg = _json(view, index.get(cfg_path))
        if not isinstance(cfg, dict):
            continue
        cfg_name = posixpath.basename(entry["Config"]).removesuffix(".json")
        digest = f"sha256:{cfg_name}" if len(cfg_name) == 64 else None  # docker names configs by their digest
        layers = [posixpath.normpath(f"{d}/{x}") for x in entry.get("Layers") or [] if isinstance(x, str)]
        tags = [t for t in entry.get("RepoTags") or [] if isinstance(t, str)] or [None]
        for ref in tags:
            key = f"{d}:{cfg_path}:{ref}"
            if key in done or f"{d}:{digest}" in done:
                continue
            done.add(key)
            out.append(_image(view, ref=ref, digest=digest, config=cfg, location=f"{d}/manifest.json",
                              quote_=ref or cfg_name, method="manifest:docker",
                              files=[p for p in [cfg_path] + layers if p in index]))
    return out


DETECTORS = [detect_containers]
