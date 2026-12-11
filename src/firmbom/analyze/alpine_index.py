"""Alpine distribution file lists: the package that installs a file, for images that say which Alpine they are.

An Alpine image whose package database was removed still says its release (``/etc/alpine-release``: "3.22.8"), and
the release branch's repositories (``v3.22/main``) list every package with its files. ``data/alpine_index.json.xz``
(built by ``tools/build_alpine_index.py``) holds, per branch and architecture, the install path of every ELF file
of those packages with the SHA-256 of its content.

Rules:
  * Only when the image states an Alpine release whose branch the pack has. Nothing else fires.
  * A stable branch keeps only the newest build of each package: a path alone does not say which build the image
    holds. A file whose content is the listed content is that package at that version (basis "distribution file
    list for Alpine <branch> <arch>"). A file at a listed path whose content no build in the pack has is that
    package (one package lists the path), version unknown: ``firmbom:alpine_index_versions`` records the versions
    the pack lists.
  * A file a package database or known-file hash already owns is left alone.
  * A version a binary or another detector states is never replaced: a different listed version is recorded as a
    conflict (evidence and a property on the stated sighting) and the file is not assigned.

Packs: the bundled data file plus any packs named by ``FIRMBOM_ALPINE_INDEX`` (os.pathsep separated; an empty value
disables the bundled default). Later packs win a key they share. Each assignment records the hash of the pack it
came from (``firmbom:alpine_index_pack``).
"""

from __future__ import annotations

import json
import logging
import lzma
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..model import ORIGIN_OSS, Candidate, Evidence
from .detectors._util import detection_roots, guess_type, read_text

log = logging.getLogger("firmbom.alpine_index")

FORMAT = "firmbom-alpine-index/1"
PACK_ENV = "FIRMBOM_ALPINE_INDEX"
BUNDLED = Path(__file__).resolve().parents[1] / "data" / "alpine_index.json.xz"
RELEASE_FILE = "/etc/alpine-release"
CONFIDENCE = 0.85  # the file's content is the listed build's
NAME_CONFIDENCE = 0.6  # the path is the listed package's; the build is not in the pack
_RELEASE = re.compile(r"^(\d+)\.(\d+)\.\d+")


@lru_cache(maxsize=8)
def _load(path_str: str) -> dict[str, Any] | None:
    try:
        with lzma.open(path_str, "rt", encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError, lzma.LZMAError) as exc:
        log.warning("Alpine index %s unreadable: %s", path_str, exc)
        return None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or not isinstance(doc.get("packs"), dict):
        log.warning("Alpine index %s has an unknown format", path_str)
        return None
    return doc


def load() -> dict[str, Any] | None:
    env = os.environ.get(PACK_ENV)
    paths: list[Path] = []
    if env is None or env.strip():
        if BUNDLED.is_file():
            paths.append(BUNDLED)
        if env is not None:
            paths.extend(Path(p) for p in env.split(os.pathsep) if p.strip())
    packs: dict[str, Any] = {}
    sources: dict[str, str] = {}
    for p in paths:
        doc = _load(str(p))
        if doc is None:
            continue
        for key, entry in doc["packs"].items():
            packs[key] = entry
            sources[key] = str(doc.get("pack_sha256") or "")
    return {"packs": packs, "sources": sources} if packs else None


def branch_of(root) -> str | None:
    """The release branch ("v3.22") the root's /etc/alpine-release states, or None."""
    text = read_text(root, RELEASE_FILE, 256)
    m = _RELEASE.match((text or "").strip())
    return f"v{m.group(1)}.{m.group(2)}" if m else None


def candidates(view, cands: list[Candidate], pack: dict[str, Any] | None = None) -> list[Candidate]:
    """Package sightings for the ELF files of Alpine images whose release branch the pack covers. ``cands`` (the
    sightings already made) are read for ownership and stated versions; a conflicting stated version gets evidence
    and a property, nothing else changes."""
    from ..compose.compose import versions_agree  # compose imports this package's siblings: import late
    from .distro_versions import related

    pack = pack if pack is not None else load()
    if not pack:
        return []
    claims: dict[str, list[Candidate]] = {}
    for c in cands:
        for f in c.files:
            claims.setdefault(f, []).append(c)
    sighted = {c.name for c in cands if c.name}

    def same_project(c_name: str, name: str, origin: str | None) -> bool:
        return related(c_name, name, origin) or related(name, c_name) or bool(origin and related(origin, c_name))
    out: list[Candidate] = []
    for root in detection_roots(view):
        branch = branch_of(root)
        if branch is None:
            continue
        keys = sorted(k for k in pack["packs"] if k.partition("|")[0] == branch)
        if not keys:
            continue
        release_node = root.lget(RELEASE_FILE)
        where = release_node.path if release_node is not None else RELEASE_FILE
        # (key, package index or name, exact) -> image paths
        groups: dict[tuple[str, Any, bool], list[str]] = {}
        listed_versions: dict[tuple[str, Any, bool], set[str]] = {}
        for rel_path in root.paths():
            entries = [(k, e) for k in keys for e in pack["packs"][k]["files"].get(rel_path, ())]
            if not entries:
                continue
            node = root.lget(rel_path)
            if node is None or node.kind != "file" or not node.sha256:
                continue
            vpath = node.path
            claimed = claims.get(vpath, [])
            if any(c.owns_files for c in claimed):
                continue
            digest = node.sha256[:len(entries[0][1][1])]
            exact = {(k, e[0]) for k, e in entries if e[1] == digest}
            builds = {(pack["packs"][k]["packages"][i][0], pack["packs"][k]["packages"][i][1]) for k, i in exact}
            if len(builds) == 1:
                k, i = min(exact)
                name, version = next(iter(builds))
                origin = pack["packs"][k]["packages"][i][2]
                # only a release of this package's own project conflicts (the compiler's "GCC: (Alpine 14.2.0)"
                # note in every file is another project's)
                conflict = [c for c in claimed if c.version and not versions_agree(c.version, version)
                            and same_project(c.name, name, origin)]
                if conflict:
                    for c in conflict:
                        c.evidence.append(Evidence(
                            method="alpine-index",
                            detail=f"Alpine {branch} lists this file's content in {name} {version}; the stated "
                                   f"version is kept", location=vpath, quote=f"P:{name}\nV:{version}", confidence=0.3))
                        c.properties.setdefault("firmbom:alpine_index_version", version)
                    continue
                key = (k, i, True)
                groups.setdefault(key, []).append(vpath)
                continue
            names = {pack["packs"][k]["packages"][e[0]][0] for k, e in entries}
            if exact or len(names) != 1:
                continue  # several builds of one content, or a path several packages list: which one is unknown
            if any(c.version for c in claimed):
                continue  # a stated version stays with its sighting; the name alone adds nothing to it
            name = next(iter(names))
            k = entries[0][0]
            origin = next((pack["packs"][kk]["packages"][e[0]][2] for kk, e in entries), None)
            if any(same_project(s, name, origin) for s in sighted):
                # the image's own sightings of the project (OpenSSH's release in sshd, which ssh-keygen joins)
                # say more than a name without a build: they keep the file
                continue
            key = (k, name, False)
            groups.setdefault(key, []).append(vpath)
            listed_versions.setdefault(key, set()).update(pack["packs"][kk]["packages"][e[0]][1] for kk, e in entries)
        for (k, ref, exact), files in sorted(groups.items(), key=lambda kv: (kv[0][0], str(kv[0][1]), kv[0][2])):
            arch = k.partition("|")[2]
            basis = f"distribution file list for Alpine {branch} {arch}"
            if exact:
                name, version, origin, repo = pack["packs"][k]["packages"][ref]
            else:
                name, version, origin, repo = ref, None, None, None
                origin = next((p[2] for p in pack["packs"][k]["packages"] if p[0] == name), None)
            props = {"firmbom:identity_basis": basis, "firmbom:arch": arch, "firmbom:alpine_index_list": k,
                     "firmbom:alpine_index_pack": pack["sources"].get(k, "")}
            if exact:
                props["firmbom:version_basis"] = f"{basis} (file content matches the listed build)"
                props["firmbom:alpine_repository"] = repo
            else:
                props["firmbom:alpine_index_versions"] = " ".join(sorted(listed_versions.get((k, ref, exact), ())))
            if origin:
                props["firmbom:source_package"] = origin
            detail = (f"{name} {version} installs these ELF files with this content in Alpine {branch} {arch}"
                      if exact else
                      f"{name} installs these paths in Alpine {branch} {arch}; this build is not in the index")
            out.append(Candidate(
                name=name, version=version, type=guess_type(files), origin=ORIGIN_OSS, purl_type="apk",
                namespace="alpine", files=sorted(files), owns_files=True, properties=props,
                evidence=[Evidence(method="alpine-index", detail=detail + "; the image states that release",
                                   location=where, quote=f"alpine-release {branch}",
                                   confidence=CONFIDENCE if exact else NAME_CONFIDENCE)]))
    return out
