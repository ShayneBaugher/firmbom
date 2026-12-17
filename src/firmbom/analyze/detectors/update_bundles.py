"""Software update bundles and app packages that declare what they install.

- SWUpdate ``sw-description`` (libconfig, inside a .swu cpio): software version, hardware compatibility,
  and each image's name/version/filename.
- RAUC ``manifest.raucm`` (INI, inside the bundle squashfs): [update] compatible/version/build and the
  [image.<slot>] entries.
- Mender artifacts: ``header-info`` (JSON in header.tar): artifact name, payload types, compatible device
  types, and provides such as rootfs-image.version.
- fwup (Nerves) ``meta.conf``: meta-product, meta-version, meta-platform, meta-vcs-identifier, ...
- Ubuntu Core snaps: ``meta/snap.yaml`` (name, version, type, base) and ``snap/manifest.yaml`` whose
  ``primed-stage-packages`` lists the Debian packages built into the snap.

Each bundle/snap is a component; a snap owns the files of its tree that nothing else claims, and its staged
Debian packages are components of their own.
"""

from __future__ import annotations

import configparser
import json
import posixpath
import re

from ...model import Candidate, Evidence
from ._util import item

MAX_TEXT = 1 << 20
_IMAGE_BLOCK = re.compile(r"\{([^{}]*)\}")  # an image entry when it names a file
_FILENAME_KEY = re.compile(r"\bfilename\s*=")
_STR_FIELD = r'\b{}\s*=\s*"([^"]*)"'
_HW = re.compile(r"hardware-compatibility\s*[:=]\s*\[([^\[\]]*)\]")
_SNAP_KEY = re.compile(r"^([a-z][\w-]*):(.*)$")
_STAGE_PKG = re.compile(r"^\s*-\s*([a-z0-9][a-z0-9+.-]*)(?::[\w-]+)?=(\S+)\s*$")
_SNAP_BASES = {"core": "16.04", "core18": "18.04", "core20": "20.04", "core22": "22.04", "core24": "24.04"}


def _field(text: str, key: str) -> str | None:
    m = re.search(_STR_FIELD.format(re.escape(key)), text)
    return m.group(1).strip() or None if m else None


def _bundle_name(path: str, marker: str) -> str:
    """The update file the metadata came from: 'update-1.2.swu/sw-description' -> 'update-1.2.swu'."""
    parent = posixpath.basename(posixpath.dirname(path))
    return parent or marker


def _cand(name, version, path, method, detail, quote, props, ctype="firmware", purl_type="generic",
          files=None, owns=False, group=None, namespace=None, licenses=None, confidence=0.9) -> Candidate:
    return Candidate(
        name=name, version=version, type=ctype, supplier=None, origin="unknown", licenses=list(licenses or []),
        purl_type=purl_type, namespace=namespace, files=list(files or [path]), owns_files=owns,
        group_key=group or f"update:{path}",
        evidence=[Evidence(method, detail, path, quote[:300], confidence)],
        properties={k: v for k, v in props.items() if v})


def swupdate(text: str, path: str) -> Candidate | None:
    images = []
    for m in _IMAGE_BLOCK.finditer(text):
        blk = m.group(1)
        if _FILENAME_KEY.search(blk):
            images.append((_field(blk, "name"), _field(blk, "version"), _field(blk, "filename")))
    rest = _IMAGE_BLOCK.sub(lambda m: "" if _FILENAME_KEY.search(m.group(1)) else m.group(0), text)
    version = _field(rest, "version")
    hw = _HW.search(text)
    hw_list = ", ".join(re.findall(r'"([^"]+)"', hw.group(1))) if hw else ""
    if version is None and not images:
        return None
    listed = "; ".join(f"{n or f}{' ' + v if v else ''}" for n, v, f in images if n or f)
    return _cand(_bundle_name(path, "swupdate"), version, path, "update:swupdate", "SWUpdate sw-description",
                 f"version = {version}" if version else listed,
                 {"firmbom:update_format": "swupdate", "firmbom:update_images": listed[:2000],
                  "firmbom:hardware_compatibility": hw_list, "firmbom:update_description": _field(rest, "description")})


def rauc(text: str, path: str) -> Candidate | None:
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.read_string(text)
    if not cp.has_section("update"):
        return None
    u = cp["update"]
    slots = []
    for sec in cp.sections():
        if sec.startswith("image."):
            s = cp[sec]
            slots.append(f"{sec[6:]}={s.get('filename', '')}")
    compatible = u.get("compatible")
    return _cand(compatible or _bundle_name(path, "rauc"), u.get("version"), path, "update:rauc", "RAUC bundle manifest",
                 f"compatible={compatible} version={u.get('version')}",
                 {"firmbom:update_format": "rauc", "firmbom:update_images": "; ".join(slots),
                  "firmbom:rauc_build": u.get("build"), "firmbom:update_description": u.get("description")})


def mender(data: dict, path: str) -> Candidate | None:
    provides = data.get("artifact_provides") or {}
    if not isinstance(provides, dict):
        raise ValueError("artifact_provides is not an object")
    name = provides.get("artifact_name") or data.get("artifact_name")
    if not isinstance(name, str) or not name:
        return None
    depends = data.get("artifact_depends")
    devices = (depends.get("device_type") if isinstance(depends, dict) else None) or data.get("device_types_compatible")
    devices = devices if isinstance(devices, list) else []
    listed = data.get("payloads") or data.get("updates")
    payloads = [p.get("type") for p in (listed if isinstance(listed, list) else []) if isinstance(p, dict)]
    version = provides.get("rootfs-image.version")
    return _cand(name, version if isinstance(version, str) else None, path, "update:mender", "Mender artifact header-info",
                 f"artifact_name={name}",
                 {"firmbom:update_format": "mender", "firmbom:update_images": ", ".join(p for p in payloads if isinstance(p, str) and p),
                  "firmbom:hardware_compatibility": ", ".join(d for d in devices if isinstance(d, str))})


_FWUP_META = re.compile(r'^[^\S\n]*meta-([a-z-]+)\s*=\s*"((?:[^"\\]|\\.)*)"\s*$', re.M)


def fwup(text: str, path: str) -> Candidate | None:
    """fwup (Nerves) ``meta.conf`` at the root of a .fw archive: meta-product/version/author/platform/..."""
    meta = {k: v for k, v in _FWUP_META.findall(text)}
    product = meta.get("product")
    if not product or "version" not in meta:
        return None
    return _cand(product, meta.get("version") or None, path, "update:fwup", "fwup firmware metadata",
                 f'meta-product = "{product}" meta-version = "{meta.get("version")}"',
                 {"firmbom:update_format": "fwup", "firmbom:update_platform": meta.get("platform"),
                  "firmbom:update_architecture": meta.get("architecture"), "firmbom:build_date": meta.get("creation-date"),
                  "firmbom:source_revision": meta.get("vcs-identifier"), "firmbom:firmware_uuid": meta.get("uuid"),
                  "firmbom:update_description": meta.get("description"), "firmbom:update_author": meta.get("author")})


def _snap_yaml(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        m = _SNAP_KEY.match(line)
        value = m.group(2).strip() if m else ""
        if value and not value.startswith(("|", ">")):
            out.setdefault(m.group(1), value.strip("'\""))
    return out


def snap(view, node, index) -> list[Candidate]:
    meta = _snap_yaml(view.read(node, MAX_TEXT).decode("utf-8", "replace"))
    name = meta.get("name")
    if not name:
        return []
    top = posixpath.dirname(posixpath.dirname(node.path))  # <snap root>/meta/snap.yaml
    files = sorted(p for p in index if p.startswith(top + "/"))
    base = meta.get("base") or ("core" if meta.get("type") not in ("base", "os", "core") else None)
    snap_type = meta.get("type", "app")
    c = _cand(name, meta.get("version"), node.path, "package-metadata:snap", "snap.yaml", f"name: {name}\nversion: {meta.get('version')}",
              {"firmbom:snap_type": snap_type, "firmbom:snap_base": base, "firmbom:snap_grade": meta.get("grade"),
               "firmbom:snap_confinement": meta.get("confinement"), "firmbom:only_if_unowned": "true"},
              ctype="operating-system" if snap_type in ("base", "os", "core") else "application",
              files=files, owns=True, group=f"snap:{name}", namespace="snap",
              licenses=[meta["license"]] if meta.get("license") else [], confidence=0.95)
    out = [c]
    manifest = index.get(top + "/snap/manifest.yaml")
    if manifest is not None:
        in_primed = False
        for line in view.read(manifest, MAX_TEXT).decode("utf-8", "replace").splitlines():
            if not line.startswith((" ", "-")):
                in_primed = line.startswith("primed-stage-packages:")
                continue
            m = _STAGE_PKG.match(line) if in_primed else None
            if m:
                pkg, ver = m.group(1), m.group(2)
                out.append(_cand(pkg, ver, manifest.path, "package-metadata:snap-manifest",
                                 f"{pkg} {ver} staged into snap {name}", f"- {pkg}={ver}",
                                 {"firmbom:snap": name}, ctype="library", purl_type="deb", namespace="ubuntu",
                                 files=[manifest.path], group=f"snap:{name}:deb:{pkg}"))
    return out


_DESC_NAME = re.compile(r"(?i)^version\.(?:inf|der|p7m|txt)$")
_DESC_LINE = re.compile(r"([A-Za-z][A-Za-z0-9 ]{0,40}?)\s*=\s*([\x21-\x7e][\x20-\x7e]{0,200}?)\s*$")
_DESC_VERSION = re.compile(r"^(?P<product>[A-Za-z][\w.-]*?)_(?P<version>\d+(?:\.\d+){1,3})(?:_(?P<label>[A-Za-z]+))?$")
MAX_DESC = 64 << 10
_ORG = re.compile(r"[A-Z][A-Za-z0-9&.-]{1,30}(?: [A-Z][A-Za-z0-9&.-]{1,30}){0,2}")


def descriptor(data: bytes, path: str, by_sha: dict[str, list[str]]) -> Candidate | None:
    """A package descriptor of "key = value" lines, plain or inside its CMS signature: "Version Number =
    <product>_<release>[_<label>]", a "... Part Number", a "Type", and the files it installs ("File<N>",
    "File<N> Hash Value" (SHA-256), "File<N> Size"). The package is a component; a listed file whose content
    has that hash is confirmed."""
    kv: dict[str, str] = {}
    keys: dict[str, str] = {}
    for raw in data.decode("latin-1").replace("\r", "").split("\n"):
        m = _DESC_LINE.search(raw) if len(raw) <= 512 else None  # (a longer line is no "key = value")
        if m:
            k = m.group(1).strip()
            kv.setdefault(k.lower(), m.group(2))
            keys.setdefault(k.lower(), k)
    m = _DESC_VERSION.match(kv.get("version number", ""))
    if not m:
        return None
    part_key = next((k for k in kv if k.endswith("part number")), None)
    part = kv.get(part_key) if part_key else None
    # "<Organisation> Part Number": the organisation whose part numbering names the package supplies it
    org = keys[part_key][: -len("part number")].strip() if part_key else ""
    supplier = org if _ORG.fullmatch(org) else None
    listed, confirmed = [], []
    for i in range(1, 65):
        name = kv.get(f"file{i}")
        if not name:
            break
        listed.append(name)
        digest = (kv.get(f"file{i} hash value") or "").lower()
        if any(posixpath.basename(p) == name for p in by_sha.get(digest, ())):
            confirmed.append(name)
    props = {"firmbom:part_number": part, "firmbom:release_label": m.group("label"),
             "firmbom:package_type": kv.get("type"), "firmbom:lists_files": ", ".join(listed),
             "firmbom:listed_files_confirmed": ", ".join(confirmed)}
    detail = "package descriptor" + (f"; {len(confirmed)} of {len(listed)} listed files match their SHA-256"
                                     if listed else "")
    c = _cand(m.group("product"), m.group("version"), path, "update:descriptor", detail,
              f"Version Number = {kv['version number']}", props, files=[path], owns=True,
              group=f"update-descriptor:{m.group('product').lower()}:{m.group('version')}",
              confidence=0.95 if confirmed else 0.85)
    c.supplier = supplier
    return c


def detect_update_bundles(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    index = None
    by_sha: dict[str, list[str]] | None = None
    for node in view.leaf_files():
        path = node.path
        base = posixpath.basename(path)
        if _DESC_NAME.match(base) and 0 < (node.size or 0) <= MAX_DESC:
            if by_sha is None:
                by_sha = {}
                for n in view.files():
                    if n.sha256:
                        by_sha.setdefault(n.sha256, []).append(n.path)
            with item(facts, path):
                c = descriptor(view.read(node, MAX_DESC), path, by_sha)
                if c is not None:
                    c.properties["firmbom:only_if_unowned"] = "true"
                    out.append(c)
            continue
        if base not in ("sw-description", "manifest.raucm", "header-info", "snap.yaml", "meta.conf"):
            continue
        # ("header-info" is also a name other formats use: one that is not JSON is not a Mender artifact)
        with item(facts, path, expected=ValueError if base == "header-info" else ()):
            if base == "snap.yaml":
                if not path.endswith("/meta/snap.yaml"):
                    continue
                if index is None:
                    index = {n.path: n for n in view.tree.nodes if n.kind in ("file", "symlink")}
                out.extend(snap(view, node, index))
                continue
            text = view.read(node, MAX_TEXT).decode("utf-8", "replace")
            if base == "sw-description":
                c = swupdate(text, path)
            elif base == "manifest.raucm":
                c = rauc(text, path)
            elif base == "meta.conf":
                c = fwup(text, path)
            else:
                data = json.loads(text)
                c = mender(data, path) if isinstance(data, dict) else None
            if c is not None:
                out.append(c)
    return out


DETECTORS = [detect_update_bundles]
