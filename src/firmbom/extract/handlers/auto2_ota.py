"""Over-the-air update packages with a public layout: SWUpdate ``.swu`` and TUF / Uptane metadata.

SWUpdate (<https://sbabic.github.io/swupdate/sw-description.html>, <https://sbabic.github.io/swupdate/swupdate.html>):
a ``.swu`` is a cpio archive (SVR4 "newc", magic ``070701``) whose *first* member is ``sw-description``, a libconfig (or
JSON) text that lists the images (``filename``, ``device``, ``type``, ``compressed``, ``encrypted``, ``sha256``,
``version``), scripts and the hardware it is compatible with; an optional ``sw-description.sig`` signs it. The members
are the cpio's own (``Cpio`` extracts them). On top of that the handler reads ``sw-description`` and *checks every
image's ``sha256`` against the member*: ``swu_sha256`` is ``verified`` or ``mismatch``, never assumed. An image marked
``encrypted`` is named closed (AES, key not in the package) and its digest is not compared (what it covers depends on
the writer). ``sw-description.sig`` is recorded (``swu_signed``) but not verified (the public key is not in the package).
Package-level facts: ``swu_version``, ``swu_hardware_compat``, ``swu_images``, ``swu_missing_images``.

TUF / Uptane metadata (Uptane Standard 2.x <https://uptane.org/docs/latest/standard/uptane-standard>, TUF specification
<https://theupdateframework.github.io/specification/latest/>): JSON ``{"signatures": [...], "signed": {"_type": ...}}`` for
the roles ``root``, ``targets``, ``snapshot``, ``timestamp``. ``targets`` lists the firmware files an image repository
offers with their ``length`` and ``hashes`` (and, in Uptane, ``custom.hardwareIds`` / ``ecuIdentifiers`` and
``releaseCounter``): written as ``targets.txt`` (path, length, sha256) so that a file in the same scan can be matched to
the metadata by hash; signatures are counted, not verified (no keys are trusted here).
"""

from __future__ import annotations

import json
import re

from ..base import Handler, NotThisFormat, norm_rel, read_at
from .archives import Cpio

MAX_SWD = 4 << 20
MAX_TUF = 16 << 20
MAX_TARGETS = 100_000
_GROUP = re.compile(r"\{([^{}]{0,4000})\}")
_PAIR = re.compile(r'"?([A-Za-z0-9_-]{1,40})"?\s*[=:]\s*("(?:[^"\\]|\\.){0,500}"|true|false|[0-9][0-9.]{0,20})')
_VERSION = re.compile(r'\bversion"?\s*[=:]\s*"([^"]{1,64})"')
_HWC = re.compile(r'hardware-compatibility\s*[=:]\s*[\[(]([^\])]{0,500})[\])]')
_STR = re.compile(r'"([^"]{1,64})"')


def _pairs(body: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in _PAIR.findall(body):
        out.setdefault(k.lower(), v[1:-1] if v.startswith('"') else v)
    return out


def parse_sw_description(text: str) -> dict:
    """{"version", "hardware", "images": [{filename, sha256, ...}]} from a libconfig or JSON sw-description."""
    images = []
    for g in _GROUP.finditer(text):
        p = _pairs(g.group(1))
        if "filename" in p and len(images) < 4096:
            images.append(p)
    ver = _VERSION.search(text)
    hwc = _HWC.search(text)
    return {"version": ver.group(1) if ver else None,
            "hardware": _STR.findall(hwc.group(1)) if hwc else [], "images": images}


class SwUpdate(Handler):
    name = "swupdate"
    magics = [(0, b"070701")]
    is_filesystem = True
    carvable = False
    priority = 57  # above plain cpio (55): the same members, plus sw-description and the digest checks

    def probe(self, f, offset, size):
        head = read_at(f, offset, 128)
        if len(head) < 126 or head[:6] != b"070701":
            return None
        try:
            namesize = int(head[94:102], 16)
        except ValueError:
            return None
        if namesize != len(b"sw-description") + 1 or head[110:110 + namesize] != b"sw-description\0":
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        Cpio().extract(src, offset, length, ctx, m)
        entries = ctx.entries
        rel = next((r for r, e in entries.items() if r.lower() == "sw-description" and e.kind == "file" and e.sha256), None)
        if rel is None:
            raise NotThisFormat("sw-description is not readable")
        with open(ctx.store.path(entries[rel].sha256), "rb") as fh:
            info = parse_sw_description(fh.read(MAX_SWD).decode("utf-8", "replace"))
        ctx.meta["archive_kind"] = "swupdate"
        if info["version"]:
            ctx.meta["swu_version"] = info["version"]
        if info["hardware"]:
            ctx.meta["swu_hardware_compat"] = info["hardware"]
        if "sw-description.sig" in entries:
            ctx.meta["swu_signed"] = "signature present, not verified (the key is not in the package)"
        missing, names = [], []
        for img in info["images"]:
            ctx.check()
            fn = norm_rel(img["filename"])
            names.append(fn)
            e = entries.get(fn)
            if e is None or e.kind != "file" or not e.sha256:
                missing.append(fn)
                continue
            e.meta.update({f"swu_{k}": img[k] for k in ("device", "type", "compressed", "version") if k in img})
            if img.get("encrypted", "false").lower() == "true":
                e.meta["swu_sha256"] = "not compared (encrypted image)"
                e.meta["swu_closed"] = "encrypted: the key is not in the package"
                ctx.warn(f"swupdate: {fn} is encrypted; its bytes are not code")
            elif "sha256" in img:
                ok = img["sha256"].lower() == e.sha256
                e.meta["swu_sha256"] = "verified" if ok else f"mismatch (description {img['sha256'][:16]}...)"
                if not ok:
                    ctx.warn(f"swupdate: {fn}: sha256 does not match sw-description")
            else:
                e.meta["swu_sha256"] = "absent"
        ctx.meta["swu_images"] = names[:256]
        if missing:
            ctx.meta["swu_missing_images"] = missing[:100]
            ctx.warn(f"swupdate: {len(missing)} image(s) named in sw-description are not in the archive "
                     f"(first: {missing[0]})")


class TufMetadata(Handler):
    name = "tuf-metadata"
    magics = [(0, b"{")]
    carvable = False
    priority = 30

    def probe(self, f, offset, size):
        head = read_at(f, offset, 8192).decode("utf-8", "replace")
        if '"signed"' not in head or '"signatures"' not in head or '"_type"' not in head:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(offset)
            raw = f.read(MAX_TUF if length is None else min(length, MAX_TUF))
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError) as ex:
            raise NotThisFormat(f"not JSON: {type(ex).__name__}") from ex
        signed = doc.get("signed") if isinstance(doc, dict) else None
        sigs = doc.get("signatures") if isinstance(doc, dict) else None
        if not isinstance(signed, dict) or not isinstance(sigs, list) or not isinstance(signed.get("_type"), str):
            raise NotThisFormat("no TUF signed/signatures structure")
        role = signed["_type"].lower()
        meta = ctx.meta
        meta.update(tuf_role=role, tuf_signatures=len(sigs))
        for k, key in (("version", "tuf_version"), ("spec_version", "tuf_spec_version"), ("expires", "tuf_expires")):
            if isinstance(signed.get(k), (str, int)):
                meta[key] = signed[k]
        lines: list[str] = []
        if role == "targets" and isinstance(signed.get("targets"), dict):
            hw: set[str] = set()
            for path, t in list(signed["targets"].items())[:MAX_TARGETS]:
                if not isinstance(t, dict):
                    continue
                h = t.get("hashes") if isinstance(t.get("hashes"), dict) else {}
                custom = t.get("custom") if isinstance(t.get("custom"), dict) else {}
                ids = custom.get("hardwareIds")
                hw.update(str(x) for x in (ids if isinstance(ids, list) else []))
                lines.append("\t".join((str(path), str(t.get("length", "")), str(h.get("sha256", "")))))
            meta["tuf_targets"] = len(lines)
            if hw:
                meta["uptane_hardware_ids"] = sorted(hw)[:64]
        elif role in ("snapshot", "timestamp") and isinstance(signed.get("meta"), dict):
            for path, t in list(signed["meta"].items())[:MAX_TARGETS]:
                v = t.get("version", "") if isinstance(t, dict) else ""
                lines.append(f"{path}\tversion {v}")
            meta["tuf_meta_files"] = len(lines)
        elif role == "root" and isinstance(signed.get("roles"), dict):
            meta["tuf_roles"] = sorted(signed["roles"])[:16]
            meta["tuf_keys"] = len(signed.get("keys", {})) if isinstance(signed.get("keys"), dict) else 0
        ctx.add_file(f"{role}.txt" if role != "targets" else "targets.txt",
                     ("\n".join(lines) + "\n").encode("utf-8", "replace") if lines else b"")


HANDLERS = [SwUpdate, TufMetadata]
