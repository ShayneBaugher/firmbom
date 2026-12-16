"""Mender artifacts (``.mender``): the over-the-air update format of Yocto and embedded Linux devices.

An artifact is a tar: ``version`` (JSON ``{"format":"mender","version":N}``), ``manifest`` (``sha256  path`` lines),
optional ``manifest.sig`` / ``manifest-augment``, ``header.tar[.gz|.xz]`` (``header-info`` with the artifact name,
device types and payload types; ``headers/NNNN/type-info`` and ``meta-data``) and ``data/NNNN.tar[.gz|.xz]``
(the payload files). The members are extracted by the ordinary tar handler (this one derives from it); this handler
adds the facts and checks the manifest: the SHA-256 of ``version``, of the header archive and of every payload file
(``data/NNNN/<name>``, hashed from the decompressed inner tar) is compared with the manifest line. A signature file
is named; it is made with a key that is not in the artifact, so it is not verified.
Format: https://docs.mender.io/artifact-creation/mender-artifact-format ; checked against ``mender-artifact`` 3.x
output and its ``read`` listing.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import lzma
import tarfile
from typing import Any

from ..base import NotThisFormat, read_at
from .archives import Tar

MAX_SMALL = 1 << 20
MAX_VERIFY = 4 << 30
CHUNK = 1 << 20


def _first_member(f, offset: int) -> tuple[bytes, int] | None:
    hdr = read_at(f, offset, 512)
    if len(hdr) < 512:
        return None
    name = hdr[:100].split(b"\x00", 1)[0]
    try:
        size = int(hdr[124:136].split(b"\x00", 1)[0].strip() or b"0", 8)
    except ValueError:
        return None
    return name, size


def mender_version(f, offset: int) -> dict[str, Any] | None:
    first = _first_member(f, offset)
    if first is None or first[0] not in (b"version", b"./version") or not 0 < first[1] <= 512:
        return None
    try:
        doc = json.loads(read_at(f, offset + 512, first[1]))
    except ValueError:
        return None
    if isinstance(doc, dict) and doc.get("format") == "mender" and isinstance(doc.get("version"), int):
        return doc
    return None


def _open_stream(raw, name: str):
    """A tar stream over a (possibly compressed) member."""
    if name.endswith(".gz"):
        return tarfile.open(fileobj=gzip.GzipFile(fileobj=raw), mode="r|")
    if name.endswith((".xz", ".lzma")):
        return tarfile.open(fileobj=lzma.LZMAFile(raw), mode="r|")
    if name.endswith(".zst"):
        import zstandard
        return tarfile.open(fileobj=zstandard.ZstdDecompressor().stream_reader(raw), mode="r|")
    return tarfile.open(fileobj=raw, mode="r|")


def _sha(stream, ctx) -> str:
    h = hashlib.sha256()
    while True:
        ctx.check()
        b = stream.read(CHUNK)
        if not b:
            return h.hexdigest()
        h.update(b)


def read_artifact(src, ctx) -> dict[str, Any]:
    info: dict[str, Any] = {}
    manifest: dict[str, str] = {}
    sums: dict[str, str] = {}
    members: list[tuple[str, int]] = []
    with tarfile.open(src, "r:") as outer:
        for ti in outer:
            ctx.check()
            name = ti.name.lstrip("./")
            members.append((name, ti.size))
            if not ti.isfile():
                continue
            if name in ("version", "manifest", "manifest.sig", "manifest-augment") and ti.size <= MAX_SMALL:
                data = outer.extractfile(ti).read()
                sums[name] = hashlib.sha256(data).hexdigest()
                if name == "manifest":
                    for line in data.decode("utf-8", "replace").splitlines():
                        digest, _, path = line.partition("  ")
                        if len(digest) == 64 and path:
                            manifest[path.strip()] = digest.lower()
                elif name == "version":
                    info["format_version"] = json.loads(data).get("version")
            elif name.startswith("header.tar") and ti.size <= MAX_VERIFY:
                sums[name] = _sha(outer.extractfile(ti), ctx)
            elif name.startswith("data/") and name.count("/") == 1 and ti.size <= MAX_VERIFY:
                raw = outer.extractfile(ti)
                try:
                    with _open_stream(raw, name) as inner:
                        base = name.rsplit(".tar", 1)[0]
                        for it in inner:
                            if it.isfile():
                                sums[f"{base}/{it.name.lstrip('./')}"] = _sha(inner.extractfile(it), ctx)
                except (tarfile.TarError, OSError, EOFError, lzma.LZMAError, ImportError):
                    info.setdefault("unreadable", []).append(name)
    info["members"] = [n for n, _ in members]
    info["signed"] = "manifest.sig" in info["members"]
    info["checks"] = {}
    for path, want in sorted(manifest.items()):
        got = sums.get(path)
        info["checks"][path] = "not checked" if got is None else "verified" if got == want else "MISMATCH"
    return info


def read_header(src, ctx) -> dict[str, Any]:
    """header-info and the per-payload type-info of the header archive."""
    out: dict[str, Any] = {}
    with tarfile.open(src, "r:") as outer:
        for ti in outer:
            name = ti.name.lstrip("./")
            if not (name.startswith("header.tar") and ti.isfile() and ti.size <= MAX_SMALL):
                continue
            raw = io.BytesIO(outer.extractfile(ti).read())
            with _open_stream(raw, name) as inner:
                for it in inner:
                    ctx.check()
                    n = it.name.lstrip("./")
                    if not it.isfile() or it.size > MAX_SMALL:
                        continue
                    data = inner.extractfile(it).read()
                    try:
                        doc = json.loads(data)
                    except ValueError:
                        continue
                    if n == "header-info":
                        out["header_info"] = doc
                    elif n.endswith("/type-info"):
                        out.setdefault("type_info", {})[n.split("/")[1]] = doc
    return out


class MenderArtifact(Tar):
    name = "mender-artifact"
    fmt = "mender"
    priority = 70

    def probe(self, f, offset, size):
        m = super().probe(f, offset, size)
        if m is None or offset != 0 or mender_version(f, offset) is None:
            return None
        return self.match(offset, None)

    def extract(self, src, offset, length, ctx, m):
        super().extract(src, offset, length, ctx, m)
        if offset != 0 or (length not in (None, src.stat().st_size)):
            return
        try:
            info = read_artifact(src, ctx)
        except (tarfile.TarError, OSError, ValueError, EOFError) as exc:
            raise NotThisFormat(f"mender artifact unreadable: {exc}") from exc
        try:
            info.update(read_header(src, ctx))
        except (tarfile.TarError, OSError, ValueError, EOFError, lzma.LZMAError, ImportError):
            info["header_info_unreadable"] = True
        hi = info.get("header_info") or {}
        info["artifact_name"] = (hi.get("artifact_provides") or {}).get("artifact_name")
        info["device_types"] = (hi.get("artifact_depends") or {}).get("device_type")
        info["payload_types"] = [p.get("type") for p in hi.get("payloads", []) if isinstance(p, dict)]
        ctx.meta["mender"] = info
        for path, res in info["checks"].items():
            if res == "MISMATCH":
                ctx.warn(f"mender: the manifest checksum of {path} does not match its content")
        if info["signed"]:
            ctx.warn("mender: the artifact is signed; the signature is not verified (the key is not in the artifact)")


HANDLERS = [MenderArtifact]
