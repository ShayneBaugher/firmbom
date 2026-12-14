"""Known-file database from Alpine packages (apk-tools 2, ``.apk`` files of an ``v3.x`` release).

The same pipeline as :mod:`firmbom.knowledge.distro_pool` (Debian and Ubuntu): the repository's index names every
package file with its size and checksum, each package file is downloaded, checked against those values, learned
with :func:`firmbom.knowledge.known_files.learn_apk` and written as one part file, and the parts merge into an ordinary
``firmbom-known-files/1`` database. The index is ``APKINDEX.tar.gz``; its ``C:`` field is ``Q1`` plus the base64
SHA-1 of the package's control segment (checked, with the control's ``datahash`` SHA-256 of the data segment; the
index's ``S:`` is the file size). The index signature (``.SIGN.RSA.*`` in the tar) is not checked here, so the
trust is that of the HTTPS mirror, as for the pool packs.

Index record fields used: ``P`` package name, ``V`` version (apk ``pkgver``, e.g. ``1.2.3-r0``), ``A`` architecture,
``S`` size, ``C`` checksum, ``o`` origin (the source package).
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import os
import re
import tarfile
import zlib
from dataclasses import dataclass

MIRROR = "https://dl-cdn.alpinelinux.org/alpine"
RELEASE_VERSIONS = {"v3.18": "3.18", "v3.19": "3.19", "v3.20": "3.20", "v3.21": "3.21", "v3.22": "3.22"}


@dataclass(frozen=True)
class Item:
    name: str
    version: str
    arch: str
    origin: str
    size: int
    sha1: str          # hex SHA-1 of the package file, from the index's C: field
    repo: str
    release: str

    @property
    def filename(self) -> str:
        return f"{self.name}-{self.version}.apk"

    def url(self) -> str:
        return f"{MIRROR}/{self.release}/{self.repo}/{self.arch}/{self.filename}"


def checksum_field_sha1(c: str) -> str | None:
    """The hex SHA-1 a ``C:`` field holds (``Q1`` + base64 of the 20-byte digest); None for any other form."""
    if not c.startswith("Q1"):
        return None
    try:
        raw = base64.b64decode(c[2:], validate=True)
    except ValueError:
        return None
    return raw.hex() if len(raw) == 20 else None


def sha1_of_c(sha1_hex: str) -> str:
    """The ``C:`` field form of a hex SHA-1 (the inverse of :func:`checksum_field_sha1`)."""
    return "Q1" + base64.b64encode(bytes.fromhex(sha1_hex)).decode("ascii")


def parse_apkindex(text: str, release: str, repo: str, arch: str) -> list[Item]:
    """The package files of one APKINDEX text for one architecture (``noarch`` and other arches are left out)."""
    out: list[Item] = []
    for block in text.split("\n\n"):
        f: dict[str, str] = {}
        for line in block.splitlines():
            if len(line) > 2 and line[1] == ":":
                f[line[0]] = line[2:]
        if not f.get("P") or f.get("A") != arch or not f.get("V"):
            continue
        sha1 = checksum_field_sha1(f.get("C", ""))
        if sha1 is None or not f.get("S", "").isdigit():
            continue  # no usable checksum: the file is not taken (it could not be verified)
        out.append(Item(name=f["P"], version=f["V"], arch=arch, origin=f.get("o", f["P"]), size=int(f["S"]),
                        sha1=sha1, repo=repo, release=release))
    return out


def read_apkindex(data: bytes) -> str:
    """The APKINDEX text inside an APKINDEX.tar.gz (the first member named APKINDEX)."""
    import gzip

    raw = gzip.decompress(data)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as t:
        m = next((x for x in t.getmembers() if x.name == "APKINDEX"), None)
        if m is None:
            raise ValueError("no APKINDEX member in the index tar")
        return t.extractfile(m).read().decode("utf-8", "replace")


def gzip_bounds(path, count: int = 2) -> list[tuple[int, int]]:
    """Byte ranges of the first ``count`` gzip members of a file. An apk-tools 2 package is three of them: the
    signature, the control segment and the data segment (the last one runs to the end of the file)."""
    bounds: list[tuple[int, int]] = []
    start = 0
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    with open(path, "rb") as f:
        read_end = 0
        while len(bounds) < count:
            chunk = f.read(1 << 20)
            if not chunk:
                raise ValueError("the package ends inside a gzip member")
            chunk_base = read_end
            read_end += len(chunk)
            while True:
                d.decompress(chunk)  # the output is not kept: only where a member ends is needed
                if not d.eof:
                    break
                end = chunk_base + len(chunk) - len(d.unused_data)
                bounds.append((start, end))
                start = end
                if len(bounds) == count:
                    return bounds
                chunk = d.unused_data
                chunk_base = end
                d = zlib.decompressobj(16 + zlib.MAX_WBITS)
                if not chunk:
                    break
    return bounds


def control_info(path) -> dict[str, str]:
    """The fields of the .PKGINFO in a package's control segment (name, version, origin, datahash)."""
    (s, e), = gzip_bounds(path, 2)[1:2]
    with open(path, "rb") as f:
        f.seek(s)
        ctrl = gzip.decompress(f.read(e - s))
    with tarfile.open(fileobj=io.BytesIO(ctrl), mode="r:") as t:
        m = next((x for x in t.getmembers() if x.name.removeprefix("./") == ".PKGINFO"), None)
        if m is None:
            raise ValueError("no .PKGINFO in the control segment")
        text = t.extractfile(m).read().decode("utf-8", "replace")
    return dict(re.findall(r"(?m)^([\w.+-]+) = (.*)$", text))


def verify_package(path, item: Item) -> tuple[bool, str]:
    """(ok, reason). An apk-tools 2 index ``C:`` field is the SHA-1 of the control segment, and the control's
    ``datahash`` is the SHA-256 of the data segment; the file's size is the index's ``S:``. The three together
    cover every byte of the package."""
    size = os.path.getsize(path)
    if size != item.size:
        return False, f"{size} bytes, index lists {item.size}"
    try:
        return _verify_segments(path, item)
    except (ValueError, OSError, EOFError, zlib.error, tarfile.TarError) as e:
        return False, f"not a readable apk: {e}"


def _verify_segments(path, item: Item) -> tuple[bool, str]:
    bounds = gzip_bounds(path, 2)
    if len(bounds) < 2:
        return False, "fewer than two gzip members"
    cs, ce = bounds[1]
    h = hashlib.sha1()
    with open(path, "rb") as f:
        f.seek(cs)
        h.update(f.read(ce - cs))
    if h.hexdigest() != item.sha1:
        return False, f"control segment SHA-1 {h.hexdigest()} is not the index's {item.sha1}"
    info = control_info(path)
    want = info.get("datahash", "")
    hd = hashlib.sha256()
    with open(path, "rb") as f:
        f.seek(ce)
        for chunk in iter(lambda: f.read(1 << 20), b""):
            hd.update(chunk)
    if not want or hd.hexdigest() != want:
        return False, f"data segment SHA-256 {hd.hexdigest()} is not the control's datahash {want!r}"
    return True, ""


def annotate(db: dict, item: Item, namespace: str = "alpine") -> None:
    """Give every record of one package its namespace, architecture and source version (as the pool packs do)."""
    for part in ("files", "build_ids", "links"):
        for rec in (db.get(part) or {}).values():
            if not isinstance(rec, dict):
                continue
            for e in rec["alternatives"] if "alternatives" in rec else [rec]:
                e["namespace"] = namespace
                e["arch"] = item.arch
                e["source_version"] = item.version
