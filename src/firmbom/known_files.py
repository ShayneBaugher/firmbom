"""Known-file database: the SHA-256 of a shipped binary -> the distribution package that installs it.

Many binaries carry no release of their own (libX11, libkrb5, libpam: nothing in the file says which
version it is). A package database does say it, for the exact bytes it installed, and so does a package
file (.deb, .rpm, .ipk) for the bytes of its payload. ``build`` learns those pairs from a scan of an image
that has its package database, or of a directory of package files; ``candidates`` gives the same identity to
the same bytes in an image that has none (a product image stripped of /var/lib/dpkg, a file copied out
of its distribution). The match is on content alone, so it is exact or absent: a rebuilt or patched
binary has another hash and is left to the other detectors.

The database is a JSON document (``firmbom-known-files/1``): ``files`` maps a hex SHA-256 to
``{name, version, type, namespace, source, file}`` (``file``: the name the package installs it under).
Content that several packages or releases install (a script unchanged for years, one helper shipped by
clang-17 and clang-18) is kept as ``{"alternatives": [...]}`` and resolved per file, deterministically:
by the file's own name first, then by the release at which the same source package is identified by
other, unambiguous files of the image. What stays ambiguous after that is not used. ``links`` maps a
symlink a package installs (``path\0target``) the same way; a symlink is used only beside content of the
same source package identified exactly, which also gives its release.
"""

from __future__ import annotations

import io
import json
import re
from functools import cmp_to_key
from pathlib import Path
from typing import Any, Callable, Iterable

from .model import ORIGIN_OSS, Candidate, Evidence

FORMAT = "firmbom-known-files/1"
# package managers whose records name the package and version that own a file
PACKAGE_TYPES = frozenset({"deb", "rpm", "opkg", "apk", "alpm", "ebuild", "conda"})
# what is worth remembering: code (programs, libraries, scripts), not configuration or documentation (those
# repeat across releases)
CODE_FORMATS = frozenset({"elf", "pe", "mz", "macho", "macho-fat", "dex", "java-class", "jar", "ar", "script"})
MIN_SIZE = 256
# interpreted code: modules named by their suffix, and scripts (a "#!" line); a short entry-point script
# ("from pip._internal.cli.main import main") is still distinctive
CODE_SUFFIXES = (".py", ".pm", ".pl", ".rb", ".lua", ".tcl", ".sh", ".bash", ".php", ".js", ".mjs")
MIN_SCRIPT_SIZE = 96


def is_code(name: str, size: int, fmt: str | None = None, head: bytes = b"") -> bool:
    """Whether a file is worth recording: code of a known format, or interpreted code."""
    script = fmt == "script" or head.startswith(b"#!") or name.lower().endswith(CODE_SUFFIXES)
    if script:
        return size >= MIN_SCRIPT_SIZE
    return size >= MIN_SIZE and (fmt in CODE_FORMATS if fmt is not None else head.startswith(_CODE_MAGIC))
AMBIGUOUS = "ambiguous"   # (databases written before alternatives were kept)
MAX_ALTERNATIVES = 32
DISTRIBUTION_SHOWN = 50   # files identified by content that establish the image's distribution
TIMES_SHOWN = 8           # distinct file times (over more than a day) that show a tree keeps package build stamps
SLACK_S = 86400           # a file this much older than a release's build stamp was not made by that build


def empty() -> dict[str, Any]:
    return {"format": FORMAT, "files": {}}


def _entry(comp) -> dict[str, str] | None:
    purl = comp.purl or ""
    if not purl.startswith("pkg:") or not comp.version:
        return None
    ptype = purl[4:].split("/", 1)[0]
    if ptype not in PACKAGE_TYPES or not any(e.method.startswith(("package-db", "package-file:"))
                                             for e in comp.evidence):
        return None
    rest = purl[4:].split("@", 1)[0].split("/")
    entry = {"name": comp.name, "version": comp.version, "type": ptype}
    if len(rest) == 3:
        entry["namespace"] = rest[1]
    src = comp.properties.get("firmbom:source_package")
    if src:
        entry["source"] = src
    return entry


def build(result, db: dict[str, Any] | None = None) -> dict[str, Any]:
    """Add the package-owned code files of a scan to ``db`` (a new database when None)."""
    db = db if db is not None else empty()
    files: dict[str, Any] = db["files"]
    nodes = {n.path: n for n in result.tree.nodes if n.kind == "file"}
    links_by_path = {n.path: n for n in result.tree.nodes if n.kind == "symlink"}
    for comp in sorted(result.components, key=lambda c: (c.name, c.version or "", c.bom_ref)):
        entry = _entry(comp)
        if entry is None:
            continue
        for path in sorted(comp.files):
            ln = links_by_path.get(path)
            if ln is not None and ln.link_target:
                _add(db.setdefault("links", {}), link_key(_in_root(path), ln.link_target), entry)
                continue
            n = nodes.get(path)
            if n is None or not n.sha256 or not is_code(path.rsplit("/", 1)[-1], n.size or 0, n.fmt or ""):
                continue
            _add(files, n.sha256, entry, path.rsplit("/", 1)[-1])
    return db


PACKAGE_SUFFIXES = (".deb", ".udeb", ".ipk", ".opk", ".apk", ".rpm", ".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz")
_CODE_MAGIC = (b"\x7fELF", b"#!", b"MZ", b"!<arch>\n", b"dex\n", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
               b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")


def package_files(src: Path) -> list[Path]:
    """The Debian/opkg package files ``src`` is (a file) or directly holds (a directory of nothing but
    packages: one pool directory, an apt cache), which ``learn_package`` reads without unpacking to disk."""
    src = Path(src)
    if src.is_file():
        return [src] if src.name.lower().endswith(PACKAGE_SUFFIXES) else []
    if not src.is_dir():
        return []
    entries = sorted(src.iterdir())
    pkgs = [p for p in entries if p.is_file() and p.name.lower().endswith(PACKAGE_SUFFIXES)]
    # apt's cache also holds a lock file and a "partial" directory; anything else (other files, .rpm,
    # subdirectories) makes it a tree for the scanner
    other = [p for p in entries if p not in pkgs and p.name not in ("lock", "partial")]
    return pkgs if pkgs and not other else []


def link_key(path: str, target: str) -> str:
    """The key of a symlink a package installs: its path inside the root filesystem and its target."""
    return path.lstrip("./").lstrip("/") + "\x00" + target


def _in_root(path: str) -> str:
    """A tree path without its first component (the scanned image or directory)."""
    return path.split("/", 1)[1] if "/" in path else path


def _target(path: str, target: str) -> str:
    """The tree path a symlink at ``path`` points to (relative targets only; absolute ones are resolved from
    the root of the tree the link is in, its first path component)."""
    import posixpath
    if target.startswith("/"):
        return posixpath.normpath(path.split("/", 1)[0] + target)
    return posixpath.normpath(posixpath.join(posixpath.dirname(path), target))


def _canon(e: dict[str, Any]) -> str:
    return json.dumps(e, sort_keys=True)


def _add(files: dict[str, Any], sha: str, entry: dict[str, str], file: str | None = None) -> None:
    rec = dict(entry)
    if file:
        rec["file"] = file
    have = files.get(sha)
    if have is None:
        files[sha] = rec
        return
    if have == AMBIGUOUS:
        return
    alts = list(have["alternatives"]) if "alternatives" in have else [have]
    ident = (rec["name"], rec["version"], rec.get("file", ""))
    for i, a in enumerate(alts):
        if (a["name"], a["version"], a.get("file", "")) == ident:
            # the same package from two sources (one knows the distribution, one the source package): keep
            # the same record whatever the order they are read in
            alts[i] = min(a, rec, key=lambda e: (-len(e), _canon(e)))
            break
    else:
        alts.append(rec)
    alts.sort(key=_canon)
    files[sha] = AMBIGUOUS if len(alts) > MAX_ALTERNATIVES else alts[0] if len(alts) == 1 else {"alternatives": alts}


def _ident(e: dict[str, Any]) -> tuple:
    return (e["type"], e.get("namespace") or "", e["name"], e["version"])


def _same_time(alts: list[dict[str, Any]], mtime: Any) -> list[dict[str, Any]]:
    """The alternatives whose recorded modification time is the file's, when that leaves any (a tree whose
    times were reset matches none, and then the times decide nothing)."""
    if len({_ident(a) for a in alts}) < 2 or not isinstance(mtime, int) or mtime <= 0:
        return alts
    return [a for a in alts if a.get("mtime") == mtime] or alts


def _timed(record: Any, mtime: Any) -> bool:
    """True when the file's modification time narrowed the releases a record gives its bytes."""
    if not isinstance(record, dict) or "alternatives" not in record:
        return False
    alts = record["alternatives"]
    return len({a["version"] for a in alts}) > 1 and len(_same_time(alts, mtime)) < len(alts)


def _built_later(a: dict[str, Any], mtime: Any) -> bool:
    """The release's recorded build stamp is after the file's time: a build never stamps a file with a time
    before its own (copies and later builds only make times newer)."""
    return isinstance(mtime, int) and mtime > 0 and isinstance(a.get("mtime"), int) and a["mtime"] > mtime + SLACK_S


def resolve(record: Any, basename: str, released: dict[str, set] | None = None,
            mtime: int | None = None, times_credible: bool = False) -> dict[str, Any] | None:
    """The one package a database record gives a file named ``basename``, or None. ``released`` maps a source
    package (or package name) to the releases it is identified at elsewhere in the image; ``mtime`` is the
    file's modification time in the image, which picks among releases that installed the same bytes; with
    ``times_credible`` it also rules out releases built after it."""
    if not isinstance(record, dict):
        return None
    alts = record["alternatives"] if "alternatives" in record else [record]
    named = [a for a in alts if a.get("file") == basename]
    alts = _same_time(named or alts, mtime)
    if times_credible:
        alts = [a for a in alts if not _built_later(a, mtime)] or alts
    if len({_ident(a) for a in alts}) > 1 and released:
        alts = [a for a in alts if a["version"] in released.get(a.get("source") or a["name"], ())] or alts
    if len({_ident(a) for a in alts}) == 1:
        return min(alts, key=_canon)
    if released is not None and len({_ident(a)[:3] for a in alts}) == 1:
        # one package, several releases with these exact bytes and nothing in the image to choose: the
        # package is known, its release is not (the candidates are listed, none is picked)
        e = dict(min(alts, key=_canon), version="")
        e["versions"] = sorted({a["version"] for a in alts})
        return e
    if released is not None and len({(a["type"], a["name"]) for a in alts}) == 1:
        # the same package name in several distributions (Debian and Ubuntu ship some files byte for byte) and
        # nothing in the image says which: the package is known, its distribution and release are not
        e = dict(min(alts, key=_canon), version="", namespace="")
        e["versions"] = sorted({a["version"] for a in alts})
        e["namespaces"] = sorted({a.get("namespace") or "" for a in alts} - {""})
        e.pop("source_version", None)
        return e
    return None


# A database names the distribution of each record (namespace). When the image's files that only one distribution
# installs mostly name one, the image is taken to be that distribution, and a file several distributions install
# byte for byte is resolved among that distribution's records only.
NAMESPACE_SHOWN = 3
NAMESPACE_SHARE = 0.6
NAMESPACE_BASIS = "the image's other files are {ns}'s: of the distributions that install these bytes, {ns} is taken"


def _prefer_namespace(known: list) -> tuple[list, str | None, set]:
    """``known`` with records narrowed to the image's distribution where it is shown (see ``NAMESPACE_SHOWN``), the
    distribution (or None), and the paths whose record was narrowed."""
    votes: dict[str, int] = {}
    for _n, rec in known:
        ns = {a.get("namespace") or "" for a in _alts_of_path(rec)} - {""}
        if len(ns) == 1:
            k = ns.pop()
            votes[k] = votes.get(k, 0) + 1
    if not votes:
        return known, None, set()
    top = max(sorted(votes), key=lambda k: votes[k])
    if votes[top] < NAMESPACE_SHOWN or votes[top] < NAMESPACE_SHARE * sum(votes.values()):
        return known, None, set()
    out, narrowed = [], set()
    for n, rec in known:
        alts = _alts_of_path(rec)
        nss = {a.get("namespace") or "" for a in alts}
        if len(nss) > 1 and top in nss:
            keep = [a for a in alts if (a.get("namespace") or "") == top]
            rec = keep[0] if len(keep) == 1 else {"alternatives": keep}
            narrowed.add(n.path)
        out.append((n, rec))
    return out, top, narrowed


OTHER_FILES_BASIS = ("resolved from the package's other files in this image: their recorded releases agree on this "
                     "one")
ONE_OF_SEVERAL_BASIS = ("several releases install these bytes and no other file of this image says which: the "
                        "candidates are the releases the database records for them")
SHARED_BASIS = ("the releases every file of this package in the image records have these in common: none is "
                "singled out")
NONE_IN_COMMON = ("the package's files in this image record no release in common: the releases they record are "
                  "listed, none is named")
MIXED_ARCH = ("the package's files in this image are of several architectures: releases are not intersected across "
              "them")


def _release_order(ptype: str):
    """The distribution's own version ordering for a package type, or None (text order)."""
    from .core.vercmp import cmp_apk, cmp_dpkg
    if ptype in ("deb", "opkg"):
        return cmp_dpkg
    if ptype == "apk":
        return cmp_apk
    return None


def _sorted_releases(versions, ptype: str) -> list[str]:
    cmp = _release_order(ptype)
    # lexical presort: versions the comparator calls equal ("1.0", "1.0.0") keep one order, not set order
    return sorted(sorted(versions), key=cmp_to_key(cmp)) if cmp else sorted(versions)


def _alts_of_path(rec: Any) -> list[dict[str, Any]]:
    """The records a database entry gives (none for an entry that is not a record: ambiguous, absent)."""
    if not isinstance(rec, dict):
        return []
    return rec["alternatives"] if "alternatives" in rec else [rec]


def _shared_releases(known, arch_of: Callable | None) -> dict[tuple, dict]:
    """Per package (type, namespace, name) in this image: the releases its files have in common. Only a file whose
    record names this one package counts (a hash several packages install says nothing about each of them).
    ``inter``: the releases every such file records; ``union``: those any of them records; ``mixed``: the files
    are of more than one architecture (the database keeps none; an ELF file's machine type stands in, and
    files of no known architecture are not split), so releases are not intersected across them."""
    sets: dict[tuple, list[set]] = {}
    arches: dict[tuple, set] = {}
    for n, rec in known:
        if not isinstance(rec, dict):
            continue
        alts = rec["alternatives"] if "alternatives" in rec else [rec]
        pkgs = {_ident(a)[:3] for a in alts}
        if len(pkgs) != 1:
            continue
        pkg = pkgs.pop()
        sets.setdefault(pkg, []).append({a["version"] for a in alts})
        arches.setdefault(pkg, set()).add((arch_of(n) if arch_of else "") or "")
    out: dict[tuple, dict] = {}
    for pkg, vs in sets.items():
        out[pkg] = {"inter": set.intersection(*vs), "union": set().union(*vs),
                    "mixed": len(arches[pkg] - {""}) > 1}
    return out


def _opener(name: str, raw):
    """A decompressed stream for an archive member named ``name``; None when its compression is not supported."""
    import bz2
    import gzip
    import lzma
    n = name.lower()
    if n.endswith((".gz", ".tgz")):
        return gzip.GzipFile(fileobj=raw)
    if n.endswith((".xz", ".lzma")):
        return lzma.LZMAFile(raw)
    if n.endswith(".bz2"):
        return bz2.BZ2File(raw)
    if n.endswith(".zst"):
        try:
            import zstandard
        except ImportError:
            return None
        return zstandard.ZstdDecompressor(max_window_size=1 << 27).stream_reader(raw, read_across_frames=True)
    return raw if n.endswith(".tar") else None


class _Slice:
    """A read-only window of a file object (one member of an ar archive)."""

    def __init__(self, f, offset: int, size: int):
        self.f, self.pos, self.end = f, offset, offset + size

    def read(self, n: int = -1) -> bytes:
        left = self.end - self.pos
        n = left if n is None or n < 0 else min(n, left)
        if n <= 0:
            return b""
        self.f.seek(self.pos)
        data = self.f.read(n)
        self.pos += len(data)
        return data

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        data = self.read(len(b))
        b[:len(data)] = data
        return len(data)

    def close(self) -> None:
        self.closed = True
        self.f.close()

    closed = False

    def seekable(self) -> bool:
        return False

    def writable(self) -> bool:
        return False

    def flush(self) -> None:
        pass


def _members(f) -> list[tuple[str, int, int]]:
    """(name, offset, size) of the members of an ar archive (a .deb, an ar-style .ipk)."""
    out = []
    f.seek(0)
    if f.read(8) != b"!<arch>\n":
        return out
    pos = 8
    while True:
        f.seek(pos)
        hdr = f.read(60)
        if len(hdr) < 60 or hdr[58:60] != b"`\n":
            return out
        try:
            size = int(hdr[48:58].strip() or b"0")
        except ValueError:
            return out
        if size < 0:
            return out
        out.append((hdr[:16].decode("latin-1").strip().rstrip("/"), pos + 60, size))
        pos += 60 + size + (size & 1)


def _parts(path: Path) -> dict[str, Any]:
    """The members of a package file: name -> a function opening that member as a fresh byte stream.
    A .deb is an ar archive; an .ipk is one too, or a gzip'd tar of the same three members."""
    import gzip
    import tarfile

    with open(path, "rb") as f:
        ar = _members(f)
    if ar:
        return {name: (lambda off=off, size=size: io.BufferedReader(_Slice(open(path, "rb"), off, size)))
                for name, off, size in ar}
    with open(path, "rb") as f:
        if f.read(2) != b"\x1f\x8b":
            raise ValueError("not a Debian or opkg package (neither an ar archive nor a gzip'd tar)")

    def member(name: str):
        outer = tarfile.open(fileobj=gzip.GzipFile(filename=str(path)), mode="r|")
        for m in outer:
            if m.isfile() and m.name.lstrip("./") == name:
                return outer.extractfile(m)
        raise ValueError(f"{name} disappeared")

    with tarfile.open(fileobj=gzip.GzipFile(filename=str(path)), mode="r|") as outer:
        names = [m.name.lstrip("./") for m in outer if m.isfile()]
    return {name: (lambda name=name: member(name)) for name in names}


MAX_META = 1 << 20          # a long-name or pax header larger than this is hostile, not a file name
MAX_MEMBERS = 500_000       # members of one tar inside a package


def _capped_tarinfo():
    import tarfile

    meta = {tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, tarfile.XHDTYPE, tarfile.XGLTYPE,
            tarfile.SOLARIS_XHDTYPE}

    class Capped(tarfile.TarInfo):
        def _proc_member(self, tf):
            # tarfile reads such a header's payload into memory whole: refuse one no real package has
            if self.type in meta and self.size > MAX_META:
                raise tarfile.HeaderError(f"{self.size}-byte metadata header")
            return super()._proc_member(tf)

    return Capped


def _walk(tf):
    """The members of a streamed tar, without keeping each one (tarfile's ``members`` list grows otherwise)."""
    for i, m in enumerate(tf):
        if i >= MAX_MEMBERS:
            raise ValueError(f"more than {MAX_MEMBERS} members")
        tf.members = []
        yield m


def learn_package(path: Path, db: dict[str, Any]) -> int:
    """Record the code files of one .deb/.ipk for the package its control file names; the number of code
    files read. The package is read as a stream: nothing is unpacked to disk. ValueError when the file is
    not a readable package (wrong container, no control file, a compression this installation lacks)."""
    import hashlib
    import tarfile

    from .core.textscan import parse_paragraphs

    path = Path(path)
    if path.name.lower().endswith(".apk"):
        return learn_apk(path, db)
    if path.name.lower().endswith(".rpm"):
        from .distro_rpm import learn_rpm
        return learn_rpm(path, db)
    if path.name.lower().endswith((".pkg.tar.zst", ".pkg.tar.xz", ".pkg.tar.gz", ".pkg.tar")):
        from .distro_alpm import learn_alpm
        return learn_alpm(path, db)
    ptype = "deb" if path.name.lower().endswith((".deb", ".udeb")) else "opkg"
    parts = _parts(path)

    def tar_of(prefix: str):
        name = next((n for n in sorted(parts) if n.startswith(prefix + ".tar")), None)
        if name is None:
            raise ValueError(f"no {prefix}.tar member")
        stream = _opener(name, parts[name]())
        if stream is None:
            raise ValueError(f"{name}: compression not supported here"
                             + (" (the zstandard module is not installed)" if name.endswith(".zst") else ""))
        return tarfile.open(fileobj=stream, mode="r|", tarinfo=_capped_tarinfo())

    entry = None
    rec: dict[str, str] = {}
    control = tar_of("control")
    for m in _walk(control):
        if m.isfile() and m.name.lstrip("./") == "control":
            recs = parse_paragraphs(control.extractfile(m).read(1 << 20).decode("utf-8", "replace"))
            rec = recs[0] if recs else {}
            entry = _control_entry(rec, ptype)
            break
    if entry is None:
        raise ValueError("no control file naming a package and version")
    learned = 0
    files = db["files"]
    build_ids = db.setdefault("build_ids", {})
    debug_for = _debug_target(rec, entry)
    if debug_for:
        for bid in (rec.get("Build-Ids") or "").split():
            if _BUILD_ID.fullmatch(bid):
                _add(build_ids, bid, debug_for)
    data = tar_of("data")
    links = db.setdefault("links", {})
    for m in _walk(data):
        if debug_for and m.isfile():
            # a debug package names the build IDs of the binaries it has symbols for in its file names
            bm = _DEBUG_PATH.search(m.name)
            if bm:
                _add(build_ids, bm.group(1) + bm.group(2), debug_for)
            continue
        # each member's modification time: a release's build stamps its files with its own date
        # (SOURCE_DATE_EPOCH), so it tells apart releases whose bytes are identical
        stamped = dict(entry, mtime=int(m.mtime)) if m.mtime > 0 else entry
        if m.issym():
            _add(links, link_key(m.name, m.linkname), stamped)
            continue
        if not m.isfile() or m.size < MIN_SCRIPT_SIZE:
            continue
        fh = data.extractfile(m)
        head = fh.read(8)
        jar = head.startswith(b"PK") and m.name.lower().endswith(".jar") and m.size >= MIN_SIZE
        if not jar and not is_code(m.name, m.size, head=head):
            continue
        h = hashlib.sha256(head)
        first = b""
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            if not first:
                first = chunk
            h.update(chunk)
        _add(files, h.hexdigest(), stamped, m.name.rsplit("/", 1)[-1])
        if head.startswith(b"\x7fELF"):
            bid = elf_build_id(head + first)
            if bid:
                _add(build_ids, bid, entry)
        learned += 1
    return learned


def apk_segments(data: bytes) -> list[tuple[int, int]]:
    """(start, end) byte ranges of the gzip members an Alpine .apk (v2) is made of: signature (when signed),
    control (.PKGINFO), data. ValueError when the file is not a series of gzip members."""
    import zlib
    out = []
    pos = 0
    step = 1 << 20
    while pos < len(data):
        if data[pos:pos + 2] != b"\x1f\x8b":
            raise ValueError("not an .apk (v2): no gzip member at offset %d" % pos)
        d = zlib.decompressobj(wbits=31)
        i = pos
        end = None
        while end is None:
            if i >= len(data):
                raise ValueError("truncated gzip member")
            chunk = data[i:i + step]
            d.decompress(chunk, 1 << 24)  # the output is not needed: only where the member ends
            while d.unconsumed_tail and not d.eof:
                d.decompress(d.unconsumed_tail, 1 << 24)
            i += len(chunk)
            if d.eof:
                # unused_data is the part of this chunk after the member
                end = i - len(d.unused_data)
        out.append((pos, end))
        pos = end
    return out


def apk_control_checksum(data: bytes) -> str | None:
    """The checksum an APKINDEX records for this package (``C:``): "Q1" + base64 SHA-1 of the gzip member that
    holds .PKGINFO (the control segment, whose tar starts with it)."""
    import base64
    import hashlib
    import zlib
    for start, end in apk_segments(data):
        head = zlib.decompressobj(wbits=31).decompress(data[start:end], 1 << 16)
        if _first_tar_name(head) == ".PKGINFO":
            return "Q1" + base64.b64encode(hashlib.sha1(data[start:end]).digest()).decode()
    return None


def _first_tar_name(head: bytes) -> str | None:
    """The name of the first regular member of a tar's first bytes, past pax and GNU long-name headers."""
    pos = 0
    while pos + 512 <= len(head):
        hdr = head[pos:pos + 512]
        if not any(hdr):
            return None
        try:
            size = int(hdr[124:136].split(b"\x00", 1)[0].strip() or b"0", 8)
        except ValueError:
            return None
        if hdr[156:157] in (b"x", b"g", b"L", b"K"):
            pos += 512 + (size + 511) // 512 * 512
            continue
        return _member_name(hdr[:100].split(b"\x00", 1)[0].decode("utf-8", "replace")) or None
    return None


def _member_name(name: str) -> str:
    """A tar member name without a leading "./" or "/" (a leading dot of the name itself stays: .PKGINFO)."""
    while name.startswith("./"):
        name = name[2:]
    return name.lstrip("/")


def _pkginfo(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if line.startswith("#") or " = " not in line:
            continue
        k, _, v = line.partition(" = ")
        out.setdefault(k.strip(), v.strip())
    return out


def _apk_entry(info: dict[str, str], namespace: str = "alpine") -> dict[str, str] | None:
    """The package and version an Alpine .PKGINFO names (``pkgname``, ``pkgver``, ``origin``, ``arch``)."""
    if not (info.get("pkgname") and info.get("pkgver")):
        return None
    entry = {"name": info["pkgname"], "version": info["pkgver"], "type": "apk", "namespace": namespace}
    origin = info.get("origin", "")
    if origin and origin != info["pkgname"]:
        entry["source"] = origin
    if info.get("arch"):
        entry["arch"] = info["arch"]
    return entry


def learn_apk(path: Path, db: dict[str, Any], namespace: str = "alpine") -> int:
    """Record the code files of one Alpine .apk (apk-tools 2: gzip members whose tar stream starts with
    ``.PKGINFO``, which names the package and version) for that package. Read as a stream, like
    :func:`learn_package`; the number of code files read. ValueError when the file is not gzip or has no .PKGINFO
    before its files."""
    import gzip
    import hashlib
    import tarfile

    path = Path(path)
    files = db["files"]
    build_ids = db.setdefault("build_ids", {})
    links = db.setdefault("links", {})
    entry: dict[str, str] | None = None
    learned = 0
    # gzip reads concatenated members as one stream; the segments' tars read as one tar (ignore_zeros: a segment
    # may end with end blocks): signature files, then .PKGINFO, then the payload
    with gzip.open(path, "rb") as g, tarfile.open(fileobj=g, mode="r|", ignore_zeros=True,
                                                  tarinfo=_capped_tarinfo()) as tf:
        for m in _walk(tf):
            name = _member_name(m.name)
            if name == ".PKGINFO":
                entry = _apk_entry(_pkginfo(tf.extractfile(m).read(1 << 20).decode("utf-8", "replace")), namespace)
                if entry is None:
                    raise ValueError(".PKGINFO names no pkgname and pkgver")
                continue
            if name.split("/", 1)[0].startswith("."):
                continue  # the signature segment (.SIGN.*) and package scripts (.pre-install): not package files
            if entry is None:
                raise ValueError("no .PKGINFO before the files of the package: not an .apk (v2)")
            if m.isdir():
                continue
            stamped = dict(entry, mtime=int(m.mtime)) if m.mtime > 0 else entry
            if m.issym():
                _add(links, link_key(name, m.linkname), stamped)
                continue
            if not m.isfile() or m.size < MIN_SCRIPT_SIZE:
                continue
            fh = tf.extractfile(m)
            head = fh.read(8)
            if not is_code(name, m.size, head=head):
                continue
            h = hashlib.sha256(head)
            first = b""
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                if not first:
                    first = chunk
                h.update(chunk)
            _add(files, h.hexdigest(), stamped, name.rsplit("/", 1)[-1])
            if head.startswith(b"\x7fELF"):
                bid = elf_build_id(head + first)
                if bid:
                    _add(build_ids, bid, entry)
            learned += 1
    if entry is None:
        raise ValueError("no .PKGINFO in the package: not an .apk (v2)")
    return learned
_BUILD_ID = re.compile(r"[0-9a-f]{16,128}")
_DEBUG_PATH = re.compile(r"/usr/lib/debug/\.build-id/([0-9a-f]{2})/([0-9a-f]{14,126})\.debug$")
# the GNU build-ID note: namesz 4, descsz, type NT_GNU_BUILD_ID (3), "GNU\0" (little- or big-endian)
_NOTE_LE = re.compile(rb"\x04\x00\x00\x00([\x08-\x40])\x00\x00\x00\x03\x00\x00\x00GNU\x00", re.S)
_NOTE_BE = re.compile(rb"\x00\x00\x00\x04\x00\x00\x00([\x08-\x40])\x00\x00\x00\x03GNU\x00", re.S)


def elf_build_id(data: bytes) -> str | None:
    """The GNU build ID of an ELF file from its first bytes (the note sits in the first loadable segment)."""
    m = (_NOTE_BE if data[5:6] == b"\x02" else _NOTE_LE).search(data, 0, 1 << 20)
    if not m:
        return None
    n = m.group(1)[0]
    return data[m.end():m.end() + n].hex() if m.end() + n <= len(data) else None


def _control_entry(rec: dict[str, str], ptype: str) -> dict[str, str] | None:
    if not (rec.get("Package") and rec.get("Version")):
        return None
    entry = {"name": rec["Package"], "version": rec["Version"], "type": ptype}
    # Debian: "Source: krb5 (1.20.1-2)"; opkg: "Source: feeds/base/package/libs/wolfssl", the source tree
    src = (rec.get("Source") or "").split(" ")[0].rstrip("/").rsplit("/", 1)[-1]
    if src and src != rec["Package"]:
        entry["source"] = src
    return entry


def _debug_target(rec: dict[str, str], entry: dict[str, str]) -> dict[str, str] | None:
    """For a debug package (foo-dbgsym, foo-dbg): the package whose binaries it has symbols for. A -dbgsym
    package is named after its binary package; a hand-made -dbg one is when that package is one it depends
    on at the same version; otherwise it may cover several of its source's packages and names the source."""
    name = entry["name"]
    if not (name.endswith("-dbgsym") or name.endswith("-dbg")):
        return None
    base = re.sub(r"-dbg(?:sym)?$", "", name)
    same = [d.strip().split(" ", 1)[0].split(":", 1)[0] for d in (rec.get("Depends") or "").split(",")
            if re.search(r"\(\s*=\s*" + re.escape(entry["version"]) + r"\s*\)", d)]
    if name.endswith("-dbgsym") or base in same:
        target = base
    else:
        # libkrb5-dbg holds the symbols of libkrb5-3, libgssapi-krb5-2, libk5crypto3...: which one a build ID
        # is, it does not say (even when it depends on one of them only): the source package is named
        target = entry.get("source") or base
    out = dict(entry, name=target)
    if out.get("source") == target:
        out.pop("source")
    return out


def is_package_index(path: Path) -> bool:
    """A distribution's Packages index (plain, .gz or .xz): paragraphs that start with "Package: "."""
    try:
        with _open_index(path) as f:
            return f.read(9) == b"Package: "
    except (OSError, ValueError, EOFError):
        return False


def _open_index(path: Path):
    import gzip
    import lzma
    raw = Path(path).open("rb")
    head = raw.read(6)
    raw.seek(0)
    if head.startswith(b"\x1f\x8b"):
        return gzip.GzipFile(fileobj=raw)
    if head.startswith(b"\xfd7zXZ"):
        return lzma.LZMAFile(raw)
    return raw


def learn_index(path: Path, db: dict[str, Any]) -> int:
    """Record the build IDs a Packages index of debug packages lists (their Build-Ids field); the number of
    build IDs read. Nothing is downloaded: the index names every build of the release it describes."""
    from .core.textscan import parse_paragraphs

    build_ids = db.setdefault("build_ids", {})
    n = 0
    with _open_index(path) as f:
        text = f.read(1 << 31).decode("utf-8", "replace")
    for rec in parse_paragraphs(text):
        entry = _control_entry(rec, "deb")
        target = _debug_target(rec, entry) if entry else None
        if not target:
            continue
        for bid in (rec.get("Build-Ids") or "").split():
            if _BUILD_ID.fullmatch(bid):
                _add(build_ids, bid, target)
                n += 1
    return n


def merge(db: dict[str, Any], other: dict[str, Any]) -> dict[str, Any]:
    """Add the entries of ``other`` to ``db``; a hash they give to different packages becomes ambiguous."""
    for sha, entry in other["files"].items():
        if not isinstance(entry, dict):
            db["files"][sha] = AMBIGUOUS
            continue
        for alt in entry["alternatives"] if "alternatives" in entry else [entry]:
            _add(db["files"], sha, alt)
    for part in ("links", "build_ids"):
        for key, entry in (other.get(part) or {}).items():
            if not isinstance(entry, dict):
                db.setdefault(part, {})[key] = AMBIGUOUS
                continue
            for alt in entry["alternatives"] if "alternatives" in entry else [entry]:
                _add(db.setdefault(part, {}), key, alt)
    _merge_distribution(db, other)
    return db


def _merge_distribution(db: dict[str, Any], other: dict[str, Any]) -> None:
    """The release the merged database describes (K5): the one its parts state, when they state the same release
    (a part that states none adds packages of no stated release and changes nothing). Parts of two releases
    describe no single release: the record becomes ``{"mixed": True}`` and stays so. Architectures that differ
    leave the architecture empty."""
    od = other.get("distribution")
    cur = db.get("distribution")
    if not od or (cur and cur.get("mixed")):
        return
    if od.get("mixed"):
        db["distribution"] = {"mixed": True}
    elif not cur:
        db["distribution"] = dict(od)
    elif any(cur.get(k) != od.get(k) for k in ("namespace", "release", "version")):
        db["distribution"] = {"mixed": True}
    elif cur.get("arch") != od.get("arch"):
        db["distribution"] = {**cur, "arch": ""}


def save(path: Path, db: dict[str, Any]) -> None:
    doc = {"format": FORMAT, "files": {k: db["files"][k] for k in sorted(db["files"])}}
    for part in ("links", "build_ids"):
        if db.get(part):
            doc[part] = {k: db[part][k] for k in sorted(db[part])}
    if db.get("distribution"):
        # which release the packages are (K5): {"namespace", "release", "version", "arch"}; a pack has one
        doc["distribution"] = db["distribution"]
    Path(path).write_text(json.dumps(doc, indent=0, sort_keys=True), encoding="utf-8", newline="\n")


def shipped_index(db: dict[str, Any]) -> dict[str, set[str]]:
    """Source package -> the source versions the database's packages were built as (K5: what a release ships).

    A record names its source package by ``source`` (the binary name when it has none) and its source version by
    ``source_version`` (its own version when that is absent). Ambiguous entries carry no record and count for nothing."""
    out: dict[str, set[str]] = {}
    for part in ("files", "links", "build_ids"):
        for entry in (db.get(part) or {}).values():
            if not isinstance(entry, dict):
                continue
            for rec in entry["alternatives"] if "alternatives" in entry else [entry]:
                if not isinstance(rec, dict) or not rec.get("name"):
                    continue
                src = (rec.get("source") or rec["name"]).lower()
                out.setdefault(src, set()).add(rec.get("source_version") or rec.get("version") or "")
    for vs in out.values():
        vs.discard("")
    return {k: v for k, v in out.items() if v}


def load(path: Path) -> dict[str, Any]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or not isinstance(doc.get("files"), dict):
        raise ValueError(f"{path}: not a {FORMAT} document")
    def valid(e: Any) -> bool:
        return isinstance(e, dict) and all(isinstance(e.get(k), str) and e[k] for k in ("name", "version", "type"))

    for part in ("links", "build_ids"):
        if not isinstance(doc.get(part, {}), dict):
            raise ValueError(f"{path}: {part} is not a mapping")
    for sha, entry in [*doc["files"].items(), *doc.get("links", {}).items(), *doc.get("build_ids", {}).items()]:
        alts = entry.get("alternatives") if isinstance(entry, dict) and "alternatives" in entry else [entry]
        if entry != AMBIGUOUS and not (isinstance(alts, list) and alts and all(valid(a) for a in alts)):
            raise ValueError(f"{path}: entry {sha[:16]} has no name, version and type")
    return doc


def candidates(nodes: Iterable, db: dict[str, Any], link_nodes: Iterable | None = None,
               build_id_of: dict[str, str] | None = None, arch_of: Callable | None = None) -> list[Candidate]:
    """Owning candidates for the files whose content (or, for ELF files, build ID: ``build_id_of`` maps a
    file's sha256 to it) the database knows. ``arch_of`` maps a node to its architecture ("" when unknown)."""
    files = db["files"]
    by_bid = db.get("build_ids") or {}
    build_id_of = build_id_of or {}
    nodes = list(nodes)
    groups: dict[tuple, tuple[dict, list]] = {}

    def record(n):
        if n.sha256 in files:
            return files[n.sha256]
        return by_bid.get(build_id_of.get(n.sha256, ""))

    known = [(n, rec) for n in sorted(nodes, key=lambda n: n.path) if n.sha256 for rec in [record(n)] if rec is not None]
    # which lookup justified each file: its content hash, its ELF build ID, or (below) the symlink it is
    matched: dict[str, tuple[str, str]] = {
        n.path: ("sha256", n.sha256) if n.sha256 in files else ("build-id", build_id_of.get(n.sha256, ""))
        for n, _ in known}
    known, image_ns, ns_narrowed = _prefer_namespace(known)
    # first the files whose content one package and release installs; the releases they show decide the rest
    released: dict[str, set] = {}
    later = []
    def mtime(n) -> int | None:
        return (n.meta or {}).get("mtime") if hasattr(n, "meta") else None

    rec_of: dict[str, Any] = {n.path: rec for n, rec in known}
    link_nodes = sorted(link_nodes or (), key=lambda n: n.path)
    # The tree keeps the times package builds stamp: many distinct times over more than a day (a tree whose
    # times were reset has one; a fresh copy has the seconds it took). Then a file whose time is not the
    # recorded stamp of the release its bytes name was installed from another build of the same bytes.
    stamped = {m for n in [*nodes, *link_nodes] for m in [mtime(n)] if isinstance(m, int) and m > 0}
    times_kept = len(stamped) >= TIMES_SHOWN and max(stamped) - min(stamped) > 86400

    def stamps(n, key: tuple) -> set:
        rec = rec_of.get(n.path)
        alts = (rec.get("alternatives") or [rec]) if isinstance(rec, dict) else []
        return {a["mtime"] for a in alts if _ident(a)[:3] == key[:3] and (not key[3] or a["version"] == key[3])
                and isinstance(a.get("mtime"), int)}

    # A tree stamped with one time (OpenWrt's squashfs: the image build) still dates itself: a file older than a
    # release's build was not made by it. Trusted only when the image's known files mostly agree with some
    # recorded build; a fixed constant older than the packages (Yocto's 2018 rootfs default) does not.
    def alts_of(rec) -> list:
        return (rec.get("alternatives") or [rec]) if isinstance(rec, dict) else []

    def dated(n, rec) -> bool | None:  # True: some recorded build could have made it; False: all are later
        s = [a for a in alts_of(rec) if isinstance(a.get("mtime"), int)]
        m = mtime(n)
        if not s or not isinstance(m, int) or m <= 0:
            return None
        return any(not _built_later(a, m) for a in s)

    votes = [v for n, rec in known for v in [dated(n, rec)] if v is not None]
    times_credible = votes.count(True) > votes.count(False)

    def contradicted(key: tuple, found: list) -> bool:
        """No file of the group carries its release's stamp, and some carry another time; or (times credible)
        every dated file of it is older than its release's build."""
        checks = [(mtime(n), s) for n in found for s in [stamps(n, key)] if s and isinstance(mtime(n), int)]
        if times_kept and checks and not any(m in s for m, s in checks):
            return True
        return times_credible and bool(checks) and all(m + SLACK_S < min(s) for m, s in checks)

    for n, rec in known:
        entry = resolve(rec, n.path.rsplit("/", 1)[-1], mtime=mtime(n), times_credible=times_credible)
        if entry is None:
            later.append((n, rec))
            continue
        groups.setdefault(_ident(entry), (entry, []))[1].append(n)
    for key, (entry, found) in groups.items():  # a release the file times contradict decides nothing else
        if not contradicted(key, found):
            released.setdefault(entry.get("source") or entry["name"], set()).add(entry["version"])
    from_others: set[tuple] = set()  # releases picked because the image's other files identify them
    for n, rec in later:
        entry = resolve(rec, n.path.rsplit("/", 1)[-1], released or {}, mtime=mtime(n),
                        times_credible=times_credible)
        if entry is not None:
            groups.setdefault(_ident(entry), (entry, []))[1].append(n)
            if entry["version"] and len(alts_of(rec)) > 1 and not _timed(rec, mtime(n)):
                from_others.add(_ident(entry))  # (a release the file times picked says so itself)
    # a symlink a package installs ("usr/bin/gcc-13" -> "x86_64-linux-gnu-gcc-13") names the package only
    # beside content of the same source package identified exactly: then the release is that one too
    # ... or, for a package whose source ships no content (clang, llvm, golang-go from the "-defaults"
    # sources), when the symlink points at a file identified here and the database knows one release of it
    # A symlink whose target is not in the image (a trimmed tree) still counts when the image is shown to be
    # that distribution: many of its files identified by content from the same kind of database.
    links = db.get("links") or {}
    by_type: dict[str, int] = {}
    for (ptype, *_), (_, found) in groups.items():
        by_type[ptype] = by_type.get(ptype, 0) + len(found)
    identified = {n.path for _, found in groups.values() for n in found}
    pending = []
    for n in link_nodes:
        parts = n.path.split("/")
        rec = next((links[k] for i in range(1, len(parts))
                    for k in [link_key("/".join(parts[i:]), n.link_target or "")] if k in links), None)
        alts = _alts_of_path(rec)  # none for an entry that is not a record (an ambiguous link names nothing)
        if alts:
            rec_of[n.path] = rec
            pending.append((n, _same_time(alts, mtime(n))))
    while pending:  # until no symlink is added: a link to a link (lld -> lld-18 -> ../lib/llvm-18/bin/lld)
        left = []
        for n, alts in pending:
            same_build = [a for a in alts if a["version"] in released.get(a.get("source") or a["name"], ())]
            one = len({_ident(a) for a in alts}) == 1
            if len({_ident(a) for a in same_build}) == 1:
                entry = min(same_build, key=_canon)
            elif one and (_target(n.path, n.link_target or "") in identified
                          or by_type.get(alts[0]["type"], 0) >= DISTRIBUTION_SHOWN):
                entry = min(alts, key=_canon)
            else:
                left.append((n, alts))
                continue
            groups.setdefault(_ident(entry), (entry, []))[1].append(n)
            identified.add(n.path)
            matched[n.path] = ("link", f"{n.path} -> {n.link_target or ''}")
        if len(left) == len(pending):
            break
        pending = left
    shared = _shared_releases(known, arch_of)
    out: list[Candidate] = []
    for key in sorted(groups):
        entry, found = groups[key]
        found.sort(key=lambda n: n.path)
        props = {"firmbom:identity_basis": "known-file hash",
                 # the database keys that actually matched (a build ID or a symlink is not a content match)
                 "firmbom:known_file_keys": ", ".join(sorted({matched.get(n.path, ("sha256", ""))[0]
                                                              for n in found}))}
        if image_ns and any(n.path in ns_narrowed for n in found):
            props["firmbom:namespace_basis"] = NAMESPACE_BASIS.format(ns=image_ns)
        if entry.get("namespaces"):
            props["firmbom:namespace_candidates"] = ", ".join(entry["namespaces"])
        if any(_timed(rec_of.get(n.path), mtime(n)) for n in found):
            props["firmbom:release_basis"] = "file modification times match this release's build"
        if entry.get("source"):
            props["firmbom:source_package"] = entry["source"]
        version = entry["version"] or None
        if contradicted(key, found):
            # the bytes are this package's, the build is not one the database records: no release is named
            version = None
            props["firmbom:release_basis"] = ("file modification times match no recorded build of these bytes: "
                                              "a release the database does not have")
            props["firmbom:recorded_versions"] = ", ".join(sorted({a["version"] for n in found for a in (
                rec_of[n.path].get("alternatives") or [rec_of[n.path]]) if _ident(a)[:3] == key[:3]})[:20])
        elif version and key in from_others:
            props["firmbom:version_basis"] = OTHER_FILES_BASIS
        elif not version and entry.get("namespaces"):
            # (a package of several distributions: their releases are listed, not intersected)
            ordered = sorted(set(entry.get("versions") or ()))
            props["firmbom:version_basis"] = ONE_OF_SEVERAL_BASIS
            if ordered:
                props["firmbom:version_candidates"] = ", ".join(ordered)
                props["firmbom:possible_versions"] = ", ".join(ordered)  # whole: the matcher abstains on long lists
        elif not version:
            # several releases with these bytes and nothing picks one: the image's files of this package, each
            # with its own recorded releases, decide what they have in common (one release names it)
            info = shared.get(key[:3])
            if info is not None and not info["mixed"] and len(info["inter"]) == 1:
                version = next(iter(info["inter"]))
                props["firmbom:version_basis"] = OTHER_FILES_BASIS
            else:
                if info is None or info["mixed"]:
                    # the releases the group's own files record (each file's, not the first one's)
                    versions = {a["version"] for n in found for a in _alts_of_path(rec_of.get(n.path))
                                if _ident(a)[:3] == key[:3]}
                    if info is not None:
                        props["firmbom:version_note"] = MIXED_ARCH
                    props["firmbom:version_basis"] = ONE_OF_SEVERAL_BASIS
                elif info["inter"]:
                    versions = info["inter"]
                    props["firmbom:version_basis"] = SHARED_BASIS
                else:
                    versions = info["union"]
                    props["firmbom:version_note"] = NONE_IN_COMMON
                    props["firmbom:version_basis"] = ONE_OF_SEVERAL_BASIS
                ordered = _sorted_releases(versions, entry["type"])
                if ordered:
                    props["firmbom:version_candidates"] = ", ".join(ordered)
                    props["firmbom:possible_versions"] = ", ".join(ordered)  # whole: the matcher abstains on long lists
                    if len(ordered) > 1:
                        props["firmbom:version_range"] = f"{ordered[0]} – {ordered[-1]}"
        if version and version == entry["version"] and entry.get("source_version") and entry.get("source"):
            props["firmbom:source_version"] = entry["source_version"]
        out.append(Candidate(
            name=entry["name"], version=version, type="library", origin=ORIGIN_OSS,
            purl_type=entry["type"], namespace=entry.get("namespace") or None,
            files=[n.path for n in found], owns_files=True,
            # the key the package's own ELF note (.note.package) gives it: one component however it is known
            group_key=f"pkg:{entry['type']}:{entry['name']}",
            evidence=[_key_evidence(n, matched.get(n.path, ("sha256", n.sha256))) for n in found[:5]],
            properties=props))
    return out


_KEY_TEXT = {"sha256": "file content (SHA-256) recorded for this package in the known-file database",
             "build-id": "ELF build ID recorded for this package in the known-file database (the file's bytes are "
                         "not recorded: the build matches, the content is not compared)",
             "link": "symlink (path and target) recorded for this package in the known-file database"}


def _key_evidence(n, key: tuple[str, str]) -> Evidence:
    """One file's evidence, naming the database key that matched and, apart from it, the measured file hash."""
    kind, value = key
    if kind == "sha256":
        quote = f"sha256:{value}"
    elif kind == "build-id":
        quote = f"build-id:{value}" + (f"; measured sha256:{n.sha256}" if n.sha256 else "")
    else:
        quote = f"symlink {value}"
    return Evidence("known-file", _KEY_TEXT[kind], n.path, quote, 0.9 if kind != "link" else 0.7)


# --- what a known-file claim may add to what the scan already knows ---------------------------------------------
# A hash match says "these bytes are in package P of some distribution". Beside what the image itself states that is
# a weaker thing: the image's own package database says which package owns a file and at which release, its
# os-release says the distribution, and a name already identified is not a second component. ``reconcile_claims``
# applies those four rules to the candidates ``candidates`` returned, before composition.
NATIVE_FORMATS = CODE_FORMATS - {"script"}   # programs and libraries (not interpreted code)
# files that projects bundle by copy (a jQuery plugin ships inside dozens of packages): one or two of them are no
# evidence of the package that happens to be in the database
WEB_ASSET_SUFFIXES = (".js", ".mjs", ".css", ".map", ".html", ".htm", ".json", ".svg")
MIN_ASSET_FILES = 3       # a claim made only of web assets (no program, library or symlink) needs at least this many
# the package ecosystem (purl type) a distribution's os-release ID (or ID_LIKE) belongs to
ECOSYSTEM_OF_ID = {
    **dict.fromkeys(("debian", "ubuntu", "raspbian", "kali", "linuxmint", "devuan", "pop", "neon", "deepin"), "deb"),
    **dict.fromkeys(("alpine", "postmarketos", "wolfi", "chimera"), "apk"),
    **dict.fromkeys(("fedora", "rhel", "centos", "rocky", "almalinux", "ol", "amzn", "opensuse", "opensuse-leap",
                     "opensuse-tumbleweed", "sles", "suse", "mageia", "photon", "azurelinux", "mariner"), "rpm"),
    **dict.fromkeys(("arch", "archarm", "manjaro", "endeavouros", "cachyos"), "alpm"),
    "openwrt": "opkg", "gentoo": "ebuild",
}
DISTRO_TYPES = frozenset(ECOSYSTEM_OF_ID.values())  # the purl types rule 1 compares (not npm, pypi, generic, ...)
# files whose presence states the ecosystem when there is no os-release
ECOSYSTEM_FILES = (("/etc/debian_version", "deb"), ("/etc/alpine-release", "apk"), ("/etc/openwrt_release", "opkg"),
                   ("/etc/arch-release", "alpm"), ("/etc/redhat-release", "rpm"), ("/etc/gentoo-release", "ebuild"))


def image_ecosystems(view, others: Iterable[Candidate]) -> set[str]:
    """The package ecosystems (purl types) the image itself shows: those of the package databases found in it and
    those its os-release (ID, ID_LIKE) or release files name. Empty when the image shows none."""
    from .analyze.detectors._util import SMALL_LIMIT, detection_roots, is_file, parse_kv, read_text
    out = {c.purl_type for c in others if c.purl_type and _from_package_db(c)}
    for root in detection_roots(view):
        for path in ("/etc/os-release", "/usr/lib/os-release"):
            text = read_text(root, path, SMALL_LIMIT)
            if text is None:
                continue
            kv = parse_kv(text)
            for ident in [(kv.get("ID") or ""), *(kv.get("ID_LIKE") or "").split()]:
                eco = ECOSYSTEM_OF_ID.get(ident.strip().lower())
                if eco:
                    out.add(eco)
            break
        out.update(eco for path, eco in ECOSYSTEM_FILES if is_file(root, path))
    return out


def _from_package_db(c: Candidate) -> bool:
    return any(e.method.startswith("package-db") for e in c.evidence)


def _norm_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower().strip())


def _claim_files_kept(c: Candidate, keep: set[str]) -> None:
    c.files = [f for f in c.files if f in keep]
    c.evidence = [e for e in c.evidence if e.location in keep]
    if c.files and not c.evidence:  # (the evidence listed only the first files)
        c.evidence = [Evidence("known-file", "file content recorded for this package in the known-file database",
                               c.files[0], None, 0.9)]


def reconcile_claims(claims: list[Candidate], others: Iterable[Candidate], *, ecosystems: set[str],
                     native: set[str], symlinks: set[str]) -> tuple[list[Candidate], dict[str, list[str]]]:
    """The known-file ``claims`` that stand beside what the scan already holds (``others``: the package databases'
    and detectors' candidates). Returns the claims that remain and, per rule, the claims it removed or folded.

    1. Distribution: when the image shows its package ecosystems (``ecosystems``: database, os-release), a claim of
       another ecosystem (an apk claim on a Debian image) is dropped.
    2. Ownership: a file a package database of the image lists belongs to the package it lists it for; a claim of
       another package takes no part in it. A claim left with no file is dropped.
    3. Named already: a claim for a package name (compared by normalised name, whatever the purl namespace) that the
       scan already holds is evidence of that component and no component of its own: any claim, for a package a
       package database lists; a version-less claim with no program or library of its own (a helper script), for
       a package a detector names with a version. (A claim with a program or library may be a second copy of
       it, as with two BusyBox binaries: that stays a component for the composer to weigh.) The claim's files and
       packs are recorded on the component as ``pack-claim`` evidence.
    4. Weak: a claim made only of web assets (``WEB_ASSET_SUFFIXES``), with no program, library or symlink of its
       package, and fewer than ``MIN_ASSET_FILES`` of them, is no component: projects bundle such files by copy.
       Scripts and other code of a package still name it."""
    others = list(others)
    owner_of: dict[str, Candidate] = {}
    for o in others:
        if o.owns_files and _from_package_db(o):
            for f in o.files:
                owner_of.setdefault(f, o)
    named: dict[str, list[Candidate]] = {}
    for o in others:
        if o.version or _from_package_db(o):
            named.setdefault(_norm_name(o.name), []).append(o)
    log: dict[str, list[str]] = {}

    def note(rule: str, c: Candidate) -> None:
        log.setdefault(rule, []).append(f"{c.purl_type}/{c.name}")

    def fold(owner: Candidate, c: Candidate, files: list[str]) -> None:
        packs = c.properties.get("firmbom:kb_pack", "")
        owner.evidence.append(Evidence(
            "pack-claim", f"{len(files)} file(s) also match known-file records of {c.name}"
                          + (f" ({packs})" if packs else ""), files[0] if files else None, None, 0.3))
        if packs:
            have = [p for p in owner.properties.get("firmbom:kb_pack", "").split(", ") if p]
            owner.properties["firmbom:kb_pack"] = ", ".join(sorted({*have, *packs.split(", ")}))

    kept: list[Candidate] = []
    for c in claims:
        # (only distribution package types compete: an npm or pypi claim is no claim about the distribution)
        if ecosystems and c.purl_type in DISTRO_TYPES and c.purl_type not in ecosystems:
            note("another-distribution", c)
            continue
        norm = _norm_name(c.name)
        # 2: files a package database assigns
        mine = [f for f in c.files if f not in owner_of or _norm_name(owner_of[f].name) == norm]
        same_owner = [f for f in c.files if f in owner_of and _norm_name(owner_of[f].name) == norm]
        if same_owner:
            fold(owner_of[same_owner[0]], c, same_owner)
        if len(mine) < len(c.files) or same_owner:
            _claim_files_kept(c, set(mine) - set(same_owner))
        if not c.files:
            note("named-already" if same_owner else "owned-by-other-package", c)
            continue
        # 3: a name the scan already holds
        has_program = any(f in native for f in c.files)
        owners = [o for o in named.get(norm, ()) if o.purl_type in (c.purl_type, "generic", None)
                  and (_from_package_db(o) or (not c.version and not has_program))]
        if owners:
            fold(owners[0], c, c.files)
            note("named-already", c)
            continue
        # 4: only web assets, and few: bundled copies say nothing about the package
        if not has_program and not any(f in symlinks for f in c.files) and len(c.files) < MIN_ASSET_FILES \
                and all(f.lower().endswith(WEB_ASSET_SUFFIXES) for f in c.files):
            note("weak", c)
            continue
        kept.append(c)
    return kept, log
