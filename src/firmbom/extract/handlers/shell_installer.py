"""Shell-script installers: a script header followed by an appended archive (makeself ``.run`` / ``.sh`` / ``.bin``,
Java installers such as InstallAnywhere, install4j and BitRock that wrap a zip/7z/LZMA payload).

makeself states the payload start as ``skip="N"`` (a line number) or ``offset=`head -n N ...```, and its size in
``filesizes="..."``; the payload is gzip, bzip2, xz, zstd, lzma, lz4 or a plain tar. Other scripts are searched
for an archive signature after the last text line of the header. The payload becomes ``payload.<ext>`` and is
unpacked by the engine; the label (``label="..."``) and compression are metadata. Installers whose payload is
not an archive the code can identify are reported and the script kept.
"""

from __future__ import annotations

import re

from ..base import Handler, NotThisFormat, read_at

HEAD = 256 << 10
SIGS = [(b"\x1f\x8b\x08", "gz"), (b"BZh", "bz2"), (b"\xfd7zXZ\0", "xz"), (b"\x28\xb5\x2f\xfd", "zst"),
        (b"7z\xbc\xaf\x27\x1c", "7z"), (b"PK\x03\x04", "zip"), (b"\x04\x22\x4d\x18", "lz4"),
        (b"Rar!\x1a\x07", "rar"), (b"MSCF\0\0\0\0", "cab")]
_STRICT = {"bz2": re.compile(rb"BZh[1-9]1AY&SY"), "gz": re.compile(rb"\x1f\x8b\x08[\x00-\x1f]")}
_TEXT_LINE = re.compile(rb"[\x09\x20-\x7e\xa0-\xff]*\Z")
JAVA_MARKERS = {b"InstallAnywhere": "InstallAnywhere", b"install4j": "install4j", b"BitRock": "BitRock",
                b"LaunchAnywhere": "InstallAnywhere"}


def _payload_kind(b: bytes) -> str | None:
    for sig, ext in SIGS:
        pat = _STRICT.get(ext)
        if (pat.match(b) if pat else b.startswith(sig)):
            return ext
    if b[257:262] == b"ustar":
        return "tar"
    if len(b) > 13 and b[0] == 0x5D and b[1:3] == b"\0\0" and b[12:13] is not None:
        return "lzma"
    return None


def locate(f, size: int) -> dict | None:
    head = read_at(f, 0, min(HEAD, size))
    if not head.startswith(b"#!"):
        return None
    info: dict = {}
    lines = head.split(b"\n")
    pos = 0
    starts = []
    for ln in lines:
        starts.append(pos)
        pos += len(ln) + 1
    m = re.search(rb'^skip="?(\d+)"?\s*$', head, re.M)
    cands: list[int] = []
    if m:
        n = int(m.group(1))
        if 0 < n <= len(starts):
            cands.append(starts[n - 1])
    m = re.search(rb"^offset=`head -n (\d+) ", head, re.M)
    if m:
        n = int(m.group(1))
        if 0 < n <= len(starts):
            cands.append(starts[n])
    lab = re.search(rb'^label="([^"\n]*)"', head, re.M)
    if lab:
        info["label"] = lab.group(1).decode("latin-1")
    fs = re.search(rb'^filesizes="?(\d+)', head, re.M)
    comp = re.search(rb'^COMPRESS="?(\w+)', head, re.M)
    if comp:
        info["compression"] = comp.group(1).decode()
    for c in cands:
        kind = _payload_kind(read_at(f, c, 512))
        if kind:
            info.update(offset=c, kind=kind)
            if fs and c + int(fs.group(1)) <= size:
                info["length"] = int(fs.group(1))
            return info
    # no stated offset: the first binary region after the text header
    last_text = 0
    for i, ln in enumerate(lines[:2000]):
        if not _TEXT_LINE.match(ln):
            break
        last_text = starts[i] + len(ln) + 1
    # a tar right after the header is the payload, not a compressed stream inside its first member (ASUSTOR ADM)
    if last_text < size and _payload_kind(read_at(f, last_text, 512)) == "tar":
        info.update(offset=last_text, kind="tar")
        return info
    for sig, ext in SIGS:
        pat = _STRICT.get(ext)
        i = pat.search(head, last_text) if pat else None
        j = i.start() if i else head.find(sig, last_text) if not pat else -1
        if j is not None and j >= last_text - 1 and j >= 0 and j <= last_text + 4096:
            info.update(offset=j, kind=ext)
            return info
    return None


class ShellInstaller(Handler):
    name = "shell-installer"
    magics = [(0, b"#!")]
    is_filesystem = False
    carvable = False
    priority = 12

    def probe(self, f, offset, size):
        if offset != 0:
            return None
        info = locate(f, size)
        return self.match(0, size, payload=info["kind"]) if info else None

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            info = locate(f, size)
            if info is None:
                raise NotThisFormat("no appended archive")
            head = read_at(f, 0, min(HEAD, size))
            ctx.meta["installer_format"] = "makeself" if "label" in info else "shell-installer"
            for k in ("label", "compression"):
                if info.get(k):
                    ctx.meta["makeself_" + k] = info[k][:300]
            for marker, name in JAVA_MARKERS.items():
                if marker in head:
                    ctx.meta["java_installer"] = name
                    break
            start = info["offset"]
            n = info.get("length") or size - start
            f.seek(start)
            ctx.add_file(f"payload.{info['kind']}", f, length=n)
            ctx.add_file("installer-header.sh", head[:start] if start <= HEAD else head)


HANDLERS = [ShellInstaller]
