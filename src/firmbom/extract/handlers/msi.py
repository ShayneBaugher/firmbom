"""Windows Installer packages (``.msi``, ``.msm`` merge modules, ``.msp`` patches): OLE compound files whose
streams hold a relational database.

Stream names are packed (two 6-bit characters per UTF-16 unit, ``0x4840`` marks a table). ``!_StringPool`` /
``!_StringData`` hold every string; ``!_Columns`` the table schemas; each ``!<Table>`` stream stores its
columns one after another (column-major). The ``File`` / ``Component`` / ``Directory`` tables give every file's
install path, the ``Media`` table names the cabinets (``#name``: a stream inside the package), and the
cabinets are unpacked by the ``cab`` handler's code with each member (named by its File key) renamed to the
path the installer would give it. Product name / version / manufacturer / codes become container metadata.
External cabinets (not in the package) are reported, the files they carry listed as missing.
"""

from __future__ import annotations

import struct
from pathlib import Path

from ..base import Handler, NotThisFormat
from ..cfb import MAGIC, Cfb, CfbError
from .cab import Cab

_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
MAX_TABLE = 256 << 20
MAX_ROWS = 2_000_000
MAX_BINARY = 64 << 20
MAX_CAB = 16 << 30
KINDS = {0x84: "package", 0x86: "patch", 0x82: "transform"}
STD_DIRS = {
    "ProgramFilesFolder": "Program Files (x86)", "ProgramFiles64Folder": "Program Files",
    "CommonFilesFolder": "Program Files (x86)/Common Files", "CommonFiles64Folder": "Program Files/Common Files",
    "SystemFolder": "Windows/System32", "System64Folder": "Windows/System32", "WindowsFolder": "Windows",
    "AppDataFolder": "AppData/Roaming", "LocalAppDataFolder": "AppData/Local", "CommonAppDataFolder": "ProgramData",
    "StartMenuFolder": "Start Menu", "ProgramMenuFolder": "Start Menu/Programs", "DesktopFolder": "Desktop",
    "StartupFolder": "Start Menu/Programs/Startup", "TempFolder": "Temp", "FontsFolder": "Windows/Fonts",
    "WindowsVolume": "", "TARGETDIR": "", "SourceDir": "", "ProgramFilesFolder64": "Program Files",
}


def decode_name(raw: str) -> str:
    """MSI stream / table name: packed pairs of 6-bit characters, ``0x4840`` = table prefix."""
    out = []
    for ch in raw:
        c = ord(ch)
        if 0x3800 <= c < 0x4800:
            c -= 0x3800
            out.append(_ALPHABET[c & 0x3F])
            out.append(_ALPHABET[(c >> 6) & 0x3F])
        elif 0x4800 <= c < 0x4840:
            out.append(_ALPHABET[c - 0x4800])
        elif c == 0x4840:
            out.append("!")
        else:
            out.append(ch)
    return "".join(out)


def _lname(spec: str) -> str:
    """``short|long`` (and the ``target:source`` form of directory names): the long target name."""
    spec = spec.split(":", 1)[0]
    return spec.split("|", 1)[-1]


class Msi:
    """The relational view of an MSI package's streams."""

    def __init__(self, cfb: Cfb):
        self.cfb = cfb
        self.streams = {}
        for e in cfb.children(cfb.root):
            if e.type == 2:
                self.streams.setdefault(decode_name(e.name), e)
        self._schema: dict[str, list[tuple[int, str, int]]] | None = None
        self.strings: list[str] = [""]
        self.sw = 2
        if "!_StringPool" in self.streams and "!_StringData" in self.streams:
            self._load_strings()

    def _load_strings(self) -> None:
        pool = self.cfb.read_stream(self.streams["!_StringPool"], MAX_TABLE)
        data = self.cfb.read_stream(self.streams["!_StringData"], MAX_TABLE)
        if len(pool) < 4:
            return
        head = struct.unpack_from("<I", pool, 0)[0]
        self.sw = 3 if head & 0x80000000 else 2
        cp = head & 0x7FFFFFFF
        enc = "utf-8" if cp in (0, 65001) else f"cp{cp}"
        try:
            "".encode(enc)
        except LookupError:
            enc = "cp1252"
        p, off = 4, 0
        while p + 4 <= len(pool) and len(self.strings) < MAX_ROWS:
            ln, ref = struct.unpack_from("<HH", pool, p)
            p += 4
            if ln == 0 and ref != 0:  # a string longer than 64 KiB: its length is split over two fields
                if p + 4 > len(pool):
                    break
                ln = (ref << 16) | struct.unpack_from("<H", pool, p)[0]
                p += 4
            self.strings.append(data[off:off + ln].decode(enc, "replace"))
            off += ln

    def string(self, i: int) -> str:
        return self.strings[i] if 0 <= i < len(self.strings) else ""

    def schema(self) -> dict[str, list[tuple[int, str, int]]]:
        """table -> [(column number, name, type)] from ``_Columns``."""
        if self._schema is not None:
            return self._schema
        out: dict[str, list[tuple[int, str, int]]] = {}
        e = self.streams.get("!_Columns")
        if e is not None:
            raw = self.cfb.read_stream(e, MAX_TABLE)
            sw = self.sw
            n = len(raw) // (2 * sw + 4)
            if n <= MAX_ROWS:
                o_num, o_name, o_type = n * sw, n * sw + n * 2, n * (2 * sw + 2)
                for i in range(n):
                    tbl = int.from_bytes(raw[i * sw:(i + 1) * sw], "little")
                    num = struct.unpack_from("<H", raw, o_num + 2 * i)[0] & 0x7FFF
                    nm = int.from_bytes(raw[o_name + i * sw:o_name + (i + 1) * sw], "little")
                    typ = struct.unpack_from("<H", raw, o_type + 2 * i)[0]
                    out.setdefault(self.string(tbl), []).append((num, self.string(nm), typ))
        self._schema = {t: sorted(c) for t, c in out.items()}
        return self._schema

    def table(self, name: str) -> list[dict]:
        cols = self.schema().get(name)
        e = self.streams.get("!" + name)
        if not cols or e is None:
            return []
        raw = self.cfb.read_stream(e, MAX_TABLE)
        sizes = []
        for _, _, typ in cols:
            if typ & 0x0800:
                sizes.append(self.sw)
            else:
                sizes.append(4 if typ & 0xFF == 4 else 2)
        rowlen = sum(sizes)
        n = len(raw) // rowlen if rowlen else 0
        if n > MAX_ROWS:
            return []
        rows = [dict() for _ in range(n)]
        pos = 0
        for (_, cname, typ), sz in zip(cols, sizes):
            for i in range(n):
                v = int.from_bytes(raw[pos + i * sz:pos + (i + 1) * sz], "little")
                if typ & 0x0800:
                    rows[i][cname] = self.string(v)
                elif sz == 4:
                    rows[i][cname] = (v & 0x7FFFFFFF) if v else None
                else:
                    rows[i][cname] = (v & 0x7FFF) if v else None
            pos += n * sz
        return rows


def summary_info(data: bytes) -> dict[str, str]:
    """A few fields of the ``\\x05SummaryInformation`` property set (title, author, comments, platform)."""
    names = {2: "title", 3: "subject", 4: "author", 6: "comments", 7: "template", 9: "revision"}
    out: dict[str, str] = {}
    try:
        if len(data) < 48 or struct.unpack_from("<H", data, 0)[0] != 0xFFFE:
            return out
        nsets = struct.unpack_from("<I", data, 24)[0]
        if nsets < 1:
            return out
        base = struct.unpack_from("<I", data, 44)[0]
        nprops = struct.unpack_from("<I", data, base + 4)[0]
        for i in range(min(nprops, 64)):
            pid, off = struct.unpack_from("<II", data, base + 8 + 8 * i)
            if pid not in names:
                continue
            typ = struct.unpack_from("<I", data, base + off)[0] & 0xFFFF
            if typ == 0x1E:
                ln = struct.unpack_from("<I", data, base + off + 4)[0]
                out[names[pid]] = data[base + off + 8:base + off + 8 + ln].split(b"\0")[0].decode("cp1252", "replace")
            elif typ == 0x1F:
                ln = struct.unpack_from("<I", data, base + off + 4)[0]
                out[names[pid]] = data[base + off + 8:base + off + 8 + 2 * ln].decode("utf-16-le", "replace").rstrip("\0")
    except (struct.error, ValueError):
        pass
    return out


class _CabProxy:
    """Stands in for the extract context while the cab handler unpacks an embedded cabinet: members (named by
    their File key) are stored under the install path the File table gives them."""

    def __init__(self, ctx, names: dict[str, tuple[str, dict]], fallback: str):
        self._ctx = ctx
        self.names = names
        self.fallback = fallback
        self.seen: set[str] = set()
        self.meta: dict = {}
        self.consumed = None

    def __getattr__(self, item):
        return getattr(self._ctx, item)

    def _target(self, name: str) -> tuple[str, dict]:
        hit = self.names.get(name) or self.names.get(name.casefold())
        if hit is None:
            return f"{self.fallback}/{name}", {}
        self.seen.add(name.casefold())
        return hit

    def add_file(self, name, data=None, **kw):
        rel, meta = self._target(name)
        return self._ctx.add_file(rel, data, meta=meta, **{k: v for k, v in kw.items() if k != "meta"})

    def add_other(self, name, what, **kw):
        rel, _ = self._target(name)
        return self._ctx.add_other(rel, what, **kw)


class MsiHandler(Handler):
    name = "msi"
    magics = [(0, MAGIC)]
    is_filesystem = False
    carvable = False
    priority = 56

    def probe(self, f, offset, size):
        try:
            cfb = Cfb(f, offset, size - offset)
            kind = self._kind(cfb)
        except (CfbError, struct.error):
            return None
        return self.match(offset, size - offset, kind=kind) if kind else None

    @staticmethod
    def _kind(cfb: Cfb) -> str | None:
        c = cfb.root.clsid
        if c[1:4] == b"\x10\x0c\x00" and c[0] in KINDS:
            return KINDS[c[0]]
        names = {decode_name(e.name) for e in cfb.children(cfb.root) if e.type == 2}
        if "!_StringPool" in names and "!_Columns" in names:
            return "package"
        return None

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            f.seek(0, 2)
            size = f.tell() - offset
            try:
                cfb = Cfb(f, offset, size)
                kind = self._kind(cfb)
                if kind is None:
                    raise NotThisFormat("not an installer database")
                msi = Msi(cfb)
                self._run(f, cfb, msi, kind, ctx)
            except CfbError as e:
                raise NotThisFormat(f"CFB: {e}") from e
            ctx.consumed = size

    # ----------------------------------------------------------------------------------------------
    def _run(self, f, cfb: Cfb, msi: Msi, kind: str, ctx) -> None:
        ctx.meta["msi_kind"] = kind
        info = summary_info(cfb.read_stream(msi.streams["\x05SummaryInformation"], 1 << 20)
                            if "\x05SummaryInformation" in msi.streams else b"")
        for k, v in info.items():
            if v:
                ctx.meta["msi_summary_" + k] = v[:300]
        props = {}
        try:
            for row in msi.table("Property"):
                if row.get("Property"):
                    props[row["Property"]] = row.get("Value") or ""
        except CfbError as e:
            ctx.warn(f"Property table: {e}")
        for key, meta in (("ProductName", "product_name"), ("ProductVersion", "product_version"),
                          ("Manufacturer", "manufacturer"), ("UpgradeCode", "upgrade_code"),
                          ("ProductCode", "product_code"), ("ProductLanguage", "product_language"),
                          ("ARPCOMMENTS", "comments"), ("ARPURLINFOABOUT", "url")):
            if props.get(key):
                ctx.meta["msi_" + meta] = props[key][:300]
        if props.get("ProductName") and kind == "package":
            ctx.meta["installer_format"] = "msi"
            ctx.meta["installer_name"] = props["ProductName"][:300]
            if props.get("ProductVersion"):
                ctx.meta["installer_version"] = props["ProductVersion"][:100]
            if props.get("Manufacturer"):
                ctx.meta["installer_vendor"] = props["Manufacturer"][:300]
        if props:
            ctx.add_file("_msi/Property.txt", "".join(f"{k}\t{v}\n" for k, v in sorted(props.items())).encode("utf-8"))
        if kind == "transform":
            return
        names = self._file_names(msi, ctx)
        ctx.meta["msi_files"] = len(names)
        # cabinets: the Media table names them, "#name" marks a stream of this package
        media = []
        try:
            media = msi.table("Media")
        except CfbError as e:
            ctx.warn(f"Media table: {e}")
        used: set[str] = set()
        external: list[str] = []
        by_stream = {n.casefold(): n for n in msi.streams}
        for row in sorted(media, key=lambda r: r.get("DiskId") or 0):
            cab = (row.get("Cabinet") or "").strip()
            if not cab:
                continue
            if cab.startswith("#"):
                sname = by_stream.get(cab[1:].casefold())
                if sname is None:
                    ctx.warn(f"embedded cabinet {cab[1:]} is not a stream of the package")
                    continue
                used.add(sname)
                self._cab_stream(cfb, msi.streams[sname], sname, names, ctx)
            else:
                external.append(cab)
        # merge modules and patches keep their cabinet in a stream the Media table does not name
        for sname, e in msi.streams.items():
            if sname in used or sname.startswith("!") or e.size < 64:
                continue
            head = next(cfb.iter_stream(e, 8), b"")
            if head[:4] == b"MSCF":
                used.add(sname)
                self._cab_stream(cfb, e, sname, names, ctx)
        if external:
            ctx.meta["msi_external_cabs"] = ", ".join(sorted(set(external)))[:500]
            ctx.warn("cabinet(s) outside the package, files not available: " + ", ".join(sorted(set(external))[:20]))
        missing = 0
        reported: set[str] = set()
        for key, (rel, _meta) in names.items():
            if key.casefold() in self._done or rel in reported:
                continue
            reported.add(rel)
            if external or not used:
                ctx.add_other(rel, "msi-file-in-external-cabinet")
                missing += 1
        if missing:
            ctx.meta["msi_files_missing"] = missing
        # binary streams (custom action DLLs, icons)
        for sname, e in msi.streams.items():
            if sname.startswith(("Binary.", "Icon.")) and 0 < e.size <= MAX_BINARY:
                try:
                    ctx.add_file(f"_binary/{sname.split('.', 1)[1]}", cfb.read_stream(e, MAX_BINARY),
                                 meta={"msi_stream": sname})
                except CfbError as ex:
                    ctx.warn(f"{sname}: {ex}")

    _done: set[str] = set()

    def _file_names(self, msi: Msi, ctx) -> dict[str, tuple[str, dict]]:
        """File key (and its case-folded form) -> (install path, metadata)."""
        self._done = set()
        dirs: dict[str, tuple[str, str]] = {}
        try:
            for r in msi.table("Directory"):
                if r.get("Directory"):
                    dirs[r["Directory"]] = (r.get("Directory_Parent") or "", _lname(r.get("DefaultDir") or ""))
            comps = {r["Component"]: r.get("Directory_") or "" for r in msi.table("Component") if r.get("Component")}
            files = msi.table("File")
        except CfbError as e:
            ctx.warn(f"installer tables unreadable: {e}")
            return {}
        cache: dict[str, str] = {}

        def dirpath(d: str, depth: int = 0) -> str:
            if d in cache:
                return cache[d]
            if depth > 40 or d not in dirs:
                return STD_DIRS.get(d, "")
            parent, name = dirs[d]
            if d in STD_DIRS and name in (".", "", "SourceDir"):
                base = STD_DIRS[d]
            else:
                pre = dirpath(parent, depth + 1) if parent and parent != d else ""
                base = pre if name in (".", "", "SourceDir") else (pre + "/" + name if pre else name)
            cache[d] = base
            return base

        out: dict[str, tuple[str, dict]] = {}
        for r in files:
            key = r.get("File")
            if not key:
                continue
            fname = _lname(r.get("FileName") or key).replace("\\", "/")
            base = dirpath(comps.get(r.get("Component_") or "", ""))
            rel = (base + "/" if base else "") + fname
            meta = {"msi_file": key}
            if r.get("Component_"):
                meta["msi_component"] = r["Component_"]
            if r.get("Version"):
                meta["msi_file_version"] = r["Version"]
            out[key] = (rel, meta)
            out.setdefault(key.casefold(), (rel, meta))
        return out

    def _cab_stream(self, cfb: Cfb, e, sname: str, names, ctx) -> None:
        tmp = ctx.tempdir() / "embedded.cab"
        total = 0
        with open(tmp, "wb") as out:
            for chunk in cfb.iter_stream(e, MAX_CAB):
                total += len(chunk)
                out.write(chunk)
        proxy = _CabProxy(ctx, names, "_cab/" + sname)
        try:
            Cab().extract(tmp, 0, total, proxy, None)
        except (NotThisFormat, ValueError, struct.error) as ex:
            ctx.warn(f"cabinet {sname}: {ex}")
            ctx.add_file(f"_cab/{sname}.cab", tmp)
            return
        self._done |= proxy.seen
        ctx.meta["msi_cabs_extracted"] = ctx.meta.get("msi_cabs_extracted", 0) + 1
        for fnm in list(tmp.parent.iterdir()):
            fnm.unlink(missing_ok=True)


HANDLERS = [MsiHandler]
