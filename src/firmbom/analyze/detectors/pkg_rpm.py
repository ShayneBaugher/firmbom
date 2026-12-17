"""RPM package database in its three on-disk formats.

* sqlite: /var/lib/rpm/rpmdb.sqlite (rpm >= 4.17), table Packages(hnum, blob).
* Berkeley DB hash: /var/lib/rpm/Packages (Yocto, older RPM). Pages are walked directly
  (no BDB library): hash pages (type 2/13) hold key/value items, large values spill to overflow
  pages (type 7) reached through H_OFFPAGE items.
* NDB: /var/lib/rpm/Packages.db (rpm 4.16). Header payloads are found by the "BlbS" blob
  marker; the exact slot layout is not implemented, so payloads are located heuristically and
  accepted only when they parse as an RPM header (see the report in the module tests).

Each value is an RPM header blob: nindex, hsize (big endian), nindex 16-byte index entries
(tag, type, offset, count), then the data store. Version = [epoch:]version-release.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

from ...model import Candidate
from ...package_identity import rpm_source
from ..changelog import PROPERTY as CHANGELOG_CVES, fixed_cves
from ._util import build_package, detection_roots, item, node_at, os_id, token_relations, verify_digests

RPM_SQLITE = ("/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite",
              "/usr/share/rpm/rpmdb.sqlite")  # /usr/share/rpm: image-based (rpm-ostree) systems
RPM_BDB = ("/var/lib/rpm/Packages", "/usr/lib/sysimage/rpm/Packages", "/usr/share/rpm/Packages")
RPM_NDB = ("/var/lib/rpm/Packages.db", "/usr/lib/sysimage/rpm/Packages.db", "/usr/share/rpm/Packages.db")

MAX_DB_BYTES = 512 << 20
HEADER_INTRO = b"\x8e\xad\xe8\x01"
MAX_INDEX = 0xFFFF

TAG_NAME, TAG_VERSION, TAG_RELEASE, TAG_EPOCH = 1000, 1001, 1002, 1003
TAG_VENDOR, TAG_LICENSE, TAG_PACKAGER, TAG_ARCH = 1011, 1014, 1015, 1022
TAG_SOURCERPM, TAG_DIRINDEXES, TAG_BASENAMES, TAG_DIRNAMES = 1044, 1116, 1117, 1118
TAG_PROVIDENAME, TAG_REQUIRENAME = 1047, 1049
TAG_FILEDIGESTS, TAG_FILEDIGESTALGO = 1035, 5011
TAG_CHANGELOGTEXT = 1082
# the tags the records are made of; the rest is not decoded (65535 tags of 65536 strings each would be)
_TAGS = frozenset({TAG_NAME, TAG_VERSION, TAG_RELEASE, TAG_EPOCH, TAG_VENDOR, TAG_LICENSE, TAG_PACKAGER, TAG_ARCH,
                   TAG_SOURCERPM, TAG_DIRINDEXES, TAG_BASENAMES, TAG_DIRNAMES, TAG_PROVIDENAME, TAG_REQUIRENAME,
                   TAG_FILEDIGESTS, TAG_FILEDIGESTALGO, TAG_CHANGELOGTEXT})

BDB_HASH_MAGIC = 0x00061561
BDB_P_HASH_UNSORTED, BDB_P_OVERFLOW, BDB_P_HASH = 2, 7, 13
BDB_PAGE_HDR = 26


def detect_rpm(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for root in detection_roots(view):
        with item(facts, f"{root.label}: rpm database"):
            out.extend(_scan_root(view, root, facts))
    return out


DETECTORS = [detect_rpm]


# --- header blobs -------------------------------------------------------------------

def parse_rpm_header(blob: bytes) -> dict[int, Any]:
    """Tag -> value. Strings are str, string arrays list[str], int types list[int], binary bytes."""
    b = blob[len(HEADER_INTRO) + 4:] if blob[:4] == HEADER_INTRO else blob  # magic, version, reserved
    if len(b) < 8:
        raise ValueError("short header")
    nindex, hsize = struct.unpack_from(">II", b, 0)
    if not 0 < nindex <= MAX_INDEX or hsize > len(b):
        raise ValueError(f"bad header counts {nindex}/{hsize}")
    index_end = 8 + 16 * nindex
    if index_end > len(b):
        raise ValueError("index past end of blob")
    store = b[index_end:index_end + hsize]
    tags: dict[int, Any] = {}
    for i in range(nindex):
        tag, typ, off, count = struct.unpack_from(">IIiI", b, 8 + 16 * i)
        if tag not in _TAGS or tag in tags or off < 0 or off > len(store):
            continue
        try:
            tags[tag] = _decode(typ, store, off, count)
        except (ValueError, struct.error):
            continue
    return tags


_INT_FORMATS = {2: (">B", 1), 3: (">H", 2), 4: (">i", 4), 5: (">Q", 8)}


def _decode(typ: int, store: bytes, off: int, count: int) -> Any:
    if typ in (6,):  # STRING
        end = store.find(b"\x00", off)
        return store[off:end if end >= 0 else len(store)].decode("utf-8", "replace")
    if typ in (8, 9):  # STRING_ARRAY, I18NSTRING
        out: list[str] = []
        p = off
        for _ in range(min(count, 1 << 16)):
            end = store.find(b"\x00", p)
            if end < 0:
                break
            out.append(store[p:end].decode("utf-8", "replace"))
            p = end + 1
        return out
    if typ in _INT_FORMATS:
        fmt, size = _INT_FORMATS[typ]
        if off + size * count > len(store):
            raise ValueError("int array past end of store")
        return [struct.unpack_from(fmt, store, off + size * i)[0] for i in range(min(count, 1 << 16))]
    if typ in (1, 7):  # CHAR, BIN
        if off + count > len(store):
            raise ValueError("binary past end of store")
        return bytes(store[off:off + count])
    raise ValueError(f"unsupported tag type {typ}")


def _first_str(v: Any) -> str | None:
    if isinstance(v, str):
        return v or None
    if isinstance(v, list) and v and isinstance(v[0], str):
        return v[0] or None
    return None


def _record(root, db_path: str, hdr: dict[int, Any], ns: str | None) -> Candidate | None:
    name = _first_str(hdr.get(TAG_NAME))
    if not name:
        return None
    version = _first_str(hdr.get(TAG_VERSION)) or ""
    release = _first_str(hdr.get(TAG_RELEASE)) or ""
    epoch_v = hdr.get(TAG_EPOCH)
    epoch = epoch_v[0] if isinstance(epoch_v, list) and epoch_v else None
    ver = version
    if release:
        ver = f"{ver}-{release}" if ver else release
    if epoch is not None and ver:
        ver = f"{epoch}:{ver}"
    source_tag = _first_str(hdr.get(TAG_SOURCERPM))
    source, source_version, source_release = rpm_source(source_tag or "")
    c = build_package(
        root, db_path,
        name=name,
        version=ver or None,
        purl_type="rpm",
        namespace=ns,
        method="package-db:rpm",
        rel_paths=_header_files(hdr),
        supplier=_first_str(hdr.get(TAG_VENDOR)) or _first_str(hdr.get(TAG_PACKAGER)),
        licenses=[_first_str(hdr.get(TAG_LICENSE))],
        source=source,
        source_version=f"{source_version}-{source_release}" if source_version and source_release else None,
        arch=_first_str(hdr.get(TAG_ARCH)),
        depends=token_relations(_str_list(hdr.get(TAG_REQUIRENAME))),
        provides=[n for g in token_relations(_str_list(hdr.get(TAG_PROVIDENAME))) for n in g],
    )
    if source_tag:
        c.properties["firmbom:rpm_sourcerpm"] = source_tag
    verify_digests(root, c, _file_digests(hdr))
    fixes = fixed_cves("\n".join(_str_list(hdr.get(TAG_CHANGELOGTEXT))))
    if fixes:
        c.properties[CHANGELOG_CVES] = " ".join(fixes)
    return c


# PGPHASHALGO ids of RPMTAG_FILEDIGESTALGO (absent: MD5)
_DIGEST_ALGOS = {1: "md5", 2: "sha1", 8: "sha256", 9: "sha384", 10: "sha512", 11: "sha224"}


def _file_digests(hdr: dict[int, Any]) -> dict[str, tuple[str, str]]:
    """Path -> (algorithm, hex) from RPMTAG_FILEDIGESTS, aligned with the basenames (directories and
    ghost files carry an empty digest)."""
    base, dirs, idx = hdr.get(TAG_BASENAMES), hdr.get(TAG_DIRNAMES), hdr.get(TAG_DIRINDEXES)
    digests = hdr.get(TAG_FILEDIGESTS)
    if not all(isinstance(x, list) for x in (base, dirs, idx, digests)):
        return {}
    algo_v = hdr.get(TAG_FILEDIGESTALGO)
    algo = _DIGEST_ALGOS.get(algo_v[0] if isinstance(algo_v, list) and algo_v else 1)
    if algo is None:
        return {}
    out: dict[str, tuple[str, str]] = {}
    for i, b in enumerate(base[:200_000]):
        if i < len(idx) and i < len(digests) and 0 <= idx[i] < len(dirs) and digests[i]:
            out[dirs[idx[i]] + b] = (algo, digests[i])
    return out


def _str_list(v: Any) -> list[str]:
    if isinstance(v, str):
        return [v]
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _header_files(hdr: dict[int, Any]) -> list[str]:
    base = hdr.get(TAG_BASENAMES)
    dirs = hdr.get(TAG_DIRNAMES)
    idx = hdr.get(TAG_DIRINDEXES)
    if not (isinstance(base, list) and isinstance(dirs, list) and isinstance(idx, list)):
        return []
    out: list[str] = []
    for i, b in enumerate(base[:200_000]):
        if i >= len(idx) or not 0 <= idx[i] < len(dirs):
            continue
        out.append(dirs[idx[i]] + b)
    return out


# --- sqlite --------------------------------------------------------------------------

def _sqlite_blobs(path: Path) -> list[bytes]:
    import sqlite3

    uri = Path(path).resolve().as_uri() + "?mode=ro&immutable=1"
    con = sqlite3.connect(uri, uri=True)
    try:
        rows = con.execute("SELECT blob FROM Packages").fetchall()
    finally:
        con.close()
    return [bytes(r[0]) for r in rows if r[0]]


# --- Berkeley DB hash ---------------------------------------------------------------

def bdb_hash_pairs(data: bytes) -> list[tuple[bytes | None, bytes | None]]:
    """(key, value) pairs from every hash page of a BDB hash database; None for unreadable items."""
    if len(data) < 512:
        return []
    e = None
    for cand in ("<", ">"):
        if struct.unpack_from(cand + "I", data, 12)[0] == BDB_HASH_MAGIC:
            e = cand
            break
    if e is None:
        return []
    pagesize = struct.unpack_from(e + "I", data, 20)[0]
    if pagesize < 512 or pagesize > 65536 or pagesize & (pagesize - 1):
        return []
    pairs: list[tuple[bytes | None, bytes | None]] = []
    used: set[int] = set()  # overflow pages: each belongs to one value
    for pgno in range(1, len(data) // pagesize):
        base = pgno * pagesize
        if data[base + 25] not in (BDB_P_HASH_UNSORTED, BDB_P_HASH):
            continue
        entries = struct.unpack_from(e + "H", data, base + 20)[0]
        if entries == 0 or entries * 2 > pagesize - BDB_PAGE_HDR:
            continue
        offs = struct.unpack_from(e + f"{entries}H", data, base + BDB_PAGE_HDR)
        items = _bdb_items(data, base, pagesize, offs, e, used)
        for i in range(0, len(items) - 1, 2):
            pairs.append((items[i], items[i + 1]))
    return pairs


def _bdb_items(data: bytes, base: int, pagesize: int, offs: tuple[int, ...], e: str,
               used: set[int]) -> list[bytes | None]:
    # Items are allocated from the end of the page, so an item runs up to the next higher offset.
    ends = sorted({o for o in offs if BDB_PAGE_HDR <= o < pagesize})
    nxt = {o: (ends[i + 1] if i + 1 < len(ends) else pagesize) for i, o in enumerate(ends)}
    items: list[bytes | None] = []
    for o in offs:
        if o not in nxt:
            items.append(None)
            continue
        raw = data[base + o: base + nxt[o]]
        if not raw:
            items.append(None)
        elif raw[0] == 1:  # H_KEYDATA
            items.append(raw[1:])
        elif raw[0] == 3 and len(raw) >= 12:  # H_OFFPAGE: pgno, total length
            pgno, tlen = struct.unpack_from(e + "II", raw, 4)
            items.append(_overflow(data, e, pgno, pagesize, tlen, used))
        else:
            items.append(None)
    return items


def _overflow(data: bytes, e: str, pgno: int, pagesize: int, tlen: int, seen: set[int]) -> bytes | None:
    if tlen > 64 << 20:
        return None
    out = bytearray()
    cur = pgno
    hops = 0
    while cur and len(out) < tlen and hops < 1 << 16:
        base = cur * pagesize
        if base + BDB_PAGE_HDR > len(data) or data[base + 25] != BDB_P_OVERFLOW or cur in seen:
            return None  # (a chain many items point at would be copied once per item)
        seen.add(cur)
        nxt_pg = struct.unpack_from(e + "I", data, base + 16)[0]
        used = struct.unpack_from(e + "H", data, base + 22)[0]
        used = min(used, pagesize - BDB_PAGE_HDR)
        out += data[base + BDB_PAGE_HDR: base + BDB_PAGE_HDR + used]
        cur = nxt_pg
        hops += 1
    return bytes(out[:tlen]) if len(out) >= tlen else None


# --- NDB (rpm 4.16) ---------------------------------------------------------------------

def ndb_header_payloads(data: bytes) -> list[bytes]:
    """Heuristic: header blobs that follow a 'BlbS' marker. Unverified against real NDB layouts."""
    if data[:4] != b"RpmP":
        return []
    marks = []
    pos = 0
    while len(marks) < 200_000:
        i = data.find(b"BlbS", pos)
        if i < 0:
            break
        marks.append(i)
        pos = i + 4
    out: list[bytes] = []
    for k, i in enumerate(marks):
        end = marks[k + 1] if k + 1 < len(marks) else len(data)
        for off in (16, 12, 8):
            payload = data[i + off:end]
            try:
                parse_rpm_header(payload)
            except (ValueError, struct.error):
                continue
            out.append(payload)
            break
    return out


# --- driver ------------------------------------------------------------------------------

def _blobs(view, node, kind: str) -> list[bytes]:
    if node.size > MAX_DB_BYTES:
        return []
    if kind == "sqlite":
        return _sqlite_blobs(view.blob_path(node))
    data = view.read(node)
    if kind == "bdb":
        return [v for _, v in bdb_hash_pairs(data) if v]
    return ndb_header_payloads(data)


def _scan_root(view, root, facts=None) -> list[Candidate]:
    ns = os_id(root)
    out: list[Candidate] = []
    seen: set[int] = set()
    for paths, kind in ((RPM_SQLITE, "sqlite"), (RPM_BDB, "bdb"), (RPM_NDB, "ndb")):
        for p in paths:
            node = node_at(root, p)
            if node is None or node.kind != "file" or node.id in seen:
                continue
            seen.add(node.id)
            blobs: list[bytes] = []
            with item(facts, f"{root.label}{p}"):
                blobs = _blobs(view, node, kind)
            for n, blob in enumerate(blobs):
                # (a BDB database holds values that are no header at all: those are expected)
                with item(facts, f"{root.label}{p} (record {n})", expected=(ValueError, struct.error)):
                    cand = _record(root, p, parse_rpm_header(blob), ns)
                    if cand is not None:
                        out.append(cand)
    return out
