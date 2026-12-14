"""Known-file packs: the known-file database (``known_files``) in an indexed SQLite file (``firmbom-kb/2``).

A ``firmbom-known-files/1`` JSON document is loaded whole into memory; a distribution suite is already tens of
megabytes of it, and every suite of every distribution is far more than a scan should hold. A pack keeps the same
records on disk with an index on the key, and a scan asks it only for the hashes, build IDs and symlinks of the
image it is looking at (``Pack.subset``). What comes back is an ordinary ``firmbom-known-files/1`` mapping
restricted to those keys, so ``known_files.candidates`` decides exactly as it does with the whole JSON document:
the pack changes where the records live, never what they say.

Layout:

* ``meta(key, value)``: ``format`` (``firmbom-kb/2``), ``created``, ``generator`` and free-form source notes.
* ``pkgs(id, json)``: one row per distinct package entry (name, version, type, namespace, source, and any other
  field the builder recorded, such as arch) without the per-file fields; a suite's records name a few thousand
  packages for millions of files.
* ``recs(id, json)``: one row per distinct record, a JSON list of ``[pkg id, installed file name, mtime]``
  (alternatives when several); id 0 is the ``ambiguous`` marker (more than ``MAX_ALTERNATIVES`` packages).
* ``files(k, rec)``: SHA-256 (32 bytes) -> record; ``build_ids(k, rec)``: build ID bytes -> record;
  ``links(k, rec)``: ``known_files.link_key`` text -> record.

Records merge the way ``known_files._add`` merges them, so writing a JSON document into a pack, or several into
one, gives the same answers as ``known_files.merge`` of the documents. Packs are opened read-only and immutable.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Iterable

from . import known_files as kf

FORMAT = "firmbom-kb/2"
SUFFIX = ".kb"
PARTS = ("files", "build_ids", "links")
_FILE_FIELDS = ("file", "mtime")
# keys per IN (...) query: below SQLite's default variable limit (999 before 3.32, 32766 since)
_BATCH = 4000 if sqlite3.sqlite_version_info >= (3, 32, 0) else 500
CACHE_KIB = 1 << 20  # page cache of a PackWriter (1 GiB at most, used only as the pack grows)


def is_pack(path: Path) -> bool:
    """Whether ``path`` is a SQLite file (a pack, or something to reject with a clear message)."""
    try:
        with open(path, "rb") as f:
            return f.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False


def _key(part: str, key: str) -> Any:
    if part == "links":
        return key
    return bytes.fromhex(key)


def _unkey(part: str, key: Any) -> str:
    return key if part == "links" else bytes(key).hex()


def _chunks(part: str, keys: Iterable[str]) -> list[list[Any]]:
    """The keys of one part, encoded, sorted (index order) and cut into IN (...) batches."""
    enc = []
    for k in {k for k in keys if k}:
        try:
            enc.append(_key(part, k))
        except ValueError:
            continue  # not hex: no such key
    enc.sort()
    return [enc[i:i + _BATCH] for i in range(0, len(enc), _BATCH)]


class Keys:
    """A scan's keys prepared once (encoded, sorted, batched) and asked of every pack: preparing them again per pack
    cost more than the queries themselves."""

    def __init__(self, shas: Iterable[str] = (), build_ids: Iterable[str] = (), link_keys: Iterable[str] = ()):
        self.parts = {"files": _chunks("files", shas), "build_ids": _chunks("build_ids", build_ids),
                      "links": _chunks("links", link_keys)}


class PackWriter:
    """Build or extend a pack. Records merge like ``known_files._add``; ``close`` commits and compacts."""

    def __init__(self, path: Path, *, generator: str = "firmbom", notes: dict[str, str] | None = None):
        self.path = Path(path)
        new = not self.path.exists()
        self.con = sqlite3.connect(str(self.path))
        self.con.execute("PRAGMA journal_mode=OFF")
        self.con.execute("PRAGMA synchronous=OFF")
        # keys arrive in package order, not key order: with SQLite's default 8 MB cache a suite's millions of
        # random-key inserts spill to disk all the time (a full Debian architecture took most of an hour to merge)
        self.con.execute(f"PRAGMA cache_size=-{CACHE_KIB}")
        self.con.execute("PRAGMA temp_store=MEMORY")
        if new:
            self.con.executescript(
                "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);"
                "CREATE TABLE pkgs(id INTEGER PRIMARY KEY, json TEXT NOT NULL UNIQUE);"
                "CREATE TABLE recs(id INTEGER PRIMARY KEY, json TEXT NOT NULL UNIQUE);"
                "CREATE TABLE files(k BLOB PRIMARY KEY, rec INTEGER NOT NULL) WITHOUT ROWID;"
                "CREATE TABLE build_ids(k BLOB PRIMARY KEY, rec INTEGER NOT NULL) WITHOUT ROWID;"
                "CREATE TABLE links(k TEXT PRIMARY KEY, rec INTEGER NOT NULL) WITHOUT ROWID;")
            self.con.execute("INSERT INTO recs(id, json) VALUES (0, ?)", (json.dumps(kf.AMBIGUOUS),))
            self._meta("format", FORMAT)
            self._meta("created", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        else:
            fmt = self.con.execute("SELECT value FROM meta WHERE key='format'").fetchone()
            if not fmt or fmt[0] != FORMAT:
                self.con.close()
                raise ValueError(f"{path}: not a {FORMAT} pack")
        self._meta("generator", generator)
        for k, v in (notes or {}).items():
            self._meta(f"note:{k}", v)
        self._pkg_ids: dict[str, int] = {j: i for i, j in self.con.execute("SELECT id, json FROM pkgs")}
        self._pkg_of: dict[int, dict] = {i: json.loads(j) for j, i in self._pkg_ids.items()}
        self._rec_ids: dict[str, int] = {}

    def _meta(self, key: str, value: str) -> None:
        self.con.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (key, value))

    def _pkg(self, e: dict) -> int:
        # every field of the entry except the per-file ones (arch, source_version... are kept as written)
        p = {k: v for k, v in e.items() if k not in _FILE_FIELDS and v not in (None, "")}
        j = json.dumps(p, sort_keys=True)
        i = self._pkg_ids.get(j)
        if i is None:
            i = self.con.execute("INSERT INTO pkgs(json) VALUES (?)", (j,)).lastrowid
            self._pkg_ids[j] = i
            self._pkg_of[i] = p
        return i

    def _encode(self, value: Any) -> int:
        if not isinstance(value, dict):
            return 0
        alts = value["alternatives"] if "alternatives" in value else [value]
        rows = [[self._pkg(a), a.get("file") or "", int(a["mtime"]) if isinstance(a.get("mtime"), int) else 0]
                for a in alts]
        j = json.dumps(rows, separators=(",", ":"))
        i = self._rec_ids.get(j)
        if i is None:
            got = self.con.execute("SELECT id FROM recs WHERE json=?", (j,)).fetchone()
            i = got[0] if got else self.con.execute("INSERT INTO recs(json) VALUES (?)", (j,)).lastrowid
            if len(self._rec_ids) < 2_000_000:
                self._rec_ids[j] = i
        return i

    def _decode(self, rec_id: int) -> Any:
        if rec_id == 0:
            return kf.AMBIGUOUS
        (j,) = self.con.execute("SELECT json FROM recs WHERE id=?", (rec_id,)).fetchone()
        return _expand(json.loads(j), self._pkg_of)

    def add(self, part: str, key: str, entry: Any) -> None:
        """Merge one record (an entry, an ``alternatives`` record or ``ambiguous``) under ``key``."""
        k = _key(part, key)
        have = self.con.execute(f"SELECT rec FROM {part} WHERE k=?", (k,)).fetchone()
        if have is None and isinstance(entry, dict) and "alternatives" not in entry:
            merged: Any = entry
        else:
            box: dict[str, Any] = {}
            if have is not None:
                box[key] = self._decode(have[0])
            if not isinstance(entry, dict) or box.get(key) == kf.AMBIGUOUS:
                box[key] = kf.AMBIGUOUS
            else:
                for alt in entry["alternatives"] if "alternatives" in entry else [entry]:
                    kf._add(box, key, alt)
            merged = box[key]
        self.con.execute(f"INSERT OR REPLACE INTO {part}(k, rec) VALUES (?, ?)", (k, self._encode(merged)))

    def add_db(self, db: dict[str, Any]) -> int:
        """Merge a whole ``firmbom-known-files/1`` mapping; the number of keys written."""
        n = 0
        for part in PARTS:
            for key, entry in sorted((db.get(part) or {}).items()):
                self.add(part, key, entry)
                n += 1
        return n

    def close(self) -> None:
        for part in PARTS:
            (n,) = self.con.execute(f"SELECT COUNT(*) FROM {part}").fetchone()
            self._meta(f"rows:{part}", str(n))
        self.con.commit()
        self.con.execute("VACUUM")
        self.con.close()

    def __enter__(self) -> "PackWriter":
        return self

    def __exit__(self, *exc) -> None:
        if exc[0] is None:
            self.close()
        else:
            self.con.close()


def _expand(rows: list, pkg_of: dict[int, dict]) -> Any:
    alts = []
    for pid, file, mtime in rows:
        a = dict(pkg_of[pid])
        if file:
            a["file"] = file
        if mtime:
            a["mtime"] = mtime
        alts.append(a)
    return alts[0] if len(alts) == 1 else {"alternatives": alts}


class _LazyPkgs(dict):
    """Package id -> entry, read from the pack the first time an id is asked for."""

    def __init__(self, con: sqlite3.Connection):
        super().__init__()
        self._con = con

    def __missing__(self, pid: int) -> dict:
        row = self._con.execute("SELECT json FROM pkgs WHERE id=?", (pid,)).fetchone()
        if row is None:
            raise KeyError(pid)
        self[pid] = v = json.loads(row[0])
        return v


class Pack:
    """A pack opened read-only. ``subset`` answers a scan's keys; ``info`` describes the pack."""

    def __init__(self, path: Path):
        self.path = Path(path)
        if not is_pack(self.path):
            raise ValueError(f"{path}: not a {FORMAT} pack")
        uri = self.path.resolve().as_uri() + "?mode=ro&immutable=1"
        try:
            self.con = sqlite3.connect(uri, uri=True, check_same_thread=False)
        except sqlite3.DatabaseError as exc:
            raise ValueError(f"{path}: not a {FORMAT} pack ({exc})") from exc
        try:
            meta = dict(self.con.execute("SELECT key, value FROM meta"))
        except sqlite3.DatabaseError as exc:
            self.con.close()  # callers that only catch the ValueError never close it (Windows keeps the file locked)
            raise ValueError(f"{path}: not a {FORMAT} pack ({exc})") from exc
        if meta.get("format") != FORMAT:
            self.con.close()
            raise ValueError(f"{path}: not a {FORMAT} pack (format {meta.get('format')!r})")
        self.meta = meta
        # package rows are read when a record names them: a scan asks every installed pack, and a pack holds tens
        # of thousands of packages of which an image hits a few
        self._pkg_of = _LazyPkgs(self.con)

    def close(self) -> None:
        self.con.close()

    @property
    def label(self) -> str:
        """How a component names the pack that identified it (``firmbom:kb_pack``): file name and build time, which
        with the key (the file's SHA-256 or build ID, already in the SBOM) find the row again."""
        created = self.meta.get("created")
        return f"{self.path.name}@{created}" if created else self.path.name

    def _lookup(self, part: str, chunks: list[list[Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        recs: dict[str, int] = {}
        full_q = f"SELECT k, rec FROM {part} WHERE k IN ({','.join('?' * _BATCH)})"
        for chunk in chunks:
            q = full_q if len(chunk) == _BATCH else f"SELECT k, rec FROM {part} WHERE k IN ({','.join('?' * len(chunk))})"
            for k, rec in self.con.execute(q, chunk):
                recs[_unkey(part, k)] = rec
        cache: dict[int, Any] = {}
        for k, rec in recs.items():
            if rec not in cache:
                if rec == 0:
                    cache[rec] = kf.AMBIGUOUS
                else:
                    (j,) = self.con.execute("SELECT json FROM recs WHERE id=?", (rec,)).fetchone()
                    cache[rec] = _expand(json.loads(j), self._pkg_of)
            out[k] = cache[rec]
        return out

    def subset(self, shas: "Iterable[str] | Keys" = (), build_ids: Iterable[str] = (),
               link_keys: Iterable[str] = ()) -> dict[str, Any]:
        """A ``firmbom-known-files/1`` mapping holding only the records of these keys (or of a prepared ``Keys``)."""
        prepared = shas if isinstance(shas, Keys) else Keys(shas, build_ids, link_keys)
        db = kf.empty()
        db["files"] = self._lookup("files", prepared.parts["files"])
        bids = self._lookup("build_ids", prepared.parts["build_ids"])
        if bids:
            db["build_ids"] = bids
        links = self._lookup("links", prepared.parts["links"])
        if links:
            db["links"] = links
        return db

    def info(self) -> dict[str, Any]:
        rows = {p: int(self.meta.get(f"rows:{p}", 0)) for p in PARTS}
        (pk,) = self.con.execute("SELECT COUNT(*) FROM pkgs").fetchone()
        return {"path": str(self.path), "format": self.meta.get("format"), "created": self.meta.get("created"),
                "generator": self.meta.get("generator"), "packages": pk, "rows": rows,
                "notes": {k[5:]: v for k, v in sorted(self.meta.items()) if k.startswith("note:")}}

    def dump(self) -> dict[str, Any]:
        """The whole pack as a ``firmbom-known-files/1`` mapping (for checks and small packs only)."""
        db = kf.empty()
        self._pkg_of.update({i: json.loads(j) for i, j in self.con.execute("SELECT id, json FROM pkgs")})
        recs = {i: _expand(json.loads(j), self._pkg_of) for i, j in self.con.execute("SELECT id, json FROM recs")
                if i != 0}
        recs[0] = kf.AMBIGUOUS
        for part in PARTS:
            d = {_unkey(part, k): recs[r] for k, r in self.con.execute(f"SELECT k, rec FROM {part} ORDER BY k")}
            if d or part == "files":
                db[part] = d
        return db


def scan_keys(leaf_nodes: Iterable, link_nodes: Iterable, build_id_of: dict[str, str]) -> tuple[set, set, set]:
    """The keys a scan asks packs for: file hashes, ELF build IDs and every symlink key
    ``known_files.candidates`` may look up (each tail of the link's path, with its target)."""
    shas = {n.sha256 for n in leaf_nodes if n.sha256}
    bids = set(build_id_of.values())
    links = set()
    for n in link_nodes:
        parts = n.path.split("/")
        for i in range(1, len(parts)):
            links.add(kf.link_key("/".join(parts[i:]), n.link_target or ""))
    return shas, bids, links


def convert(json_paths: list[Path], out: Path) -> dict[str, Any]:
    """Write one pack from ``firmbom-known-files/1`` documents (merged in the order given)."""
    with PackWriter(out, generator="firmbom kb convert",
                    notes={"sources": ", ".join(Path(p).name for p in json_paths)}) as w:
        for p in json_paths:
            w.add_db(kf.load(Path(p)))
    p = Pack(out)
    try:
        return p.info()
    finally:
        p.close()
