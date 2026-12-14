"""The pack store (K6): installed known-file, code, patch, OpenWrt-index and SDK packs, which a scan uses by default.

A store is a directory of pack files plus ``store.json`` (``firmbom-pack-store/1``): one entry per pack with its name,
kind, version, sha256, size, the distribution it describes (``distribution``, or null), and its source (a URL, or the
relative path it came from in its manifest; ``local`` for a pack added by hand). Nothing in the index depends on the
time or on the machine, so the same packs give the same ``store.json``.

``firmbom kb pull`` fills a store from a pack set (``firmbom-packset/1``, written by ``tools/make_packset.py``). Every
pack is fetched and checked (size, sha256, kind, and the distribution the manifest states) before any is installed; a
failure installs nothing. ``firmbom kb add`` installs one local pack, ``firmbom kb verify`` rehashes the store,
and ``firmbom kb list`` shows it.

A scan (``select_for_scan``) loads the known-file packs that describe the image: the same namespace as the image's
os-release ``ID``, the same release (``VERSION_ID``; a pack release also matches a point release of it, so Alpine
3.20.3 takes the 3.20 pack), and an architecture that the image's ELF files have. Every other pack is listed as skipped
with its reason. The scan records the packs it used and skipped (by name, kind, version and sha256) in ``info.packs``.
The store path is never written into a scan output.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from fnmatch import fnmatch
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable

from . import known_files as kf

STORE_FORMAT = "firmbom-pack-store/1"
SET_FORMAT = "firmbom-packset/1"
INDEX = "store.json"
PULLED_FROM = ".pulled-from"
ENV_DIR = "FIRMBOM_PACK_DIR"
KIND_FORMATS = {
    "known-files": kf.FORMAT,
    "code": "firmbom-code-pack/1",
    "patch": "firmbom-patch-pack/1",
    "openwrt-index": "firmbom-openwrt-index/1",
    "sdk": "firmbom-sdk-map/1",
    "fingerprints": "firmbom-fp/2",
    "yara": "yara",  # YARA rule files (.yar): signatures a scan runs on every file
}
YARA_SUFFIXES = (".yar", ".yara")
FORMAT_KINDS = {v: k for k, v in KIND_FORMATS.items()}
# database packs (SQLite): their format is in their meta table, not in a JSON document
DB_FORMAT_KINDS = {"firmbom-kb/2": "known-files", "firmbom-fp/2": "fingerprints"}
# the kinds a scan loads from the store by default (the others are listed as skipped, with the reason)
# (YARA packs are loaded by default too, before detection: see yara_for_scan)
DEFAULT_KINDS = frozenset({"known-files"})
MAX_MANIFEST = 16 << 20
_CHUNK = 1 << 20
_HEX64 = re.compile(r"[0-9a-f]{64}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*\.(?:json|kb|fp|yar|yara)")
PACK_GLOBS = ("*.json", "*.kb", "*.fp", "*.yar", "*.yara")
# release code names -> the VERSION_ID an image's os-release states for them (a database pack records the name)
RELEASE_VERSIONS = {
    "debian": {"jessie": "8", "stretch": "9", "buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13",
               "forky": "14"},
    "raspbian": {"jessie": "8", "stretch": "9", "buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13"},
    "ubuntu": {"xenial": "16.04", "bionic": "18.04", "focal": "20.04", "jammy": "22.04", "noble": "24.04",
               "oracular": "24.10", "plucky": "25.04", "questing": "25.10"},
}
# ELF machine names (analyze/elf.py) -> the architecture names the packs use (dpkg names, Alpine's names)
ELF_PACK_ARCHES = {
    "x86_64": {"amd64", "x86_64"},
    "x86": {"i386"},
    "aarch64": {"arm64", "aarch64"},
    "arm": {"armhf", "armel", "armv7", "armv7l", "armv7hl"},
    "riscv": {"riscv64"},
    "riscv64": {"riscv64"},
    "ppc64": {"ppc64el", "ppc64le", "ppc64"},
}


class PackError(Exception):
    """A pack, manifest or store that cannot be used. The message names the file and the reason."""


def default_dir() -> Path:
    """The store directory when none is given: FIRMBOM_PACK_DIR, else %LOCALAPPDATA%\\firmbom\\packs on Windows,
    else ~/.local/share/firmbom/packs."""
    env = os.environ.get(ENV_DIR)
    if env:
        return Path(env)
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "firmbom" / "packs"
    return Path.home() / ".local" / "share" / "firmbom" / "packs"


def _sha256(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    n = 0
    with open(path, "rb") as f:
        while chunk := f.read(_CHUNK):
            h.update(chunk)
            n += len(chunk)
    return h.hexdigest(), n


def _check_name(name: Any) -> str:
    if not isinstance(name, str) or not _NAME.fullmatch(name) or name == INDEX:
        raise PackError(f"{name!r}: a pack file name must be a plain name ending in .json, .kb or .fp")
    return name


def is_db(path: Path) -> bool:
    """A database pack (SQLite file), asked by key instead of loaded whole."""
    try:
        with open(path, "rb") as f:
            return f.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False


def _db_meta(p: Path) -> dict[str, str]:
    import sqlite3
    try:
        con = sqlite3.connect(p.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
        try:
            return dict(con.execute("SELECT key, value FROM meta"))
        finally:
            con.close()
    except sqlite3.DatabaseError as exc:
        raise PackError(f"{p.name}: not a database pack: {exc}") from exc


def db_distribution(meta: dict[str, str]) -> dict[str, Any] | None:
    """The distribution a database pack describes: its ``distribution`` meta entry (JSON), else the builder's notes
    (``note:distro``, ``note:release``, ``note:arch``); the release code name gives the version os-release states."""
    if meta.get("distribution"):
        try:
            d = json.loads(meta["distribution"])
        except ValueError:
            d = None
        return dict(d) if isinstance(d, dict) else None
    ns, rel, arch = meta.get("note:distro"), meta.get("note:release"), meta.get("note:arch")
    if not ns or not rel:
        return None
    version = RELEASE_VERSIONS.get(ns, {}).get(rel, rel)
    return {"namespace": ns, "release": rel, "version": version, "arch": arch or ""}


def read_pack(path: Path) -> dict[str, Any]:
    """What a pack file is: its kind (from its format) and the distribution it describes (None when it names none).
    A JSON known-file pack is loaded in full and a database pack opened, so a damaged one is refused here."""
    p = Path(path)
    if p.suffix.lower() in YARA_SUFFIXES:
        from .analyze import yara_rules as yr
        if yr.available():
            from .analyze.signatures import load_database
            try:
                yr.compile_files([p], yr.base_ids(load_database(None, "")))
            except yr.RuleError as exc:
                raise PackError(str(exc)) from exc
        return {"kind": "yara", "distribution": None}
    if is_db(p):
        meta = _db_meta(p)
        kind = DB_FORMAT_KINDS.get(meta.get("format", ""))
        if kind is None:
            raise PackError(f"{p.name}: not a firmbom database pack (format {meta.get('format')!r})")
        if kind == "known-files":
            from . import kbpack
            try:
                kbpack.Pack(p).close()
            except ValueError as exc:
                raise PackError(str(exc)) from exc
        return {"kind": kind, "distribution": db_distribution(meta)}
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PackError(f"{p.name}: not a JSON pack: {exc}") from exc
    kind = FORMAT_KINDS.get(doc.get("format")) if isinstance(doc, dict) else None
    if kind is None:
        fmt = doc.get("format") if isinstance(doc, dict) else None
        raise PackError(f"{p.name}: not a firmbom pack (format {fmt!r})")
    if kind == "known-files":
        try:
            kf.load(p)
        except (OSError, ValueError) as exc:
            raise PackError(str(exc)) from exc
    dist = doc.get("distribution")
    if dist is not None and not isinstance(dist, dict):
        raise PackError(f"{p.name}: distribution is not a mapping")
    return {"kind": kind, "distribution": dict(dist) if dist else None}


# --- the index -----------------------------------------------------------------------------------------------

def read_index(store: Path) -> list[dict[str, Any]]:
    p = Path(store) / INDEX
    if not p.exists():
        return []
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PackError(f"{p}: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("format") != STORE_FORMAT or not isinstance(doc.get("packs"), list):
        raise PackError(f"{p}: not a {STORE_FORMAT} index")
    return [dict(e) for e in doc["packs"]]


def _write_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def read_pulled_from(store: Path) -> str | None:
    """The pack set the store was last pulled from (what ``kb pull --update`` reads again), or None."""
    try:
        src = (Path(store) / PULLED_FROM).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return src or None


def write_index(store: Path, entries: Iterable[dict[str, Any]], pulled_from: str | None = None) -> None:
    """Write ``store.json``. ``pulled_from`` (a URL or local path) goes to its own file, ``.pulled-from``, so the
    index itself never holds a machine path."""
    rows = sorted(entries, key=lambda e: e["name"])
    text = json.dumps({"format": STORE_FORMAT, "packs": rows}, indent=1, sort_keys=True) + "\n"
    _write_atomic(Path(store) / INDEX, text.encode("ascii"))
    if pulled_from is not None:
        _write_atomic(Path(store) / PULLED_FROM, (pulled_from + "\n").encode("utf-8"))


def _entry(name: str, info: dict[str, Any], sha: str, size: int, version: str, source: str) -> dict[str, Any]:
    return {"name": name, "kind": info["kind"], "version": version, "sha256": sha, "size": size,
            "distribution": info["distribution"], "source": source}


# --- pack sets (manifests) -----------------------------------------------------------------------------------

def _fetch_bytes(url: str, limit: int) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "firmbom-pack-pull"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            data = r.read(limit + 1)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise PackError(f"{url}: {exc}") from exc
    if len(data) > limit:
        raise PackError(f"{url}: larger than {limit} bytes")
    return data


def _read_source(source: str, limit: int) -> bytes:
    if source.startswith("http://"):
        raise PackError("plain http is refused: give an https URL or a local path")
    if source.startswith("https://"):
        return _fetch_bytes(source, limit)
    try:
        return Path(source).read_bytes()
    except OSError as exc:
        raise PackError(f"{source}: {exc}") from exc


def _load_manifest(source: str, pubkey: Path | None = None) -> tuple[dict[str, Any], Path | str, str]:
    """The manifest, where its relative paths resolve (a URL, https, or the manifest's directory), and how far it is
    trusted. With a public key the signature beside the manifest (``<manifest>.sig``, ``ed25519 <hex>`` over the
    manifest's bytes) must verify first, or nothing is read from it."""
    data = _read_source(source, MAX_MANIFEST)
    base: Path | str = source if source.startswith("https://") else Path(source).resolve().parent
    trust = "unsigned: not verified"
    if pubkey is not None:
        from . import kbdist
        sig_src = source + ".sig"
        try:
            sig = _read_source(sig_src, 4096)
        except PackError as exc:
            raise PackError(f"no manifest signature at {sig_src}: {exc}") from exc
        try:
            kbdist._check_signature(data, sig, Path(pubkey))
        except (OSError, ValueError) as exc:
            raise PackError(f"{source}: {exc}; nothing was installed") from exc
        trust = "signature verified"
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise PackError(f"{source}: not a JSON manifest: {exc}") from exc
    return _from_kb_manifest(doc), base, trust


def _from_kb_manifest(doc: Any) -> Any:
    """A ``firmbom-kb-manifest/1`` document (written by ``kb manifest`` / ``build_kb_all.py --manifest``) read as a
    pack set: every entry is a known-file database pack; a relative url is a path beside the manifest."""
    if not (isinstance(doc, dict) and doc.get("format") == "firmbom-kb-manifest/1" and isinstance(doc.get("packs"), list)):
        return doc
    rows = []
    for e in doc["packs"]:
        if not isinstance(e, dict):
            raise PackError("a manifest entry is not a mapping")
        url = e.get("url")
        row = {k: e.get(k) for k in ("name", "sha256", "size")}
        row["kind"] = "known-files"
        if isinstance(url, str) and "://" in url:
            row["url"] = url
        else:
            row["path"] = url
        rows.append(row)
    return {"format": SET_FORMAT, "packs": rows}


def _validate_manifest(doc: Any) -> list[dict[str, Any]]:
    if not isinstance(doc, dict) or doc.get("format") != SET_FORMAT or not isinstance(doc.get("packs"), list):
        raise PackError(f"not a {SET_FORMAT} manifest")
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for e in doc["packs"]:
        if not isinstance(e, dict):
            raise PackError("a manifest entry is not a mapping")
        name = _check_name(e.get("name"))
        if name in seen:
            raise PackError(f"{name}: listed twice")
        seen.add(name)
        sha, size, kind = e.get("sha256"), e.get("size"), e.get("kind")
        if not isinstance(sha, str) or not _HEX64.fullmatch(sha):
            raise PackError(f"{name}: sha256 is not 64 lowercase hex digits")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            raise PackError(f"{name}: size is not a byte count")
        if kind not in KIND_FORMATS:
            raise PackError(f"{name}: kind {kind!r} is not one of {', '.join(sorted(KIND_FORMATS))}")
        if ("url" in e) == ("path" in e):
            raise PackError(f"{name}: give exactly one of url and path")
        if "url" in e and not (isinstance(e["url"], str) and e["url"].startswith("https://")):
            raise PackError(f"{name}: url must be an https URL")
        if "path" in e:
            rel = e["path"]
            if (not isinstance(rel, str) or not rel or PurePosixPath(rel).is_absolute() or "\\" in rel
                    or ":" in rel or ".." in PurePosixPath(rel).parts):
                raise PackError(f"{name}: path must be relative and stay inside the manifest's directory")
        dist = e.get("distribution")
        if dist is not None and not isinstance(dist, dict):
            raise PackError(f"{name}: distribution is not a mapping")
        version = e.get("version")
        if version is not None and not isinstance(version, str):
            raise PackError(f"{name}: version is not a string")
        rows.append({"name": name, "sha256": sha, "size": size, "kind": kind, "distribution": dist,
                     "version": version, **({"url": e["url"]} if "url" in e else {"path": e["path"]})})
    return rows


def _copy_limited(src, out, limit: int, name: str) -> None:
    n = 0
    while chunk := src.read(_CHUNK):
        n += len(chunk)
        if n > limit:
            raise PackError(f"{name}: more bytes than the manifest lists ({limit})")
        out.write(chunk)


def _stage(row: dict[str, Any], base: Path | str, dest: Path) -> str:
    """Copy or download one pack into ``dest``, never more than its listed size. Returns where it came from."""
    if "url" in row:
        src_url = row["url"]
    elif isinstance(base, str):
        src_url = urllib.parse.urljoin(base, row["path"])
    else:
        src_url = None
    if src_url is None:
        src = Path(base) / row["path"]
        try:
            with open(src, "rb") as f, open(dest, "wb") as out:
                _copy_limited(f, out, row["size"], row["name"])
        except OSError as exc:
            raise PackError(f"{row['name']}: {exc}") from exc
        return row["path"]
    if not src_url.startswith("https://"):
        raise PackError(f"{row['name']}: url must be an https URL")
    req = urllib.request.Request(src_url, headers={"User-Agent": "firmbom-pack-pull"})
    try:
        with urllib.request.urlopen(req, timeout=300) as r, open(dest, "wb") as out:
            _copy_limited(r, out, row["size"], row["name"])
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise PackError(f"{row['name']}: {src_url}: {exc}") from exc
    return src_url


def _staging(store: Path) -> Path:
    stage = store / f".stage-{uuid.uuid4().hex}"
    stage.mkdir()
    return stage


def pull(source: str, store: Path, pubkey: Path | None = None, only: Iterable[str] | None = None) -> list[dict[str, Any]]:
    """Install the packs of a pack set into ``store`` (the packs it installed or replaced; see ``pull_report``)."""
    return pull_report(source, store, pubkey, only)["packs"]


def pull_report(source: str | None, store: Path, pubkey: Path | None = None,
                only: Iterable[str] | None = None) -> dict[str, Any]:
    """Install the packs of a pack set (``firmbom-packset/1``, or a ``firmbom-kb-manifest/1``) into ``store``. With
    ``pubkey`` the manifest's signature must verify first. Every pack is fetched and checked (size, sha256, kind, and
    the distribution the manifest states) before any is installed, so a failure installs nothing and leaves no partial
    file behind. A pack whose name is already in the store replaces it; one already installed with the listed sha256
    is not fetched again ("up to date"). ``only`` keeps the packs whose names start with one of the prefixes. A
    ``source`` of None reads again the pack set the store was last pulled from (``kb pull --update``).
    Returns {"packs": installed entries, "current": names up to date, "trust": ..., "source": ...}."""
    store = Path(store)
    if source is None:
        source = read_pulled_from(store)
        if source is None:
            raise PackError(f"{store}: was never filled by kb pull, so there is nothing to update from")
    doc, base, trust = _load_manifest(source, pubkey)
    rows = _validate_manifest(doc)
    if only:
        prefixes = list(only)
        rows = [r for r in rows if any(r["name"].startswith(o) for o in prefixes)]
    store.mkdir(parents=True, exist_ok=True)
    have = {e["name"]: e for e in read_index(store)}
    # "up to date" is verified on the bytes, not taken from the index: a pack changed or damaged in place (same
    # name, even the same size) is fetched again
    current = [r["name"] for r in rows if have.get(r["name"], {}).get("sha256") == r["sha256"]
               and (store / r["name"]).is_file() and _sha256(store / r["name"]) == (r["sha256"], r["size"])]
    rows = [r for r in rows if r["name"] not in current]
    stage = _staging(store)
    try:
        checked = []
        for row in rows:
            dest = stage / row["name"]
            origin = _stage(row, base, dest)
            sha, n = _sha256(dest)
            if sha != row["sha256"] or n != row["size"]:
                raise PackError(f"{row['name']}: sha256 or size does not match the manifest (got {sha} and {n} bytes, "
                                f"listed {row['sha256']} and {row['size']}); nothing was installed")
            info = read_pack(dest)
            if info["kind"] != row["kind"]:
                raise PackError(f"{row['name']}: is a {info['kind']} pack, the manifest says {row['kind']}")
            if row["distribution"] is not None and row["distribution"] != info["distribution"]:
                raise PackError(f"{row['name']}: its distribution is not the one the manifest states")
            checked.append((row, info, sha, n, origin, dest))
        index = {e["name"]: e for e in read_index(store)}
        out = []
        try:
            for row, info, sha, n, origin, dest in checked:
                os.replace(dest, store / row["name"])
                index[row["name"]] = _entry(row["name"], info, sha, n, row["version"] or sha[:12], origin)
                out.append(index[row["name"]])
        except OSError:
            # a failure part way: the index records exactly the packs that were replaced, never an old digest
            # for new bytes; the next pull verifies the rest on their bytes
            write_index(store, index.values(), pulled_from=source)
            raise
        write_index(store, index.values(), pulled_from=source)
        return {"packs": sorted(out, key=lambda e: e["name"]), "current": sorted(current), "trust": trust,
                "source": source}
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def add(file: Path, kind: str, store: Path, version: str | None = None) -> dict[str, Any]:
    """Install one local pack of the given kind into ``store`` (a pack of the same name replaces it)."""
    src = Path(file)
    name = _check_name(src.name)
    info = read_pack(src)
    if info["kind"] != kind:
        raise PackError(f"{name} is a {info['kind']} pack, not {kind}")
    store = Path(store)
    store.mkdir(parents=True, exist_ok=True)
    stage = _staging(store)
    try:
        shutil.copyfile(src, stage / name)
        sha, n = _sha256(stage / name)
        entry = _entry(name, info, sha, n, version or sha[:12], "local")
        os.replace(stage / name, store / name)
        index = {e["name"]: e for e in read_index(store)}
        index[name] = entry
        write_index(store, index.values())
        return entry
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def verify(store: Path) -> dict[str, Any]:
    """Rehash every pack the index lists and find the pack files the index does not list."""
    store = Path(store)
    entries = sorted(read_index(store), key=lambda e: e["name"])
    rows = []
    for e in entries:
        p = store / e["name"]
        if not p.is_file():
            rows.append({"name": e["name"], "ok": False, "problem": "missing"})
            continue
        sha, n = _sha256(p)
        if sha != e["sha256"] or n != e["size"]:
            rows.append({"name": e["name"], "ok": False, "problem": f"changed: sha256 {sha}, {n} bytes"})
        else:
            rows.append({"name": e["name"], "ok": True, "problem": None})
    listed = {e["name"] for e in entries}
    untracked = sorted(p.name for g in PACK_GLOBS for p in store.glob(g) if p.name != INDEX and p.name not in listed) \
        if store.is_dir() else []
    return {"ok": all(r["ok"] for r in rows) and not untracked, "packs": rows, "untracked": untracked}


def _db_counts(p: Path) -> dict[str, Any]:
    """Row and package counts and the build date a known-file database pack records (W1.3), for the manifest."""
    from . import kbpack
    pk = kbpack.Pack(p)
    try:
        info = pk.info()
    finally:
        pk.close()
    return {k: info[k] for k in ("rows", "packages", "created") if info.get(k) is not None}


def make_packset(dirs: Iterable[Path], out: Path, exclude: Iterable[str] = (),
                 sign_key: Path | None = None) -> dict[str, Any]:
    """Write a ``firmbom-packset/1`` manifest for the pack files (``*.json``, ``*.kb``, ``*.fp``) in ``dirs``. Files that are not firmbom
    packs, and names matching ``exclude``, are left out and listed. Paths are relative to the manifest's directory.
    The manifest depends only on the bytes and names of the packs, so the same packs give the same file."""
    out = Path(out)
    base = Path(os.path.abspath(out)).parent
    rows: dict[str, dict[str, Any]] = {}
    skipped: list[dict[str, str]] = []
    patterns = list(exclude)
    for d in dirs:
        for p in sorted(q for g in PACK_GLOBS for q in Path(d).glob(g)):
            if p.name == INDEX or any(fnmatch(p.name, pat) for pat in patterns):
                skipped.append({"name": p.name, "reason": "excluded"})
                continue
            try:
                info = read_pack(p)
            except PackError as exc:
                skipped.append({"name": p.name, "reason": str(exc)})
                continue
            if p.name in rows:
                raise PackError(f"{p.name}: in more than one directory")
            sha, n = _sha256(p)
            try:
                rel = os.path.relpath(os.path.abspath(p), base).replace("\\", "/")
            except ValueError as exc:
                raise PackError(f"{p}: cannot be given relative to {base}; write the manifest on the same drive") from exc
            row: dict[str, Any] = {"name": p.name, "path": rel, "sha256": sha, "size": n, "kind": info["kind"],
                                   "version": sha[:12]}
            if info["distribution"] is not None:
                row["distribution"] = info["distribution"]
            if info["kind"] == "known-files" and is_db(p):
                row.update(_db_counts(p))
            rows[p.name] = row
    doc = {"format": SET_FORMAT, "packs": [rows[k] for k in sorted(rows)]}
    data = (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode("ascii")
    out.write_bytes(data)
    sig = Path(str(out) + ".sig")
    if sign_key is not None:
        from .core.signing import load_private_key as _load_private_key
        key = _load_private_key(Path(sign_key))
        sig.write_bytes(f"ed25519 {key.sign(data).hex()}\n".encode("ascii"))
    elif sig.exists():
        sig.unlink()  # a signature of the old bytes would no longer verify
    return {"packs": len(rows), "skipped": skipped, "signed": sign_key is not None}


# --- selection for a scan --------------------------------------------------------------------------------------

def image_distribution(view) -> dict[str, Any]:
    """The distribution the image's os-release states: {"namespace", "release"}, or a reason it cannot say."""
    from .analyze.detectors._util import SMALL_LIMIT, detection_roots, parse_kv, read_text

    stated: set[tuple[str, str]] = set()
    for root in detection_roots(view):
        for path in ("/etc/os-release", "/usr/lib/os-release"):
            text = read_text(root, path, SMALL_LIMIT)
            if text is None:
                continue
            kv = parse_kv(text)
            ident = (kv.get("ID") or "").strip().lower()
            if ident:
                stated.add((ident, (kv.get("VERSION_ID") or "").strip()))
            break
    if not stated:
        return {"namespace": None, "release": None, "reason": "no os-release names a distribution"}
    if len(stated) > 1:
        names = ", ".join(f"{i} {v}".strip() for i, v in sorted(stated))
        return {"namespace": None, "release": None, "reason": f"several distributions in the image: {names}"}
    (ident, version), = stated
    if not version:
        return {"namespace": ident, "release": None, "reason": "os-release has no VERSION_ID"}
    return {"namespace": ident, "release": version}


def _same_release(pack: str, image: str) -> bool:
    return bool(pack) and (image == pack or image.startswith(pack + "."))


def _mismatch(entry: dict[str, Any], image: dict[str, Any], arches: set[str]) -> str | None:
    dist = entry.get("distribution")
    if not dist:
        return "no distribution recorded, so its release is unknown"
    if image.get("namespace") is None:
        return image.get("reason") or "the image's distribution is unknown"
    if dist.get("namespace") != image["namespace"]:
        return f"a {dist.get('namespace')} pack; the image is {image['namespace']}"
    if not image.get("release") or not _same_release(str(dist.get("version") or ""), image["release"]):
        return f"release {dist.get('version')}; the image is {image.get('release') or 'of no stated release'}"
    if dist.get("arch") not in arches:
        have = ", ".join(sorted(arches)) or "no executable of a known architecture"
        return f"architecture {dist.get('arch')}; the image has {have}"
    return None


def select_for_scan(view, elf_arch: Callable[[Any], str], store: Path | None, *, no_packs: bool = False,
                    explicit: Iterable[Path] = ()) -> tuple[dict[str, Any], list[Path]]:
    """What a scan loads from the store, and what it records (``info.packs``).

    Returns ``(info, paths)``: the paths are the store's known-file packs the scan uses, in name order. A database
    pack (``.kb``) is asked only for the image's own keys, so every one is used whatever the image's os-release says:
    firmware rarely states a distribution, and a file hash names its package on its own (``selection: "by key"``). A
    JSON pack is loaded whole, so it is used only when it describes the image (``selection: "distribution"``).
    The ``--known-files`` databases (``explicit``) are not chosen here; they are recorded as used, with their sha256,
    and a store pack with the same bytes is skipped. ``elf_arch`` gives a file's ELF architecture name ("" when
    unknown). A database pack is checked against its recorded size on every scan; ``kb verify`` rehashes it."""
    used: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    explicit_sha: dict[str, str] = {}
    for p in explicit:
        sha, n = _sha256(Path(p))
        explicit_sha[sha] = Path(p).name
        used.append({"name": Path(p).name, "kind": "known-files", "version": "explicit", "sha256": sha,
                     "source": "--known-files"})
    if no_packs:
        return {"disabled": "--no-packs", "used": _sorted(used), "skipped": []}, []
    entries = read_index(store) if store is not None else []
    known = [e for e in sorted(entries, key=lambda e: e["name"]) if e.get("kind") in DEFAULT_KINDS]
    for e in entries:
        if e.get("kind") not in DEFAULT_KINDS and e.get("kind") != "yara":  # (yara: yara_for_scan)
            skipped.append({"name": e["name"], "kind": e.get("kind") or "", "reason":
                            f"kind {e.get('kind')} is not loaded by default; pass it with its option"})
    image: dict[str, Any] = {"namespace": None, "release": None, "reason": "no known-file pack in the store"}
    arches: set[str] = set()
    if known:
        image = image_distribution(view)
        if image.get("namespace") is not None:
            for n in view.leaf_files():
                if n.fmt == "elf":
                    arches |= ELF_PACK_ARCHES.get(elf_arch(n), set())
    paths: list[Path] = []
    for e in known:
        path = store / e["name"]
        by_key = path.suffix == ".kb"
        reason = None if by_key else _mismatch(e, image, arches)
        if reason is None and not path.is_file():
            reason = "missing from the store (kb verify)"
        if reason is None:
            if by_key:
                # (rehashing every database pack on every scan would read gigabytes; the size catches a
                # replaced or truncated file, kb verify the rest)
                if path.stat().st_size != e["size"]:
                    reason = "changed since it was installed (kb verify)"
                elif e["sha256"] in explicit_sha:
                    reason = f"the same bytes as --known-files {explicit_sha[e['sha256']]}"
            else:
                sha, n = _sha256(path)
                if sha != e["sha256"] or n != e["size"]:
                    reason = "changed since it was installed (kb verify)"
                elif sha in explicit_sha:
                    reason = f"the same bytes as --known-files {explicit_sha[sha]}"
        if reason is not None:
            skipped.append({"name": e["name"], "kind": e["kind"], "reason": reason})
            continue
        paths.append(path)
        # a database pack's digest is the one recorded at install (its size checked now); a JSON pack's was
        # recomputed from its bytes: the report says which
        used.append({"name": e["name"], "kind": e["kind"], "version": e["version"], "sha256": e["sha256"],
                     "sha256_basis": "recorded at install, size checked" if by_key else "verified",
                     "distribution": e.get("distribution"), "selection": "by key" if by_key else "distribution"})
    info = {"image": {"namespace": image.get("namespace"), "release": image.get("release"),
                      "architectures": sorted(arches)},
            "used": _sorted(used), "skipped": sorted(skipped, key=lambda s: s["name"])}
    if image.get("namespace") is None and known:
        info["image"]["reason"] = image.get("reason")
    return info, paths


def yara_for_scan(store: Path | None, *, no_packs: bool = False,
                  explicit: Iterable[Path] = ()) -> tuple[list[dict[str, Any]], list[dict[str, str]], list[Path]]:
    """The YARA rule files a scan runs (before detection): the store's ``yara`` packs, each rehashed (rule files
    are small), and the ``--yara-rules`` files and directories (``explicit``). Returns (used, skipped, paths)."""
    from .analyze import yara_rules as yr
    used: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    paths: list[Path] = []
    explicit = list(explicit)
    for p in explicit:  # an explicit request names something that exists: a typo is an error, not zero rules
        if not Path(p).exists():
            raise PackError(f"--yara-rules {p}: no such file or directory")
    for p in yr.rule_files(explicit):
        sha, _n = _sha256(p)
        used.append({"name": p.name, "kind": "yara", "version": "explicit", "sha256": sha, "source": "--yara-rules"})
        paths.append(p)
    if no_packs or store is None:
        return used, skipped, paths
    for e in sorted((e for e in read_index(store) if e.get("kind") == "yara"), key=lambda e: e["name"]):
        path = Path(store) / e["name"]
        if not path.is_file():
            skipped.append({"name": e["name"], "kind": "yara", "reason": "missing from the store (kb verify)"})
            continue
        sha, n = _sha256(path)
        if sha != e["sha256"] or n != e["size"]:
            skipped.append({"name": e["name"], "kind": "yara", "reason": "changed since it was installed (kb verify)"})
            continue
        used.append({"name": e["name"], "kind": "yara", "version": e["version"], "sha256": sha})
        paths.append(path)
    return used, skipped, paths


def _sorted(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(rows, key=lambda r: (r["name"], r.get("sha256", "")))
