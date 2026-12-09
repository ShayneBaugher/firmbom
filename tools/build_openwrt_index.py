#!/usr/bin/env python3
"""Build the OpenWrt distribution file-list pack (``firmbom-openwrt-index/1``).

For every OpenWrt release and architecture in scope, the pack maps the install paths of the ELF files in the
official package feeds to the package (name, version, source package, feed) that installs them. Kernel modules
and target packages are kept per target (``<release>|<target>/<subtarget>``): their versions depend on the kernel
build of that target. Feed packages are kept per architecture (``<release>|<arch>``).

Inputs are the public release trees on downloads.openwrt.org and its mirrors: the package indexes
(``Packages.gz``), the target package and kmod indexes, and each ``.ipk`` they list. Only the file list of each
``.ipk`` is read: its data member is walked and the payload is not kept. Every ``.ipk`` is verified against the
``SHA256sum`` of its index record, and every index file against the ``sha256sums`` of its directory when listed.

Reproducibility: the output depends only on the bytes of the inputs. Packages and paths are sorted, JSON is
canonical (sorted keys, no whitespace), and ``pack_sha256`` is the SHA-256 of that canonical form of ``packs``
and ``index_files``. The same inputs give the same pack hash.

Usage, from the repository root:
    python tools/build_openwrt_index.py --scope required --cache D:\\firmbom-work\\owrt-cache --out PACK.json.xz

``--scope required`` covers the release x target combinations of corpus B. ``--scope all`` adds the common
targets (ath79, ramips, mediatek, ipq40xx, bcm27xx) of the same releases. Downloads are cached under ``--cache``,
which is never committed.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import http.client
import io
import itertools
import json
import lzma
import re
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Iterable

FORMAT = "firmbom-openwrt-index/1"
# The mirrors carry identical bytes and each has its own bandwidth, so requests start at a rotating host.
HOSTS = ("https://mirror-03.infra.openwrt.org", "https://archive.openwrt.org", "https://downloads.openwrt.org")
# feed order matters: the first feed that lists a package name decides its record
FEEDS = ("base", "packages", "luci", "routing", "telephony", "management")
ELF_MAGIC = b"\x7fELF"
MAX_PACK_BYTES = 10 * 1024 * 1024

# (release, target, subtarget, package architecture): every release x target of corpus B
REQUIRED = (
    ("19.07.10", "armvirt", "32", "arm_cortex-a15_neon-vfpv4"),
    ("19.07.10", "x86", "64", "x86_64"),
    ("21.02.7", "armvirt", "32", "arm_cortex-a15_neon-vfpv4"),
    ("21.02.7", "malta", "be", "mips_24kc"),
    ("21.02.7", "x86", "64", "x86_64"),
    ("22.03.7", "armvirt", "32", "arm_cortex-a15_neon-vfpv4"),
    ("22.03.7", "malta", "be", "mips_24kc"),
    ("22.03.7", "x86", "64", "x86_64"),
    ("23.05.5", "armsr", "armv7", "arm_cortex-a7_neon-vfpv4"),
    ("23.05.5", "armsr", "armv8", "aarch64_generic"),
    ("23.05.5", "malta", "be", "mips_24kc"),
    ("23.05.5", "x86", "64", "x86_64"),
    ("24.10.8", "armsr", "armv7", "arm_cortex-a7_neon-vfpv4"),
    ("24.10.8", "armsr", "armv8", "aarch64_generic"),
    ("24.10.8", "malta", "be", "mips_24kc"),
    ("24.10.8", "x86", "64", "x86_64"),
)
# common targets of the same releases (--scope all); a target a release does not ship is skipped
COMMON_TARGETS = (
    ("ath79", "generic", "mips_24kc"),
    ("ramips", "mt7621", "mipsel_24kc"),
    ("mediatek", "filogic", "aarch64_cortex-a53"),
    ("ipq40xx", "generic", "arm_cortex-a7_neon-vfpv4"),
    ("bcm27xx", "bcm2711", "aarch64_cortex-a72"),
)
COMMON_RELEASES = ("19.07.10", "21.02.7", "22.03.7", "23.05.5", "24.10.8")

_SHA_LINE = re.compile(r"^([0-9a-f]{64})\s+\*?(\S+)\s*$")
_DIR_LINK = re.compile(r'href="([^"?#/][^"?#]*)/"')


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(doc: Any) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


# --- network ------------------------------------------------------------------------------------------------


_TLS = threading.local()
_ROTATE_LOCK = threading.Lock()
_ROTATE = itertools.count()


def _keepalive_get(host: str, path: str, timeout: float) -> tuple[int, bytes]:
    """GET over a connection kept open per thread: the mirrors cost a TLS handshake per request otherwise,
    which dominates for the small .ipk files."""
    conns = getattr(_TLS, "conns", None)
    if conns is None:
        conns = _TLS.conns = {}
    conn = conns.get(host)
    if conn is None:
        parts = urllib.parse.urlsplit(host)
        cls = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
        conn = conns[host] = cls(parts.hostname, parts.port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": "firmbom-index-builder/1"})
        resp = conn.getresponse()
        return resp.status, resp.read()
    except (http.client.HTTPException, OSError):
        conn.close()
        conns.pop(host, None)
        raise


class Fetcher:
    """Downloads ``<host>/releases/<rel>``, trying each host in turn.

    With ``cache`` the file is kept under ``<cache>/dl/<rel>`` and reused when its SHA-256 matches the digest
    given (or no digest is given). A 404 means the file is absent (None). Other failures move on to the next
    host and are retried; the last one is recorded in ``errors``.
    """

    def __init__(self, cache: Path, hosts: Iterable[str] = HOSTS, timeout: int = 120, retries: int = 3):
        self.cache = Path(cache)
        self.hosts = tuple(hosts)
        self.timeout = timeout
        self.retries = retries
        self.errors: list[str] = []

    def get(self, rel: str, sha256: str | None = None, cache: bool = True) -> bytes | None:
        dest = self.cache / "dl" / rel
        if cache and dest.is_file():
            data = dest.read_bytes()
            if sha256 is None or sha256_hex(data) == sha256:
                return data
            dest.unlink()
        last = ""
        with _ROTATE_LOCK:
            start = next(_ROTATE) % len(self.hosts)
        order = self.hosts[start:] + self.hosts[:start]
        for _ in range(self.retries):
            for host in order:
                try:
                    status, data = _keepalive_get(host, f"/releases/{rel}", self.timeout)
                except (http.client.HTTPException, OSError) as exc:
                    last = f"{host}: {type(exc).__name__}: {exc}"
                    continue
                if status == 404:
                    return None
                if status in (301, 302, 303, 307, 308):  # redirects: the generic client follows them
                    try:
                        req = urllib.request.Request(f"{host}/releases/{rel}",
                                                     headers={"User-Agent": "firmbom-index-builder/1"})
                        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 - fixed hosts
                            data = resp.read()
                    except urllib.error.HTTPError as exc:
                        if exc.code == 404:
                            return None
                        last = f"{host}: HTTP {exc.code}"
                        continue
                    except (urllib.error.URLError, TimeoutError, OSError) as exc:
                        last = f"{host}: {type(exc).__name__}: {exc}"
                        continue
                elif status != 200:
                    last = f"{host}: HTTP {status}"
                    continue
                if sha256 is not None and sha256_hex(data) != sha256:
                    last = f"{host}: digest mismatch for {rel}"
                    continue
                if cache:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    tmp = dest.with_name(dest.name + ".part")
                    tmp.write_bytes(data)
                    tmp.replace(dest)
                return data
            time.sleep(2)
        self.errors.append(f"{rel}: {last}")
        return None

    def get_text(self, rel: str) -> str | None:
        data = self.get(rel)
        return data.decode("utf-8", "replace") if data is not None else None

    def subdirs(self, rel: str) -> list[str]:
        """Sub-directory names in a release directory listing (empty when the directory is absent)."""
        data = self.get(rel.rstrip("/") + "/", cache=False)
        if data is None:
            return []
        return sorted({m for m in _DIR_LINK.findall(data.decode("utf-8", "replace")) if not m.startswith(".")})


def parse_sha256sums(text: str | None) -> dict[str, str]:
    """``sha256sums`` of a directory: relative file name -> SHA-256."""
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        m = _SHA_LINE.match(line.strip())
        if m:
            out[m.group(2).removeprefix("./")] = m.group(1)
    return out


# --- index and package parsing -------------------------------------------------------------------------------


def parse_index(text: str) -> list[dict[str, str]]:
    """RFC822 paragraphs of a Packages file; the first occurrence of a field wins."""
    out: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            if cur:
                out.append(cur)
                cur = {}
            continue
        if line[0] in " \t":
            continue  # continuation line (descriptions)
        key, _, value = line.partition(":")
        key = key.strip()
        if key and key not in cur:
            cur[key] = value.strip()
    if cur:
        out.append(cur)
    return out


def _ipk_members(data: bytes) -> dict[str, bytes]:
    """Members of an .ipk: a gzip-compressed tar (OpenWrt's format) holding debian-binary, control.tar.gz and
    data.tar.gz. An ar archive (the .deb layout) is read too."""
    if data.startswith(b"\x1f\x8b"):
        out: dict[str, bytes] = {}
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as outer:
            for m in outer:
                f = outer.extractfile(m) if m.isreg() else None
                if f is not None:
                    out[m.name.removeprefix("./")] = f.read()
        return out
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("neither a gzip tar nor an ar archive")
    out = {}
    pos = 8
    while pos + 60 <= len(data):
        hdr = data[pos:pos + 60]
        name = hdr[:16].decode("latin-1").strip().rstrip("/")
        size = int(hdr[48:58].decode("ascii").strip())
        out[name] = data[pos + 60:pos + 60 + size]
        pos += 60 + size + (size & 1)
    return out


def norm_path(name: str) -> str | None:
    """Archive member name to an absolute install path ('./usr/lib/x' -> '/usr/lib/x'); None for directories."""
    p = name
    while p.startswith("./"):
        p = p[2:]
    p = p.lstrip("/")
    if not p or p.endswith("/"):
        return None
    return "/" + p


def ipk_elf_paths(ipk: bytes) -> list[str]:
    """Install paths of the regular ELF files in an .ipk. The payload is walked, not kept."""
    members = _ipk_members(ipk)
    data_name = next((n for n in members if n.startswith("data.tar")), None)
    if data_name is None:
        raise ValueError("no data member")
    raw = members[data_name]
    if data_name.endswith(".gz"):
        raw = gzip.decompress(raw)
    elif data_name.endswith(".xz"):
        raw = lzma.decompress(raw)
    elif data_name.endswith(".zst"):
        raise ValueError("zstd data member is not supported")
    out: list[str] = []
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
        for m in tf:
            if not m.isreg():
                continue
            path = norm_path(m.name)
            f = tf.extractfile(m)
            if path is None or f is None:
                continue
            if f.read(4) == ELF_MAGIC:
                out.append(path)
    return sorted(set(out))


# --- pack assembly ---------------------------------------------------------------------------------------------


def build_entry(scanned: Iterable[tuple[dict[str, str], list[str]]]) -> tuple[dict[str, Any], dict[str, int]]:
    """One pack entry from (index record, ELF install paths) pairs.

    A path listed by two different packages is ambiguous and is dropped: the pack assigns only what it knows.
    """
    rows = sorted(scanned, key=lambda r: (r[0]["name"], r[0]["feed"]))
    packages: list[list[str]] = []
    owners: dict[str, list[int]] = {}
    for rec, paths in rows:
        idx = len(packages)
        packages.append([rec["name"], rec.get("Version", ""), rec.get("Source") or rec["name"], rec["feed"]])
        for p in paths:
            owners.setdefault(p, []).append(idx)
    files: dict[str, int] = {}
    ambiguous = 0
    for p in sorted(owners):
        idxs = sorted(set(owners[p]))
        if len(idxs) == 1:
            files[p] = idxs[0]
        else:
            ambiguous += 1
    return {"packages": packages, "files": files}, {
        "packages": len(packages), "files": len(files), "ambiguous_paths": ambiguous}


def pack_hash(packs: dict[str, Any], index_files: list[dict[str, str]]) -> str:
    return sha256_hex(canonical_json({"packs": packs, "index_files": index_files}))


class Builder:
    """Accumulates pack entries. ``fetch`` and ``ipk_loader`` are injectable for tests."""

    def __init__(self, cache: Path, jobs: int = 16, fetcher: Fetcher | None = None,
                 ipk_loader: Callable[[dict[str, str], str], bytes | None] | None = None):
        self.cache = Path(cache)
        self.jobs = jobs
        self.fetch = fetcher or Fetcher(self.cache)
        self.ipk_loader = ipk_loader or (lambda rec, rel: self.fetch.get(rel, rec.get("SHA256sum") or None))
        self.index_files: list[dict[str, str]] = []
        self.packs: dict[str, dict[str, Any]] = {}
        self.report: dict[str, Any] = {"packs": {}, "missing": [], "errors": []}

    def _index(self, rel: str, sha: str | None) -> list[dict[str, str]] | None:
        data = self.fetch.get(rel, sha)
        if data is None:
            return None
        try:
            text = gzip.decompress(data).decode("utf-8", "replace")
        except (OSError, EOFError) as exc:
            self.report["errors"].append(f"{rel}: index unreadable: {exc}")
            return None
        self.index_files.append({"url": rel, "sha256": sha256_hex(data)})
        return parse_index(text)

    def _scan(self, recs: list[dict[str, str]]) -> list[tuple[dict[str, str], list[str]]]:
        """ELF paths of each record's .ipk (``rec['_dir']`` is the directory the Filename is relative to)."""
        def one(rec: dict[str, str]) -> tuple[dict[str, str], list[str]] | None:
            sha = rec.get("SHA256sum") or None
            cached = self.cache / "elf" / f"{sha}.json" if sha else None
            if cached is not None and cached.is_file():
                try:
                    return rec, json.loads(cached.read_text(encoding="utf-8"))
                except ValueError:
                    cached.unlink()  # a cache file cut short by an interrupted run: read the package again
            rel = f"{rec['_dir']}/{rec['Filename']}"
            data = self.ipk_loader(rec, rel)
            if data is None:
                self.report["missing"].append(rel)
                return None
            try:
                paths = ipk_elf_paths(data)
            except (ValueError, OSError, EOFError, tarfile.TarError, lzma.LZMAError, gzip.BadGzipFile) as exc:
                self.report["errors"].append(f"{rel}: {exc}")
                return None
            if cached is not None:
                cached.parent.mkdir(parents=True, exist_ok=True)
                tmp = cached.with_name(cached.name + ".part")
                tmp.write_text(json.dumps(paths), encoding="utf-8")
                tmp.replace(cached)
            return rec, paths

        with ThreadPoolExecutor(max_workers=self.jobs) as pool:
            return [d for d in pool.map(one, recs) if d is not None]

    def build_arch(self, release: str, arch: str) -> None:
        key = f"{release}|{arch}"
        if key in self.packs:
            return
        base = f"{release}/packages/{arch}"
        sums = parse_sha256sums(self.fetch.get_text(f"{base}/sha256sums"))
        chosen: dict[str, dict[str, str]] = {}
        for feed in FEEDS:
            recs = self._index(f"{base}/{feed}/Packages.gz", sums.get(f"{feed}/Packages.gz"))
            for r in recs or []:
                if r.get("Package") and r.get("Filename") and r["Package"] not in chosen:
                    r.update(name=r["Package"], feed=feed, _dir=f"{base}/{feed}")
                    chosen[r["Package"]] = r
        if not chosen:
            self.report["missing"].append(f"{base}: no feed index")
            return
        self._place(key, self._scan([chosen[n] for n in sorted(chosen)]), base)

    def build_target(self, release: str, target: str, sub: str) -> None:
        key = f"{release}|{target}/{sub}"
        if key in self.packs:
            return
        base = f"{release}/targets/{target}/{sub}"
        sums = parse_sha256sums(self.fetch.get_text(f"{base}/packages/sha256sums"))
        kmod_recs: list[dict[str, str]] = []
        for hash_dir in self.fetch.subdirs(f"{base}/kmods"):
            kdir = f"{base}/kmods/{hash_dir}"
            ksums = parse_sha256sums(self.fetch.get_text(f"{kdir}/sha256sums"))
            for r in self._index(f"{kdir}/Packages.gz", ksums.get("Packages.gz")) or []:
                if r.get("Package") and r.get("Filename"):
                    r.update(name=r["Package"], feed="kmods", _dir=kdir)
                    kmod_recs.append(r)
        # the target's package index repeats the kmods it lists: one record per name, the kmods one first
        kmod_names = {r["name"] for r in kmod_recs}
        tgt_recs: list[dict[str, str]] = []
        for r in self._index(f"{base}/packages/Packages.gz", sums.get("Packages.gz")) or []:
            if r.get("Package") and r.get("Filename") and r["Package"] not in kmod_names:
                r.update(name=r["Package"], feed="target", _dir=f"{base}/packages")
                kmod_names.add(r["Package"])
                tgt_recs.append(r)
        recs = kmod_recs + tgt_recs
        if not recs:
            self.report["missing"].append(f"{base}: no target index")
            return
        self._place(key, self._scan(recs), base)

    def _place(self, key: str, scanned: list[tuple[dict[str, str], list[str]]], base: str) -> None:
        entry, stats = build_entry(scanned)
        self.packs[key] = entry
        self.report["packs"][key] = {"base": base, **stats}
        print(f"{time.strftime('%H:%M:%S')} {key}: {stats} missing={len(self.report['missing'])} "
              f"errors={len(self.report['errors'])}", file=sys.stderr, flush=True)

    def document(self) -> dict[str, Any]:
        packs = {k: self.packs[k] for k in sorted(self.packs)}
        index_files = sorted(self.index_files, key=lambda r: r["url"])
        return {"format": FORMAT, "index_files": index_files, "packs": packs,
                "pack_sha256": pack_hash(packs, index_files)}


def targets_for(scope: str) -> list[tuple[str, str, str, str]]:
    out = list(REQUIRED)
    if scope == "all":
        out += [(rel, t, s, a) for rel in COMMON_RELEASES for t, s, a in COMMON_TARGETS]
    return list(dict.fromkeys(out))


def build(scope: str, cache: Path, jobs: int, out: Path | None) -> dict[str, Any]:
    b = Builder(cache, jobs=jobs)
    for rel, target, sub, arch in targets_for(scope):
        b.build_arch(rel, arch)
        b.build_target(rel, target, sub)
    doc = b.document()
    b.report["fetch_errors"] = b.fetch.errors
    b.report["pack_sha256"] = doc["pack_sha256"]
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        blob = lzma.compress(canonical_json(doc), format=lzma.FORMAT_XZ, preset=9 | lzma.PRESET_EXTREME)
        out.write_bytes(blob)
        b.report.update(out=str(out), bytes_xz=len(blob), over_10mb=len(blob) > MAX_PACK_BYTES)
        manifest = out.with_name(out.name.split(".")[0] + ".build.json")
        manifest.write_text(json.dumps(b.report, indent=1, sort_keys=True), encoding="utf-8")
    return b.report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build the OpenWrt distribution file-list pack.")
    ap.add_argument("--scope", choices=("required", "all"), default="required")
    ap.add_argument("--cache", type=Path, required=True, help="download cache (never committed)")
    ap.add_argument("--out", type=Path, required=True, help="pack file (.json.xz)")
    ap.add_argument("--jobs", type=int, default=16)
    args = ap.parse_args(argv)
    rep = build(args.scope, args.cache, args.jobs, args.out)
    files = sum(p["files"] for p in rep["packs"].values())
    print(f"packs={len(rep['packs'])} files={files} missing={len(rep['missing'])} "
          f"errors={len(rep['errors'])} bytes_xz={rep.get('bytes_xz')} pack_sha256={rep['pack_sha256']}")
    if rep.get("over_10mb"):
        print("pack is over 10 MB: keep it outside the repository and load it by path", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
