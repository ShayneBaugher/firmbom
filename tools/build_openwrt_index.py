#!/usr/bin/env python3
"""Build the OpenWrt distribution file-list pack (``firmbom-openwrt-index/1``).

For every OpenWrt release and architecture in scope, the pack maps the install paths of the ELF files in the
official package feeds to the packages (name, version, source package, feed) that install them, each with the
SHA-256 of that file's content (format 2: ``files`` maps a path to ``[[package index, digest], ...]``; a path that
several packages install, such as odhcpd and odhcpd-ipv6only, keeps all of them and the scan picks the one whose
content the image holds). The feeds of a release directory keep being rebuilt after the release (LuCI, the
packages feed): the digest is how a scan tells the build an image holds from a later one. Kernel modules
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
    python tools/build_openwrt_index.py --scope tree --feeds base --cache D:\\firmbom-work\\packs\\openwrt\\cache \\
        --out D:\\firmbom-work\\packs\\openwrt\\out\\owrt-tree.json.xz

``--scope required`` covers the release x target combinations of corpus B. ``--scope all`` adds the common
targets (ath79, ramips, mediatek, ipq40xx, bcm27xx) of the same releases.

``--scope tree`` enumerates the release tree from the mirrors' directory listings: every point release (RCs are
not enumerated) of every series from 17.01 up, or the ``--releases`` given. For each: every target/subtarget
(target packages and kmods; a kmod whose modules all say ``intree=Y`` in their modinfo is the kernel's and is
not carried: OpenWrt's own kernel packages, such as button-hotplug, carry the kernel's version and are kept). The feed
packages of the newest point release of each series are read for every architecture, with ``--feeds full`` (all
feeds) or ``--feeds base`` (the base feed only) or not at all (``--feeds none``).

Not read: OpenWrt 25.12 and later publish apk packages (packages.adb and .apk), not ipk with Packages.gz; a release
whose indexes are absent is reported as missing, and its pack is empty.

Politeness: at most four requests in flight, a generic User-Agent, growing pauses on failure, and a run of
``MAX_CONSECUTIVE_FAILURES`` failed fetches stops the build with nothing written (re-running resumes from the
cache). ``.ipk`` payloads are read and discarded; only the ELF list of each package is cached (under ``elf/``).
Downloads are cached under ``--cache``, which is never committed.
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

FORMAT = "firmbom-openwrt-index/2"
HASH_HEX = 32  # 128 bits of each ELF file's SHA-256: enough to tell builds apart, half the size
# The mirrors carry identical bytes and each has its own bandwidth, so requests start at a rotating host.
HOSTS = ("https://mirror-03.infra.openwrt.org", "https://archive.openwrt.org", "https://downloads.openwrt.org")
# feed order matters: the first feed that lists a package name decides its record
FEEDS = ("base", "packages", "luci", "routing", "telephony", "management")
ELF_MAGIC = b"\x7fELF"
MAX_PACK_BYTES = 10 * 1024 * 1024
MAX_JOBS = 4  # politeness: at most four parallel requests to the mirrors
MAX_CONSECUTIVE_FAILURES = 25  # a run of failed fetches this long stops the build (the mirror is down or refusing)
USER_AGENT = "firmbom-kb-builder"
RELEASE_NAME = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")  # point releases only: release candidates are not enumerated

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
    ("23.05.5", "armsr", "armv7", "arm_cortex-a15_neon-vfpv4"),  # the images state a15 (DISTRIB_ARCH)
    ("23.05.5", "armsr", "armv8", "aarch64_generic"),
    ("23.05.5", "malta", "be", "mips_24kc"),
    ("23.05.5", "x86", "64", "x86_64"),
    ("24.10.8", "armsr", "armv7", "arm_cortex-a15_neon-vfpv4"),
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


class FetchStopped(RuntimeError):
    """Raised when the mirrors keep failing: the build stops rather than hammer them."""


def is_release_dir(name: str) -> bool:
    """A point release directory name: 'X.Y.Z' (RCs and other names are excluded)."""
    return RELEASE_NAME.match(name) is not None


def series_of(release: str) -> str:
    """'24.10.8' -> '24.10' (the series a point release belongs to)."""
    return release.rsplit(".", 1)[0]


def latest_per_series(releases: Iterable[str]) -> list[str]:
    """The newest point release of each series, by version order."""
    best: dict[str, str] = {}
    for r in releases:
        s = series_of(r)
        if s not in best or _version_key(r) > _version_key(best[s]):
            best[s] = r
    return sorted(best.values(), key=_version_key)


def _version_key(release: str) -> tuple[int, ...]:
    return tuple(int(x) for x in release.split("."))


def listed_dirs(html: str | None) -> list[str]:
    """Sub-directory names of a mirror directory listing: relative links only (no scheme, no parent, no dot names).
    The footer of a listing links out to other sites; those are not directories of the release tree."""
    if not html:
        return []
    out = set()
    for m in _DIR_LINK.findall(html):
        if ":" in m or m.startswith(".") or "/" in m:
            continue
        out.add(m)
    return sorted(out)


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

    def __init__(self, cache: Path, hosts: Iterable[str] = HOSTS, timeout: int = 120, retries: int = 3,
                 max_consecutive: int = MAX_CONSECUTIVE_FAILURES):
        self.cache = Path(cache)
        self.hosts = tuple(hosts)
        self.timeout = timeout
        self.retries = retries
        self.max_consecutive = max_consecutive
        self.errors: list[str] = []
        self.requests = 0  # network requests made (cache hits excluded)
        self.bytes = 0  # bytes received over the network
        self.consecutive = 0  # failed fetches in a row; any success resets it
        self._prefer: dict[str, str] = {}  # release (first path segment) -> the mirror that last served it
        self.optional_failures: list[str] = []  # checksum files that could not be had (their indexes unverified)
        self._lock = threading.Lock()

    def _fail(self, rel: str, last: str) -> None:
        with self._lock:
            self.errors.append(f"{rel}: {last}")
            self.consecutive += 1
            if self.consecutive >= self.max_consecutive:
                raise FetchStopped(f"{self.consecutive} failed fetches in a row, last: {rel}: {last}")

    def _ok(self, nbytes: int) -> None:
        with self._lock:
            self.consecutive = 0
            self.bytes += nbytes
            self.requests += 1

    def get(self, rel: str, sha256: str | None = None, cache: bool = True, optional: bool = False) -> bytes | None:
        """The bytes of ``rel``, or None when every mirror says it is absent (404) or it cannot be had.

        A 404 on one mirror is not final: the next mirror is asked (the archive holds releases the main mirror
        has dropped). Failures are retried with growing pauses; a run of failed fetches stops the build.
        ``optional`` (a checksum file): a failure is not a build error; the index it would verify is then reported
        as unverified."""
        dest = self.cache / "dl" / rel
        if cache and dest.is_file():
            data = dest.read_bytes()
            if sha256 is None or sha256_hex(data) == sha256:
                return data
            dest.unlink()
        last = ""
        top = rel.split("/", 1)[0]  # a release: the mirror that served it last is asked first (archived releases
        with _ROTATE_LOCK:  # are absent from the main mirror: asking it first costs a round trip per package)
            start = next(_ROTATE) % len(self.hosts)
        order = self.hosts[start:] + self.hosts[:start]
        if self._prefer.get(top) in order:
            order = [self._prefer[top]] + [h for h in order if h != self._prefer[top]]
        absent = unavailable = 0
        for attempt in range(self.retries):
            absent = unavailable = 0
            for host in order:
                try:
                    status, data = _keepalive_get(host, f"/releases/{rel}", self.timeout)
                except (http.client.HTTPException, OSError) as exc:
                    last = f"{host}: {type(exc).__name__}: {exc}"
                    continue
                if status in (301, 302, 303, 307, 308):  # redirects: the generic client follows them
                    try:
                        req = urllib.request.Request(f"{host}/releases/{rel}", headers={"User-Agent": USER_AGENT})
                        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 - fixed hosts
                            status, data = resp.status, resp.read()
                    except urllib.error.HTTPError as exc:
                        status, data = exc.code, b""
                    except (urllib.error.URLError, TimeoutError, OSError) as exc:
                        last = f"{host}: {type(exc).__name__}: {exc}"
                        continue
                if status == 404:
                    absent += 1
                    continue
                if status != 200:
                    last = f"{host}: HTTP {status}"
                    unavailable += status >= 500
                    continue
                if sha256 is not None and sha256_hex(data) != sha256:
                    last = f"{host}: digest mismatch for {rel}"
                    continue
                self._ok(len(data))
                self._prefer[top] = host
                if cache:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    tmp = dest.with_name(dest.name + ".part")
                    tmp.write_bytes(data)
                    tmp.replace(dest)
                return data
            if absent == len(order):
                return None  # absent everywhere: not an error
            time.sleep(2 * (attempt + 1))
        if absent >= 2 and absent + unavailable == len(order):
            # two mirrors say absent and the rest only refuse (downloads.openwrt.org answers 503 for releases it has
            # dropped): absent, not a failed fetch
            return None
        if optional:
            with self._lock:
                self.optional_failures.append(f"{rel}: {last}")
            return None
        self._fail(rel, last)
        return None

    def get_text(self, rel: str, optional: bool = False) -> str | None:
        data = self.get(rel, optional=optional)
        return data.decode("utf-8", "replace") if data is not None else None

    def subdirs(self, rel: str) -> list[str]:
        """Sub-directory names in a directory listing (empty when the directory is absent)."""
        path = rel.strip("/") + "/" if rel.strip("/") else ""
        data = self.get(path, cache=False)
        if data is None:
            return []
        return listed_dirs(data.decode("utf-8", "replace"))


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


_INTREE = b"intree=Y\x00"


def ipk_elf_files(ipk: bytes) -> tuple[list[list[str]], bool]:
    """[[install path, digest]] of the regular ELF files in an .ipk, and whether it holds kernel modules that all
    say they were built in the kernel tree (modinfo ``intree=Y``). The payload is walked, not kept."""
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
    out: dict[str, str] = {}
    modules = intree = 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
        for m in tf:
            if not m.isreg():
                continue
            path = norm_path(m.name)
            f = tf.extractfile(m)
            if path is None or f is None:
                continue
            body = f.read()
            if body[:4] != ELF_MAGIC:
                continue
            out[path] = sha256_hex(body)[:HASH_HEX]
            if path.endswith(".ko"):
                modules += 1
                intree += _INTREE in body
    return [[p, out[p]] for p in sorted(out)], bool(modules) and intree == modules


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


def build_entry(scanned: Iterable[tuple[dict[str, str], list[list[str]]]]) -> tuple[dict[str, Any], dict[str, int]]:
    """One pack entry from (index record, [[ELF install path, digest]]) pairs. A path several packages install
    keeps every one of them with its digest (``shared_paths`` counts those)."""
    rows = sorted(scanned, key=lambda r: (r[0]["name"], r[0]["feed"]))
    packages: list[list[str]] = []
    owners: dict[str, list[list]] = {}
    for rec, files in rows:
        idx = len(packages)
        packages.append([rec["name"], rec.get("Version", ""), rec.get("Source") or rec["name"], rec["feed"]])
        for p, digest in files:
            owners.setdefault(p, []).append([idx, digest])
    out = {p: sorted(owners[p]) for p in sorted(owners)}
    shared = sum(1 for v in out.values() if len({i for i, _ in v}) > 1)
    return {"packages": packages, "files": out}, {
        "packages": len(packages), "files": len(out), "shared_paths": shared}


def pack_hash(packs: dict[str, Any], index_files: list[dict[str, str]]) -> str:
    return sha256_hex(canonical_json({"packs": packs, "index_files": index_files}))


class Builder:
    """Accumulates pack entries. ``fetch`` and ``ipk_loader`` are injectable for tests."""

    def __init__(self, cache: Path, jobs: int = MAX_JOBS, fetcher: Fetcher | None = None,
                 ipk_loader: Callable[[dict[str, str], str], bytes | None] | None = None):
        self.cache = Path(cache)
        self.jobs = max(1, min(jobs, MAX_JOBS))
        self.fetch = fetcher or Fetcher(self.cache)
        # a package is read and discarded: only its ELF list is kept (under elf/), never the .ipk itself
        self.ipk_loader = ipk_loader or (lambda rec, rel: self.fetch.get(rel, rec.get("SHA256sum") or None,
                                                                         cache=False))
        self.index_files: list[dict[str, str]] = []
        self.packs: dict[str, dict[str, Any]] = {}
        self.report: dict[str, Any] = {"packs": {}, "missing": [], "errors": [], "unverified": []}
        self.lock = threading.Lock()

    def _index(self, rel: str, sha: str | None) -> list[dict[str, str]] | None:
        data = self.fetch.get(rel, sha)
        if data is None:
            return None
        if sha is None:
            self.report["unverified"].append(f"{rel}: no sha256sums entry")
        try:
            text = gzip.decompress(data).decode("utf-8", "replace")
        except (OSError, EOFError) as exc:
            self.report["errors"].append(f"{rel}: index unreadable: {exc}")
            return None
        self.index_files.append({"url": rel, "sha256": sha256_hex(data)})
        return parse_index(text)

    def list_arches(self, release: str) -> list[str]:
        return self.fetch.subdirs(f"{release}/packages")

    def list_subtargets(self, release: str) -> list[tuple[str, str]]:
        out = []
        for target in self.fetch.subdirs(f"{release}/targets"):
            for sub in self.fetch.subdirs(f"{release}/targets/{target}"):
                out.append((target, sub))
        return out

    def build_release(self, release: str, feeds: str) -> None:
        """Every target/subtarget of a release (target packages and kmods), then the feed packages of its
        architectures when ``feeds`` is "full" (all feeds) or "base" (the base feed only)."""
        for target, sub in self.list_subtargets(release):
            self.build_target(release, target, sub)
        if feeds == "none":
            return
        for arch in self.list_arches(release):
            self.build_arch(release, arch, FEEDS if feeds == "full" else ("base",))

    def _scan(self, recs: list[dict[str, str]]) -> list[tuple[dict[str, str], list[list[str]]]]:
        """[[ELF path, digest]] of each record's .ipk (``rec['_dir']`` is the directory the Filename is relative
        to). A kmod whose modules are all built in the kernel tree is left out (counted)."""
        def one(rec: dict[str, str]) -> tuple[dict[str, str], list[list[str]]] | None:
            sha = rec.get("SHA256sum") or None
            cached = self.cache / "elf2" / f"{sha}.json" if sha else None
            got = None
            if cached is not None and cached.is_file():
                try:
                    got = json.loads(cached.read_text(encoding="utf-8"))
                except ValueError:
                    cached.unlink()  # a cache file cut short by an interrupted run: read the package again
            if got is None:
                rel = f"{rec['_dir']}/{rec['Filename']}"
                data = self.ipk_loader(rec, rel)
                if data is None:
                    self.report["missing"].append(rel)
                    return None
                try:
                    files, intree = ipk_elf_files(data)
                except (ValueError, OSError, EOFError, tarfile.TarError, lzma.LZMAError, gzip.BadGzipFile) as exc:
                    self.report["errors"].append(f"{rel}: {exc}")
                    return None
                got = {"files": files, "intree": intree}
                if cached is not None:
                    cached.parent.mkdir(parents=True, exist_ok=True)
                    tmp = cached.with_name(cached.name + ".part")
                    tmp.write_text(json.dumps(got), encoding="utf-8")
                    tmp.replace(cached)
            if got["intree"] and rec.get("feed") == "kmods":
                with self.lock:
                    self.report["in_tree_kmods_skipped"] = self.report.get("in_tree_kmods_skipped", 0) + 1
                return None  # the kernel's own module: the kernel identifies it
            return rec, got["files"]

        with ThreadPoolExecutor(max_workers=self.jobs) as pool:
            return [d for d in pool.map(one, recs) if d is not None]

    def build_arch(self, release: str, arch: str, feeds: tuple[str, ...] = FEEDS) -> None:
        key = f"{release}|{arch}"
        if key in self.packs:
            return
        base = f"{release}/packages/{arch}"
        sums = parse_sha256sums(self.fetch.get_text(f"{base}/sha256sums", optional=True))
        if not sums:
            self.report["unverified"].append(f"{base}/sha256sums: not available, feed indexes unverified")
        chosen: dict[str, dict[str, str]] = {}
        for feed in feeds:
            recs = self._index(f"{base}/{feed}/Packages.gz", sums.get(f"{feed}/Packages.gz"))
            for r in recs or []:
                if r.get("Package") and r.get("Filename") and r["Package"] not in chosen:
                    r.update(name=r["Package"], feed=feed, _dir=f"{base}/{feed}")
                    chosen[r["Package"]] = r
        if not chosen:
            self.report["missing"].append(f"{base}: no feed index")
            return
        self._place(key, self._scan([chosen[n] for n in sorted(chosen)]), base, feeds)

    def build_target(self, release: str, target: str, sub: str) -> None:
        key = f"{release}|{target}/{sub}"
        if key in self.packs:
            return
        base = f"{release}/targets/{target}/{sub}"
        # the target directory's sha256sums names every index below it ("packages/Packages.gz", "kmods/<dir>/...")
        sums = parse_sha256sums(self.fetch.get_text(f"{base}/sha256sums", optional=True))
        if not sums:
            self.report["unverified"].append(f"{base}/sha256sums: not available, target indexes unverified")
        kmod_recs: list[dict[str, str]] = []
        kmod_names: set[str] = set()
        for hash_dir in self.fetch.subdirs(f"{base}/kmods"):
            kdir = f"{base}/kmods/{hash_dir}"
            kver = hash_dir.split("-", 1)[0]  # the kernel version the kmods of this directory were built for
            ksha = sums.get(f"kmods/{hash_dir}/Packages.gz")
            if ksha is None:  # some releases checksum a kmods index only in its own directory
                ksha = parse_sha256sums(self.fetch.get_text(f"{kdir}/sha256sums", optional=True)).get("Packages.gz")
            for r in self._index(f"{kdir}/Packages.gz", ksha) or []:
                if r.get("Package") and r.get("Filename"):
                    kmod_names.add(r["Package"])
                    # read whatever its version: an in-tree module says so in its modinfo (_scan leaves it out)
                    r.update(name=r["Package"], feed="kmods", _dir=kdir, _kver=kver)
                    kmod_recs.append(r)
        # the target's package index repeats the kmods it lists: one record per name, the kmods one first
        tgt_recs: list[dict[str, str]] = []
        for r in self._index(f"{base}/packages/Packages.gz", sums.get("packages/Packages.gz")) or []:
            if r.get("Package") and r.get("Filename") and r["Package"] not in kmod_names:
                r.update(name=r["Package"], feed="target", _dir=f"{base}/packages")
                kmod_names.add(r["Package"])
                tgt_recs.append(r)
        recs = kmod_recs + tgt_recs
        if not recs:
            self.report["missing"].append(f"{base}: no target index")
            return
        self._place(key, self._scan(recs), base, ("kmods", "target"))

    def _place(self, key: str, scanned: list[tuple[dict[str, str], list[str]]], base: str,
               feeds: tuple[str, ...]) -> None:
        entry, stats = build_entry(scanned)
        entry["feeds"] = list(feeds)
        self.packs[key] = entry
        self.report["packs"][key] = {"base": base, "feeds": list(feeds), **stats}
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


_UPSTREAM_VERSION = re.compile(r"^(\d+\.\d+\.\d+)")


def in_tree_kmod(name: str, version: str, kver: str) -> bool:
    """A kmod built from the kernel tree of its target: its version's upstream part is the kernel version its kmods
    directory names. The lookup (openwrt_index._in_tree_kmod) never names those files: the kernel identifies them,
    so the pack does not carry them and the .ipk is not read. Out-of-tree kmods (their own version) are kept."""
    u = _UPSTREAM_VERSION.match(version or "")
    return name.startswith("kmod-") and bool(u) and u.group(1) == kver


def list_releases(b: Builder) -> list[str]:
    """Point releases named by each mirror's release directory (the union: the archive keeps releases the main
    mirror has dropped). Release candidates and other names are not enumerated."""
    names: set[str] = set()
    for host in b.fetch.hosts:
        try:
            status, data = _keepalive_get(host, "/releases/", b.fetch.timeout)
        except (http.client.HTTPException, OSError) as exc:
            b.report["errors"].append(f"{host}/releases/: {type(exc).__name__}: {exc}")
            continue
        if status != 200:
            b.report["errors"].append(f"{host}/releases/: HTTP {status}")
            continue
        names.update(n for n in listed_dirs(data.decode("utf-8", "replace")) if is_release_dir(n))
    return sorted(names, key=_version_key)


def build(scope: str, cache: Path, jobs: int, out: Path | None, feeds: str = "full",
          releases: list[str] | None = None) -> dict[str, Any]:
    """``scope`` "required" or "all" builds the fixed sets of corpus B (see REQUIRED); "tree" enumerates every
    point release from the mirrors (or ``releases``) and builds each one's targets, and the feed packages of the
    newest point release of each series (all its architectures) with ``feeds`` "full" or "base"."""
    b = Builder(cache, jobs=jobs)
    if scope == "tree":
        rels = releases or list_releases(b)
        b.report["releases"] = rels
        latest = set(latest_per_series(rels))
        for rel in rels:
            print(f"{time.strftime('%H:%M:%S')} release {rel}", file=sys.stderr, flush=True)
            b.build_release(rel, feeds if rel in latest else "none")
    else:
        for rel, target, sub, arch in targets_for(scope):
            b.build_arch(rel, arch)
            b.build_target(rel, target, sub)
    doc = b.document()
    b.report["fetch_errors"] = b.fetch.errors
    b.report["requests"] = b.fetch.requests
    b.report["optional_failures"] = b.fetch.optional_failures
    b.report["downloaded_bytes"] = b.fetch.bytes
    b.report["pack_sha256"] = doc["pack_sha256"]
    # a pack built while mirrors failed is incomplete: nothing is written, so a re-run fills the gaps from the cache
    b.report["complete"] = not b.fetch.errors
    if out is not None and b.report["complete"]:
        out.parent.mkdir(parents=True, exist_ok=True)
        blob = lzma.compress(canonical_json(doc), format=lzma.FORMAT_XZ, preset=9 | lzma.PRESET_EXTREME)
        out.write_bytes(blob)
        b.report.update(out=str(out), bytes_xz=len(blob), over_10mb=len(blob) > MAX_PACK_BYTES)
        stem = out.name[:-len(".json.xz")] if out.name.endswith(".json.xz") else out.stem
        manifest = out.with_name(stem + ".build.json")
        manifest.write_text(json.dumps(b.report, indent=1, sort_keys=True), encoding="utf-8")
    return b.report


def merge_packs(paths: list[Path], out: Path) -> dict[str, Any]:
    """One pack from several packs built for different releases (no key may be in two of them). The result's
    ``pack_sha256`` is computed as for a build; ``merged_from`` lists the input hashes. Nothing is downloaded."""
    packs: dict[str, Any] = {}
    index: dict[str, str] = {}
    merged_from = []
    for p in paths:
        doc = json.loads(lzma.decompress(Path(p).read_bytes()).decode("utf-8"))
        if doc.get("format") != FORMAT:
            raise ValueError(f"{p}: not a {FORMAT} pack")  # format 1 packs (no digests) are rebuilt, not merged
        merged_from.append(doc["pack_sha256"])
        for key, entry in doc["packs"].items():
            if key in packs:
                raise ValueError(f"{key} is in two packs ({p})")
            packs[key] = entry
        for rec in doc["index_files"]:
            if index.setdefault(rec["url"], rec["sha256"]) != rec["sha256"]:
                raise ValueError(f"{rec['url']}: two different digests")
    packs = {k: packs[k] for k in sorted(packs)}
    index_files = [{"url": u, "sha256": index[u]} for u in sorted(index)]
    doc = {"format": FORMAT, "index_files": index_files, "packs": packs,
           "pack_sha256": pack_hash(packs, index_files), "merged_from": merged_from}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(lzma.compress(canonical_json(doc), format=lzma.FORMAT_XZ, preset=9 | lzma.PRESET_EXTREME))
    return doc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build the OpenWrt distribution file-list pack.")
    ap.add_argument("--merge", nargs="+", metavar="PACK",
                    help="merge built packs into --out (no download); the packs must not share a key")
    ap.add_argument("--scope", choices=("required", "all", "tree"), default="required",
                    help="tree: every point release on the mirrors (see build())")
    ap.add_argument("--feeds", choices=("full", "base", "none"), default="full",
                    help="tree scope: feeds of the newest point release of each series (full: all feeds)")
    ap.add_argument("--releases", nargs="+", metavar="REL",
                    help="tree scope: only these point releases (a test or a partial build)")
    ap.add_argument("--cache", type=Path, help="download cache (never committed); not used by --merge")
    ap.add_argument("--out", type=Path, required=True, help="pack file (.json.xz)")
    ap.add_argument("--jobs", type=int, default=MAX_JOBS, help=f"parallel requests, at most {MAX_JOBS}")
    args = ap.parse_args(argv)
    if args.merge:
        doc = merge_packs([Path(p) for p in args.merge], args.out)
        print(f"packs={len(doc['packs'])} files={sum(len(p['files']) for p in doc['packs'].values())} "
              f"pack_sha256={doc['pack_sha256']}")
        return 0
    if args.cache is None:
        ap.error("--cache is required (except with --merge)")
    try:
        rep = build(args.scope, args.cache, args.jobs, args.out, feeds=args.feeds, releases=args.releases)
    except FetchStopped as exc:
        print(f"stopped: {exc}. Nothing written; re-running resumes from the cache.", file=sys.stderr)
        return 3
    if not rep["complete"]:
        print(f"incomplete: {len(rep['fetch_errors'])} fetches failed (first: {rep['fetch_errors'][0]}). "
              "Nothing written; re-running resumes from the cache.", file=sys.stderr)
        return 4
    files = sum(p["files"] for p in rep["packs"].values())
    print(f"packs={len(rep['packs'])} files={files} missing={len(rep['missing'])} "
          f"errors={len(rep['errors'])} unverified={len(rep['unverified'])} requests={rep['requests']} "
          f"downloaded_bytes={rep['downloaded_bytes']} bytes_xz={rep.get('bytes_xz')} "
          f"pack_sha256={rep['pack_sha256']}")
    if rep.get("over_10mb"):
        print("pack is over 10 MB: keep it outside the repository and load it by path", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
