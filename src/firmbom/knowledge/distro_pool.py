"""Known-file database from distribution binary packages (Debian and Ubuntu).

The debug-symbol indexes (``firmbom kb build`` on a ``Packages`` index of -dbgsym packages) name the build IDs of
the binaries that have symbols. Security-pocket versions and packages without a debug package (libc6, python3.11,
perl-base) are missing from them. This module reads the binary packages themselves: for each selected package it
downloads the .deb, checks it against the SHA-256 the signed suite index lists for it, records the code files and
ELF build IDs it installs with :func:`firmbom.knowledge.known_files.learn_package`, and deletes it. The output is an ordinary
``firmbom-known-files/1`` database, which ``firmbom scan --known-files`` reads next to the debug-index databases.

Trust chain: ``InRelease`` (its clear-signed body) is compared with the ``Release`` file; ``Release`` lists the
SHA-256 of each ``Packages`` index, and each index lists the SHA-256 and size of each .deb. A mismatch at any step
is an error for that file: it is logged and never ingested. The OpenPGP signature of ``InRelease`` is not checked
here (no gpgv on the build host); the chain is therefore only as good as the HTTPS mirror.

Selection does not depend on any scanned image. Names are ranked by Priority (required, important, standard, optional,
extra), then by popularity-contest rank (``by_inst``), then by name. Only packages whose index entry is built for the
requested architecture are considered (``Architecture: all`` is never ELF content). For each selected name, every
listed version in every pocket of the suite is taken.

Run state lives in a state directory: ``parts/<sha256 of the .deb>.json`` holds the database of one package (its
presence means the package is done, so a rerun skips it), and ``state.json`` holds the counters and the last
rejections and failures. The output database merges the parts of the currently selected packages in sorted order,
so the same inputs give a byte-identical file.
"""

from __future__ import annotations

import concurrent.futures as cf
import gc
import gzip
import hashlib
import json
import lzma
import os
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator

from . import known_files as kf

USER_AGENT = "firmbom-kb-builder"
MIRRORS = {
    "debian": {"base": "https://deb.debian.org/debian", "security": "https://security.debian.org/debian-security"},
    "ubuntu": {"base": "https://archive.ubuntu.com/ubuntu", "ports": "https://ports.ubuntu.com/ubuntu-ports"},
    "alpine": {"base": "https://dl-cdn.alpinelinux.org/alpine"},
    "openwrt": {"base": "https://downloads.openwrt.org"},
    # Raspbian asks bulk users not to lean on its origin: a listed mirror, read over HTTPS
    "raspbian": {"base": "https://mirror.init7.net/raspbian/raspbian"},
    "entware": {"base": "https://bin.entware.net"},
}
# releases that have left the mirrors: Debian's archive and Ubuntu's old-releases keep every suite and pocket
ARCHIVE_MIRRORS = {
    "debian": {"base": "https://archive.debian.org/debian", "security": "https://archive.debian.org/debian-security"},
    "ubuntu": {"base": "https://old-releases.ubuntu.com/ubuntu", "ports": "https://old-releases.ubuntu.com/ubuntu"},
}
ALPINE_REPOS = ("main", "community")
OPENWRT_FEEDS = ("base", "packages", "luci", "routing", "telephony")
OPENWRT_HOSTS = ("https://downloads.openwrt.org", "https://mirror-03.infra.openwrt.org", "https://archive.openwrt.org")
SUFFIX = {"deb": ".deb", "opkg": ".ipk", "apk": ".apk"}
# popcon.ubuntu.com/by_inst(.gz) answers with an 8-byte stub ("Thanks!"): Ubuntu names are ranked by Debian's
# by_inst, which names the same packages and is as independent of any image (recorded in the manifest)
POPCON = {"debian": "https://popcon.debian.org/by_inst.gz", "ubuntu": "https://popcon.debian.org/by_inst.gz",
          "raspbian": "https://popcon.debian.org/by_inst.gz"}
COMPONENTS = {"debian": ("main",), "ubuntu": ("main", "universe"), "raspbian": ("main", "contrib", "non-free", "rpi")}
# distributions that publish one suite per release (no updates or security pockets)
SINGLE_POCKET = frozenset({"raspbian"})
POCKETS = ("base", "updates", "security")
PRIORITY_RANK = {"required": 0, "important": 1, "standard": 2, "optional": 3, "extra": 4}
# the release's os-release VERSION_ID (what an image states): a pack's "distribution" carries it (K5)
RELEASE_VERSIONS = {"ubuntu": {"xenial": "16.04", "bionic": "18.04", "focal": "20.04", "jammy": "22.04",
                               "noble": "24.04"},
                    "debian": {"jessie": "8", "stretch": "9", "buster": "10", "bullseye": "11", "bookworm": "12",
                               "trixie": "13"},
                    "raspbian": {"buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13"}}
DEFAULT_INFLIGHT_BYTES = 2 << 30
MAX_CONSECUTIVE_FAILURES = 8
REJECT_RETRIES = 2      # downloads that differ from the index are fetched again this many times
REJECT_PAUSE_S = 5.0
STATE_FORMAT = "firmbom-distro-pool-state/1"
_SHA256 = re.compile(r"[0-9a-f]{64}")
_KEEP = frozenset({"Package", "Version", "Architecture", "Priority", "Filename", "Size", "SHA256", "Source"})


class FetchError(Exception):
    """A download that did not succeed. ``permanent``: the server answered that the file does not exist or is refused."""

    def __init__(self, msg: str, permanent: bool = False):
        super().__init__(msg)
        self.permanent = permanent


class IndexProblem(Exception):
    """A suite index that cannot be used (missing from the Release, or its hash does not match)."""


Fetch = Callable[[str, Path], "tuple[str, int]"]


class HttpFetcher:
    """Downloads a URL to a file while hashing it. Retries transient failures with backoff."""

    def __init__(self, attempts: int = 4, backoff: tuple[float, ...] = (5, 20, 60), timeout: float = 90.0):
        self.attempts, self.backoff, self.timeout = attempts, backoff, timeout
        self.bytes_total = 0

    def __call__(self, url: str, dest: Path) -> tuple[str, int]:
        last: FetchError | None = None
        for attempt in range(self.attempts):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
                h = hashlib.sha256()
                n = 0
                with urllib.request.urlopen(req, timeout=self.timeout) as r, open(dest, "wb") as f:
                    while True:
                        chunk = r.read(1 << 20)
                        if not chunk:
                            break
                        f.write(chunk)
                        h.update(chunk)
                        n += len(chunk)
                if n:
                    self.bytes_total += n
                    return h.hexdigest(), n
                # HTTP 200 with an empty body (seen from the mirror): a transient fault, retried like an error
                last = FetchError(f"{url}: empty response")
            except urllib.error.HTTPError as e:
                last = FetchError(f"{url}: HTTP {e.code}", permanent=e.code in (400, 401, 403, 404, 410))
                if last.permanent:
                    break
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                last = FetchError(f"{url}: {e}")
            if attempt + 1 < self.attempts:
                time.sleep(self.backoff[min(attempt, len(self.backoff) - 1)])
        assert last is not None
        raise last


def release_body(inrelease: bytes) -> bytes:
    """The Release text inside a clear-signed InRelease (the signature is not checked here)."""
    lines = inrelease.split(b"\n")
    if not lines or not lines[0].startswith(b"-----BEGIN PGP SIGNED MESSAGE"):
        raise IndexProblem("InRelease is not clear-signed")
    i = 1
    while i < len(lines) and lines[i].strip():  # armor headers ("Hash: SHA512") end at a blank line
        i += 1
    out = []
    for line in lines[i + 1:]:
        if line.startswith(b"-----BEGIN PGP SIGNATURE"):
            break
        if line.startswith(b"- "):
            line = line[2:]
        out.append(line.rstrip(b"\r"))
    if not out:
        raise IndexProblem("InRelease has no body")
    return b"\n".join(out).rstrip(b"\n") + b"\n"


def release_sha256(release: bytes) -> dict[str, tuple[str, int]]:
    """path -> (sha256, size) from the SHA256 section of a Release file."""
    out: dict[str, tuple[str, int]] = {}
    in_section = False
    for line in release.decode("utf-8", "replace").splitlines():
        if not line.startswith(" "):
            in_section = line.strip() == "SHA256:"
            continue
        if in_section:
            parts = line.split()
            if len(parts) == 3 and _SHA256.fullmatch(parts[0]) and parts[1].isdigit():
                out[parts[2]] = (parts[0], int(parts[1]))
    return out


def parse_packages(path: Path, name: str) -> Iterator[dict[str, str]]:
    """The paragraphs of a Packages index (plain, .gz or .xz), keeping the fields the pool needs."""
    if name.endswith(".xz"):
        raw = lzma.open(path, "rb")
    elif name.endswith(".gz"):
        raw = gzip.open(path, "rb")
    else:
        raw = open(path, "rb")
    rec: dict[str, str] = {}
    with raw as f:
        for line in f:
            line = line.decode("utf-8", "replace").rstrip("\r\n")
            if not line:
                if rec:
                    yield rec
                rec = {}
                continue
            if line[0] in " \t":
                continue
            key, _, value = line.partition(":")
            if key in _KEEP:
                rec[key] = value.strip()
    if rec:
        yield rec


def parse_popcon(path: Path) -> dict[str, int]:
    """package name -> popularity rank (1 is the most installed) from a by_inst file."""
    ranks: dict[str, int] = {}
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) >= 2 and parts[0].isdigit():
                ranks.setdefault(parts[1], int(parts[0]))
    return ranks


@dataclass(frozen=True)
class Item:
    """One binary package file a suite lists for the architecture."""

    name: str
    version: str
    arch: str
    namespace: str
    pocket: str
    url: str
    sha256: str
    size: int
    priority: str
    source: str
    source_version: str
    suite: str
    ptype: str = "deb"                # deb, opkg (OpenWrt .ipk) or apk (Alpine)
    checksum: str = ""                # apk: the index's C: value (Q1 + base64 SHA-1 of the control segment)
    depends: tuple[str, ...] = ()     # names this package depends on (ranks Alpine and OpenWrt packages)


@dataclass
class Config:
    distro: str
    release: str
    arch: str
    budget: int                       # number of package names to take, in rank order (0: every name)
    state_dir: Path
    output: Path                      # .kb: a pack (written as parts are merged); otherwise JSON
    pockets: tuple[str, ...] = POCKETS
    workers: int = 4
    inflight_bytes: int = DEFAULT_INFLIGHT_BYTES
    manifest: Path | None = None
    archive: bool = False             # Debian/Ubuntu: read from the archive mirrors (end-of-life releases)
    target: str = ""                  # OpenWrt: "<target>/<subtarget>" for the kernel module feed (kmods)
    feeds: tuple[str, ...] | None = None  # OpenWrt: the package feeds read (None: all; (): the target's feed only)
    history_names: int = 0           # >0: also index the published builds (Launchpad) of this many top names


@dataclass
class Report:
    names: int = 0
    selected: int = 0
    done_before: int = 0
    done_now: int = 0
    rejected: int = 0
    failed: int = 0
    stopped: str = ""
    problems: list[str] = field(default_factory=list)
    elf_records: int = 0


def pocket_source(distro: str, release: str, pocket: str, arch: str, archive: bool = False) -> tuple[str, str]:
    """(mirror root, suite name) of a pocket."""
    mirrors = ARCHIVE_MIRRORS if archive else MIRRORS
    if distro == "debian":
        if pocket == "security":
            # Debian 11 and later name the security suite "<release>-security", earlier ones "<release>/updates"
            old = release in ("jessie", "stretch", "buster", "wheezy", "squeeze")
            return mirrors["debian"]["security"], f"{release}/updates" if old else f"{release}-security"
        return mirrors["debian"]["base"], release if pocket == "base" else f"{release}-updates"
    if distro == "ubuntu":
        root = mirrors["ubuntu"]["base"] if arch in ("amd64", "i386") else mirrors["ubuntu"]["ports"]
        return root, release if pocket == "base" else f"{release}-{pocket}"
    if distro == "raspbian":
        return MIRRORS["raspbian"]["base"], release
    raise ValueError(f"unknown distribution {distro!r}")


def rank_names(items: list[Item], popcon: dict[str, int]) -> list[str]:
    """Names in rank order: Debian and Ubuntu by Priority then popularity; Alpine and OpenWrt (no popularity data)
    by how many packages of the index depend on them. Independent of any scanned image."""
    prio: dict[str, int] = {}
    for it in items:
        prio[it.name] = min(prio.get(it.name, 99), PRIORITY_RANK.get(it.priority, 5))
    if not popcon:
        rdeps: dict[str, int] = {}
        for it in {(it.name, it.depends) for it in items}:
            for d in set(it[1]):
                rdeps[d] = rdeps.get(d, 0) + 1
        return sorted(prio, key=lambda n: (prio[n], -rdeps.get(n, 0), n))
    return sorted(prio, key=lambda n: (prio[n], popcon.get(n, 10 ** 9), n))


def select(items: list[Item], popcon: dict[str, int], budget: int) -> tuple[list[str], list[Item]]:
    """The first ``budget`` names in rank order (every name when ``budget`` is 0) and every listed item of them,
    in selection order."""
    names = rank_names(items, popcon)
    chosen = names[:budget] if budget > 0 else names
    order = {n: i for i, n in enumerate(chosen)}
    pocket_order = {p: i for i, p in enumerate(POCKETS)}
    picked = [it for it in items if it.name in order]
    picked.sort(key=lambda it: (order[it.name], pocket_order.get(it.pocket, 9), it.version, it.sha256))
    seen: set[str] = set()
    unique = []
    for it in picked:  # the same bytes listed twice are fetched once
        if it.sha256 not in seen:
            seen.add(it.sha256)
            unique.append(it)
    return chosen, unique


class _Budget:
    """Bytes of .deb files on disk at once: a download waits until the total in flight leaves room for it."""

    def __init__(self, limit: int):
        self.limit, self.used = limit, 0
        self.cv = threading.Condition()

    def take(self, n: int) -> None:
        with self.cv:
            while self.used > 0 and self.used + n > self.limit:
                self.cv.wait()
            self.used += n

    def give(self, n: int) -> None:
        with self.cv:
            self.used -= n
            self.cv.notify_all()


def _part_path(state: Path, sha: str) -> Path:
    return state / "parts" / f"{sha}.json"


def done_list(state: Path) -> list[str]:
    """The SHA-256 of every package file done in this state directory (a part file is named by it)."""
    return sorted(p.stem for p in (state / "parts").glob("*.json") if _SHA256.fullmatch(p.stem))


def _write_atomic(path: Path, write: Callable[[Path], None]) -> None:
    tmp = path.with_name(path.name + ".tmp")
    write(tmp)
    os.replace(tmp, path)


def distribution_record(distro: str, release: str, arch: str) -> dict[str, str]:
    """The release a database's packages are: what an image's os-release states (ID, VERSION_ID), for K5."""
    return {"namespace": distro, "release": release, "arch": arch,
            "version": RELEASE_VERSIONS.get(distro, {}).get(release, "")}


def stamp(path: Path, distro: str, release: str, arch: str) -> dict[str, str]:
    """Write the release record into an existing database (one built before the record existed); entries unchanged."""
    db = kf.load(path)
    rec = distribution_record(distro, release, arch)
    if not rec["version"]:
        raise ValueError(f"no os-release version known for {distro} {release}")
    db["distribution"] = rec
    _write_atomic(Path(path), lambda p: kf.save(p, db))
    return rec


def _annotate(db: dict, item: Item) -> None:
    """Give every record of one package its distribution, architecture and source version."""
    for part in ("files", "build_ids", "links"):
        for rec in (db.get(part) or {}).values():
            if not isinstance(rec, dict):
                continue
            for e in rec["alternatives"] if "alternatives" in rec else [rec]:
                e["namespace"] = item.namespace
                e["arch"] = item.arch
                e["source_version"] = item.source_version


def _unlink(path: Path) -> None:
    for _ in range(20):
        try:
            path.unlink(missing_ok=True)
            return
        except PermissionError:  # a handle the learner has not released yet
            gc.collect()
            time.sleep(0.5)
    path.unlink(missing_ok=True)


def parse_apkindex(text: str) -> Iterator[dict[str, str]]:
    """The records of an Alpine APKINDEX ("K:value" lines, a blank line between packages)."""
    rec: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            if rec:
                yield rec
            rec = {}
            continue
        if len(line) > 2 and line[1] == ":":
            rec.setdefault(line[0], line[2:])
    if rec:
        yield rec


def _dep_names(field_value: str) -> tuple[str, ...]:
    """Package names from a dependency field (Alpine "so:libc.musl-x86_64.so.1 busybox>=1.36", opkg "libc, zlib")."""
    out = []
    for tok in re.split(r"[\s,|]+", field_value or ""):
        tok = tok.strip()
        if not tok or tok.startswith(("!", "so:", "cmd:", "pc:", "(")):
            continue
        out.append(re.split(r"[<>=~(]", tok, 1)[0])
    return tuple(n for n in out if n)


def _load_alpine(cfg: Config, fetch: Fetch, report: Report, log: Callable[[str], None]) -> list[Item]:
    """Items of an Alpine release (``cfg.release`` "3.20" or "edge"): every repository's APKINDEX. Each package
    is later checked against the index's C: field. The index's RSA signature is not checked here."""
    import tarfile
    idx = cfg.state_dir / "indexes"
    rel = cfg.release if cfg.release == "edge" else "v" + cfg.release.lstrip("v")
    items: list[Item] = []
    for repo in ALPINE_REPOS:
        root = f"{MIRRORS['alpine']['base']}/{rel}/{repo}/{cfg.arch}"
        dest = idx / f"{rel}.{repo}.{cfg.arch}.APKINDEX.tar.gz"
        try:
            fetch(f"{root}/APKINDEX.tar.gz", dest)
            with tarfile.open(dest, "r:gz") as tf:
                m = tf.getmember("APKINDEX")
                text = tf.extractfile(m).read(1 << 28).decode("utf-8", "replace")
        except (FetchError, OSError, KeyError, tarfile.TarError) as e:
            report.problems.append(f"alpine {rel} {repo} {cfg.arch}: APKINDEX not usable: {e}")
            log(f"ERROR alpine {rel} {repo}: APKINDEX not usable: {e}")
            continue
        for r in parse_apkindex(text):
            name, ver, csum = r.get("P"), r.get("V"), r.get("C", "")
            if not (name and ver and csum.startswith("Q1") and r.get("S", "").isdigit()):
                continue
            if r.get("A") not in (cfg.arch, None):
                continue
            items.append(Item(
                name=name, version=ver, arch=cfg.arch, namespace="alpine", pocket=repo,
                url=f"{root}/{name}-{ver}.apk", sha256=hashlib.sha256(csum.encode()).hexdigest(),
                size=int(r["S"]), priority="", source=r.get("o", "") if r.get("o") != name else "",
                source_version=ver, suite=f"{rel}/{repo}", ptype="apk", checksum=csum,
                depends=_dep_names(r.get("D", ""))))
        _unlink(dest)
    return items


def _load_openwrt(cfg: Config, fetch: Fetch, report: Report, log: Callable[[str], None]) -> list[Item]:
    """Items of an OpenWrt release (``cfg.release`` "23.05.5", ``cfg.arch`` the package architecture such as
    "mips_24kc"): every feed's Packages index, and the target's kernel modules when ``cfg.target`` is given.
    Each .ipk is checked against the index's SHA256sum. The index's usign signature is not checked here."""
    idx = cfg.state_dir / "indexes"
    # (a release branch's package feeds roll: every point release serves the same ones, so a point release adds
    # only its target's feed, which is frozen per release)
    feeds = OPENWRT_FEEDS if cfg.feeds is None else cfg.feeds
    rel_paths = [(f, f"releases/{cfg.release}/packages/{cfg.arch}/{f}") for f in feeds]
    if cfg.target:
        rel_paths.append(("kmods", f"releases/{cfg.release}/targets/{cfg.target}/packages"))
    items: list[Item] = []
    hosts = [MIRRORS["openwrt"]["base"], *[h for h in OPENWRT_HOSTS if h != MIRRORS["openwrt"]["base"]]]
    for feed, rel in rel_paths:
        dest = idx / f"openwrt-{cfg.release}.{cfg.arch}.{feed}.Packages.gz"
        root = None
        errors = []
        # the mirrors carry the same bytes (the index's SHA256sum checks every package); the first that answers
        # serves the feed and its packages
        for host in hosts:
            try:
                fetch(f"{host}/{rel}/Packages.gz", dest)
                root = f"{host}/{rel}"
                break
            except FetchError as e:
                errors.append(str(e))
        if root is None:
            report.problems.append(f"openwrt {cfg.release} {feed}: index not usable: {'; '.join(errors)}")
            log(f"ERROR openwrt {cfg.release} {feed}: {errors[-1] if errors else 'no host'}")
            continue
        items.extend(_opkg_items(_opkg_records(dest), cfg.arch, "openwrt", feed, root, f"{cfg.release}/{feed}"))
        _unlink(dest)
    return items


def _opkg_records(path: Path) -> list[dict[str, str]]:
    """The paragraphs of an opkg Packages.gz index (first value of each field; continuation lines skipped)."""
    recs = []
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
        rec: dict[str, str] = {}
        for line in f:
            line = line.rstrip("\r\n")
            if not line:
                if rec:
                    recs.append(rec)
                rec = {}
                continue
            if line[0] in " \t":
                continue
            k, _, v = line.partition(":")
            rec.setdefault(k, v.strip())
        if rec:
            recs.append(rec)
    return recs


def _opkg_items(recs: list[dict[str, str]], arch: str, namespace: str, feed: str, root: str, suite: str) -> list[Item]:
    out = []
    for r in recs:
        sha = r.get("SHA256sum", "")
        if not (r.get("Package") and r.get("Filename") and _SHA256.fullmatch(sha) and r.get("Size", "").isdigit()):
            continue
        if r.get("Architecture") != arch:
            continue  # "all" packages hold no code for an architecture
        src = (r.get("Source") or "").rstrip("/").rsplit("/", 1)[-1]
        out.append(Item(
            name=r["Package"], version=r.get("Version", ""), arch=arch, namespace=namespace, pocket=feed,
            url=f"{root}/{r['Filename']}", sha256=sha, size=int(r["Size"]), priority="",
            source=src if src and src != r["Package"] else "", source_version=r.get("Version", ""),
            suite=suite, ptype="opkg", depends=_dep_names(r.get("Depends", ""))))
    return out


def _load_entware(cfg: Config, fetch: Fetch, report: Report, log: Callable[[str], None]) -> list[Item]:
    """Items of an Entware architecture feed (``cfg.arch`` the feed directory such as "mipselsf-k3.4"; Entware has
    one rolling feed per architecture, so ``cfg.release`` only names the pack). Each .ipk is checked against the
    index's SHA256sum, as for OpenWrt; the index itself is not signed."""
    idx = cfg.state_dir / "indexes"
    root = f"{MIRRORS['entware']['base']}/{cfg.arch}"
    dest = idx / f"entware.{cfg.arch}.Packages.gz"
    try:
        fetch(f"{root}/Packages.gz", dest)
    except FetchError as e:
        report.problems.append(f"entware {cfg.arch}: index not usable: {e}")
        log(f"ERROR entware {cfg.arch}: {e}")
        return []
    recs = _opkg_records(dest)
    _unlink(dest)
    # Entware's index names the package architecture as the feed's (mipsel-3.4 for mipselsf-k3.4): take the one
    # most of the index states, so "all" packages still drop out
    arches: dict[str, int] = {}
    for r in recs:
        if r.get("Architecture") and r["Architecture"] != "all":
            arches[r["Architecture"]] = arches.get(r["Architecture"], 0) + 1
    arch = max(sorted(arches), key=lambda a: arches[a]) if arches else cfg.arch
    from dataclasses import replace
    return [replace(it, arch=cfg.arch) for it in _opkg_items(recs, arch, "entware", "entware", root,
                                                               f"entware/{cfg.arch}")]


def load_indexes(cfg: Config, fetch: Fetch, report: Report, log: Callable[[str], None]) -> list[Item]:
    idx = cfg.state_dir / "indexes"
    idx.mkdir(parents=True, exist_ok=True)
    if cfg.distro == "alpine":
        return _load_alpine(cfg, fetch, report, log)
    if cfg.distro == "openwrt":
        return _load_openwrt(cfg, fetch, report, log)
    if cfg.distro == "entware":
        return _load_entware(cfg, fetch, report, log)
    items: list[Item] = []
    for pocket in (("base",) if cfg.distro in SINGLE_POCKET else cfg.pockets):
        root, suite = pocket_source(cfg.distro, cfg.release, pocket, cfg.arch, cfg.archive)
        local = suite.replace("/", "_")  # ("stretch/updates": one file name, not a directory)
        rel_path = idx / f"{local}.InRelease"
        try:
            fetch(f"{root}/dists/{suite}/InRelease", rel_path)
            release = release_body(rel_path.read_bytes())
        except (FetchError, IndexProblem, OSError) as e:
            # archived suites (Debian 9 and older on archive.debian.org) publish Release and Release.gpg only
            plain = idx / f"{local}.Release"
            try:
                fetch(f"{root}/dists/{suite}/Release", plain)
                release = plain.read_bytes()
            except (FetchError, OSError) as e2:
                report.problems.append(f"{suite}: InRelease not usable: {e}; Release not usable: {e2}")
                log(f"ERROR {suite}: InRelease not usable: {e}; Release not usable: {e2}")
                continue
            report.problems.append(f"{suite}: no usable InRelease ({e}); the plain Release file was used")
            log(f"{suite}: no usable InRelease; the plain Release file was used")
        listed = release_sha256(release)
        for comp in COMPONENTS[cfg.distro]:
            choice = None
            # arch "all": the architecture-independent packages, the same on every architecture, so one pack per
            # release; from binary-all when the Release lists it, else from a common architecture's index (every
            # binary-<arch> index lists the "all" packages too)
            for arch_dir in ((cfg.arch,) if cfg.arch != "all" else ("all", "amd64", "arm64", "armhf")):
                base = f"{comp}/binary-{arch_dir}/Packages"
                choice = next((p for p in (base + ".xz", base + ".gz") if p in listed), None)
                if choice is not None:
                    break
            if choice is None:
                report.problems.append(f"{suite} {comp}: the Release lists no {cfg.arch} index")
                continue
            want, _size = listed[choice]
            dest = idx / f"{local}.{comp}.{choice.rsplit('/', 1)[-1]}"
            try:
                got, _n = fetch(f"{root}/dists/{suite}/{choice}", dest)
            except FetchError as e:
                report.problems.append(f"{suite} {choice}: {e}")
                log(f"ERROR {suite} {choice}: {e}")
                continue
            if got != want:
                report.problems.append(f"{suite} {choice}: SHA-256 {got} is not the Release's {want}: not used")
                log(f"ERROR {suite} {choice}: SHA-256 does not match the Release: not used")
                _unlink(dest)
                continue
            ns = cfg.distro
            for rec in parse_packages(dest, choice):
                if rec.get("Architecture") != cfg.arch or not rec.get("Package") or not rec.get("Filename"):
                    continue
                sha = rec.get("SHA256", "")
                if not _SHA256.fullmatch(sha) or not rec.get("Size", "").isdigit():
                    continue
                src = rec.get("Source", "").split(" ")[0]
                m = re.search(r"\(([^)]+)\)", rec.get("Source", ""))
                items.append(Item(
                    name=rec["Package"], version=rec.get("Version", ""), arch=cfg.arch, namespace=ns,
                    pocket=pocket, url=f"{root}/{rec['Filename']}", sha256=sha, size=int(rec["Size"]),
                    priority=rec.get("Priority", ""), source=src if src != rec["Package"] else "",
                    source_version=m.group(1) if m else rec.get("Version", ""), suite=suite))
            _unlink(dest)  # the index is parsed; only its hash was needed
    return items


def load_popcon(cfg: Config, fetch: Fetch, log: Callable[[str], None]) -> tuple[dict[str, int], str]:
    if cfg.distro not in POPCON:
        return {}, ""  # ranked by reverse dependencies instead (rank_names)
    path = cfg.state_dir / "indexes" / "popcon-by_inst.gz"
    fetch(POPCON[cfg.distro], path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return parse_popcon(path), digest


def run(cfg: Config, fetch: Fetch, log: Callable[[str], None] = print) -> Report:
    report = Report()
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    (cfg.state_dir / "parts").mkdir(exist_ok=True)
    tmp = cfg.state_dir / "tmp"
    tmp.mkdir(exist_ok=True)

    items = load_indexes(cfg, fetch, report, log)
    if not items:
        raise RuntimeError("no package indexes usable: " + "; ".join(report.problems))
    popcon, popcon_sha = load_popcon(cfg, fetch, log)
    names, selected = select(items, popcon, cfg.budget)
    report.names, report.selected = len(names), len(selected)
    log(f"{len(items)} listed package files for {cfg.arch}; {len(names)} names selected; {len(selected)} files")

    done = {it.sha256 for it in selected if _part_path(cfg.state_dir, it.sha256).exists()}
    report.done_before = len(done)
    pending = [it for it in selected if it.sha256 not in done]
    log(f"{len(done)} already done, {len(pending)} to fetch")

    state_path = cfg.state_dir / "state.json"
    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.exists() else {}
    state.setdefault("format", STATE_FORMAT)
    state.setdefault("rejected", {})
    state.setdefault("failed", {})
    state.setdefault("bytes", 0)
    lock = threading.Lock()
    stop = threading.Event()
    consecutive = [0]
    budget = _Budget(cfg.inflight_bytes)
    counts = {"n": 0}

    def save_state() -> None:
        def write(p: Path) -> None:
            p.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        _write_atomic(state_path, write)

    def process(it: Item) -> None:
        if stop.is_set():
            return
        budget.take(it.size)
        dl = tmp / f"{it.sha256}{SUFFIX.get(it.ptype, '.deb')}"
        try:
            for attempt in range(1 + REJECT_RETRIES):
                got, n = fetch(it.url, dl)
                with lock:
                    state["bytes"] = int(state.get("bytes", 0)) + n
                problem = check_item(it, dl, got, n)
                if not problem or stop.is_set():
                    break
                if attempt < REJECT_RETRIES:
                    # a mirror that cut the transfer short (ports.ubuntu.com does) usually serves it whole next time
                    log(f"retry {it.url}: {problem}")
                    _unlink_quiet(dl)
                    time.sleep(REJECT_PAUSE_S * (attempt + 1))
            if problem:
                with lock:
                    state["rejected"][it.sha256] = f"{it.url}: {problem}"
                    report.rejected += 1
                    consecutive[0] = 0
                log(f"ERROR rejected {it.url}: {problem}")
                return
            db = kf.empty()
            if it.ptype == "apk":
                kf.learn_apk(dl, db, namespace=it.namespace)
            else:
                kf.learn_package(dl, db)
            _annotate(db, it)
            _write_atomic(_part_path(cfg.state_dir, it.sha256), lambda p: kf.save(p, db))
            with lock:
                consecutive[0] = 0
                state["failed"].pop(it.sha256, None)
                state["rejected"].pop(it.sha256, None)
                report.done_now += 1
                counts["n"] += 1
                if counts["n"] % 25 == 0 or counts["n"] <= 3:
                    save_state()
                    log(f"progress {report.done_now}/{len(pending)} packages, "
                        f"{state['bytes'] / 1e6:.0f} MB downloaded")
        except FetchError as e:
            with lock:
                state["failed"][it.sha256] = str(e)
                if not getattr(e, "permanent", False):
                    transient.add(it.sha256)
                report.failed += 1
                consecutive[0] += 1
                if consecutive[0] >= MAX_CONSECUTIVE_FAILURES and not stop.is_set():
                    report.stopped = f"{consecutive[0]} consecutive download failures (last: {e})"
                    log(f"STOP {report.stopped}")
                    stop.set()
            log(f"ERROR {it.url}: {e}")
        except Exception as e:  # noqa: BLE001 - one unreadable package must not stop the rest
            with lock:
                state["failed"][it.sha256] = f"{type(e).__name__}: {e}"
                report.failed += 1
                consecutive[0] = 0
            log(f"ERROR {it.name} {it.version} ({it.url}): not read: {type(e).__name__}: {e}")
        finally:
            _unlink_quiet(dl)
            budget.give(it.size)

    transient: set[str] = set()
    with cf.ThreadPoolExecutor(max_workers=cfg.workers) as ex:
        list(ex.map(process, pending))  # ex.map keeps submission (rank) order for the start of each download
    again = [it for it in pending if it.sha256 in transient]
    if again and not stop.is_set():
        # one more pass over downloads that failed for a reason that may pass (timeouts, resets, 5xx)
        log(f"retry pass: {len(again)} downloads that failed transiently")
        transient.clear()
        report.failed -= len(again)
        with cf.ThreadPoolExecutor(max_workers=cfg.workers) as ex:
            list(ex.map(process, again))
    ok = [it for it in selected if _part_path(cfg.state_dir, it.sha256).exists()]
    with lock:
        state["done"] = done_list(cfg.state_dir)
        save_state()
    hist_parts: list[str] = []
    if cfg.history_names > 0:
        # history mode: the builds of the first names (rank order) that Launchpad lists and the pack lacks
        from . import distro_history
        known = {(it.name, it.version) for it in ok}
        hist_parts = distro_history.fetch_history(cfg, names[:cfg.history_names], known, log, report)

    cfg.output.parent.mkdir(parents=True, exist_ok=True)
    if cfg.output.suffix == ".kb":
        write_pack(cfg, ok, log, report, hist_parts)
    else:
        db = kf.empty()
        shas = sorted({it.sha256 for it in ok} | set(hist_parts))
        for sha in shas:
            kf.merge(db, kf.load(_part_path(cfg.state_dir, sha)))
        # the release the packages are (os-release's VERSION_ID), for K5: a pack without a version names no release
        db["distribution"] = distribution_record(cfg.distro, cfg.release, cfg.arch)
        kf.save(cfg.output, db)
        report.elf_records = len(db.get("build_ids") or {})
        usable = sum(1 for v in db["files"].values() if isinstance(v, dict))
        log(f"{cfg.output}: {usable} known files, {len(db.get('build_ids') or {})} build IDs, "
            f"{len(db['files']) - usable} ambiguous, from {len(ok)} package files and {len(hist_parts)} history builds")
    if cfg.manifest is not None:
        write_manifest(cfg, report, rel_summary(items), popcon_sha, len(ok), state)
    return report


def check_item(it: Item, path: Path, sha256: str, size: int) -> str | None:
    """Why a downloaded package file is not the one its index lists (None when it is)."""
    if size != it.size:
        return f"{size} bytes, the index lists {it.size}"
    if it.ptype == "apk":
        try:
            got = kf.apk_control_checksum(path.read_bytes())
        except ValueError as e:
            return f"not a readable .apk: {e}"
        return None if got == it.checksum else f"control checksum {got}, the index lists {it.checksum}"
    return None if sha256 == it.sha256 else f"SHA-256 {sha256}, the index lists {it.sha256}"


def write_pack(cfg: Config, ok: list[Item], log: Callable[[str], None], report: Report,
               history: Iterable[str] = ()) -> None:
    """Merge the done parts into a pack, one part at a time (the suite is never held in memory whole). ``history``:
    the SHA-256 of the history builds' parts (superseded versions the index no longer lists), merged the same way."""
    from . import kbpack
    tmp = cfg.output.with_name(cfg.output.name + ".tmp")
    tmp.unlink(missing_ok=True)
    pool = {it.sha256 for it in ok}
    hist = sorted(set(history) - pool)
    notes = {"distro": cfg.distro, "release": cfg.release, "arch": cfg.arch, "package_files": str(len(ok)),
             "trust": TRUST.get(cfg.distro, "")}
    if hist:
        notes["history_files"] = str(len(hist))
        notes["history_trust"] = HISTORY_TRUST.get(cfg.distro, "")
    with kbpack.PackWriter(tmp, generator="firmbom distro_pool", notes=notes) as w:
        for sha in sorted(pool | set(hist)):
            w.add_db(kf.load(_part_path(cfg.state_dir, sha)))
    os.replace(tmp, cfg.output)
    pk = kbpack.Pack(cfg.output)
    try:
        info = pk.info()
    finally:
        pk.close()
    report.elf_records = info["rows"]["build_ids"]
    log(f"{cfg.output}: {info['rows']['files']} files, {info['rows']['build_ids']} build IDs, "
        f"{info['rows']['links']} links, {info['packages']} packages, from {len(ok)} package files"
        + (f" and {len(hist)} history builds" if hist else ""))


HISTORY_TRUST = {
    "ubuntu": "History builds: HTTPS to Launchpad only (no signed index lists superseded builds); the .deb's own "
              "control file states its name and version.",
}

TRUST = {
    "debian": "InRelease clear-signed body = Release; Release SHA256 = index; index SHA256 = .deb. OpenPGP signature "
              "not checked.",
    "ubuntu": "InRelease clear-signed body = Release; Release SHA256 = index; index SHA256 = .deb. OpenPGP signature "
              "not checked.",
    "alpine": "APKINDEX C: (SHA-1 of the control segment) and size = .apk. APKINDEX RSA signature not checked.",
    "openwrt": "Packages SHA256sum and size = .ipk. Packages usign signature not checked.",
    "raspbian": "InRelease clear-signed body = Release; Release SHA256 = index; index SHA256 = .deb. Read from a "
                "listed mirror; OpenPGP signature not checked.",
    "entware": "Packages SHA256sum and size = .ipk. The index is not signed.",
}


def rel_summary(items: list[Item]) -> dict[str, int]:
    out: dict[str, int] = {}
    for it in items:
        out[it.suite] = out.get(it.suite, 0) + 1
    return out


def write_manifest(cfg: Config, report: Report, listed: dict[str, int], popcon_sha: str, ok: int,
                   state: dict) -> None:
    doc = {
        "format": "firmbom-distro-pool-manifest/1",
        "distro": cfg.distro, "release": cfg.release, "arch": cfg.arch, "pockets": list(cfg.pockets),
        "names_budget": cfg.budget, "names_selected": report.names, "files_selected": report.selected,
        "files_done": ok, "files_rejected": len(state.get("rejected", {})), "files_failed": len(state.get("failed", {})),
        "listed_per_suite": listed, "popcon_url": POPCON.get(cfg.distro), "popcon_by_inst_sha256": popcon_sha,
        "ranking": "Priority, then popularity (by_inst)" if cfg.distro in POPCON else "reverse dependencies",
        "archive_mirrors": cfg.archive, "target": cfg.target or None,
        "trust": TRUST.get(cfg.distro, ""),
        "stopped": report.stopped,
    }
    cfg.manifest.parent.mkdir(parents=True, exist_ok=True)
    cfg.manifest.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def _unlink_quiet(path: Path) -> None:
    try:
        _unlink(path)
    except OSError:
        pass
