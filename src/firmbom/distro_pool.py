"""Known-file database from distribution binary packages (Debian and Ubuntu).

The debug-symbol indexes (``firmbom kb build`` on a ``Packages`` index of -dbgsym packages) name the build IDs of
the binaries that have symbols. Security-pocket versions and packages without a debug package (libc6, python3.11,
perl-base) are missing from them. This module reads the binary packages themselves: for each selected package it
downloads the .deb, checks it against the SHA-256 the signed suite index lists for it, records the code files and
ELF build IDs it installs with :func:`firmbom.known_files.learn_package`, and deletes it. The output is an ordinary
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
from typing import Callable, Iterator

from . import known_files as kf

USER_AGENT = "firmbom-kb-builder"
MIRRORS = {
    "debian": {"base": "https://deb.debian.org/debian", "security": "https://security.debian.org/debian-security"},
    "ubuntu": {"base": "https://archive.ubuntu.com/ubuntu", "ports": "https://ports.ubuntu.com/ubuntu-ports"},
}
# popcon.ubuntu.com/by_inst(.gz) answers with an 8-byte stub ("Thanks!"): Ubuntu names are ranked by Debian's
# by_inst, which names the same packages and is as independent of any image (recorded in the manifest)
POPCON = {"debian": "https://popcon.debian.org/by_inst.gz", "ubuntu": "https://popcon.debian.org/by_inst.gz"}
COMPONENTS = {"debian": ("main",), "ubuntu": ("main", "universe")}
POCKETS = ("base", "updates", "security")
PRIORITY_RANK = {"required": 0, "important": 1, "standard": 2, "optional": 3, "extra": 4}
# the release's os-release VERSION_ID (what an image states): a pack's "distribution" carries it (K5)
RELEASE_VERSIONS = {"ubuntu": {"focal": "20.04", "jammy": "22.04", "noble": "24.04"},
                    "debian": {"bullseye": "11", "bookworm": "12", "trixie": "13"}}
DEFAULT_INFLIGHT_BYTES = 2 << 30
MAX_CONSECUTIVE_FAILURES = 8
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


@dataclass
class Config:
    distro: str
    release: str
    arch: str
    budget: int                       # number of package names to take, in rank order
    state_dir: Path
    output: Path
    pockets: tuple[str, ...] = POCKETS
    workers: int = 4
    inflight_bytes: int = DEFAULT_INFLIGHT_BYTES
    manifest: Path | None = None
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


def pocket_source(distro: str, release: str, pocket: str, arch: str) -> tuple[str, str]:
    """(mirror root, suite name) of a pocket."""
    if distro == "debian":
        if pocket == "security":
            return MIRRORS["debian"]["security"], f"{release}-security"
        return MIRRORS["debian"]["base"], release if pocket == "base" else f"{release}-updates"
    if distro == "ubuntu":
        root = MIRRORS["ubuntu"]["base"] if arch in ("amd64", "i386") else MIRRORS["ubuntu"]["ports"]
        return root, release if pocket == "base" else f"{release}-{pocket}"
    raise ValueError(f"unknown distribution {distro!r}")


def rank_names(items: list[Item], popcon: dict[str, int]) -> list[str]:
    prio: dict[str, int] = {}
    for it in items:
        prio[it.name] = min(prio.get(it.name, 99), PRIORITY_RANK.get(it.priority, 5))
    return sorted(prio, key=lambda n: (prio[n], popcon.get(n, 10 ** 9), n))


def select(items: list[Item], popcon: dict[str, int], budget: int) -> tuple[list[str], list[Item]]:
    """The first ``budget`` names in rank order and every listed item of them, in selection order."""
    names = rank_names(items, popcon)
    chosen = names[:budget]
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


def load_indexes(cfg: Config, fetch: Fetch, report: Report, log: Callable[[str], None]) -> list[Item]:
    idx = cfg.state_dir / "indexes"
    idx.mkdir(parents=True, exist_ok=True)
    items: list[Item] = []
    for pocket in cfg.pockets:
        root, suite = pocket_source(cfg.distro, cfg.release, pocket, cfg.arch)
        rel_path = idx / f"{suite}.InRelease"
        try:
            fetch(f"{root}/dists/{suite}/InRelease", rel_path)
            release = release_body(rel_path.read_bytes())
        except (FetchError, IndexProblem, OSError) as e:
            report.problems.append(f"{suite}: InRelease not usable: {e}")
            log(f"ERROR {suite}: InRelease not usable: {e}")
            continue
        listed = release_sha256(release)
        for comp in COMPONENTS[cfg.distro]:
            base = f"{comp}/binary-{cfg.arch}/Packages"
            choice = next((p for p in (base + ".xz", base + ".gz") if p in listed), None)
            if choice is None:
                report.problems.append(f"{suite} {comp}: the Release lists no {cfg.arch} index")
                continue
            want, _size = listed[choice]
            dest = idx / f"{suite}.{comp}.{choice.rsplit('/', 1)[-1]}"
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
        dl = tmp / f"{it.sha256}.deb"
        try:
            got, n = fetch(it.url, dl)
            with lock:
                state["bytes"] = int(state.get("bytes", 0)) + n
            if got != it.sha256 or n != it.size:
                with lock:
                    state["rejected"][it.sha256] = f"{it.url}: downloaded {got} ({n} bytes), index lists {it.sha256} ({it.size} bytes)"
                    report.rejected += 1
                    consecutive[0] = 0
                log(f"ERROR rejected {it.url}: hash or size does not match the index")
                return
            db = kf.empty()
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

    with cf.ThreadPoolExecutor(max_workers=cfg.workers) as ex:
        list(ex.map(process, pending))  # ex.map keeps submission (rank) order for the start of each download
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

    db = kf.empty()
    shas = sorted({it.sha256 for it in ok} | set(hist_parts))
    for sha in shas:
        kf.merge(db, kf.load(_part_path(cfg.state_dir, sha)))
    # the release the packages are (os-release's VERSION_ID), for K5: a pack without a version names no release
    db["distribution"] = distribution_record(cfg.distro, cfg.release, cfg.arch)
    cfg.output.parent.mkdir(parents=True, exist_ok=True)
    kf.save(cfg.output, db)
    report.elf_records = len(db.get("build_ids") or {})
    usable = sum(1 for v in db["files"].values() if isinstance(v, dict))
    log(f"{cfg.output}: {usable} known files, {len(db.get('build_ids') or {})} build IDs, "
        f"{len(db['files']) - usable} ambiguous, from {len(ok)} package files and {len(hist_parts)} history builds")
    if cfg.manifest is not None:
        write_manifest(cfg, report, rel_summary(items), popcon_sha, len(ok), state)
    return report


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
        "listed_per_suite": listed, "popcon_url": POPCON[cfg.distro], "popcon_by_inst_sha256": popcon_sha,
        "trust": "InRelease clear-signed body = Release; Release SHA256 = index; index SHA256 = .deb. "
                 "OpenPGP signature not checked.",
        "stopped": report.stopped,
    }
    cfg.manifest.parent.mkdir(parents=True, exist_ok=True)
    cfg.manifest.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def _unlink_quiet(path: Path) -> None:
    try:
        _unlink(path)
    except OSError:
        pass
