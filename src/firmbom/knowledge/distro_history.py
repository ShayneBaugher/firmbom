"""History mode for the distribution known-file packs: builds the suite indexes no longer list.

A suite's ``Packages`` index lists only the current version of a package per pocket, so the pool build of
:mod:`firmbom.knowledge.distro_pool` never holds the builds an installed system may still have (a superseded update, a build
the mirrors have dropped). Launchpad keeps every published binary. For each binary name the pool build already selected,
this module asks Launchpad for every version published for the series and architecture (any status; pockets Release,
Updates and Security), downloads the ones the pack does not hold, and indexes them exactly as the pool does: the
same per-package part files, the same record format. The trust is HTTPS to Launchpad only: Launchpad publishes no
SHA-256 per file in this API, so a history build is identified by the hash of the bytes it was downloaded as, and its
file size is recorded in the part. Every request is sequential, with a pause between requests.

Only Ubuntu is served here (Launchpad). Debian's equivalent (snapshot.debian.org) has a different version listing
and is a follow-up.
"""

from __future__ import annotations

import hashlib
import json
import lzma
import os
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from . import distro_pool as dp
from . import known_files as kf

LP_ROOT = "https://api.launchpad.net/1.0"
LP_ARCHIVE = f"{LP_ROOT}/ubuntu/+archive/primary"
LP_WEB = "https://launchpad.net"   # the archive's file pages (+files/<name>) redirect to the librarian
# Launchpad pocket name -> the pack's pocket name (Proposed and Backports are not history of a release)
POCKET_MAP = {"Release": "base", "Updates": "updates", "Security": "security"}


@dataclass(frozen=True)
class HistoryEntry:
    """One published binary of a series and architecture (any status)."""

    name: str
    version: str
    source: str
    source_version: str
    pocket: str          # the pack's pocket name
    status: str          # Published, Superseded, Obsolete, Removed, ...
    self_link: str
    arch_specific: bool = True   # False: an Architecture: all package (its file is name_version_all.deb)


def series_link(release: str, arch: str) -> str:
    return f"{LP_ROOT}/ubuntu/{release}/{arch}"


def list_url(name: str, release: str, arch: str, start: int = 0) -> str:
    query = {"ws.op": "getPublishedBinaries", "binary_name": name, "exact_match": "true",
             "distro_arch_series": series_link(release, arch)}
    if start:
        query["ws.start"] = str(start)
    return f"{LP_ARCHIVE}?{urllib.parse.urlencode(query)}"


def parse_entries(doc: dict[str, Any], name: str) -> list[HistoryEntry]:
    """The entries of one getPublishedBinaries page that are this binary name in a pocket of the release."""
    out: list[HistoryEntry] = []
    for e in doc.get("entries") or []:
        if e.get("binary_package_name") != name:
            continue
        pocket = POCKET_MAP.get(e.get("pocket") or "")
        if pocket is None or not e.get("binary_package_version"):
            continue
        out.append(HistoryEntry(name=name, version=e["binary_package_version"],
                                source=(e.get("source_package_name") or ""),
                                source_version=(e.get("source_package_version") or e["binary_package_version"]),
                                pocket=pocket, status=e.get("status") or "", self_link=e.get("self_link") or "",
                                arch_specific=e.get("architecture_specific") is not False))
    return out


def missing_entries(entries: Iterable[HistoryEntry], known: set[tuple[str, str]]) -> list[HistoryEntry]:
    """Entries whose (name, version) the pack does not hold; one per (name, version), in a stable order."""
    seen: set[tuple[str, str]] = set()
    out: list[HistoryEntry] = []
    for e in sorted(entries, key=lambda e: (e.version, e.pocket, e.self_link)):
        key = (e.name, e.version)
        if key in known or key in seen:
            continue
        seen.add(key)
        out.append(e)
    return out


def deb_file_name(name: str, version: str, arch: str, arch_specific: bool = True) -> str:
    """The file name a binary package has in the archive: ``<name>_<version without epoch>_<arch>.deb``."""
    upstream = version.split(":", 1)[-1]
    return f"{name}_{upstream}_{arch if arch_specific else 'all'}.deb"


def deb_file_url(entry: HistoryEntry, arch: str) -> str:
    """Launchpad's archive file URL (it redirects to its librarian): the file of this build, any pocket."""
    return f"{LP_WEB}/ubuntu/+archive/primary/+files/" \
           f"{urllib.parse.quote(deb_file_name(entry.name, entry.version, arch, entry.arch_specific), safe='')}"


class Client:
    """Launchpad API and file reads: one request at a time, ``pause`` seconds between requests."""

    def __init__(self, pause: float = 1.0, timeout: float = 90.0, attempts: int = 3,
                 backoff: tuple[float, ...] = (5.0, 20.0)):
        self.pause, self.timeout, self.attempts, self.backoff = pause, timeout, attempts, backoff
        self._last = 0.0
        self.api_calls = 0

    def _wait(self) -> None:
        if self._last:
            gap = self.pause - (time.monotonic() - self._last)
            if gap > 0:
                time.sleep(gap)
        self._last = time.monotonic()

    def get_bytes(self, url: str) -> bytes:
        last: Exception | None = None
        for attempt in range(self.attempts):
            self._wait()
            try:
                req = urllib.request.Request(url, headers={"User-Agent": dp.USER_AGENT})
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    return r.read()
            except urllib.error.HTTPError as e:
                last = e
                if e.code in (400, 401, 403, 404, 410):
                    break
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                last = e
            if attempt + 1 < self.attempts:
                time.sleep(self.backoff[min(attempt, len(self.backoff) - 1)])
        raise dp.FetchError(f"{url}: {last}", permanent=isinstance(last, urllib.error.HTTPError)
                            and last.code in (400, 401, 403, 404, 410))

    def get_json(self, url: str) -> Any:
        self.api_calls += 1
        return json.loads(self.get_bytes(url).decode("utf-8"))


def published_entries(client: Client, name: str, release: str, arch: str) -> list[HistoryEntry]:
    """Every published binary of ``name`` in the series and architecture, following the collection pages."""
    out: list[HistoryEntry] = []
    url: str | None = list_url(name, release, arch)
    pages = 0
    while url and pages < 200:
        doc = client.get_json(url)
        out += parse_entries(doc, name)
        url = doc.get("next_collection_link")
        pages += 1
    return out


def fetch_history(cfg: "dp.Config", names: list[str], known: set[tuple[str, str]],
                  log: Callable[[str], None], report: "dp.Report", client: Client | None = None,
                  fetch: dp.Fetch | None = None) -> list[str]:
    """Index the published builds of ``names`` the pack lacks. Returns the SHA-256 of each part written or present.

    Downloads are cached under ``cfg.state_dir / 'history' / 'cache'`` (a finished file is renamed from ``.part``, so
    a rerun skips it); parts go to the same ``parts/`` directory as the pool, keyed by the SHA-256 of the .deb.
    """
    client = client or Client()
    fetch = fetch or dp.HttpFetcher(attempts=3)
    cache = cfg.state_dir / "history" / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    (cfg.state_dir / "parts").mkdir(parents=True, exist_ok=True)
    state_path = cfg.state_dir / "history" / "state.json"
    hstate: dict[str, Any] = json.loads(state_path.read_text(encoding="utf-8")) if state_path.exists() else {}
    hstate.setdefault("failed", {})
    parts_out: list[str] = []
    counts = {"listed": 0, "missing": 0, "indexed": 0, "already": 0, "no_deb": 0, "failed": 0}
    for name in names:
        try:
            entries = published_entries(client, name, cfg.release, cfg.arch)
        except dp.FetchError as e:
            counts["failed"] += 1
            log(f"ERROR history {name}: {e}")
            continue
        counts["listed"] += len(entries)
        for e in missing_entries(entries, known):
            counts["missing"] += 1
            url = deb_file_url(e, cfg.arch)
            dl = cache / deb_file_name(e.name, e.version, cfg.arch, e.arch_specific)
            try:
                if not dl.exists():
                    part = dl.with_name(dl.name + ".part")
                    client._wait()
                    fetch(url, part)
                    os.replace(part, dl)
                sha = file_sha256(dl)
                size = dl.stat().st_size
            except dp.FetchError as err:
                counts["failed"] += 1
                hstate["failed"][f"{e.name} {e.version}"] = str(err)
                log(f"ERROR history {e.name} {e.version}: {err}")
                continue
            if counts["missing"] % 25 == 0:
                log(f"history progress: {counts}; {getattr(fetch, 'bytes_total', 0) / 1e6:.0f} MB downloaded")
            if not dp._part_path(cfg.state_dir, sha).exists():
                item = dp.Item(name=e.name, version=e.version, arch=cfg.arch, namespace=cfg.distro,
                               pocket=e.pocket, url=url, sha256=sha, size=size, priority="",
                               source=e.source if e.source != e.name else "", source_version=e.source_version,
                               suite=f"{cfg.release}-{e.pocket}")
                db = kf.empty()
                unreadable = ""
                try:
                    kf.learn_package(dl, db)
                except (tarfile.TarError, EOFError, OSError, ValueError, lzma.LZMAError, zlib.error) as err:
                    unreadable = str(err) or type(err).__name__
                if unreadable:
                    # a damaged or short download: that package fails, the run goes on, and the cached file goes
                    # so the next run fetches it again. (Removed after the handler: inside it, the traceback still
                    # holds the open file, which Windows will not delete.)
                    counts["failed"] += 1
                    hstate["failed"][f"{e.name} {e.version}"] = f"unreadable package: {unreadable}"
                    try:
                        dl.unlink(missing_ok=True)
                        log(f"ERROR history {e.name} {e.version}: unreadable package ({unreadable}); cached copy "
                            "removed")
                    except OSError as uerr:
                        log(f"ERROR history {e.name} {e.version}: unreadable package ({unreadable}); cached copy "
                            f"kept: {uerr}")
                    continue
                dp._annotate(db, item)
                dp._write_atomic(dp._part_path(cfg.state_dir, sha), lambda p: kf.save(p, db))
                counts["indexed"] += 1
                report.done_now += 1
            else:
                counts["already"] += 1
            parts_out.append(sha)
    hstate["counts"] = counts
    state_path.write_text(json.dumps(hstate, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    log(f"history: {counts}; {getattr(fetch, 'bytes_total', 0) / 1e6:.0f} MB downloaded, "
        f"{client.api_calls} API calls")
    return parts_out


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
