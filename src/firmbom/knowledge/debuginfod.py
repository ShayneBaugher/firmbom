"""Identify ELF files by their GNU build ID through a debuginfod server (opt-in: it uses the network).

A distribution's debuginfod server (``https://debuginfod.ubuntu.com``, ``https://debuginfod.debian.net``)
indexes the debug symbols of every package build by the build ID the linker wrote into the binary. Asked for
a build ID, it answers with the debug file and, in the ``X-DEBUGINFOD-ARCHIVE`` header, the package archive it
came from: ``.../main/libx/libxau/libxau6-dbgsym_1.0.9-1build6_amd64.ddeb`` names the binary package, its exact
release and its source package. The build ID is part of the binary; nothing else about the file is sent.

Only the response headers are read: the debug file itself is never downloaded. Answers are cached in a JSON
file when a cache path is given, so a rescan gives the same result without asking again.

Privacy: build IDs are sent to the servers given. Use this only for images whose build IDs may be disclosed
(public distribution builds), never for confidential firmware.
"""

from __future__ import annotations

import http.client
import json
import logging
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Iterable

from .. import __version__

log = logging.getLogger(__name__)

_BUILD_ID = re.compile(r"[0-9a-f]{16,128}")
# <package>[-dbgsym|-dbg]_<version>_<arch>.(d)deb ; versions carry no epoch in file names
_ARCHIVE = re.compile(r"^(?P<pkg>[a-z0-9][a-z0-9+.-]*?)(?:-dbgsym|-dbg)?_(?P<ver>[0-9][A-Za-z0-9.+~-]*)_"
                      r"(?P<arch>[a-z0-9-]+)\.d?deb$")
WORKERS = 16
TIMEOUT_S = 60
RETRIES = 3


def parse_archive(archive: str, url: str = "") -> dict[str, str] | None:
    """The package a debuginfod archive path names: {name, version, type, source?, namespace?}."""
    path = urllib.parse.unquote(archive or "").rstrip("/")
    base = path.rsplit("/", 1)[-1]
    m = _ARCHIVE.match(base)
    if not m:
        return None
    entry = {"name": m.group("pkg"), "version": m.group("ver"), "type": "deb"}
    parts = path.split("/")
    # Debian pool layout: .../<component>/<prefix>/<source>/<file>
    if len(parts) >= 3 and parts[-3] and (parts[-3] == parts[-2][:len(parts[-3])]):
        if parts[-2] != entry["name"]:
            entry["source"] = parts[-2]
    host = urllib.parse.urlparse(url).hostname or ""
    if base.endswith(".ddeb") or "ubuntu" in host:
        entry["namespace"] = "ubuntu"
    elif "debian" in host:
        entry["namespace"] = "debian"
    return entry


class Client:
    """Build ID -> archive path (or None), with an optional JSON cache file."""

    def __init__(self, urls: Iterable[str], cache: Path | None = None):
        self.urls = [u.rstrip("/") for u in urls if u]
        self.cache_path = Path(cache) if cache else None
        self.cache: dict[str, Any] = {}
        if self.cache_path and self.cache_path.is_file():
            try:
                doc = json.loads(self.cache_path.read_text(encoding="utf-8"))
                if isinstance(doc, dict):
                    self.cache = {k: v for k, v in doc.items() if _BUILD_ID.fullmatch(k) and
                                  (v is None or isinstance(v, dict))}
            except (OSError, ValueError):
                log.warning("debuginfod cache %s unreadable; starting empty", self.cache_path)
        self._lock = threading.Lock()
        self.errors: list[str] = []

    def _ask(self, url: str, build_id: str) -> tuple[bool, dict | None]:
        """(answered, record): answered is False when the server could not be asked (network error)."""
        req = urllib.request.Request(f"{url}/buildid/{build_id}/debuginfo", method="GET",
                                     headers={"User-Agent": f"firmbom/{__version__}"})
        for _ in range(RETRIES):
            try:
                with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:  # noqa: S310 - user-given server
                    archive = resp.headers.get("X-DEBUGINFOD-ARCHIVE")
                    # the body (the debug file) is not read: closing drops it
                return True, ({"archive": archive, "server": url} if archive else None)
            except urllib.error.HTTPError as exc:
                if exc.code == 404:
                    return True, None
                err = f"HTTP {exc.code}"
            except (urllib.error.URLError, TimeoutError, OSError, ValueError, http.client.HTTPException) as exc:
                # ValueError: a server given without a scheme; HTTPException: a broken status line or body
                err = f"{type(exc).__name__}: {exc}"
        with self._lock:
            if len(self.errors) < 50:
                self.errors.append(f"{url} {build_id}: {err}")
        return False, None

    def _one(self, build_id: str) -> dict | None:
        if build_id in self.cache:
            return self.cache[build_id]
        rec, answered_all = None, True
        for url in self.urls:
            answered, rec = self._ask(url, build_id)
            answered_all &= answered
            if rec:
                break
        if rec or (answered_all and self.urls):  # a network failure, or no server at all, is not cached as "unknown"
            with self._lock:
                self.cache[build_id] = rec
        return rec

    def lookup(self, build_ids: Iterable[str]) -> dict[str, dict | None]:
        ids = sorted({b for b in build_ids if b and _BUILD_ID.fullmatch(b)})
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            out = dict(zip(ids, pool.map(self._one, ids)))
        self.save()
        return out

    def save(self) -> None:
        if self.cache_path:
            tmp = self.cache_path.with_suffix(self.cache_path.suffix + ".tmp")
            tmp.write_text(json.dumps({k: self.cache[k] for k in sorted(self.cache)}, indent=0),
                           encoding="utf-8", newline="\n")
            tmp.replace(self.cache_path)


def candidates(view, facts, urls: list[str], cache: Path | None = None, errors: list | None = None,
               skip: set[str] | None = None) -> list:
    """Owning candidates for the ELF files a debuginfod server knows by build ID (``skip``: paths already
    identified otherwise, not asked about)."""
    from .known_files import candidates as known_candidates

    skip = skip or set()
    nodes = [n for n in view.leaf_files() if n.fmt == "elf" and n.sha256 and n.path not in skip]
    ids: dict[str, str] = {}
    for n in nodes:
        bid = (facts.elf(n) or {}).get("build_id")
        if bid:
            ids[n.sha256] = bid
    client = Client(urls, cache)
    found = client.lookup(ids.values())
    if errors is not None:
        errors.extend({"where": "debuginfod", "error": e} for e in client.errors)
    db: dict[str, Any] = {"files": {}}
    for sha, bid in sorted(ids.items()):
        rec = found.get(bid)
        entry = parse_archive(rec["archive"], rec.get("server", "")) if rec else None
        if entry:
            db["files"][sha] = entry
    cands = known_candidates(nodes, db)
    for c in cands:
        c.properties["firmbom:identity_basis"] = "build-id (debuginfod)"
        c.properties["firmbom:version_basis"] = "debug package the distribution's debuginfod server names for the build ID"
        for e in c.evidence:
            e.method = "debuginfod"
            e.detail = "build ID of this file indexed by the distribution's debuginfod server"
    return cands
