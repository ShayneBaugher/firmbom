"""Corpus K helper: Debian copyright candidates, DEP-5 parsing and the Debian-to-SPDX truth mapping.

Source: the Debian bookworm source index (Sources.xz) and the Debian FTP-master changelog archive, which
publishes each source package's ``debian/copyright`` as ``<pkg>_<version>_copyright``. Candidates are ordered by
SHA-256 of the package name (not by content), so the selection cannot be steered by hand.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import lzma
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SOURCES_URL = "https://deb.debian.org/debian/dists/bookworm/main/source/Sources.xz"
CHANGELOG_URL = "https://metadata.ftp-master.debian.org/changelogs/main/{prefix}/{pkg}/{pkg}_{ver}_copyright"

# Debian short licence names (DEP-5 "License:" values) to SPDX ids. Only names listed here are used as truth;
# anything else makes the package unusable as truth and it is counted in the manifest's rejection reasons.
DEBIAN_TO_SPDX: dict[str, str] = {
    "GPL-1": "GPL-1.0-only", "GPL-1+": "GPL-1.0-or-later",
    "GPL-2": "GPL-2.0-only", "GPL-2+": "GPL-2.0-or-later",
    "GPL-3": "GPL-3.0-only", "GPL-3+": "GPL-3.0-or-later",
    "LGPL-2": "LGPL-2.0-only", "LGPL-2+": "LGPL-2.0-or-later",
    "LGPL-2.1": "LGPL-2.1-only", "LGPL-2.1+": "LGPL-2.1-or-later",
    "LGPL-3": "LGPL-3.0-only", "LGPL-3+": "LGPL-3.0-or-later",
    "AGPL-3": "AGPL-3.0-only", "AGPL-3+": "AGPL-3.0-or-later",
    "Apache-2.0": "Apache-2.0", "Apache-1.1": "Apache-1.1",
    "Artistic": "Artistic-1.0", "Artistic-2.0": "Artistic-2.0",
    "BSD-2-clause": "BSD-2-Clause", "BSD-3-clause": "BSD-3-Clause", "BSD-4-clause": "BSD-4-Clause",
    "Expat": "MIT", "MIT": "MIT", "ISC": "ISC", "Zlib": "Zlib",
    "MPL-1.1": "MPL-1.1", "MPL-2.0": "MPL-2.0",
    "CC0-1.0": "CC0-1.0", "WTFPL": "WTFPL", "Python-2.0": "Python-2.0", "PSF-2": "PSF-2.0",
    "Boost-1.0": "BSL-1.0", "OpenSSL": "OpenSSL", "Vim": "Vim", "EPL-1.0": "EPL-1.0", "EPL-2.0": "EPL-2.0",
}


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def fetch(url: str, timeout: int = 60, tries: int = 3) -> bytes | None:
    """Fetch a URL; None when the archive has no such file (HTTP 403 or 404, which the archive uses for missing
    files), or after the retries are exhausted."""
    last: Exception | None = None
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "firmbom-bench-corpus-builder"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code in (403, 404):
                return None
            last = e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last = e
        time.sleep(1 + attempt)
    raise RuntimeError(f"fetch failed: {url}: {last}")


def parse_sources(xz_path: Path) -> list[tuple[str, str]]:
    """(package, version) pairs of the source index, one per package name (first occurrence)."""
    with lzma.open(xz_path, "rt", encoding="utf-8", errors="replace") as f:
        text = f.read()
    seen: dict[str, str] = {}
    for para in text.split("\n\n"):
        pkg = ver = None
        for line in para.splitlines():
            if line.startswith("Package: "):
                pkg = line[len("Package: "):].strip()
            elif line.startswith("Version: "):
                ver = line[len("Version: "):].strip()
        if pkg and ver and pkg not in seen:
            seen[pkg] = ver
    return sorted(seen.items())


def changelog_url(pkg: str, ver: str) -> str:
    prefix = pkg[:4] if pkg.startswith("lib") else pkg[:1]
    upstream = ver.split(":", 1)[-1]  # the archive names files without the epoch
    return CHANGELOG_URL.format(prefix=prefix, pkg=urllib.parse.quote(pkg, safe="+-."),
                                ver=urllib.parse.quote(upstream, safe="+~.-"))


def _paragraphs(text: str) -> list[list[str]]:
    paras: list[list[str]] = []
    cur: list[str] = []
    for line in text.splitlines():
        if line.strip() == "":
            if cur:
                paras.append(cur)
            cur = []
        else:
            cur.append(line)
    if cur:
        paras.append(cur)
    return paras


def parse_dep5_files_star_licence(text: str) -> tuple[str | None, str]:
    """Return (License value of the 'Files: *' paragraph, reason). Reason is 'ok' or why it was rejected."""
    first = text.lstrip("﻿").splitlines()[0] if text.strip() else ""
    if not first.startswith("Format:") or "copyright-format" not in first:
        return None, "not-dep5"
    for para in _paragraphs(text)[1:]:
        fields: dict[str, str] = {}
        key = None
        for line in para:
            if line[:1] in (" ", "\t") and key:
                fields[key] += "\n" + line
            elif ":" in line:
                key, _, val = line.partition(":")
                fields[key.strip()] = val.strip()
        if fields.get("Files", "").split() == ["*"]:
            lic = fields.get("License", "").split("\n")[0].strip()
            if not lic:
                return None, "no-licence-field"
            return lic, "ok"
    return None, "no-files-star"


def parse_dep5_all_licences(text: str) -> list[str]:
    """The License value (first line) of every 'Files:' paragraph, in order. A package's declared licences are
    all of these, as syft and commercial scanners report them; 'Files: *' alone is the licence of most files."""
    out: list[str] = []
    for para in _paragraphs(text.lstrip("﻿"))[1:]:
        fields: dict[str, str] = {}
        key = None
        for line in para:
            if line[:1] in (" ", "\t") and key:
                fields[key] += "\n" + line
            elif ":" in line:
                key, _, val = line.partition(":")
                fields[key.strip()] = val.strip()
        if "Files" in fields and fields.get("License", "").strip():
            out.append(fields["License"].split("\n")[0].strip())
    return out


def to_spdx(debian_expr: str) -> tuple[str, list[str]] | None:
    """Map a DEP-5 licence expression (names joined by ' or ' or ' and ', not both) to (SPDX expression, ids)."""
    s = debian_expr.strip()
    ops = set(re.findall(r"\s(or|and)\s", " " + s + " "))
    if len(ops) > 1 or "with" in s.split() or "(" in s or ")" in s:
        return None
    op = ops.pop() if ops else None
    names = [n.strip() for n in re.split(r"\s+(?:or|and)\s+", s)]
    ids: list[str] = []
    for n in names:
        if n not in DEBIAN_TO_SPDX:
            return None
        if DEBIAN_TO_SPDX[n] not in ids:
            ids.append(DEBIAN_TO_SPDX[n])
    if op is None:
        return ids[0], ids
    joiner = " OR " if op == "or" else " AND "
    return joiner.join(ids), ids


def select_candidates(target: int, cache: Path, source_index: list[tuple[str, str]],
                      workers: int = 12) -> list[dict[str, Any]]:
    """Fetch copyright files in hash order until `target` DEP-5 packages with a mappable 'Files: *' licence are
    accepted. Each accepted record keeps its URL, SHA-256 and truth; rejected ones are counted by reason."""
    cache.mkdir(parents=True, exist_ok=True)
    order = sorted(source_index, key=lambda pv: _sha256_bytes(pv[0].encode()))
    accepted: list[dict[str, Any]] = []
    reasons: dict[str, int] = {}
    pos = 0
    batch = 96
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        while len(accepted) < target and pos < len(order):
            chunk = order[pos:pos + batch]
            pos += batch
            urls = [changelog_url(p, v) for p, v in chunk]
            bodies = list(ex.map(lambda u: fetch(u), urls))
            for (pkg, ver), url, body in zip(chunk, urls, bodies):
                if body is None:
                    reasons["no-copyright-file"] = reasons.get("no-copyright-file", 0) + 1
                    continue
                text = body.decode("utf-8", errors="replace")
                lic, why = parse_dep5_files_star_licence(text)
                mapped = to_spdx(lic) if lic else None
                if why == "ok" and mapped is None:
                    why = "unmapped-licence"
                if why != "ok":
                    reasons[why] = reasons.get(why, 0) + 1
                    continue
                if len(accepted) >= target:
                    break
                expr, ids = mapped
                (cache / f"{pkg}_{ver.replace(':', '_')}.copyright").write_bytes(body)
                accepted.append({"pkg": pkg, "ver": ver, "url": url, "sha256": _sha256_bytes(body),
                                 "debian_license": lic, "expression": expr, "ids": ids,
                                 "text_file": f"{pkg}_{ver.replace(':', '_')}.copyright"})
    return accepted + [{"_rejections": reasons, "_scanned": pos}]


def load_index(xz_path: Path, cache: Path) -> dict[str, Any]:
    """Source index plus candidate fetching. The cache keeps the fetched bytes so a rebuild is offline."""
    index = cache / "accepted.json"
    if index.exists():
        return json.loads(index.read_text(encoding="utf-8"))
    recs = select_candidates(2000, cache, parse_sources(xz_path))
    meta = recs.pop()
    out = {"accepted": recs, "rejections": meta["_rejections"], "scanned": meta["_scanned"]}
    index.write_text(json.dumps(out, indent=1, sort_keys=True), encoding="utf-8")
    return out
