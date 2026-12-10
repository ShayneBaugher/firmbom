"""Grow the vendor firmware corpus from public download pages (Phase 4 of docs/KNOWLEDGE_BASE_PLAN.md).

    python tools/vendor_crawl.py list  --sites sites.json --manifest manifest.json
    python tools/vendor_crawl.py fetch --manifest manifest.json --dir D:\\firmware [--limit 50]

``sites.json``: ``[{"vendor": "acme", "index": "https://downloads.acme.example/firmware/",
"pattern": "(?P<model>[A-Z0-9-]+)_v(?P<version>[0-9.]+)\\\\.(bin|img|zip|trx)", "chipset": "bcm4908"}]``.

``list`` reads each index page and adds every matching link to the manifest (vendor, model, version, URL, the
date first seen); ``fetch`` downloads what is not yet downloaded and records size and SHA-256 (a file whose hash
changes under the same URL is recorded as a new entry, never overwritten). The manifest is the corpus record:
URL, hash and date per image. Firmware stays on the build machine; only hashes and features derived from it go
into packs, and nothing is redistributed.

Each site's robots.txt is honoured, requests are spaced by ``--delay`` seconds, and the user agent names the tool.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import urllib.robotparser
from pathlib import Path

AGENT = "firmbom-corpus-crawler"


def _get(url: str, timeout: int = 120) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


_robots: dict[str, urllib.robotparser.RobotFileParser] = {}


def allowed(url: str) -> bool:
    parts = urllib.parse.urlsplit(url)
    root = f"{parts.scheme}://{parts.netloc}"
    rp = _robots.get(root)
    if rp is None:
        rp = urllib.robotparser.RobotFileParser()
        try:
            rp.parse(_get(root + "/robots.txt", timeout=30).decode("utf-8", "replace").splitlines())
        except (urllib.error.URLError, TimeoutError, OSError):
            rp.parse([])  # no robots.txt: allowed
        _robots[root] = rp
    return rp.can_fetch(AGENT, url)


def links(page: str, base: str, pattern: str) -> list[dict]:
    rx = re.compile(pattern)
    out = {}
    for href in re.findall(r'href=["\']([^"\']+)["\']', page, re.I):
        href = html.unescape(href)
        fname = urllib.parse.unquote(href.rsplit("/", 1)[-1].split("?", 1)[0])
        m = rx.fullmatch(fname)
        if m:
            url = urllib.parse.urljoin(base, href)
            out[url] = {"url": url, "file": fname, **{k: v for k, v in m.groupdict().items() if v}}
    return [out[u] for u in sorted(out)]


def cmd_list(sites: list[dict], manifest: dict, delay: float) -> int:
    known = {e["url"] for e in manifest["images"]}
    today = time.strftime("%Y-%m-%d")
    added = 0
    for s in sites:
        idx = s["index"]
        if not allowed(idx):
            print(f"  {s['vendor']}: {idx} disallowed by robots.txt", flush=True)
            continue
        try:
            page = _get(idx).decode("utf-8", "replace")
        except (urllib.error.URLError, TimeoutError) as e:
            print(f"  {s['vendor']}: {e}", flush=True)
            continue
        for ln in links(page, idx, s["pattern"]):
            if ln["url"] in known:
                continue
            manifest["images"].append({"vendor": s["vendor"], "chipset": s.get("chipset", ""), "first_seen": today,
                                       "sha256": None, "size": None, **ln})
            known.add(ln["url"])
            added += 1
        time.sleep(delay)
    return added


def cmd_fetch(manifest: dict, root: Path, delay: float, limit: int | None) -> int:
    n = 0
    for e in list(manifest["images"]):
        if e.get("sha256") or (limit is not None and n >= limit):
            continue
        if not allowed(e["url"]):
            e["skipped"] = "robots.txt"
            continue
        dest = root / e["vendor"] / e["file"]
        try:
            blob = _get(e["url"], timeout=900)
        except (urllib.error.URLError, TimeoutError) as ex:
            e["error"] = str(ex)[:200]
            continue
        digest = hashlib.sha256(blob).hexdigest()
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists() and hashlib.sha256(dest.read_bytes()).hexdigest() != digest:
            dest = dest.with_name(f"{digest[:12]}-{dest.name}")  # changed under the same name: keep both
        dest.write_bytes(blob)
        e.update(sha256=digest, size=len(blob), fetched=time.strftime("%Y-%m-%d"), path=str(dest))
        e.pop("error", None)
        n += 1
        time.sleep(delay)
    return n


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["list", "fetch"])
    ap.add_argument("--sites", type=Path)
    ap.add_argument("--manifest", type=Path, required=True)
    ap.add_argument("--dir", type=Path, default=Path("D:/firmbom-work/vendor-firmware"))
    ap.add_argument("--delay", type=float, default=2.0)
    ap.add_argument("--limit", type=int)
    a = ap.parse_args(argv)
    manifest = (json.loads(a.manifest.read_text(encoding="utf-8")) if a.manifest.exists()
                else {"format": "firmbom-vendor-corpus/1", "images": []})
    if a.cmd == "list":
        if not a.sites:
            ap.error("list needs --sites")
        n = cmd_list(json.loads(a.sites.read_text(encoding="utf-8")), manifest, a.delay)
        print(f"{n} new images listed")
    else:
        n = cmd_fetch(manifest, a.dir, a.delay, a.limit)
        print(f"{n} images fetched")
    manifest["images"].sort(key=lambda e: (e["vendor"], e["url"]))
    a.manifest.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
