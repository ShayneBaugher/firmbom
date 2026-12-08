"""Corpus B, part 1: OpenWrt generic rootfs tarballs with opkg truth.

For each (release, target) the release's ``sha256sums`` is fetched and the rootfs tarball verified against it.
Truth comes from the tarball's own package database (``usr/lib/opkg/status``, ``usr/lib/opkg/info/*.list``)
plus the release's package feed index (``Source`` and ``License`` fields of ``packages/<arch>/<feed>/Packages.gz``).
The item image is the same tarball with ``usr/lib/opkg`` removed, written uncompressed.

Mirrors: downloads.openwrt.org answers 503 for many release ``sha256sums`` and tarballs at the time of
writing. Each path is therefore tried on the primary host and then on the OpenWrt mirror and archive hosts,
which serve the same release trees; the URL actually used is recorded in the item's manifest entry.
"""

from __future__ import annotations

import gzip
import hashlib
import http.client
import io
import json
import posixpath
import re
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

MIRRORS = [
    "https://downloads.openwrt.org/releases",
    "https://mirror-03.infra.openwrt.org/releases",
    "https://archive.openwrt.org/releases",
]
RELEASES = ["19.07.10", "21.02.7", "22.03.7", "23.05.5", "24.10.8"]
# Targets with a generic rootfs tarball in the releases above (checked against the release directories).
TARGETS = ["x86/64", "armvirt/32", "armsr/armv8", "armsr/armv7", "malta/be"]
FEEDS = ["base", "packages", "routing", "telephony", "luci", "management"]
UA = "firmbom-bench/1.0 (benchmark corpus builder)"
OPKG_PREFIX = "usr/lib/opkg"


class NotPublished(Exception):
    """The URL answers 404: the release, target or file does not exist."""


def _get(url: str, timeout: int = 120, attempts: int = 2) -> bytes:
    """GET with a short retry on transient errors (5xx, timeouts); 404 raises NotPublished."""
    last: Exception | None = None
    for i in range(attempts):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise NotPublished(url) from e
            last = e
        except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
            last = e
        time.sleep(3 * (i + 1))
    raise RuntimeError(f"GET {url} failed: {last}")


def _get_multi(rel_path: str) -> tuple[bytes, str]:
    """Fetch ``rel_path`` (below /releases) from the first mirror that serves it. Returns (data, url)."""
    errors = []
    for base in MIRRORS:
        url = f"{base}/{rel_path}"
        try:
            return _get(url), url
        except NotPublished:
            errors.append(f"404 {url}")
        except RuntimeError as e:
            errors.append(str(e))
    if errors and all(e.startswith("404") for e in errors):
        raise NotPublished(rel_path)
    raise RuntimeError("; ".join(errors))


def _listing(rel_path: str) -> tuple[list[str], str]:
    """File names linked from an autoindex page, and the URL it came from."""
    html_bytes, url = _get_multi(rel_path)
    html = html_bytes.decode("utf-8", "replace")
    names = re.findall(r'href="([^"?/][^"?]*)"', html)
    return sorted({n for n in names if not n.startswith("..")}), url


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def discover(rel: str, target: str) -> dict[str, Any] | None:
    """The rootfs file name and the optional manifest name for one release and target, or None."""
    try:
        names, listing_url = _listing(f"{rel}/targets/{target}/")
    except NotPublished:
        return None
    rootfs = [n for n in names if n.endswith("-rootfs.tar.gz")]
    if len(rootfs) != 1:
        return None
    stem = rootfs[0][: -len("-rootfs.tar.gz")]
    manifest = None
    for cand in (stem + ".manifest", re.sub(r"-generic$", "", stem) + ".manifest"):
        if cand in names:
            manifest = cand
            break
    return {"rootfs": rootfs[0], "manifest": manifest, "stem": stem, "listing_url": listing_url,
            "toolchain": toolchain_of(names)}


def toolchain_of(names: list[str]) -> dict[str, str]:
    """C library and GCC version of the target's toolchain, from the SDK/toolchain file names of its directory
    (e.g. openwrt-sdk-24.10.8-x86-64_gcc-13.3.0_musl.Linux-x86_64.tar.zst). {} when not named there."""
    for n in names:
        m = re.search(r"_gcc-([\d.]+)_([A-Za-z]+)", n)
        if m:
            return {"libc": m.group(2).lower(), "gcc": m.group(1)}
    return {}


def item_id(rel: str, target: str) -> str:
    return f"owrt-{rel}-{target.replace('/', '-')}"


def parse_sha256sums(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2:
            out[parts[1].lstrip("*")] = parts[0]
    return out


def _parse_records(text: str) -> list[dict[str, str]]:
    recs = []
    for block in re.split(r"\n\s*\n", text.strip()):
        rec: dict[str, str] = {}
        for line in block.splitlines():
            if ":" in line and not line.startswith(" "):
                k, v = line.split(":", 1)
                rec[k.strip()] = v.strip()
        if rec.get("Package"):
            recs.append(rec)
    return recs


def cpe_product(cpe: str) -> str:
    """Product part of a CPE 2.2 name: 'cpe:/a:busybox:busybox' -> 'busybox'; '' when absent."""
    parts = (cpe or "").split(":")
    return parts[3] if len(parts) >= 4 and parts[3] else ""


def parse_status(text: str) -> list[dict[str, str]]:
    return _parse_records(text)


def parse_feed(text: str, feed: str = "") -> dict[str, dict[str, str]]:
    """Package name -> record (License, Version, Filename, CPE-ID, ...) from a Packages index.

    The index carries no ``Source:`` field; the source path is read from each package's .ipk control file
    (see ``fetch_controls``)."""
    out = {}
    for r in _parse_records(text):
        r["_feed"] = feed
        out[r["Package"]] = r
    return out


def _ar_members(data: bytes) -> dict[str, bytes]:
    """Members of a System V ar archive (the .ipk container)."""
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not an ar archive")
    out: dict[str, bytes] = {}
    pos = 8
    while pos + 60 <= len(data):
        hdr = data[pos:pos + 60]
        name = hdr[:16].decode("ascii", "replace").strip()
        size = int(hdr[48:58].decode("ascii").strip())
        body = data[pos + 60:pos + 60 + size]
        out[name.rstrip("/")] = body
        pos += 60 + size + (size & 1)
    return out


def _control_text(tar_bytes: bytes) -> str:
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as t:
        m = next(x for x in t.getmembers() if _norm(x.name) == "control")
        return t.extractfile(m).read().decode("utf-8", "replace")


def control_of_ipk(ipk: bytes) -> dict[str, str]:
    """The control fields of an .ipk. OpenWrt .ipk files are gzipped tarballs (debian-binary, control.tar.gz,
    data.tar.gz); the ar container is accepted too."""
    if ipk[:2] == b"\x1f\x8b":
        with tarfile.open(fileobj=io.BytesIO(ipk), mode="r:*") as outer:
            m = next(x for x in outer.getmembers() if _norm(x.name).startswith("control.tar"))
            text = _control_text(outer.extractfile(m).read())
    else:
        members = _ar_members(ipk)
        ctl_name = next(n for n in members if n.startswith("control.tar"))
        text = _control_text(members[ctl_name])
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if ":" in line and not line.startswith(" "):
            k, v = line.split(":", 1)
            fields[k.strip()] = v.strip()
    return fields


def fetch_controls(rel: str, arch: str, packages: list[dict[str, Any]], feeds: dict[str, dict[str, str]],
                   src_dir: Path, workers: int = 6) -> dict[str, dict[str, Any]]:
    """Source path and source name for each installed package, from its .ipk control file.

    Packages without a feed record (kernel modules from the kmods feed, locally built packages) get nothing.
    Returns name -> {"source", "source_name", "ipk_url", "ipk_sha256", "control_version"}.
    """
    from concurrent.futures import ThreadPoolExecutor

    jobs = []
    for p in packages:
        rec = feeds.get(p["name"])
        if rec and rec.get("Filename") and rec.get("_feed"):
            jobs.append((p["name"], rec))
    cache = src_dir / "ipk" / arch
    cache.mkdir(parents=True, exist_ok=True)

    def one(job: tuple[str, dict[str, str]]) -> tuple[str, dict[str, Any]]:
        name, rec = job
        fname = rec["Filename"]
        local = cache / fname
        url = None
        if not local.exists():
            url_rel = f"{rel}/packages/{arch}/{rec['_feed']}/{fname}"
            try:
                data, url = _get_multi(url_rel)
            except (NotPublished, RuntimeError) as e:
                return name, {"error": str(e)[:200]}
            local.write_bytes(data)
        blob = local.read_bytes()
        try:
            ctl = control_of_ipk(blob)
        except (ValueError, StopIteration, tarfile.TarError, OSError) as e:
            return name, {"error": f"control unreadable: {e}"[:200],
                          "ipk_sha256": hashlib.sha256(blob).hexdigest()}
        src = ctl.get("Source", "")
        return name, {"source": src, "source_name": ctl.get("SourceName", ""),
                      "ipk_url": url or f"(cached) {rel}/packages/{arch}/{rec['_feed']}/{fname}",
                      "ipk_sha256": hashlib.sha256(blob).hexdigest(), "control_version": ctl.get("Version", "")}

    out: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for name, res in ex.map(one, jobs):
            out[name] = res
    return out


def feed_indexes(rel: str, arch: str, src_dir: Path) -> tuple[dict[str, dict[str, str]], list[dict[str, Any]]]:
    """Merged feed records for an architecture; each feed index is cached under src_dir and recorded."""
    merged: dict[str, dict[str, str]] = {}
    used: list[dict[str, Any]] = []
    for feed in FEEDS:
        local = src_dir / f"Packages-{arch}-{feed}.gz"
        rel_path = f"{rel}/packages/{arch}/{feed}/Packages.gz"
        if local.exists():
            url = None
        else:
            try:
                data, url = _get_multi(rel_path)
            except NotPublished:
                continue
            except RuntimeError as e:
                # a feed that cannot be fetched now is recorded; licence and source fields then stay empty
                # for its packages, and a rerun fetches it again (only successful indexes are cached)
                used.append({"url": rel_path, "error": str(e)[:300], "feed": feed})
                continue
            local.write_bytes(data)
        text = gzip.decompress(local.read_bytes()).decode("utf-8", "replace")
        for name, rec in parse_feed(text, feed).items():
            merged.setdefault(name, rec)
        used.append({"url": url or f"(cached) {rel_path}", "sha256": hashlib.sha256(local.read_bytes()).hexdigest(),
                     "feed": feed})
    return merged, used


def _norm(name: str) -> str:
    """Archive member name without the leading './' or '/'."""
    if name.startswith("./"):
        name = name[2:]
    return name.lstrip("/")


def _is_elf(data: bytes | None) -> bool:
    return bool(data) and data[:4] == b"\x7fELF"


def _resolve(members: dict[str, tarfile.TarInfo], name: str, depth: int = 0) -> str | None:
    """Follow symlinks inside the archive; returns the final regular member name."""
    m = members.get(name)
    if m is None or depth > 8:
        return None
    if m.issym():
        target = m.linkname
        if not target.startswith("/"):
            target = posixpath.join(posixpath.dirname(name), target)
        target = posixpath.normpath(target).lstrip("/")
        return _resolve(members, target, depth + 1)
    return name if m.isreg() else None


def build_item(tar_gz: Path, rel: str, target: str, out_dir: Path, scratch: Path) -> dict[str, Any]:
    """Write items/<id>/rootfs-nodb.tar and return the truth document (status, lists, ELF files).

    The gzip stream is first inflated to ``scratch`` so that random access to members is cheap.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    scratch.mkdir(parents=True, exist_ok=True)
    plain = scratch / (tar_gz.name[: -len(".gz")])
    with gzip.open(tar_gz, "rb") as src, open(plain, "wb") as dst:
        while True:
            chunk = src.read(1 << 20)
            if not chunk:
                break
            dst.write(chunk)
    members: dict[str, tarfile.TarInfo] = {}
    with tarfile.open(plain, "r:") as t:
        for m in t.getmembers():
            members[_norm(m.name)] = m
        status_m = members.get(f"{OPKG_PREFIX}/status")
        if status_m is None:
            raise RuntimeError(f"{tar_gz}: no {OPKG_PREFIX}/status")
        status_text = t.extractfile(status_m).read().decode("utf-8", "replace")
        lists: dict[str, list[str]] = {}
        for name, m in members.items():
            if name.startswith(f"{OPKG_PREFIX}/info/") and name.endswith(".list"):
                pkg = name[len(f"{OPKG_PREFIX}/info/"):-len(".list")]
                body = t.extractfile(m).read().decode("utf-8", "replace")
                lists[pkg] = [ln.strip() for ln in body.splitlines() if ln.strip()]
        elf_cache: dict[str, str | None] = {}

        def elf_target(path_in_rootfs: str) -> str | None:
            """The regular ELF file a listed path stands for (symlinks followed inside the archive), or None."""
            rel_name = path_in_rootfs.lstrip("/")
            if rel_name not in elf_cache:
                final = _resolve(members, rel_name)
                hit = None
                if final is not None:
                    fm = members[final]
                    head = t.extractfile(fm).read(4) if fm.size >= 4 else b""
                    if _is_elf(head):
                        hit = "/" + final
                elf_cache[rel_name] = hit
            return elf_cache[rel_name]

        packages_truth = []
        for rec in parse_status(status_text):
            name = rec["Package"]
            files = lists.get(name, [])
            elf_files = sorted({e for e in (elf_target(f) for f in files) if e})
            packages_truth.append({
                "name": name,
                "version": rec.get("Version", ""),
                "architecture": rec.get("Architecture", ""),
                "status": rec.get("Status", ""),
                "files": files,
                "elf_files": elf_files,
            })

        # write the image without the package database
        img = out_dir / "rootfs-nodb.tar"
        with tarfile.open(img, "w", format=tarfile.GNU_FORMAT) as o:
            for m in t.getmembers():
                n = _norm(m.name)
                if n == OPKG_PREFIX or n.startswith(OPKG_PREFIX + "/"):
                    continue
                if m.isreg():
                    o.addfile(m, t.extractfile(m))
                else:
                    o.addfile(m)

    arch = next((p["architecture"] for p in packages_truth if p["architecture"]), "")
    return {"release": rel, "target": target, "arch": arch, "status_packages": len(packages_truth),
            "packages": packages_truth}


def fetch_release_target(rel: str, target: str, src_root: Path) -> dict[str, Any] | None:
    found = discover(rel, target)
    if found is None:
        return None
    d = src_root / rel / target.replace("/", "-")
    d.mkdir(parents=True, exist_ok=True)
    sums_path = d / "sha256sums"
    sums_url = None
    if not sums_path.exists():
        data, sums_url = _get_multi(f"{rel}/targets/{target}/sha256sums")
        sums_path.write_bytes(data)
    sums = parse_sha256sums(sums_path.read_text(encoding="utf-8", errors="replace"))
    if found["rootfs"] not in sums:
        raise RuntimeError(f"{rel} {target}: {found['rootfs']} not in sha256sums")
    tar_path = d / found["rootfs"]
    rootfs_url = None
    if not tar_path.exists():
        data, rootfs_url = _get_multi(f"{rel}/targets/{target}/{found['rootfs']}")
        tar_path.write_bytes(data)
    digest = hashlib.sha256(tar_path.read_bytes()).hexdigest()
    if digest != sums[found["rootfs"]]:
        tar_path.unlink()
        raise RuntimeError(f"{rel} {target}: sha256 mismatch for {found['rootfs']}")
    manifest_path = None
    manifest_url = None
    if found["manifest"]:
        manifest_path = d / found["manifest"]
        if not manifest_path.exists():
            data, manifest_url = _get_multi(f"{rel}/targets/{target}/{found['manifest']}")
            manifest_path.write_bytes(data)
    # remember the URLs actually used, so a later cached run still records them
    meta_path = d / "sources.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    for k, v in (("sums_url", sums_url), ("rootfs_url", rootfs_url), ("manifest_url", manifest_url)):
        if v:
            meta[k] = v
    meta_path.write_text(json.dumps(meta, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return {"rootfs_path": tar_path, "manifest_path": manifest_path, "sums_url": meta.get("sums_url"),
            "sha256": digest, "rootfs_name": found["rootfs"], "dir": d,
            "rootfs_url": meta.get("rootfs_url"), "manifest_url": meta.get("manifest_url"),
            "toolchain": found["toolchain"]}
