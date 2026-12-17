#!/usr/bin/env python3
"""Build the SDK component map pack (``firmbom-sdk-map/1``) from the SDK's own public release archives.

Families and their public sources (GitHub tags, no credentials, generic User-Agent):
  * ESP-IDF (espressif/esp-idf): the plain source tarball of each release (``archive/refs/tags/<tag>.tar.gz``)
    gives the components (``components/<name>/``) and their features. The release zip is read only for the
    vendored third-party libraries (its submodules are checked out there; the tarball has none).
  * Zephyr (zephyrproject-rtos/zephyr): the plain source tarball gives the kernel and subsystem components and the
    module manifest (``west.yml``, whose tag revisions give the modules' versions).

Per release, a component's features are the strings that survive into a linked image and are unique to that
component within the release: log tags (``TAG = "..."``, ``LOG_MODULE_REGISTER``), C string literals (format
strings and messages), exported function names, and the compiled source path of a component's file. A feature
that two components of the same release share is dropped (computed, never hand-listed).

Nothing is extracted to disk: each archive is read member by member, streamed to the cache, indexed, and deleted.
Each release writes one canonical JSON file (its index, its source URLs and SHA-256 digests); ``--pack`` merges
those into the pack. Re-running resumes: a release whose index file exists is not downloaded again.

Reproducibility: the pack depends only on the bytes of the archives. Keys, lists and JSON are sorted and canonical;
``pack_sha256`` is the SHA-256 of the canonical form of ``releases`` and ``sources``. The same archives give the
same pack hash.

Usage (from the repository root):
    python tools/build_sdk_maps.py --stage 1 --cache D:\\firmbom-work\\packs\\sdk\\cache \\
        --out D:\\firmbom-work\\packs\\sdk\\out --pack D:\\firmbom-work\\packs\\sdk\\out\\firmbom-sdk-map-stage1.json.xz
``--stage 1``: the newest point release of each minor series (ESP-IDF 4.4 and up; Zephyr 2.7 and up).
``--stage 2``: every point release of those series.
"""

from __future__ import annotations

import argparse
import configparser
import gzip
import hashlib
import io
import json
import lzma
import re
import struct
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request
import warnings
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Iterable

FORMAT = "firmbom-sdk-map/1"
USER_AGENT = "firmbom-kb-builder"
MAX_JOBS = 4  # politeness: at most four parallel downloads
TAG_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")

FAMILIES: dict[str, dict[str, Any]] = {
    "esp-idf": {"org": "espressif", "repo": "esp-idf", "min_series": (4, 4), "zip": True},
    "zephyr": {"org": "zephyrproject-rtos", "repo": "zephyr", "min_series": (2, 7), "zip": False},
}

FEATURE_MIN = 6  # shortest string kept as a literal feature
FEATURE_MAX = 120
LOG_TAG_RE = re.compile(r'\bTAG\s*=\s*"([A-Za-z0-9_.:\- ]{2,40})"')
LOG_DEFINE_RE = re.compile(r'#\s*define\s+(?:LOG_TAG|TAG)\s+"([A-Za-z0-9_.:\- ]{2,40})"')
ZEPHYR_LOG_RE = re.compile(r"\bLOG_MODULE_(?:REGISTER|DECLARE)\(\s*([A-Za-z_]\w*)")
STRING_RE = re.compile(r'"((?:[^"\\\n]|\\.){%d,%d})"' % (FEATURE_MIN, FEATURE_MAX))
FUNC_HEAD_RE = re.compile(r"^([A-Za-z_][\w \t\*]*?[ \t\*])?([A-Za-z_]\w{4,})\s*\(")
SOURCE_SUFFIXES = (".c", ".cpp", ".S")
VERSION_STRING_RE = re.compile(r'#\s*define\s+(\w+_VERSION\w*|\w+_VERSION_STRING)\s+"v?(\d+\.\d+(?:\.\d+)?)[^"]*"')
VERSION_PART_RE = re.compile(r"#\s*define\s+(\w+?)_VERSION_(MAJOR|MINOR|PATCH)\s+(\d+)")


class Stop(RuntimeError):
    """Raised when the source host keeps failing: the build stops and the release is retried on the next run."""


# --- tags and selection ----------------------------------------------------------------------------------------


def parse_tags(ls_remote_text: str) -> list[str]:
    """Release tags ('v<X>.<Y>.<Z>' only: release candidates and other names are not enumerated), oldest first."""
    names = set()
    for line in ls_remote_text.splitlines():
        parts = line.split()
        if len(parts) != 2 or not parts[1].startswith("refs/tags/"):
            continue
        name = parts[1][len("refs/tags/"):]
        if name.endswith("^{}"):
            continue
        if TAG_RE.match(name):
            names.add(name)
    return sorted(names, key=_key)


def _key(tag: str) -> tuple[int, int, int]:
    m = TAG_RE.match(tag)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def select_releases(tags: Iterable[str], min_series: tuple[int, int], stage: int) -> list[str]:
    """Stage 1: the newest point release of each minor series at or above ``min_series``. Stage 2: every point
    release of those series."""
    by_series: dict[tuple[int, int], list[str]] = {}
    for t in tags:
        major, minor, _ = _key(t)
        if (major, minor) >= min_series:
            by_series.setdefault((major, minor), []).append(t)
    out: list[str] = []
    for series in sorted(by_series):
        rels = sorted(by_series[series], key=_key)
        out.extend(rels if stage == 2 else rels[-1:])
    return out


def list_tags(family: str, cache: Path) -> list[str]:
    """Tags of the family's repository, through ``git ls-remote`` (no API quota). Cached as text under the cache."""
    spec = FAMILIES[family]
    url = f"https://github.com/{spec['org']}/{spec['repo']}"
    cache_file = cache / "tags" / f"{family}.ls-remote.txt"
    if not cache_file.is_file():
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        res = subprocess.run(["git", "ls-remote", "--tags", url], capture_output=True, text=True, timeout=600)
        if res.returncode != 0:
            raise RuntimeError(f"git ls-remote {url} failed: {res.stderr.strip()[:300]}")
        cache_file.write_text(res.stdout, encoding="utf-8")
    return parse_tags(cache_file.read_text(encoding="utf-8"))


# --- download ---------------------------------------------------------------------------------------------------


def source_url(family: str, tag: str, kind: str) -> str:
    spec = FAMILIES[family]
    base = f"https://github.com/{spec['org']}/{spec['repo']}"
    if kind == "tarball":
        return f"{base}/archive/refs/tags/{tag}.tar.gz"
    if kind == "zip":
        # the release zip, which the release page offers with submodules checked out
        return f"{base}/releases/download/{tag}/{spec['repo']}-{tag}.zip"
    raise ValueError(kind)


def fetch(url: str, dest: Path, timeout: int = 900) -> dict[str, Any]:
    """Stream ``url`` to ``dest`` (through a .part file); returns {url, sha256, bytes}. An existing file is reused
    and hashed again, so the manifest always carries the digest of the bytes that were indexed."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.is_file():
        tmp = dest.with_name(dest.name + ".part")
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp, open(tmp, "wb") as out:  # noqa: S310 - fixed hosts
            while True:
                block = resp.read(1 << 20)
                if not block:
                    break
                out.write(block)
        tmp.replace(dest)
    h = hashlib.sha256()
    with open(dest, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return {"url": url, "sha256": h.hexdigest(), "bytes": dest.stat().st_size}


# --- feature extraction -----------------------------------------------------------------------------------------


def component_of(family: str, rel: str) -> str | None:
    """The SDK component a source path (relative to the release root) belongs to, or None."""
    segs = rel.split("/")
    if family == "esp-idf":
        if len(segs) >= 3 and segs[0] == "components":
            return segs[1]
        return None
    if family == "zephyr":
        if segs[0] == "kernel":
            return "kernel"
        if segs[0] in ("subsys", "lib", "drivers", "arch", "soc") and len(segs) >= 3:
            return f"{segs[0]}/{segs[1]}"
        return None
    raise ValueError(family)


def _unescape(lit: str) -> str | None:
    try:
        with warnings.catch_warnings():  # C escapes the Python codec does not know (\e, \?) are not errors here
            warnings.simplefilter("ignore", DeprecationWarning)
            return lit.encode("latin-1").decode("unicode_escape")
    except (UnicodeError, ValueError):
        return None


def features_of(text: str, rel: str) -> set[tuple[str, str]]:
    """(kind, value) features of one source file. Values are exact NUL-terminated strings of a linked image."""
    out: set[tuple[str, str]] = set()
    for m in LOG_TAG_RE.finditer(text):
        out.add(("log-tag", m.group(1)))
    for m in LOG_DEFINE_RE.finditer(text):
        out.add(("log-tag", m.group(1)))
    for m in ZEPHYR_LOG_RE.finditer(text):
        out.add(("log-tag", m.group(1)))
    for m in STRING_RE.finditer(text):
        val = _unescape(m.group(1))
        if val and val.isascii() and any(ch.isalnum() for ch in val) and val.isprintable():
            out.add(("string", val))
    for line in text.splitlines():
        if line.startswith('extern "C" ') and not line.startswith('extern "C" {'):
            # a C++ source's C-linkage definition (nvs_flash's nvs_api.cpp: extern "C" esp_err_t nvs_flash_init(void))
            line = line[len('extern "C" '):]
        if not line or line[0] in " \t#/*{}" or line.startswith(("static", "typedef", "extern", "return")):
            continue
        if "(" not in line or line.rstrip().endswith(";"):
            continue
        m = FUNC_HEAD_RE.match(line)
        if m and m.group(2) not in ("if", "for", "while", "switch", "return", "sizeof"):
            out.add(("symbol", m.group(2)))
    out.add(("source-path", rel))
    return out


def _strip_top(name: str) -> str | None:
    """'<top>/a/b' -> 'a/b' (the archive's single top directory); None for the top itself."""
    parts = name.split("/", 1)
    return parts[1] if len(parts) == 2 and parts[1] else None


def index_tarball(path: Path, family: str) -> tuple[dict[str, set[tuple[str, str]]], dict[str, Any]]:
    """Per component, the features its own sources carry (before the uniqueness filter), plus the manifest facts
    (Zephyr's west.yml)."""
    per_comp: dict[str, set[tuple[str, str]]] = {}
    west = None
    with tarfile.open(path, mode="r:gz") as tf:
        for m in tf:
            if not m.isreg():
                continue
            rel = _strip_top(m.name)
            if rel is None:
                continue
            if family == "zephyr" and rel == "west.yml":
                west = tf.extractfile(m).read().decode("utf-8", "replace")
                continue
            if not rel.endswith(SOURCE_SUFFIXES):
                continue
            comp = component_of(family, rel)
            if comp is None:
                continue
            f = tf.extractfile(m)
            if f is None:
                continue
            text = f.read().decode("utf-8", "replace")
            per_comp.setdefault(comp, set()).update(features_of(text, rel))
    manifest: dict[str, Any] = {}
    if west is not None:
        manifest = {"west_yml_modules": parse_west(west), "west_yml": west_manifest(west)}
    return per_comp, manifest


def parse_west(text: str) -> dict[str, dict[str, str]]:
    """Module name -> {path, revision} from a west.yml manifest (tag revisions only are versions)."""
    out: dict[str, dict[str, str]] = {}
    cur: dict[str, str] | None = None
    for line in text.splitlines():
        m = re.match(r"^\s*-\s+name:\s*(\S+)", line)
        if m:
            cur = {"name": m.group(1).strip("'\"")}
            out[cur["name"]] = cur
            continue
        if cur is None:
            continue
        for key in ("revision", "path"):
            m = re.match(r"^\s+%s:\s*(\S+)" % key, line)
            if m:
                cur[key] = m.group(1).strip("'\"")
    return {k: {kk: vv for kk, vv in v.items() if kk != "name"} for k, v in out.items()}


def uniqueness(per_comp: dict[str, set[tuple[str, str]]],
               groups: dict[str, str] | None = None) -> dict[str, list[list[str]]]:
    """Keep the features that exactly one component of the release carries. ``groups`` maps a prebuilt library to the
    IDF component whose directory holds it. A feature is unique to a component when every owner of it belongs to that
    component's group and at most one upstream library is among the owners: a library and the source of its own
    component are one claimant (the Wi-Fi library and esp_wifi), while two libraries are two claimants (the Bluetooth
    libraries of two chips, which share strings, are not each other's evidence)."""
    grp = {c: (groups or {}).get(c, c) for c in per_comp}
    owners: dict[tuple[str, str], set[str]] = {}
    for comp, feats in per_comp.items():
        for f in feats:
            owners.setdefault(f, set()).add(comp)

    def unique_to(f: tuple[str, str], comp: str) -> bool:
        who = owners[f]
        if {grp[o] for o in who} != {grp[comp]}:
            return False
        return sum(1 for o in who if o in (groups or {})) <= 1

    out: dict[str, list[list[str]]] = {}
    for comp in sorted(per_comp):
        keep = sorted(f for f in per_comp[comp] if unique_to(f, comp))
        if keep:
            out[comp] = [[k, v] for k, v in keep]
    return out


# --- vendored libraries (ESP-IDF release zip, submodules included) ------------------------------------------------


def vendored_from_zip(path: Path, release: str) -> dict[str, dict[str, str]]:
    """Version of each vendored third-party library: a version macro in its own headers whose name carries the
    library's name (MBEDTLS_VERSION_STRING in components/mbedtls/...). The release's own version is not a vendored
    version and is skipped."""
    # component -> version -> [hits, first source file, macro]
    found: dict[str, dict[str, list[Any]]] = {}

    def hit(comp: str, ver: str, rel: str, macro: str) -> None:
        slot = found.setdefault(comp, {}).setdefault(ver, [0, rel, macro])
        slot[0] += 1

    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            parts = info.filename.split("/", 1)
            if len(parts) != 2 or not info.filename.endswith(".h"):
                continue
            rel = parts[1]
            comp = component_of("esp-idf", rel)
            if comp is None:
                continue
            text = zf.read(info).decode("utf-8", "replace")
            prefix = comp.upper().replace("-", "").replace("_", "")
            for m in VERSION_STRING_RE.finditer(text):
                macro, ver = m.group(1), m.group(2)
                macro_prefix = macro.split("_VERSION", 1)[0].upper().replace("-", "").replace("_", "")
                if macro_prefix != prefix or ver == release:
                    continue
                hit(comp, ver, rel, macro)
            by_prefix: dict[str, dict[str, str]] = {}
            for m in VERSION_PART_RE.finditer(text):
                if m.group(1).upper().replace("-", "").replace("_", "") != prefix:
                    continue
                by_prefix.setdefault(m.group(1), {})[m.group(2)] = m.group(3)
            for pre, got in by_prefix.items():
                if {"MAJOR", "MINOR", "PATCH"} <= set(got):
                    ver = f"{got['MAJOR']}.{got['MINOR']}.{got['PATCH']}"
                    if ver != release:
                        hit(comp, ver, rel, f"{pre}_VERSION_*")
    out: dict[str, dict[str, str]] = {}
    for comp in sorted(found):
        # the version the library's headers name most often; ties go to the lower version string
        ver = sorted(found[comp], key=lambda v: (-found[comp][v][0], v))[0]
        _, rel, macro = found[comp][ver]
        out[comp] = {"version": ver, "source_file": rel, "macro": macro, "from": "release zip"}
    return out


# --- prebuilt libraries (ESP-IDF release zip: the .a files of the submodules and of the in-tree lib directories) ----
#
# A prebuilt library has no source in the source tarball, so its features are read from the object files inside its
# ``ar`` archive: the NUL-delimited strings of each ELF member's read-only data sections (what a stripped image keeps)
# and the global function symbols (what an ELF image keeps). Each library is named by its upstream project: the
# repository of its submodule (``.gitmodules`` of the release zip), or the IDF component directory for a library
# that is not a submodule. The chip directories it is built for are recorded, not split into components.


AR_MAGIC = b"!<arch>\n"
ELF_SYM_NAME = re.compile(r"^[A-Za-z_]\w{4,}$")


def iter_ar(data: bytes):
    """(member name, member bytes) of a System V / GNU ``ar`` archive. Malformed input ends the iteration."""
    if not data.startswith(AR_MAGIC):
        return
    off = len(AR_MAGIC)
    names_table = b""
    while off + 60 <= len(data):
        hdr = data[off:off + 60]
        if hdr[58:60] != b"`\n":
            return
        raw = hdr[0:16].decode("ascii", "replace").rstrip(" ")
        try:
            size = int(hdr[48:58].decode("ascii").strip())
        except ValueError:
            return
        body = data[off + 60: off + 60 + size]
        off += 60 + size + (size & 1)
        if raw in ("/", "/SYM64/"):
            continue
        if raw == "//":
            names_table = body
            continue
        if raw.startswith("/") and raw[1:].strip().isdigit():
            start = int(raw[1:].strip())
            end = names_table.find(b"/\n", start)
            name = names_table[start:end if end >= 0 else len(names_table)].decode("ascii", "replace")
        elif raw.startswith("#1/"):
            n = int(raw[3:].strip() or 0)
            name = body[:n].rstrip(b"\x00").decode("ascii", "replace")
            body = body[n:]
        else:
            name = raw.rstrip(" ")
        yield name.rstrip("/"), body


def _cstr(buf: bytes, off: int) -> bytes:
    end = buf.find(b"\x00", off)
    return buf[off:end if end >= 0 else len(buf)]


def elf_features(data: bytes) -> set[tuple[str, str]] | None:
    """Features of one little-endian ELF object: rodata strings (kind string, the same length and printable rules as
    source literals) and global defined function names (kind symbol). None for anything that is not such an ELF."""
    if len(data) < 52 or data[:4] != b"\x7fELF" or data[5] != 1 or data[4] not in (1, 2):
        return None
    is64 = data[4] == 2
    if is64:
        (shoff,) = struct.unpack_from("<Q", data, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
        sh_fmt, sym_fmt = "<IIQQQQIIQQ", "<IBBHQQ"
    else:
        (shoff,) = struct.unpack_from("<I", data, 0x20)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x2E)
        sh_fmt, sym_fmt = "<IIIIIIIIII", "<IIIBBH"
    out: set[tuple[str, str]] = set()
    if shoff == 0 or shnum == 0:
        return out
    sh_size = struct.calcsize(sh_fmt)
    secs = []
    for i in range(shnum):
        o = shoff + i * shentsize
        if o + sh_size > len(data):
            return None
        name_off, typ, _flags, _addr, off, size, link, _info, _al, _es = struct.unpack_from(sh_fmt, data, o)
        secs.append((name_off, typ, off, size, link))
    if shstrndx >= len(secs):
        return None
    shstr = data[secs[shstrndx][2]: secs[shstrndx][2] + secs[shstrndx][3]]
    for name_off, typ, off, size, link in secs:
        name = _cstr(shstr, name_off).decode("ascii", "replace")
        if typ == 1 and name.startswith(".rodata") and size and off + size <= len(data):
            for s in set(data[off:off + size].split(b"\x00")):
                if FEATURE_MIN <= len(s) <= FEATURE_MAX:
                    try:
                        val = s.decode("ascii")
                    except UnicodeDecodeError:
                        continue
                    if val.isprintable() and any(ch.isalnum() for ch in val):
                        out.add(("string", val))
        if typ == 2 and link < len(secs):  # SHT_SYMTAB: global, defined, function symbols
            _n, _t, stroff, strsize, _l = secs[link]
            strtab = data[stroff: stroff + strsize]
            entsize = struct.calcsize(sym_fmt)
            for o in range(off, min(off + size, len(data)) - entsize + 1, entsize):
                if is64:
                    st_name, info, _other, shndx, _value, _sz = struct.unpack_from(sym_fmt, data, o)
                else:
                    st_name, _value, _sz, info, _other, shndx = struct.unpack_from(sym_fmt, data, o)
                if (info >> 4) not in (1, 2) or (info & 0xF) != 2 or shndx in (0,) or shndx >= 0xFF00:
                    continue
                sym = _cstr(strtab, st_name).decode("ascii", "replace")
                if ELF_SYM_NAME.match(sym):
                    out.add(("symbol", sym))
    return out


def _submodules(text: str) -> dict[str, str]:
    """submodule path -> upstream repository name (the URL's last segment, without .git)."""
    cp = configparser.ConfigParser(strict=False, interpolation=None)
    cp.read_string(text)
    out: dict[str, str] = {}
    for sec in cp.sections():
        if not sec.startswith("submodule"):
            continue
        path = cp.get(sec, "path", fallback="").strip("/")
        url = cp.get(sec, "url", fallback="").strip().rstrip("/")
        if path and url:
            repo = url.rsplit("/", 1)[-1]
            out[path] = repo[:-4] if repo.endswith(".git") else repo
    return out


CHIP_RE = re.compile(r"(esp32[a-z0-9]*)")  # the chip a path names: lib/esp32c3/..., lib_esp32c3_family/...


def index_zip_libs(zpath: Path) -> tuple[dict[str, set[tuple[str, str]]], dict[str, Any]]:
    """Per upstream library, its features (over every object of its archives) and the facts of its archives."""
    with zipfile.ZipFile(zpath) as zf:
        subs: dict[str, str] = {}
        for info in zf.infolist():
            parts = info.filename.split("/", 1)
            if len(parts) == 2 and parts[1] == ".gitmodules":
                subs = _submodules(zf.read(info).decode("utf-8", "replace"))
        per_lib: dict[str, set[tuple[str, str]]] = {}
        facts: dict[str, dict[str, Any]] = {}
        for info in zf.infolist():
            parts = info.filename.split("/", 1)
            if len(parts) != 2 or not parts[1].startswith("components/") or not info.filename.endswith(".a"):
                continue
            rel = parts[1]
            owner = None
            for path in sorted(subs, key=len, reverse=True):
                if rel.startswith(path + "/"):
                    owner = subs[path]
                    break
            if owner is None:
                owner = component_of("esp-idf", rel)
            if owner is None:
                continue
            archive = zf.read(info)
            members = 0
            feats: set[tuple[str, str]] = set()
            for _mname, mbody in iter_ar(archive):
                got = elf_features(mbody)
                if got is None:
                    continue
                members += 1
                feats |= got
            if not members:
                continue
            per_lib.setdefault(owner, set()).update(feats)
            f = facts.setdefault(owner, {"archives": [], "chips": set()})
            f["archives"].append(rel)
            for m in CHIP_RE.finditer(rel):
                f["chips"].add(m.group(1))
        libs = {k: {"archives": sorted(v["archives"]), "chips": sorted(v["chips"])} for k, v in sorted(facts.items())}
    return per_lib, libs


# --- Zephyr modules (the projects of west.yml outside the zephyr tree: HAL, libraries, file systems) -------------
#
# Each module the release's west.yml pins (in the default groups, from a public GitHub repository) is downloaded at its
# pinned revision (GitHub's archive of that commit or tag), indexed as one component named by its manifest name, and
# deleted. An archive larger than MODULE_MAX_BYTES is skipped and recorded in the release's build record.

MODULE_MAX_BYTES = 300 << 20
GITHUB_BASE = "https://github.com/"


class TooLarge(RuntimeError):
    """A module archive over MODULE_MAX_BYTES: recorded as skipped."""


def west_manifest(text: str) -> dict[str, Any]:
    """remotes (name -> url-base), the default remote, the group filter, and every project (name, path, revision,
    remote, repo-path, groups) of a west.yml manifest. The subset of YAML west manifests use is read line by line."""
    remotes: dict[str, str] = {}
    default_remote = ""
    group_filter: list[str] = []
    projects: list[dict[str, Any]] = []
    section = ""
    cur_remote: dict[str, str] | None = None
    cur: dict[str, Any] | None = None
    in_groups = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        body = line.strip()
        if indent == 0:
            section = ""
            in_groups = False
            continue
        if indent == 2 and body.endswith(":") and body[:-1] in ("defaults", "remotes", "projects"):
            section, cur, cur_remote, in_groups = body[:-1], None, None, False
            continue
        if section == "defaults" and body.startswith("remote:"):
            default_remote = body.split(":", 1)[1].strip().strip("'\"")
            continue
        if indent == 2 and body.startswith("group-filter:"):
            inner = body.split(":", 1)[1].strip().strip("[]")
            group_filter = [g.strip().strip("'\"") for g in inner.split(",") if g.strip()]
            continue
        if section == "remotes":
            if body.startswith("- "):
                cur_remote = {}
                nm = body[2:].strip()
                if nm.startswith("name:"):
                    cur_remote["name"] = nm.split(":", 1)[1].strip().strip("'\"")
                    remotes.setdefault(cur_remote["name"], "")
                continue
            if cur_remote is not None and body.startswith("url-base:"):
                url = body.split(":", 1)[1].strip().strip("'\"")
                remotes[cur_remote.get("name", "")] = url.rstrip("/")
            if cur_remote is not None and body.startswith("name:"):
                cur_remote["name"] = body.split(":", 1)[1].strip().strip("'\"")
                remotes.setdefault(cur_remote["name"], "")
            continue
        if section == "projects":
            if body.startswith("- ") and indent <= 4:
                cur = {"groups": []}
                projects.append(cur)
                in_groups = False
                body = body[2:].strip()
            if cur is None:
                continue
            if body.startswith("groups:"):
                in_groups = True
                rest = body.split(":", 1)[1].strip()
                if rest.startswith("["):
                    cur["groups"].extend(g.strip().strip("'\"") for g in rest.strip("[]").split(",") if g.strip())
                    in_groups = False
                continue
            if in_groups and body.startswith("- "):
                cur["groups"].append(body[2:].strip().strip("'\""))
                continue
            if ":" in body and not body.startswith("- "):
                in_groups = False
                key, _, val = body.partition(":")
                key = key.strip()
                if key in ("name", "path", "revision", "remote", "repo-path", "url"):
                    cur[key] = val.strip().strip("'\"")
    return {"remotes": {k: v for k, v in sorted(remotes.items()) if k}, "default_remote": default_remote,
            "group_filter": group_filter, "projects": projects}


def module_plan(west: dict[str, Any]) -> list[dict[str, Any]]:
    """The modules a default build uses: manifest projects outside the zephyr tree, not in a disabled group, each with
    its archive URL (a GitHub repository) or the reason it has none. Sorted by manifest name."""
    excluded = {g[1:] for g in west.get("group_filter", []) if g.startswith("-")}
    out = []
    for p in west.get("projects", []):
        name = p.get("name", "")
        path = p.get("path", "")
        if not name or path in ("", "zephyr"):
            continue
        groups = p.get("groups") or []
        if groups and all(g in excluded for g in groups):
            continue
        remote = p.get("remote") or west.get("default_remote", "")
        base = (west.get("remotes") or {}).get(remote, "")
        rev = p.get("revision", "")
        rec: dict[str, Any] = {"name": name, "path": path, "revision": rev, "remote": remote}
        if not rev:
            rec["skipped"] = "no revision pinned"
        elif not base.startswith(GITHUB_BASE):
            rec["skipped"] = "remote is not a GitHub repository"
        else:
            repo = p.get("repo-path") or name
            rec["url"] = f"{base}/{repo}/archive/{rev}.tar.gz"
        out.append(rec)
    return sorted(out, key=lambda r: r["name"])


def fetch_capped(url: str, dest: Path, cap: int, timeout: int = 900) -> dict[str, Any]:
    """Like ``fetch``, but refuses (and deletes the partial file) once the archive passes ``cap`` bytes."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.is_file():
        tmp = dest.with_name(dest.name + ".part")
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        total = 0
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp, open(tmp, "wb") as out:  # noqa: S310
                while True:
                    block = resp.read(1 << 20)
                    if not block:
                        break
                    total += len(block)
                    if total > cap:
                        raise TooLarge(f"archive over {cap} bytes")
                    out.write(block)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        tmp.replace(dest)
    h = hashlib.sha256()
    with open(dest, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return {"url": url, "sha256": h.hexdigest(), "bytes": dest.stat().st_size}


def index_modules(west: dict[str, Any], cache: Path, keep: bool) -> tuple[dict[str, set[tuple[str, str]]], dict[str, Any]]:
    """Features of every module of a Zephyr release (per manifest name) and the module records (URL, revision, digest,
    size, file count; or the reason a module was skipped)."""
    per_mod: dict[str, set[tuple[str, str]]] = {}
    records: dict[str, Any] = {}
    for mod in module_plan(west):
        rec = {k: v for k, v in mod.items() if k != "name"}
        if "skipped" in rec:
            records[mod["name"]] = rec
            continue
        dest = cache / "mod" / f"{mod['name']}-{mod['revision']}.tar.gz"
        try:
            got = fetch_capped(mod["url"], dest, MODULE_MAX_BYTES)
        except TooLarge as exc:
            records[mod["name"]] = {**rec, "skipped": str(exc)}
            continue
        except Exception as exc:  # noqa: BLE001 - recorded; the other modules go on
            records[mod["name"]] = {**rec, "skipped": f"download failed: {type(exc).__name__}: {str(exc)[:120]}"}
            continue
        feats: set[tuple[str, str]] = set()
        files = 0
        try:
            with tarfile.open(dest, mode="r:gz") as tf:
                for m in tf:
                    if not m.isreg():
                        continue
                    rel = _strip_top(m.name)
                    if rel is None or not rel.endswith(SOURCE_SUFFIXES):
                        continue
                    f = tf.extractfile(m)
                    if f is None:
                        continue
                    files += 1
                    feats |= features_of(f.read().decode("utf-8", "replace"), rel)
        finally:
            if not keep:
                dest.unlink(missing_ok=True)
        per_mod.setdefault(mod["name"], set()).update(feats)
        records[mod["name"]] = {**rec, "sha256": got["sha256"], "bytes": got["bytes"], "source_files": files}
    return per_mod, records


def _library_groups(libraries: dict[str, Any]) -> dict[str, str]:
    """Prebuilt library -> the IDF component directory its archives sit in (only when they all sit in one)."""
    out: dict[str, str] = {}
    for lib, info in libraries.items():
        dirs = {component_of("esp-idf", a) for a in info.get("archives", [])} - {None}
        if len(dirs) == 1:
            out[lib] = dirs.pop()
    return out


# --- release index ----------------------------------------------------------------------------------------------


def index_release(family: str, tag: str, cache: Path, out: Path, keep: bool = True) -> dict[str, Any]:
    """Download, index and (unless ``keep``) delete the archives of one release; writes its index file."""
    version = tag[1:]
    dest = out / "releases" / f"{family}-{version}.json"
    if dest.is_file():
        return json.loads(dest.read_text(encoding="utf-8"))
    tarball = cache / "src" / f"{family}-{tag}.tar.gz"
    src = fetch(source_url(family, tag, "tarball"), tarball)
    libraries: dict[str, Any] = {}
    modules: dict[str, Any] = {}
    try:
        per_comp, manifest = index_tarball(tarball, family)
        if family == "zephyr":
            mod_feats, modules = index_modules(manifest.get("west_yml") or {}, cache, keep)
            for mod, feats in mod_feats.items():
                per_comp.setdefault(mod, set()).update(feats)
        sources = [{"kind": "source-tarball", **src}]
        vendored: dict[str, Any] = {}
        if FAMILIES[family]["zip"]:
            zpath = cache / "zip" / f"{family}-{tag}.zip"
            zsrc = fetch(source_url(family, tag, "zip"), zpath)
            sources.append({"kind": "release-zip", **zsrc})
            vendored = vendored_from_zip(zpath, version)
            if family == "esp-idf":
                lib_feats, libraries = index_zip_libs(zpath)
                for lib, feats in lib_feats.items():
                    per_comp.setdefault(lib, set()).update(feats)
            if not keep:
                zpath.unlink(missing_ok=True)
    finally:
        if not keep:
            tarball.unlink(missing_ok=True)
    comps = uniqueness(per_comp, _library_groups(libraries))
    doc = {"family": family, "release": version, "tag": tag, "sources": sources,
           "components": comps, "vendored": vendored, "manifest": manifest, "libraries": libraries,
           "modules": modules}
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")
    tmp.write_text(json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True), encoding="utf-8")
    tmp.replace(dest)
    print(f"{time.strftime('%H:%M:%S')} {family} {version}: components={len(comps)} "
          f"features={sum(len(v) for v in comps.values())} vendored={len(vendored)}", file=sys.stderr, flush=True)
    return doc


# --- pack -------------------------------------------------------------------------------------------------------


def canonical(doc: Any) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def build_pack(out: Path, dest: Path, exclude_terms: Path | None = None) -> dict[str, Any]:
    """Merge the per-release index files into one pack (.json.xz) and write its build manifest.

    ``exclude_terms``: a text file, one term per line. A feature whose value contains a term (case-insensitive) is
    left out of the pack, for words the publisher keeps out of what it ships. The manifest records how many
    features that dropped and the hash of the term list; the terms themselves are not recorded."""
    releases: dict[str, Any] = {}
    sources: list[dict[str, Any]] = []
    dropped_non_ascii = 0
    dropped_excluded = 0
    terms: list[str] = []
    terms_sha = None
    if exclude_terms is not None:
        raw = exclude_terms.read_bytes()
        terms_sha = hashlib.sha256(raw).hexdigest()
        terms = sorted({t.strip().lower() for t in raw.decode("utf-8").splitlines() if t.strip()})
    for p in sorted((out / "releases").glob("*.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        key = f"{doc['family']}/{doc['release']}"
        releases[key] = {k: doc[k] for k in ("family", "release", "tag", "components", "vendored", "manifest")}
        releases[key]["libraries"] = doc.get("libraries") or {}
        releases[key]["modules"] = doc.get("modules") or {}
        # a feature must be matchable as ASCII bytes of the image; non-ASCII values are dropped (uniqueness is
        # unchanged: it was computed over every value)
        comps: dict[str, list[list[str]]] = {}
        for comp, feats in releases[key]["components"].items():
            keep = [f for f in feats if f[1].isascii() and f[1]]
            dropped_non_ascii += len(feats) - len(keep)
            if terms:
                kept = [f for f in keep if not any(t in f[1].lower() for t in terms)]
                dropped_excluded += len(keep) - len(kept)
                keep = kept
            if keep:
                comps[comp] = keep
        releases[key]["components"] = comps
        releases[key]["sources"] = [{"kind": s["kind"], "url": s["url"], "sha256": s["sha256"], "bytes": s["bytes"]}
                                    for s in doc["sources"]]
        sources.extend({"url": s["url"], "sha256": s["sha256"], "bytes": s["bytes"]} for s in doc["sources"])
    releases = {k: releases[k] for k in sorted(releases)}
    sources = sorted(sources, key=lambda s: s["url"])
    pack_sha = hashlib.sha256(canonical({"releases": releases, "sources": sources})).hexdigest()
    pack = {"format": FORMAT, "releases": releases, "sources": sources, "pack_sha256": pack_sha}
    dest.parent.mkdir(parents=True, exist_ok=True)
    blob = lzma.compress(canonical(pack), format=lzma.FORMAT_XZ, preset=9 | lzma.PRESET_EXTREME)
    dest.write_bytes(blob)
    manifest = {"pack": str(dest), "bytes_xz": len(blob), "pack_sha256": pack_sha, "releases": sorted(releases),
                "dropped_non_ascii_features": dropped_non_ascii,
                "dropped_excluded_features": dropped_excluded, "exclude_terms_sha256": terms_sha}
    dest.with_suffix("").with_suffix(".build.json").write_text(json.dumps(manifest, indent=1, sort_keys=True),
                                                               encoding="utf-8")
    return manifest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build the SDK component map pack (firmbom-sdk-map/1).")
    ap.add_argument("--stage", type=int, choices=(1, 2), default=1)
    ap.add_argument("--families", nargs="+", default=list(FAMILIES), choices=list(FAMILIES))
    ap.add_argument("--releases", nargs="+", metavar="FAMILY:X.Y.Z", help="only these releases")
    ap.add_argument("--cache", type=Path, required=True, help="downloads (deleted after indexing unless --keep)")
    ap.add_argument("--out", type=Path, required=True, help="per-release indexes and the pack")
    ap.add_argument("--pack", type=Path, help="write the merged pack here (.json.xz)")
    ap.add_argument("--keep", action="store_true", help="keep the downloaded archives")
    ap.add_argument("--jobs", type=int, default=MAX_JOBS)
    ap.add_argument("--pack-only", action="store_true", help="merge the existing release indexes, no download")
    ap.add_argument("--exclude-terms", type=Path, metavar="FILE",
                    help="leave out of the pack every feature whose value contains a term of this file (one per line)")
    args = ap.parse_args(argv)
    if args.pack_only:
        m = build_pack(args.out, args.pack or args.out / "firmbom-sdk-map.json.xz", args.exclude_terms)
        print(json.dumps(m, sort_keys=True))
        return 0
    todo: list[tuple[str, str]] = []
    for fam in args.families:
        tags = list_tags(fam, args.cache)
        for tag in select_releases(tags, FAMILIES[fam]["min_series"], args.stage):
            todo.append((fam, tag))
    if args.releases:
        want = set(args.releases)
        todo = [(f, t) for f, t in todo if f"{f}:{t[1:]}" in want]
    jobs = max(1, min(args.jobs, MAX_JOBS))
    failed: list[str] = []
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        futs = {pool.submit(index_release, f, t, args.cache, args.out, args.keep): (f, t) for f, t in todo}
        for fut, (f, t) in futs.items():
            try:
                fut.result()
            except Exception as exc:  # noqa: BLE001 - recorded; the other releases go on
                failed.append(f"{f}:{t[1:]}: {type(exc).__name__}: {exc}")
    if args.pack:
        m = build_pack(args.out, args.pack, args.exclude_terms)
        print(json.dumps(m, sort_keys=True))
    if failed:
        print("failed:\n  " + "\n  ".join(failed), file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
