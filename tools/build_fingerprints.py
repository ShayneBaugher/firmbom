"""Build the feature-fingerprint pack ``src/firmbom/data/fingerprints.json.xz`` from Debian packages.

Three steps, each re-runnable:

  resolve  query snapshot.debian.org for every (project, upstream release) and pin the amd64 runtime (.so)
           and development (.a) .deb of that release into ``tools/fingerprint_sources.json``
  fetch    download the pinned .deb files into the cache directory and record their sha256 in the pins file;
           a file whose sha256 differs from the pin is refused
  build    extract the features of every pinned release and write the pack

Features (see ``firmbom.analyze.detectors.fingerprints``): printable string literals (>= 6 characters) of the
read-only data sections, and the defined global symbol names of the shared object (.dynsym) or of the static
archive members (.symtab). Strings and names pass the same normaliser the scanner uses. A feature present in more
than MAX_PROJECTS_PER_FEATURE projects of the pack is dropped (generic strings and libc names). Per project the
core features are those present in at least CORE_SHARE of its releases; each release stores only its own
distinguishing features and the core features it lacks.

Nothing here reads the bench corpora. Reference data comes only from Debian packages (snapshot.debian.org).

Usage (PYTHONPATH must include the worktree's src directory, the script adds it):
  python tools/build_fingerprints.py resolve
  python tools/build_fingerprints.py fetch
  python tools/build_fingerprints.py build
"""

from __future__ import annotations

import hashlib
import io
import json
import lzma
import re
import struct
import sys
import tarfile
import time
import urllib.error
import urllib.request
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

SOURCES = ROOT / "tools" / "fingerprint_sources.json"
PACK = ROOT / "src" / "firmbom" / "data" / "fingerprints.json.xz"
CACHE = Path(r"D:\firmbom-bench\tmp\i2\debs")
SNAP = "https://snapshot.debian.org"
ARCH = "amd64"
MAX_RELEASES = 1000  # every upstream release Debian packaged (the pack is small; no sampling)
MAX_PROJECTS_PER_FEATURE = 4
CORE_SHARE = 0.8
MIN_SYMBOL = 4

# name: canonical project name (matches the corpus aliases and the CPE/purl product used in the pack)
# src: Debian source packages carrying the project (the first that has a version is used per upstream release)
# so / dev: regexes over the binary package name of the runtime library and of the development package (.a)
# cpe: vendor, product; license: SPDX-like expression; supplier: upstream author or project
PROJECTS = [
    {"name": "bzip2", "src": ["bzip2"], "so": r"libbz2-1\.0", "dev": r"libbz2-dev",
     "cpe": ("bzip", "bzip2"), "license": "bzip2-1.0.6", "supplier": "Julian Seward"},
    {"name": "xz", "src": ["xz-utils"], "so": r"liblzma\d+", "dev": r"liblzma-dev",
     "cpe": ("tukaani", "xz"), "license": "0BSD OR LGPL-2.1-or-later", "supplier": "Lasse Collin"},
    {"name": "lz4", "src": ["lz4"], "so": r"liblz4-\d+", "dev": r"liblz4-dev",
     "cpe": ("lz4_project", "lz4"), "license": "BSD-2-Clause", "supplier": "Yann Collet"},
    {"name": "expat", "src": ["expat"], "so": r"libexpat\d+", "dev": r"libexpat1-dev",
     "cpe": ("libexpat_project", "libexpat"), "license": "MIT", "supplier": "Expat development team"},
    {"name": "cjson", "src": ["cjson"], "so": r"libcjson\d+", "dev": r"libcjson-dev",
     "cpe": ("cjson_project", "cjson"), "license": "MIT", "supplier": "Dave Gamble"},
    {"name": "sqlite", "src": ["sqlite3"], "so": r"libsqlite3-0", "dev": r"libsqlite3-dev",
     "cpe": ("sqlite", "sqlite"), "license": "blessing", "supplier": "D. Richard Hipp"},
    {"name": "mbedtls", "src": ["mbedtls"], "so": r"libmbed(tls|crypto|x509)\d+", "dev": r"libmbedtls-dev",
     "cpe": ("arm", "mbed_tls"), "license": "Apache-2.0", "supplier": "Arm Limited"},
    {"name": "libjpeg-turbo", "src": ["libjpeg-turbo"], "so": r"libjpeg62-turbo|libturbojpeg\d*",
     "dev": r"libjpeg-dev|libturbojpeg\d*-dev",
     "cpe": ("libjpeg-turbo", "libjpeg-turbo"), "license": "IJG AND BSD-3-Clause",
     "supplier": "The libjpeg-turbo Project"},
    {"name": "pcre2", "src": ["pcre2"], "so": r"libpcre2-\d+-\d+", "dev": r"libpcre2-dev",
     "cpe": ("pcre", "pcre2"), "license": "BSD-3-Clause", "supplier": "PCRE2 Project"},
    {"name": "jansson", "src": ["jansson"], "so": r"libjansson\d+", "dev": r"libjansson-dev",
     "cpe": ("digip", "jansson"), "license": "MIT", "supplier": "Petri Lehtinen"},
    {"name": "zlib", "src": ["zlib"], "so": r"zlib1g", "dev": r"zlib1g-dev",
     "cpe": ("zlib", "zlib"), "license": "Zlib", "supplier": "Jean-loup Gailly and Mark Adler"},
    {"name": "openssl", "src": ["openssl"], "so": r"libssl\d+(t64)?", "dev": r"libssl-dev",
     "cpe": ("openssl", "openssl"), "license": "Apache-2.0", "supplier": "OpenSSL Software Foundation"},
    {"name": "libpng", "src": ["libpng1.6", "libpng"], "so": r"libpng16-16(t64)?", "dev": r"libpng-dev",
     "cpe": ("libpng", "libpng"), "license": "libpng-2.0", "supplier": "PNG Development Group"},
    {"name": "curl", "src": ["curl"], "so": r"libcurl[34](t64)?(-(openssl|gnutls|nss))?", "dev": None,
     "cpe": ("haxx", "libcurl"), "license": "curl", "supplier": "Daniel Stenberg"},
    {"name": "libxml2", "src": ["libxml2"], "so": r"libxml2(-\d+)?", "dev": r"libxml2-dev",
     "cpe": ("xmlsoft", "libxml2"), "license": "MIT", "supplier": "The GNOME Project"},
    {"name": "zstd", "src": ["libzstd"], "so": r"libzstd1", "dev": r"libzstd-dev",
     "cpe": ("facebook", "zstd"), "license": "BSD-3-Clause", "supplier": "Meta Platforms"},
    {"name": "json-c", "src": ["json-c"], "so": r"libjson-c\d+", "dev": r"libjson-c-dev",
     "cpe": ("json-c_project", "json-c"), "license": "MIT", "supplier": "json-c project"},
    {"name": "libyaml", "src": ["libyaml"], "so": r"libyaml-0-\d+", "dev": r"libyaml-dev",
     "cpe": ("pyyaml", "libyaml"), "license": "MIT", "supplier": "Kirill Simonov"},
    {"name": "lua", "src": ["lua5.1", "lua5.2", "lua5.3", "lua5.4"], "so": r"liblua5\.\d-0", "dev": r"liblua5\.\d-dev",
     "cpe": ("lua", "lua"), "license": "MIT", "supplier": "Lua.org, PUC-Rio"},
    {"name": "libevent", "src": ["libevent"], "so": r"libevent(-core|-extra)?-2\.\d-\d", "dev": r"libevent-dev",
     "cpe": ("libevent_project", "libevent"), "license": "BSD-3-Clause", "supplier": "Niels Provos"},
    {"name": "libsodium", "src": ["libsodium"], "so": r"libsodium\d+", "dev": r"libsodium-dev",
     "cpe": ("libsodium_project", "libsodium"), "license": "ISC", "supplier": "Frank Denis"},
    {"name": "libssh2", "src": ["libssh2"], "so": r"libssh2-1(t64)?", "dev": r"libssh2-1-dev",
     "cpe": ("libssh2", "libssh2"), "license": "BSD-3-Clause", "supplier": "libssh2 project"},
    {"name": "c-ares", "src": ["c-ares"], "so": r"libc-ares2", "dev": r"libc-ares-dev",
     "cpe": ("c-ares_project", "c-ares"), "license": "MIT", "supplier": "c-ares project"},
    {"name": "nghttp2", "src": ["nghttp2"], "so": r"libnghttp2-14", "dev": r"libnghttp2-dev",
     "cpe": ("nghttp2", "nghttp2"), "license": "MIT", "supplier": "nghttp2 project"},
    {"name": "wolfssl", "src": ["wolfssl"], "so": r"libwolfssl\d+(t64)?", "dev": r"libwolfssl-dev",
     "cpe": ("wolfssl", "wolfssl"), "license": "GPL-2.0-or-later", "supplier": "wolfSSL Inc."},
]


# --- network -------------------------------------------------------------------------------------------------

def _get_json(path: str) -> dict:
    url = SNAP + path
    last: Exception | None = None
    for attempt in range(5):
        try:
            with urllib.request.urlopen(url, timeout=90) as r:
                return json.loads(r.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
            last = e
            time.sleep(2 + 3 * attempt)
    raise RuntimeError(f"{url}: {last}")


def _download(url: str, dest: Path) -> None:
    last: Exception | None = None
    for attempt in range(5):
        try:
            tmp = dest.with_suffix(dest.suffix + ".part")
            with urllib.request.urlopen(url, timeout=300) as r, open(tmp, "wb") as f:
                while True:
                    chunk = r.read(1 << 20)
                    if not chunk:
                        break
                    f.write(chunk)
            tmp.replace(dest)
            return
        except (urllib.error.URLError, TimeoutError) as e:
            last = e
            time.sleep(3 + 5 * attempt)
    raise RuntimeError(f"{url}: {last}")


# --- versions ----------------------------------------------------------------------------------------------

def clean_upstream(v: str) -> str:
    """"2.6.24.dfsg" -> "2.6.24", "2.9.1+dfsg1" -> "2.9.1" (repack suffixes are not part of the release)."""
    v = re.sub(r"[.+~-]?dfsg\d*$", "", v)
    return v.split("+", 1)[0].split("~", 1)[0]


def upstream_of(debian_version: str) -> str:
    """Upstream release of a Debian version: "1:2.9.14+dfsg-1" -> "2.9.14", "5.6.1+really5.4.5-1" -> "5.4.5"."""
    v = re.sub(r"^\d+:", "", debian_version)
    v = v.rsplit("-", 1)[0] if "-" in v else v
    if "+really" in v:
        return clean_upstream(v.split("+really", 1)[1])
    return clean_upstream(v)


def version_key(v: str) -> tuple:
    return tuple((0, int(x)) if x.isdigit() else (1, x) for x in re.findall(r"\d+|[A-Za-z]+", v))


# --- resolve -------------------------------------------------------------------------------------------------

def _pick(names_rx: str | None, name: str) -> bool:
    return bool(names_rx) and re.fullmatch(names_rx, name) is not None


def resolve(only: set[str] | None = None) -> None:
    pins = json.loads(SOURCES.read_text(encoding="utf-8")) if SOURCES.exists() else {"projects": {}}
    for proj in PROJECTS:
        if only and proj["name"] not in only:
            continue
        upstream: dict[str, tuple[str, str]] = {}
        for src in proj["src"]:
            try:
                versions = _get_json(f"/mr/package/{src}/")["result"]
            except RuntimeError:
                continue
            for entry in versions:  # newest first
                up = upstream_of(entry["version"])
                upstream.setdefault(up, (src, entry["version"]))
        keys = sorted(upstream, key=version_key)
        if len(keys) > MAX_RELEASES:
            step = (len(keys) - 1) / (MAX_RELEASES - 1)
            keys = sorted({keys[round(i * step)] for i in range(MAX_RELEASES)}, key=version_key)
        releases = []
        for up in keys:
            src, dver = upstream[up]
            try:
                groups = _get_json(f"/mr/package/{src}/{dver}/allfiles")["result"]["binaries"]
            except RuntimeError:
                continue
            debs = []
            for g in groups:
                for f in g.get("files", []):
                    if f.get("architecture") != ARCH:
                        continue
                    info = _get_json(f"/mr/file/{f['hash']}/info")["result"]
                    if not info:
                        continue
                    fn = info[0]["name"]
                    bname = fn.split("_", 1)[0]
                    role = None
                    if proj["so"] and _pick(proj["so"], bname) and not bname.endswith("-dev"):
                        role = "so"
                    elif proj["dev"] and _pick(proj["dev"], bname):
                        role = "a"
                    if role and not any(d["role"] == role for d in debs):
                        debs.append({"role": role, "name": fn, "sha1": f["hash"], "size": info[0].get("size"),
                                     "url": f"{SNAP}/file/{f['hash']}", "sha256": None})
            if any(d["role"] == "so" for d in debs) or any(d["role"] == "a" for d in debs):
                releases.append({"upstream": up, "source": src, "source_version": dver, "debs": sorted(debs, key=lambda d: d["role"])})
            print(f"  {proj['name']} {up} ({src} {dver}): {[d['name'] for d in debs]}", flush=True)
        pins["projects"][proj["name"]] = releases
        SOURCES.write_text(json.dumps(pins, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    pins["snapshot"] = SNAP
    SOURCES.write_text(json.dumps(pins, indent=1, sort_keys=True) + "\n", encoding="utf-8")


# --- fetch ---------------------------------------------------------------------------------------------------

def fetch() -> None:
    CACHE.mkdir(parents=True, exist_ok=True)
    pins = json.loads(SOURCES.read_text(encoding="utf-8"))
    for name in sorted(pins["projects"]):
        for rel in pins["projects"][name]:
            for d in rel["debs"]:
                dest = CACHE / d["name"]
                if not dest.exists() or (d["size"] and dest.stat().st_size != d["size"]):
                    _download(d["url"], dest)
                digest = hashlib.sha256(dest.read_bytes()).hexdigest()
                if d["sha256"] and d["sha256"] != digest:
                    raise SystemExit(f"sha256 mismatch for {d['name']}: pinned {d['sha256']} got {digest}")
                d["sha256"] = digest
            print(f"  fetched {name} {rel['upstream']}", flush=True)
        SOURCES.write_text(json.dumps(pins, indent=1, sort_keys=True) + "\n", encoding="utf-8")


# --- extraction ----------------------------------------------------------------------------------------------

def ar_members(data: bytes):
    if data[:8] != b"!<arch>\n":
        return
    names: bytes = b""
    off = 8
    while off + 60 <= len(data):
        hdr = data[off:off + 60]
        name = hdr[:16].rstrip(b" ")
        size = int(hdr[48:58].strip() or b"0")
        body = data[off + 60: off + 60 + size]
        off += 60 + size + (size & 1)
        if name == b"//":
            names = body
            continue
        if name.startswith(b"/") and name[1:].strip().isdigit():
            start = int(name[1:].strip())
            end = names.find(b"/\n", start)
            name = names[start:end]
        else:
            name = name.rstrip(b"/")
        yield name.decode("utf-8", "replace"), body


def _deb_data_tar(deb: bytes):
    """Yield (member name, bytes) of the regular files of a .deb's data archive that matter here."""
    for name, body in ar_members(deb):
        if name.startswith("data.tar"):
            if name.endswith(".zst"):
                import zstandard  # noqa: PLC0415 - only needed for zstd-compressed packages
                stream = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(body))
                tf = tarfile.open(fileobj=stream, mode="r|")
            else:
                tf = tarfile.open(fileobj=io.BytesIO(body), mode="r:*")
            with tf:
                for m in tf:
                    if m.isreg() and (m.name.endswith(".so") or ".so." in m.name.rsplit("/", 1)[-1]
                                      or m.name.endswith(".a")):
                        f = tf.extractfile(m)
                        if f is not None:
                            yield m.name, f.read()
            return


ELF_MAGIC = b"\x7fELF"
_PRINTABLE = re.compile(rb"[\x20-\x7e]{6,}")
_SYMNAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{%d,}" % (MIN_SYMBOL - 1))


def elf_features(data: bytes) -> tuple[set[str], set[str]]:
    """(strings, defined global symbol names) of one ELF object or shared object."""
    strings: set[str] = set()
    syms: set[str] = set()
    if data[:4] != ELF_MAGIC or len(data) < 52:
        return strings, syms
    is64 = data[4] == 2
    end = "<" if data[5] == 1 else ">"
    if is64:
        e_shoff, = struct.unpack_from(end + "Q", data, 0x28)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(end + "HHH", data, 0x3A)
        sh_fmt, sh_size = end + "IIQQQQIIQQ", 64
    else:
        e_shoff, = struct.unpack_from(end + "I", data, 0x20)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(end + "HHH", data, 0x2E)
        sh_fmt, sh_size = end + "IIIIIIIIII", 40
    if not e_shoff or e_shnum == 0 or e_shoff + e_shnum * e_shentsize > len(data):
        return strings, syms
    secs = []
    for i in range(e_shnum):
        v = struct.unpack_from(sh_fmt, data, e_shoff + i * e_shentsize)
        if is64:
            name, typ, _fl, _addr, off, size, link, _info, _al, _es = v
        else:
            name, typ, _fl, _addr, off, size, link, _info, _al, _es = v
        secs.append((name, typ, off, size, link))
    shstr = secs[e_shstrndx] if e_shstrndx < len(secs) else None
    if shstr is None:
        return strings, syms

    def sec_name(n: int) -> str:
        o = shstr[2] + n
        return data[o:data.index(b"\0", o)].decode("latin-1", "replace")

    sym_fmt, sym_size = (end + "IBBHQQ", 24) if is64 else (end + "IIIBBH", 16)
    for name_i, typ, off, size, link in secs:
        if typ == 8 or off + size > len(data):  # NOBITS
            continue
        sname = sec_name(name_i)
        if sname.startswith(".rodata") or sname == ".data.rel.ro":
            for m in _PRINTABLE.finditer(data, off, off + size):
                strings.add(m.group(0).decode("latin-1"))
        elif typ in (2, 11) and link < len(secs):  # SYMTAB, DYNSYM
            stroff, strsize = secs[link][2], secs[link][3]
            for k in range(size // sym_size):
                v = struct.unpack_from(sym_fmt, data, off + k * sym_size)
                if is64:
                    st_name, info, _other, shndx = v[0], v[1], v[2], v[3]
                else:
                    st_name, _val, _sz, info, _other, shndx = v
                if shndx == 0 or shndx >= 0xFF00 or (info >> 4) not in (1, 2) or st_name == 0:
                    continue
                so = stroff + st_name
                if so >= len(data) or so >= stroff + strsize:
                    continue
                nm = data[so:data.index(b"\0", so, stroff + strsize)].decode("latin-1", "replace")
                if _SYMNAME.fullmatch(nm):
                    syms.add(nm)
    return strings, syms


def features_of_object(data: bytes) -> set[str]:
    """Normalised feature keys of one shared object or archive (ar) of object files."""
    keys: set[str] = set()
    if data[:8] == b"!<arch>\n":
        for _name, body in ar_members(data):
            if body[:4] == ELF_MAGIC:
                strs, syms = elf_features(body)
                keys |= _keys(strs, syms)
        return keys
    strs, syms = elf_features(data)
    return _keys(strs, syms)


def _keys(strs: set[str], syms: set[str]) -> set[str]:
    # the scanner's own normaliser and hash: the pack and the scanner must agree on every feature key
    from firmbom.analyze.detectors.fingerprints import feature_hash, normalize_string
    out = set()
    for s in strs:
        n = normalize_string(s)
        if n is not None:
            out.add(feature_hash("s", n))
    for s in syms:
        out.add(feature_hash("y", s))
    return out


def release_features(proj: dict, rel: dict) -> set[int]:
    feats: set[int] = set()
    for d in rel["debs"]:
        path = CACHE / d["name"]
        if not path.exists():
            raise SystemExit(f"missing {path}; run fetch")
        blob = path.read_bytes()
        for member, data in _deb_data_tar(blob):
            if d["role"] == "so" and member.endswith(".a"):
                continue
            if d["role"] == "a" and not member.endswith(".a"):
                continue
            feats |= features_of_object(data)
    return feats


# --- build ---------------------------------------------------------------------------------------------------

def build() -> None:
    pins = json.loads(SOURCES.read_text(encoding="utf-8"))
    per_proj: dict[str, dict] = {}
    for proj in PROJECTS:
        releases = pins["projects"].get(proj["name"], [])
        if not releases:
            continue
        seen: set[str] = set()
        rows = []
        for rel in sorted(releases, key=lambda r: version_key(clean_upstream(r["upstream"]))):
            ver = clean_upstream(rel["upstream"])
            if ver in seen:  # the same release packaged twice (a repack): the first pin only
                continue
            seen.add(ver)
            rows.append({"version": ver, "feats": release_features(proj, rel)})
        per_proj[proj["name"]] = {"proj": proj, "rows": rows}
        print(f"  extracted {proj['name']}: {len(rows)} releases, "
              f"{sum(len(r['feats']) for r in rows)} features", flush=True)

    # document frequency over projects, then drop generic features
    proj_union: dict[str, set[int]] = {}
    for name, p in per_proj.items():
        u: set[int] = set()
        for r in p["rows"]:
            u |= r["feats"]
        proj_union[name] = u
    df: dict[int, int] = defaultdict(int)
    for u in proj_union.values():
        for f in u:
            df[f] += 1
    keep = {f for f, c in df.items() if c <= MAX_PROJECTS_PER_FEATURE}

    out_projects = []
    for name in sorted(per_proj):
        p = per_proj[name]
        rows = p["rows"]
        for r in rows:
            r["feats"] &= keep
        n = len(rows)
        counts: dict[int, int] = defaultdict(int)
        for r in rows:
            for f in r["feats"]:
                counts[f] += 1
        need = CORE_SHARE * n if n >= 3 else n
        core = sorted(f for f, c in counts.items() if c >= need - 1e-9)
        core_set = set(core)
        releases = []
        for r in rows:
            dist = sorted(r["feats"] - core_set)
            miss = sorted(core_set - r["feats"])
            releases.append({"version": r["version"], "dist": dist, "miss": miss})
        cpe = "%s:%s" % p["proj"]["cpe"]
        out_projects.append({"name": name, "cpe": cpe, "license": p["proj"]["license"],
                             "supplier": p["proj"]["supplier"], "core": core, "releases": releases})
        print(f"  pack {name}: {n} releases, core {len(core)}, dist "
              f"{sum(len(x['dist']) for x in releases)}", flush=True)

    doc = {"format": 1, "generator": "tools/build_fingerprints.py", "max_projects_per_feature": MAX_PROJECTS_PER_FEATURE,
           "projects": out_projects}
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    PACK.parent.mkdir(parents=True, exist_ok=True)
    PACK.write_bytes(lzma.compress(raw, format=lzma.FORMAT_XZ, preset=9 | lzma.PRESET_EXTREME, check=lzma.CHECK_CRC64))
    print(f"wrote {PACK} ({PACK.stat().st_size} bytes, {len(raw)} bytes raw)", flush=True)


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in ("resolve", "fetch", "build"):
        print(__doc__)
        return 2
    if argv[0] == "resolve":
        resolve(set(argv[1:]) or None)
    elif argv[0] == "fetch":
        fetch()
    else:
        build()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

