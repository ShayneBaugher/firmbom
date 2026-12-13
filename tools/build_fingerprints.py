"""Build the feature-fingerprint pack ``src/firmbom/data/fingerprints.json.xz`` from Debian packages.

Three steps, each re-runnable:

  resolve  query snapshot.debian.org for every (project, upstream release) and pin the amd64 runtime (.so)
           and development (.a) .deb of that release into ``tools/fingerprint_sources.json``
  resolve-base  pin the newest releases of the base libraries (BASE_LIBRARIES: glibc, musl, libsystemd,
           libdbus) into the pins file's "base" section
  resolve-apk  pin the Alpine .apk of every upstream release Debian lacks (v3.12-v3.22, x86_64, aarch64, armv7)
  fetch    download the pinned .deb files into the cache directory and record their sha256 in the pins file;
           a file whose sha256 differs from the pin is refused
  build    extract the features of every pinned release and write the pack

Features (see ``firmbom.analyze.detectors.fingerprints``): printable string literals (>= 6 characters) of the
read-only data sections, and the defined global symbol names of the shared object (.dynsym) or of the static
archive members (.symtab). Strings and names pass the same normaliser the scanner uses. A feature present in more
than MAX_PROJECTS_PER_FEATURE projects of the pack is dropped (generic strings and libc names), and so is every
feature a base library (BASE_LIBRARIES) carries, from all projects but the base library's own. Per project the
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
import http.client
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
# Phase 3 (docs/KNOWLEDGE_BASE_PLAN.md); the defaults build the bundled pack exactly as before
GENERATED: Path | None = None  # generated project list (tools/gen_fp_projects.py)
GENERATED_MAX_RELEASES = 12  # releases sampled per generated project (evenly over its history)
FAMILIES: Path | None = None  # tools/fingerprint_families.json: forks and bundled copies counted as one project
SOURCE_FEATURES: Path | None = None  # tools/fp_source_features.py output: features of upstream release tarballs
DF_SHARE = 0.0  # a feature is kept while carried by at most max(MAX_PROJECTS_PER_FEATURE, DF_SHARE * families)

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
    {"name": "libmicrohttpd", "src": ["libmicrohttpd"], "so": r"libmicrohttpd\d+(t64)?", "dev": r"libmicrohttpd-dev",
     "cpe": ("gnu", "libmicrohttpd"), "license": "LGPL-2.1-or-later", "supplier": "GNU libmicrohttpd project"},
    {"name": "tinycbor", "src": ["tinycbor"], "so": r"libtinycbor\d*(t64)?", "dev": r"libtinycbor-dev",
     "cpe": ("tinycbor_project", "tinycbor"), "license": "MIT", "supplier": "Intel Corporation"},
    {"name": "protobuf-c", "src": ["protobuf-c"], "so": r"libprotobuf-c1(t64)?", "dev": r"libprotobuf-c-dev",
     "cpe": ("protobuf-c_project", "protobuf-c"), "license": "BSD-3-Clause", "supplier": "Dave Benson"},
    {"name": "libpcap", "src": ["libpcap"], "so": r"libpcap0\.8(t64)?", "dev": r"libpcap-dev",
     "cpe": ("tcpdump", "libpcap"), "license": "BSD-3-Clause", "supplier": "The Tcpdump Group"},
    {"name": "libnl", "src": ["libnl3"], "so": r"libnl-(3|route-3|genl-3)-200(t64)?",
     "dev": r"libnl-3-dev|libnl-route-3-dev|libnl-genl-3-dev",
     "cpe": ("libnl_project", "libnl"), "license": "LGPL-2.1-only", "supplier": "Thomas Graf"},
    {"name": "libssh", "src": ["libssh"], "so": r"libssh-\d+(t64)?", "dev": r"libssh-dev",
     "cpe": ("libssh", "libssh"), "license": "LGPL-2.1-or-later", "supplier": "The libssh project"},
    {"name": "libusb", "src": ["libusb-1.0"], "so": r"libusb-1\.0-0(t64)?", "dev": r"libusb-1\.0-0-dev",
     "cpe": ("libusb_project", "libusb"), "license": "LGPL-2.1-or-later", "supplier": "libusb developers"},
    {"name": "libtiff", "src": ["tiff"], "so": r"libtiff\d+(t64)?", "dev": r"libtiff-dev|libtiff\d-dev",
     "cpe": ("libtiff", "libtiff"), "license": "libtiff", "supplier": "Sam Leffler and Silicon Graphics"},
    {"name": "freetype", "src": ["freetype"], "so": r"libfreetype6(t64)?", "dev": r"libfreetype-dev|libfreetype6-dev",
     "cpe": ("freetype", "freetype"), "license": "FTL OR GPL-2.0-or-later", "supplier": "David Turner and Robert Wilhelm"},
    {"name": "harfbuzz", "src": ["harfbuzz"], "so": r"libharfbuzz0b(t64)?", "dev": r"libharfbuzz-dev",
     "cpe": ("harfbuzz_project", "harfbuzz"), "license": "MIT", "supplier": "HarfBuzz project"},
    {"name": "gnutls", "src": ["gnutls28"], "so": r"libgnutls\d+(t64)?", "dev": r"libgnutls28-dev",
     "cpe": ("gnu", "gnutls"), "license": "LGPL-2.1-or-later", "supplier": "GnuTLS developers"},
    {"name": "nettle", "src": ["nettle"], "so": r"libnettle\d+(t64)?|libhogweed\d+(t64)?", "dev": r"nettle-dev",
     "cpe": ("nettle_project", "nettle"), "license": "LGPL-3.0-or-later OR GPL-2.0-or-later",
     "supplier": "Niels Moller"},
    {"name": "libgcrypt", "src": ["libgcrypt20"], "so": r"libgcrypt\d+(t64)?", "dev": r"libgcrypt-dev|libgcrypt20-dev",
     "cpe": ("gnupg", "libgcrypt"), "license": "LGPL-2.1-or-later", "supplier": "GnuPG project"},
    {"name": "libgpg-error", "src": ["libgpg-error"], "so": r"libgpg-error\d+(t64)?", "dev": r"libgpg-error-dev",
     "cpe": ("gnupg", "libgpg-error"), "license": "LGPL-2.1-or-later", "supplier": "GnuPG project"},
    {"name": "libtasn1", "src": ["libtasn1-6"], "so": r"libtasn1-6(t64)?", "dev": r"libtasn1-6-dev",
     "cpe": ("gnu", "libtasn1"), "license": "LGPL-2.1-or-later", "supplier": "Simon Josefsson"},
    {"name": "libidn2", "src": ["libidn2"], "so": r"libidn2-0(t64)?", "dev": r"libidn2-dev",
     "cpe": ("gnu", "libidn2"), "license": "LGPL-3.0-or-later OR GPL-2.0-or-later", "supplier": "Simon Josefsson"},
    {"name": "libunistring", "src": ["libunistring"], "so": r"libunistring\d+(t64)?", "dev": r"libunistring-dev",
     "cpe": ("gnu", "libunistring"), "license": "LGPL-3.0-or-later OR GPL-2.0-or-later", "supplier": "Bruno Haible"},
    {"name": "libffi", "src": ["libffi"], "so": r"libffi\d+(t64)?", "dev": r"libffi-dev",
     "cpe": ("libffi_project", "libffi"), "license": "MIT", "supplier": "Anthony Green and libffi contributors"},
    {"name": "ncurses", "src": ["ncurses"], "so": r"libncursesw?\d+(t64)?|libtinfo\d+(t64)?",
     "dev": r"libncurses-dev|libncursesw?-dev",
     "cpe": ("gnu", "ncurses"), "license": "X11", "supplier": "Thomas Dickey and the ncurses project"},
    {"name": "readline", "src": ["readline"], "so": r"libreadline\d+(t64)?", "dev": r"libreadline-dev",
     "cpe": ("gnu", "readline"), "license": "GPL-3.0-or-later", "supplier": "Chet Ramey"},
    {"name": "libedit", "src": ["libedit"], "so": r"libedit\d+", "dev": r"libedit-dev",
     "cpe": ("libedit_project", "libedit"), "license": "BSD-3-Clause", "supplier": "Christos Zoulas"},
    {"name": "pcre", "src": ["pcre3"], "so": r"libpcre3(t64)?|libpcrecpp0v5", "dev": r"libpcre3-dev",
     "cpe": ("pcre", "pcre"), "license": "BSD-3-Clause", "supplier": "Philip Hazel"},
    {"name": "oniguruma", "src": ["libonig"], "so": r"libonig\d+(t64)?", "dev": r"libonig-dev",
     "cpe": ("oniguruma_project", "oniguruma"), "license": "BSD-2-Clause", "supplier": "K. Kosako"},
    {"name": "libarchive", "src": ["libarchive"], "so": r"libarchive\d+(t64)?", "dev": r"libarchive-dev",
     "cpe": ("libarchive", "libarchive"), "license": "BSD-2-Clause",
     "supplier": "Tim Kientzle and libarchive contributors"},
    {"name": "libzip", "src": ["libzip"], "so": r"libzip\d+(t64)?", "dev": r"libzip-dev",
     "cpe": ("nih", "libzip"), "license": "BSD-3-Clause", "supplier": "Dieter Baron and Thomas Klausner"},
    {"name": "minizip", "src": ["minizip"], "so": r"libminizip\d+(t64)?", "dev": r"libminizip-dev",
     "cpe": ("minizip_project", "minizip"), "license": "Zlib", "supplier": "Gilles Vollant"},
    {"name": "brotli", "src": ["brotli"], "so": r"libbrotli\d+(t64)?", "dev": r"libbrotli-dev",
     "cpe": ("google", "brotli"), "license": "MIT", "supplier": "Google"},
    {"name": "snappy", "src": ["snappy"], "so": r"libsnappy1v5(t64)?", "dev": r"libsnappy-dev",
     "cpe": ("google", "snappy"), "license": "BSD-3-Clause", "supplier": "Google"},
    {"name": "lzo2", "src": ["lzo2"], "so": r"liblzo2-2(t64)?", "dev": r"liblzo2-dev",
     "cpe": ("oberhumer", "lzo"), "license": "GPL-2.0-or-later", "supplier": "Markus F.X.J. Oberhumer"},
    {"name": "libmnl", "src": ["libmnl"], "so": r"libmnl0(t64)?", "dev": r"libmnl-dev",
     "cpe": ("netfilter", "libmnl"), "license": "LGPL-2.1-or-later", "supplier": "Netfilter Core Team"},
    {"name": "libnftnl", "src": ["libnftnl"], "so": r"libnftnl\d+(t64)?", "dev": r"libnftnl-dev",
     "cpe": ("netfilter", "libnftnl"), "license": "GPL-2.0-only", "supplier": "Netfilter Core Team"},
    {"name": "libxtables", "src": ["iptables"], "so": r"libxtables\d+(t64)?", "dev": r"libxtables-dev",
     "cpe": ("netfilter", "iptables"), "license": "GPL-2.0-or-later", "supplier": "Netfilter Core Team"},
    {"name": "dbus", "src": ["dbus"], "so": r"libdbus-1-3(t64)?", "dev": r"libdbus-1-dev",
     "cpe": ("freedesktop", "dbus"), "license": "AFL-2.1 OR GPL-2.0-or-later", "supplier": "freedesktop.org D-Bus project"},
    {"name": "glib", "src": ["glib2.0"], "so": r"libglib2\.0-0(t64)?", "dev": r"libglib2\.0-dev",
     "cpe": ("gnome", "glib"), "license": "LGPL-2.1-or-later", "supplier": "The GNOME Project"},
    # avahi is not in the pack: its common strings are the D-Bus error names that systemd's libsystemd carries too
    # (29 features, coverage 0.07 on the tuning image debian12-amd64, a false component)
    {"name": "libconfig", "src": ["libconfig"], "so": r"libconfig\d+(t64)?", "dev": r"libconfig-dev",
     "cpe": ("hyperrealm", "libconfig"), "license": "LGPL-2.1-only", "supplier": "Mark Lindner"},
    {"name": "mosquitto", "src": ["mosquitto"], "so": r"libmosquitto1(t64)?", "dev": r"libmosquitto-dev",
     "cpe": ("eclipse", "mosquitto"), "license": "EPL-2.0 OR BSD-3-Clause", "supplier": "Eclipse Foundation"},
    # libuv is not in the pack: its errno-name strings (ERANGE, ECONNRESET) also sit in libc, so a libuv score of
    # ~0.06 on any C library took the runner-up slot from xz, zstd and c-ares copies (tuning C: 38 false components)
    # OpenWrt's libubox is not in Debian: its releases come from Alpine only (resolve-apk)
    {"name": "libubox", "src": [], "so": r"libubox\d+", "dev": None,
     "cpe": ("openwrt", "libubox"), "license": "ISC", "supplier": "OpenWrt project"},
    {"name": "paho-mqtt-c", "src": ["paho.mqtt.c"], "so": r"libpaho-mqtt3[a-z]*\d*(t64)?", "dev": r"libpaho-mqtt-dev",
     "cpe": ("eclipse", "paho_mqtt_c"), "license": "EPL-2.0 OR BSD-3-Clause", "supplier": "Eclipse Foundation"},
]

# Base libraries nearly every program links or carries a copy of. They are not pack projects; their features are
# subtracted from every project's (``build``): a string or symbol a C library or libsystemd also has (errno names,
# D-Bus error names, locale and resolver messages) says nothing about which project a binary holds, and it made
# false components (avahi through libsystemd's D-Bus error names, libuv through libc's errno names). MAX_PROJECTS_
# PER_FEATURE does not catch them: a base library is not in the pack, so its strings count as one or two projects'.
# "of": the pack project the base library is a release of (libdbus is the dbus project): that project keeps its own
# features. "max_releases": only the newest releases are pinned; the shared vocabulary hardly changes between them.
BASE_LIBRARIES = [
    {"name": "glibc", "src": ["glibc"], "so": r"libc6", "dev": r"libc6-dev", "of": None, "max_releases": 3},
    {"name": "musl", "src": ["musl"], "so": r"musl", "dev": r"musl-dev", "of": None, "max_releases": 3},
    {"name": "libsystemd", "src": ["systemd"], "so": r"libsystemd0", "dev": None, "of": None, "max_releases": 3},
    {"name": "libdbus", "src": ["dbus"], "so": r"libdbus-1-3(t64)?", "dev": None, "of": "dbus", "max_releases": 3},
]


# --- network -------------------------------------------------------------------------------------------------

def _get_json(path: str) -> dict:
    url = SNAP + path
    last: Exception | None = None
    for attempt in range(5):
        try:
            with urllib.request.urlopen(url, timeout=90) as r:
                return json.loads(r.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, http.client.HTTPException,
                ConnectionError) as e:  # a connection the server drops is an http.client error, not a URLError
            last = e
            time.sleep(2 + 3 * attempt)
    raise RuntimeError(f"{url}: {last}")


def _download(url: str, dest: Path) -> None:
    last: Exception | None = None
    for attempt in range(5):
        try:
            tmp = dest.with_suffix(dest.suffix + ".part")
            with urllib.request.urlopen(url, timeout=300) as r, open(tmp, "wb") as f:
                want = r.headers.get("Content-Length")
                got = 0
                while True:
                    chunk = r.read(1 << 20)
                    if not chunk:
                        break
                    f.write(chunk)
                    got += len(chunk)
                if want is not None and int(want) != got:  # a dropped connection is not an EOF
                    raise urllib.error.URLError(f"short read: {got} of {want} bytes")
            tmp.replace(dest)
            return
        except (urllib.error.URLError, TimeoutError, http.client.HTTPException, ConnectionError) as e:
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
    if "really" in v:  # "5.6.1+really5.4.5", "8.30.really8.12"
        return clean_upstream(v.split("really", 1)[1])
    return clean_upstream(v)


def version_key(v: str) -> tuple:
    return tuple((0, int(x)) if x.isdigit() else (1, x) for x in re.findall(r"\d+|[A-Za-z]+", v))


# --- resolve -------------------------------------------------------------------------------------------------

def _pick(names_rx: str | None, name: str) -> bool:
    return bool(names_rx) and re.fullmatch(names_rx, name) is not None


def all_projects() -> list[dict]:
    """The hand-written table, then the generated projects (tools/gen_fp_projects.py) it does not already cover."""
    out = list(PROJECTS)
    if GENERATED is not None:
        hand = {p["name"] for p in PROJECTS} | {s for p in PROJECTS for s in p["src"]}
        doc = json.loads(GENERATED.read_text(encoding="utf-8"))
        out += [p for p in doc["projects"] if p["name"] not in hand and not set(p["src"]) & hand]
    return out


def resolve(only: set[str] | None = None, base: bool = False) -> None:
    """Pin the pack projects' releases (``pins["projects"]``), or with ``base`` the base libraries' newest
    releases (``pins["base"]``)."""
    pins = json.loads(SOURCES.read_text(encoding="utf-8")) if SOURCES.exists() else {"projects": {}}
    section = pins.setdefault("base" if base else "projects", {})
    for proj in (BASE_LIBRARIES if base else all_projects()):
        if only and proj["name"] not in only:
            continue
        if not only and proj["name"] in pins["projects"]:
            continue  # resumable: a project pinned in an earlier run is kept (name it to resolve it again)
        max_releases = GENERATED_MAX_RELEASES if proj.get("generated") else MAX_RELEASES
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
        if proj.get("max_releases"):
            keys = keys[-proj["max_releases"]:]
        if len(keys) > max_releases:
            step = (len(keys) - 1) / (max_releases - 1)
            keys = sorted({keys[round(i * step)] for i in range(max_releases)}, key=version_key)
        releases = []
        incomplete = False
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
                    try:
                        info = _get_json(f"/mr/file/{f['hash']}/info")["result"]
                    except RuntimeError as e:
                        # a lookup that failed after its retries: the project is left unpinned, so the next run
                        # (resumable) resolves it again instead of keeping a release with a deb missing
                        print(f"  {proj['name']} {up}: {e}", flush=True)
                        incomplete = True
                        continue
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
        if incomplete:
            print(f"  {proj['name']}: not pinned (a lookup failed); the next run resolves it again", flush=True)
            continue
        keep = [r for r in section.get(proj["name"], []) if r.get("distro") == "alpine"]
        section[proj["name"]] = releases + keep
        SOURCES.write_text(json.dumps(pins, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    pins["snapshot"] = SNAP
    SOURCES.write_text(json.dumps(pins, indent=1, sort_keys=True) + "\n", encoding="utf-8")


# --- Alpine resolve ------------------------------------------------------------------------------------------
# Alpine packages fill in the upstream releases Debian does not carry (every Debian release is kept as it is).
# Per upstream release the newest Alpine release that has it is pinned, x86_64 first, then aarch64, then armv7.

ALPINE = "https://dl-cdn.alpinelinux.org/alpine"
APK_RELEASES = ["v3.12", "v3.13", "v3.14", "v3.15", "v3.16", "v3.17", "v3.18", "v3.19", "v3.20", "v3.21", "v3.22"]
APK_ARCHES = ["x86_64", "aarch64", "armv7"]
APK_REPOS = ["main", "community"]
# project: (regex over the Alpine package name of the runtime library, regex of its development package)
APK_NAMES = {
    "bzip2": (r"libbz2", r"bzip2-dev"),
    "xz": (r"xz-libs", r"xz-dev"),
    "lz4": (r"lz4-libs", r"lz4-dev"),
    "expat": (r"expat", r"expat-dev"),
    "cjson": (r"cjson", r"cjson-dev"),
    "sqlite": (r"sqlite-libs", r"sqlite-dev"),
    "mbedtls": (r"mbedtls", r"mbedtls-dev"),
    "libjpeg-turbo": (r"libjpeg-turbo", r"libjpeg-turbo-dev"),
    "pcre2": (r"pcre2", r"pcre2-dev"),
    "jansson": (r"jansson", r"jansson-dev"),
    "zlib": (r"zlib", r"zlib-dev"),
    "openssl": (r"libssl3", r"openssl-dev"),
    "libpng": (r"libpng", r"libpng-dev"),
    "curl": (r"libcurl", r"curl-dev"),
    "libxml2": (r"libxml2", r"libxml2-dev"),
    "zstd": (r"zstd-libs", r"zstd-dev"),
    "json-c": (r"json-c", r"json-c-dev"),
    "libyaml": (r"libyaml", r"libyaml-dev"),
    "lua": (r"lua5\.[1-4]-libs", r"lua5\.[1-4]-dev"),
    "libevent": (r"libevent", r"libevent-dev"),
    "libsodium": (r"libsodium", r"libsodium-dev"),
    "libssh2": (r"libssh2", r"libssh2-dev"),
    "c-ares": (r"c-ares", r"c-ares-dev"),
    "nghttp2": (r"nghttp2-libs", r"nghttp2-dev"),
    "wolfssl": (r"wolfssl", r"wolfssl-dev"),
    "libmicrohttpd": (r"libmicrohttpd", r"libmicrohttpd-dev"),
    "tinycbor": (r"tinycbor", r"tinycbor-dev"),
    "protobuf-c": (r"protobuf-c", r"protobuf-c-dev"),
    "libpcap": (r"libpcap", r"libpcap-dev"),
    "libnl": (r"libnl3", r"libnl3-dev"),
    "libssh": (r"libssh", r"libssh-dev"),
    "libusb": (r"libusb", r"libusb-dev"),
    "libtiff": (r"tiff", r"tiff-dev"),
    "freetype": (r"freetype", r"freetype-dev"),
    "harfbuzz": (r"harfbuzz", r"harfbuzz-dev"),
    "gnutls": (r"gnutls", r"gnutls-dev"),
    "nettle": (r"nettle", r"nettle-dev"),
    "libgcrypt": (r"libgcrypt", r"libgcrypt-dev"),
    "libgpg-error": (r"libgpg-error", r"libgpg-error-dev"),
    "libtasn1": (r"libtasn1", r"libtasn1-dev"),
    "libidn2": (r"libidn2", r"libidn2-dev"),
    "libunistring": (r"libunistring", r"libunistring-dev"),
    "libffi": (r"libffi", r"libffi-dev"),
    "ncurses": (r"ncurses-libs", r"ncurses-dev"),
    "readline": (r"readline", r"readline-dev"),
    "libedit": (r"libedit", r"libedit-dev"),
    "pcre": (r"pcre", r"pcre-dev"),
    "oniguruma": (r"oniguruma", r"oniguruma-dev"),
    "libarchive": (r"libarchive", r"libarchive-dev"),
    "libzip": (r"libzip", r"libzip-dev"),
    "minizip": (r"minizip", r"minizip-dev"),
    "brotli": (r"brotli-libs", r"brotli-dev"),
    "snappy": (r"snappy", r"snappy-dev"),
    "lzo2": (r"lzo", r"lzo-dev"),
    "libmnl": (r"libmnl", r"libmnl-dev"),
    "libnftnl": (r"libnftnl", r"libnftnl-dev"),
    "libxtables": (r"iptables", r"iptables-dev"),
    "dbus": (r"dbus-libs", r"dbus-dev"),
    "glib": (r"glib", r"glib-dev"),
    "libconfig": (r"libconfig", r"libconfig-dev"),
    "mosquitto": (r"mosquitto-libs", r"mosquitto-dev"),
    "paho-mqtt-c": (r"paho-mqtt-c", r"paho-mqtt-c-dev"),
    "libubox": (r"libubox", r"libubox-dev"),
}


def _apk_index(rel: str, arch: str, repo: str) -> list[tuple[str, str, int]]:
    """(package, version, size) of one Alpine repository index."""
    import tarfile  # noqa: PLC0415
    url = f"{ALPINE}/{rel}/{repo}/{arch}/APKINDEX.tar.gz"
    last: Exception | None = None
    for attempt in range(5):
        try:
            with urllib.request.urlopen(url, timeout=300) as r:
                blob = r.read()
            break
        except (urllib.error.URLError, TimeoutError) as e:
            last = e
            time.sleep(3 + 5 * attempt)
    else:
        raise RuntimeError(f"{url}: {last}")
    text = tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz").extractfile("APKINDEX").read().decode("utf-8", "replace")
    out = []
    for block in text.split("\n\n"):
        f = dict(line.split(":", 1) for line in block.splitlines() if ":" in line)
        if "P" in f and "V" in f:
            out.append((f["P"], f["V"], int(f.get("S", "0") or 0)))
    return out


def resolve_apk(only: set[str] | None = None) -> None:
    pins = json.loads(SOURCES.read_text(encoding="utf-8"))
    indexes: dict[tuple[str, str, str], list] = {}
    for proj in PROJECTS:
        name = proj["name"]
        if name not in APK_NAMES or (only and name not in only):
            continue
        so_rx, dev_rx = APK_NAMES[name]
        debian_up = {clean_upstream(r["upstream"]) for r in pins["projects"].get(name, []) if r.get("distro") != "alpine"}
        chosen: dict[str, dict] = {}
        for rel in reversed(APK_RELEASES):  # newest Alpine release first
            for arch in APK_ARCHES:
                found: dict[str, dict] = {}
                for repo in APK_REPOS:
                    key = (rel, arch, repo)
                    if key not in indexes:
                        indexes[key] = _apk_index(rel, arch, repo)
                    for pkg, ver, size in indexes[key]:
                        role = None
                        if re.fullmatch(so_rx, pkg):
                            role = "so"
                        elif re.fullmatch(dev_rx, pkg):
                            role = "a"
                        if role is None:
                            continue
                        up = upstream_of(ver)
                        if up in debian_up or up in chosen:
                            continue
                        slot = found.setdefault(up, {"ver": ver, "debs": {}})
                        if role not in slot["debs"] and slot["ver"] == ver:
                            fn = f"{pkg}-{ver}.apk"
                            slot["debs"][role] = {"role": role, "name": f"{rel}_{arch}_{fn}", "sha1": None,
                                                  "size": size, "url": f"{ALPINE}/{rel}/{repo}/{arch}/{fn}",
                                                  "sha256": None, "package": pkg}
                for up, slot in found.items():
                    if up in chosen or not slot["debs"]:
                        continue
                    chosen[up] = {"upstream": up, "distro": "alpine", "release": rel, "arch": arch,
                                  "source": sorted(d["package"] for d in slot["debs"].values())[0],
                                  "source_version": slot["ver"],
                                  "debs": [{k: v for k, v in d.items() if k != "package"}
                                           for d in sorted(slot["debs"].values(), key=lambda d: d["role"])]}
        alpine = [chosen[u] for u in sorted(chosen, key=version_key)]
        for r in alpine:
            print(f"  {name} {r['upstream']} (alpine {r['release']} {r['arch']} {r['source_version']}): "
                  f"{[d['name'] for d in r['debs']]}", flush=True)
        pins["projects"][name] = [r for r in pins["projects"].get(name, []) if r.get("distro") != "alpine"] + alpine
        SOURCES.write_text(json.dumps(pins, indent=1, sort_keys=True) + "\n", encoding="utf-8")


# --- fetch ---------------------------------------------------------------------------------------------------

def fetch() -> None:
    CACHE.mkdir(parents=True, exist_ok=True)
    pins = json.loads(SOURCES.read_text(encoding="utf-8"))
    entries = [(name, rel) for section in ("projects", "base") for name in sorted(pins.get(section) or {})
               for rel in pins[section][name]]
    for name, rel in entries:
        for d in rel["debs"]:
            dest = CACHE / d["name"]
            blob = None
            for attempt in range(3):
                if not dest.exists() or (d["size"] and dest.stat().st_size != d["size"]):
                    try:
                        _download(d["url"], dest)
                    except RuntimeError as e:  # one unreachable file must not stop a thousand projects
                        print(f"  FAILED {d['name']}: {e}", flush=True)
                        break
                blob = dest.read_bytes()
                ok = (not d["size"] or len(blob) == d["size"]) and \
                    (not d.get("sha1") or hashlib.sha1(blob).hexdigest() == d["sha1"])
                if ok:
                    break
                dest.unlink()  # a truncated or altered download: fetch it again
            else:
                raise SystemExit(f"{d['name']}: download does not match its size or sha1 after 3 tries")
            if blob is None:
                continue  # not fetched: build skips the project (generated) or stops (hand-written)
            digest = hashlib.sha256(blob).hexdigest()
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


def _apk_data_tars(apk: bytes):
    """Yield the tar archives of an Alpine .apk: a sequence of gzip members (signature, then data)."""
    import zlib  # noqa: PLC0415
    rest = apk
    while rest:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = dec.decompress(rest)
        yield out
        rest = dec.unused_data


def _deb_data_tar(deb: bytes):
    """Yield (member name, bytes) of the regular files of a .deb's data archive that matter here."""
    if deb[:2] == b"\x1f\x8b":  # Alpine .apk
        for tar_bytes in _apk_data_tars(deb):
            if not tar_bytes:
                continue
            with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
                for m in tf:
                    if m.isreg() and (m.name.endswith(".so") or ".so." in m.name.rsplit("/", 1)[-1]
                                      or m.name.endswith(".a")):
                        f = tf.extractfile(m)
                        if f is not None:
                            yield m.name, f.read()
        return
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

def subtract_base(rows_by_project: dict[str, list[dict]], base_feats: dict[str, tuple[str | None, set[int]]]
                  ) -> dict[str, int]:
    """Remove from every release's features (``row["feats"]``) those a base library carries, except from the pack
    project the base library is a release of (its "of"). In place; returns {project: distinct features dropped}."""
    dropped: dict[str, int] = {}
    for name, rows in rows_by_project.items():
        shared: set[int] = set()
        for _b, (of, feats) in sorted(base_feats.items()):
            if of != name:
                shared |= feats
        gone: set[int] = set()
        for r in rows:
            gone |= r["feats"] & shared
            r["feats"] -= shared
        dropped[name] = len(gone)
    return dropped


def build() -> None:
    pins = json.loads(SOURCES.read_text(encoding="utf-8"))
    per_proj: dict[str, dict] = {}
    for proj in all_projects():
        releases = pins["projects"].get(proj["name"], [])
        if not releases:
            continue
        if any(not (CACHE / d["name"]).exists() for r in releases for d in r["debs"]):
            if not proj.get("generated"):
                raise SystemExit(f"{proj['name']}: missing downloads; run fetch")
            print(f"  skipped {proj['name']}: not fetched", flush=True)
            continue
        seen: set[str] = set()
        rows = []
        # one build per upstream release: Debian amd64 first, then Alpine (newest release, x86_64 first)
        for rel in sorted(releases, key=lambda r: (version_key(clean_upstream(r["upstream"])),
                                                   r.get("distro") == "alpine", r.get("arch", ""),
                                                   r.get("release", ""))):
            ver = clean_upstream(rel["upstream"])
            if ver in seen:  # the same release packaged twice (a repack): the first pin only
                continue
            seen.add(ver)
            rows.append({"version": ver, "feats": release_features(proj, rel)})
        per_proj[proj["name"]] = {"proj": proj, "rows": rows}
        print(f"  extracted {proj['name']}: {len(rows)} releases, "
              f"{sum(len(r['feats']) for r in rows)} features", flush=True)

    # features a base library carries name no project (BASE_LIBRARIES)
    base_feats: dict[str, tuple[str | None, set[int]]] = {}
    for b in BASE_LIBRARIES:
        rels = (pins.get("base") or {}).get(b["name"], [])
        if not rels:
            print(f"  base {b['name']}: not pinned (run resolve-base and fetch); its features are not subtracted",
                  flush=True)
            continue
        u: set[int] = set()
        for rel in rels:
            u |= release_features(b, rel)
        base_feats[b["name"]] = (b.get("of"), u)
    for name, n_dropped in sorted(subtract_base({n: p["rows"] for n, p in per_proj.items()}, base_feats).items()):
        if n_dropped:
            print(f"  {name}: {n_dropped} features shared with a base library dropped", flush=True)

    families = json.loads(FAMILIES.read_text(encoding="utf-8"))["families"] if FAMILIES else {}
    family_of = {m: fam for fam, members in families.items() for m in members}
    src_doc = json.loads(lzma.decompress(SOURCE_FEATURES.read_bytes())) if SOURCE_FEATURES else {"projects": {}}
    doc_out = assemble(per_proj, family_of, src_doc["projects"])
    raw = json.dumps(doc_out, sort_keys=True, separators=(",", ":")).encode("utf-8")
    PACK.parent.mkdir(parents=True, exist_ok=True)
    PACK.write_bytes(lzma.compress(raw, format=lzma.FORMAT_XZ, preset=9 | lzma.PRESET_EXTREME, check=lzma.CHECK_CRC64))
    print(f"wrote {PACK} ({PACK.stat().st_size} bytes, {len(raw)} bytes raw)", flush=True)


def assemble(per_proj: dict[str, dict], family_of: dict[str, str], src_projects: dict[str, dict]) -> dict:
    """The pack document from each project's per-release binary features (``per_proj``: name -> {"proj",
    "rows": [{"version", "feats"}]}), the declared families and the source features.

    Document frequency is counted over families (a project outside any family is its own): a string that OpenSSL,
    LibreSSL and BoringSSL all carry is one family's string, kept but never a feature of its own (the matcher's
    unique count still sees three owners). A feature carried by more families than the cap is generic and dropped.

    Source features (``src_projects``: name -> {"complete": bool, "releases": {version: [keys]}}): a release Debian
    never packaged gets the project's binary-seen features that its source carries (a string compiled in some
    release and present in this release's source is taken as compiled in here); features seen only in source become
    the project's ``src`` set (weight when found, no penalty when missing)."""
    for name, sp in src_projects.items():
        p = per_proj.get(name)
        if p is None:
            continue
        have = {r["version"] for r in p["rows"]}
        bin_union = set().union(*(r["feats"] for r in p["rows"])) if p["rows"] else set()
        src_all: set[int] = set()
        for ver, keys in sp.get("releases", {}).items():
            ks = set(keys)
            src_all |= ks
            if ver not in have and bin_union:
                p["rows"].append({"version": ver, "feats": ks & bin_union, "from_source": True})
        p["rows"].sort(key=lambda r: version_key(r["version"]))
        p["src"] = src_all - bin_union
        # upstream's list is complete only if it holds every release a distribution packaged: an index page that
        # lists the latest releases alone would let a single survivor be named although older ones were never seen
        p["complete"] = bool(sp.get("complete")) and have <= set(sp.get("releases", {}))
    proj_union: dict[str, set[int]] = {}
    for name, p in per_proj.items():
        u: set[int] = set()
        for r in p["rows"]:
            u |= r["feats"]
        proj_union[name] = u | p.get("src", set())
    fam_df: dict[int, set[str]] = defaultdict(set)
    for name, u in proj_union.items():
        fam = family_of.get(name, name)
        for f in u:
            fam_df[f].add(fam)
    n_fam = len({family_of.get(n, n) for n in per_proj})
    cap = max(MAX_PROJECTS_PER_FEATURE, int(DF_SHARE * n_fam))
    keep = {f for f, fams in fam_df.items() if len(fams) <= cap}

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
        cpe = "%s:%s" % tuple(p["proj"]["cpe"]) if p["proj"].get("cpe") else ""
        entry = {"name": name, "cpe": cpe, "license": p["proj"].get("license") or "",
                 "supplier": p["proj"].get("supplier") or "", "core": core, "releases": releases}
        src = sorted((p.get("src") or set()) & keep)
        if src:
            entry["src"] = src
        if p.get("complete"):
            entry["complete"] = True
        if name in family_of:
            entry["family"] = family_of[name]
        out_projects.append(entry)
        print(f"  pack {name}: {n} releases, core {len(core)}, dist "
              f"{sum(len(x['dist']) for x in releases)}" + (f", source-only {len(src)}" if src else ""), flush=True)

    doc = {"format": 1, "generator": "tools/build_fingerprints.py", "max_projects_per_feature": MAX_PROJECTS_PER_FEATURE,
           "projects": out_projects}
    if family_of or DF_SHARE:
        doc["families"] = sorted(set(family_of.values()))
        doc["feature_cap"] = cap
    return doc


def main(argv: list[str]) -> int:
    import argparse  # noqa: PLC0415
    global SOURCES, PACK, CACHE, GENERATED, GENERATED_MAX_RELEASES, FAMILIES, SOURCE_FEATURES, DF_SHARE
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["resolve", "resolve-base", "resolve-apk", "fetch", "build"])
    ap.add_argument("names", nargs="*", help="only these projects (resolve, resolve-base, resolve-apk)")
    ap.add_argument("--projects", type=Path, help="generated project list (tools/gen_fp_projects.py)")
    ap.add_argument("--max-releases", type=int, default=GENERATED_MAX_RELEASES,
                    help="releases sampled per generated project")
    ap.add_argument("--sources", type=Path, help="pins file (default tools/fingerprint_sources.json)")
    ap.add_argument("--pack", type=Path, help="pack to write (default the bundled pack)")
    ap.add_argument("--cache", type=Path, help="download directory")
    ap.add_argument("--families", type=Path, help="tools/fingerprint_families.json")
    ap.add_argument("--source-features", type=Path, help="tools/fp_source_features.py output (.json.xz)")
    ap.add_argument("--df-share", type=float, default=DF_SHARE,
                    help="feature cap as a share of the families in the pack (0: the fixed cap)")
    a = ap.parse_args(argv)
    SOURCES = a.sources or SOURCES
    PACK = a.pack or PACK
    CACHE = a.cache or CACHE
    GENERATED, GENERATED_MAX_RELEASES = a.projects, a.max_releases
    FAMILIES, SOURCE_FEATURES, DF_SHARE = a.families, a.source_features, a.df_share
    if a.cmd == "resolve":
        resolve(set(a.names) or None)
    elif a.cmd == "resolve-base":
        resolve(set(a.names) or None, base=True)
    elif a.cmd == "resolve-apk":
        resolve_apk(set(a.names) or None)
    elif a.cmd == "fetch":
        fetch()
    else:
        build()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

