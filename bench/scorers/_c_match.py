"""Matching of reported components against corpus C truth (library name, version).

Pure functions, no firmbom import. A reported component counts for the embedded library when its name, the
product part of its purl, or the product field of its CPE maps (through ALIASES) to the library's canonical name.

Version rules: a version is read as the first dotted number sequence after turning "_" into "." (so tags such as
``R_2_6_4`` read as 2.6.4). ``exact`` = equal after dropping trailing zero components (3.42 == 3.42.0). ``minor`` =
equal major.minor.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

# canonical library name -> spellings that name it (lowercase). Anything not listed keeps its own spelling and
# matches nothing in corpus C.
ALIASES: dict[str, set[str]] = {
    "bzip2": {"bzip2", "libbz2", "bz2", "libbz2-1.0", "bzip2-libs"},
    "xz": {"xz", "xz-utils", "liblzma", "lzma", "xz-libs", "liblzma5"},
    "lz4": {"lz4", "liblz4"},
    "expat": {"expat", "libexpat"},
    "cjson": {"cjson", "libcjson"},
    "sqlite": {"sqlite", "sqlite3", "libsqlite3"},
    "mbedtls": {"mbedtls", "mbed tls", "mbed_tls", "mbedcrypto", "libmbedcrypto", "mbedx509", "libmbedx509",
                "libmbedtls", "mbedtls-framework", "tf-psa-crypto", "tfpsacrypto", "libtfpsacrypto"},
    "libjpeg-turbo": {"libjpeg-turbo", "libjpeg_turbo", "libjpegturbo", "libjpeg", "turbojpeg", "libturbojpeg",
                      "jpeg"},
    "pcre2": {"pcre2", "libpcre2", "libpcre2-8", "pcre2-8", "pcre2-8-0"},
    "jansson": {"jansson", "libjansson"},
    "zlib": {"zlib", "libz", "zlib1g"},
    "zstd": {"zstd", "libzstd", "zstandard"},
    "c-ares": {"c-ares", "cares", "libcares", "ares"},
    "nghttp2": {"nghttp2", "libnghttp2"},
    "libmicrohttpd": {"libmicrohttpd", "microhttpd", "mhd"},
    "tinycbor": {"tinycbor", "libtinycbor"},
    "lua": {"lua", "liblua", "lua5.4"},
    "openssl": {"openssl", "libssl", "libcrypto", "openssl-libs"},
}

_REVERSE = {alias: canon for canon, al in ALIASES.items() for alias in al}

# C runtime and compiler pieces: neither credited nor penalised.
RUNTIME_NEUTRAL = {"glibc", "libc", "libc6", "libc.so", "libc.so.6", "ld-linux", "ld-linux-armhf", "musl", "libgcc",
                   "libgcc_s", "libgcc-s", "libgcc_s.so.1", "libstdc++", "libstdc++6", "libm", "libpthread",
                   "libdl", "librt", "libatomic", "libgomp", "linux-vdso", "gcc-runtime", "uclibc"}


def canon_name(name: str | None) -> str:
    """Canonical library name for a reported or true name; unknown names are returned lowercased."""
    if not name:
        return ""
    n = name.strip().lower()
    if n in _REVERSE:
        return _REVERSE[n]
    # soname and version suffixes: libexpat.so.1, libpcre2-8-0, bzip2 1.0.8
    n2 = re.sub(r"\.so(\.\d+)*$", "", n)
    n2 = re.sub(r"[-_ ]?\d+(\.\d+)*$", "", n2) if n2 not in _REVERSE else n2
    if n2 in _REVERSE:
        return _REVERSE[n2]
    return n


def purl_product(purl: str | None) -> str:
    if not purl or not purl.startswith("pkg:"):
        return ""
    body = purl[4:].split("?", 1)[0].split("#", 1)[0]
    parts = body.split("/")
    last = parts[-1].split("@", 1)[0]
    return last


def cpe_product(cpe: str | None) -> str:
    if not cpe or not cpe.startswith("cpe:"):
        return ""
    fields = cpe.split(":")
    return fields[4] if cpe.startswith("cpe:2.3:") and len(fields) > 4 else (fields[3] if len(fields) > 3 else "")


def component_canons(comp: dict[str, Any]) -> set[str]:
    """Canonical names a reported component can be read as (its name, purl product, CPE product)."""
    out = set()
    for raw in (comp.get("name"), purl_product(comp.get("purl")), cpe_product(comp.get("cpe"))):
        c = canon_name(raw)
        if c:
            out.add(c)
    return out


# The neutral test program is always named prog; a scanner that reports the executable as a component of its own
# (firmbom's "unattributed" image component) is not a third-party library and is neither credited nor penalised.
SELF_NAMES = {"prog"}


def is_runtime(comp: dict[str, Any]) -> bool:
    names = {(comp.get("name") or "").strip().lower(), purl_product(comp.get("purl")).lower()}
    return any(n in RUNTIME_NEUTRAL or re.sub(r"[-_.]?\d.*$", "", n) in RUNTIME_NEUTRAL for n in names if n)


def is_neutral(comp: dict[str, Any]) -> bool:
    """Runtime pieces and the scanned test program itself: neither credit nor penalty."""
    own = (comp.get("name") or "").strip().lower() in SELF_NAMES and not comp.get("version")
    return own or is_runtime(comp)


def version_of(raw: str | None) -> str:
    if not raw:
        return ""
    s = str(raw).strip().replace("_", ".")
    m = re.search(r"\d+(?:\.\d+)*", s)
    return m.group(0) if m else ""


def _trim(v: str) -> tuple[str, ...]:
    parts = [int(x) for x in v.split(".")] if v else []
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def exact_version(reported: str, truth: str) -> bool:
    r, t = version_of(reported), version_of(truth)
    return bool(r) and bool(t) and _trim(r) == _trim(t)


def minor_version(reported: str, truth: str) -> bool:
    r, t = version_of(reported).split("."), version_of(truth).split(".")
    return len(r) >= 2 and len(t) >= 2 and r[0] == t[0] and r[1] == t[1]


def score_item(truth: dict[str, Any], comps: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Score one binary. Returns found / exact / minor flags, the matching components and the false ones."""
    lib = canon_name(truth["library"])
    ver = truth["version"]
    matches, false, crypto = [], [], []
    for c in comps:
        if c.get("type") == "cryptographic-asset":
            # CBOM algorithm entries (AES, SHA-256, ECC P-256 ...) are not claimed libraries: neutral, counted apart
            crypto.append({"name": c.get("name")})
            continue
        if is_neutral(c):
            continue
        canons = component_canons(c)
        if lib in canons:
            matches.append(c)
        else:
            false.append(c)
    exact = any(exact_version(c.get("version") or "", ver) for c in matches)
    minor = any(minor_version(c.get("version") or "", ver) for c in matches)
    return {
        "found": bool(matches),
        "exact": exact,
        "minor": minor or exact,
        "matches": [{"name": c.get("name"), "version": c.get("version")} for c in matches],
        "false": [{"name": c.get("name"), "version": c.get("version")} for c in false],
        "crypto": crypto,
        "duplicates": unversioned_duplicates(matches + false),
    }


def unversioned_duplicates(comps: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Components reported without a version whose library (a canonical name, see ``component_canons``) the
    same scan also reports with a version: the same library twice. Each such unversioned component counts once."""
    comps = list(comps)
    versioned: set[str] = set()
    for c in comps:
        if (c.get("version") or "").strip():
            versioned |= component_canons(c)
    return [{"name": c.get("name"), "version": c.get("version")} for c in comps
            if not (c.get("version") or "").strip() and component_canons(c) & versioned]


def aggregate(per_item: dict[str, dict[str, Any]], truths: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Metrics over all items: rates use every item as the denominator; false components are per 100 binaries."""
    n = len(per_item)
    if n == 0:
        return {"items": 0}

    def rate(key: str) -> float:
        return round(sum(1 for v in per_item.values() if v[key]) / n, 6)

    false_total = sum(len(v["false"]) for v in per_item.values())
    crypto_total = sum(len(v.get("crypto", [])) for v in per_item.values())
    dup_total = sum(len(v.get("duplicates", [])) for v in per_item.values())
    breakdown: dict[str, dict[str, dict[str, Any]]] = {"per_library": {}, "per_arch": {}, "per_opt": {}}
    for key, dim in (("library", "per_library"), ("arch", "per_arch"), ("opt", "per_opt")):
        groups: dict[str, list[str]] = {}
        for item, t in truths.items():
            groups.setdefault(str(t[key]), []).append(item)
        for g, items in sorted(groups.items()):
            sub = [per_item[i] for i in items]
            k = len(sub)
            breakdown[dim][g] = {
                "items": k,
                "found": round(sum(s["found"] for s in sub) / k, 6),
                "exact": round(sum(s["exact"] for s in sub) / k, 6),
                "minor": round(sum(s["minor"] for s in sub) / k, 6),
                "false_per_100": round(100 * sum(len(s["false"]) for s in sub) / k, 4),
            }
    return {
        "items": n,
        "found_recall": rate("found"),
        "exact_version": rate("exact"),
        "minor_version": rate("minor"),
        "false_components_per_100": round(100 * false_total / n, 4),
        "crypto_assets_per_100": round(100 * crypto_total / n, 4),
        "duplicate_components_per_100": round(100 * dup_total / n, 4),
        "breakdown": breakdown,
    }


