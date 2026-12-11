"""Fingerprint features from upstream release tarballs (Phase 3b of docs/KNOWLEDGE_BASE_PLAN.md).

    python tools/fp_source_features.py list    --pins P [--only NAME ...]
    python tools/fp_source_features.py fetch   --pins P --cache DIR [--only NAME ...]
    python tools/fp_source_features.py extract --pins P --cache DIR -o source_features.json.xz

The pins file names, per project, the upstream download index and the tarball name pattern::

    {"projects": {"expat": {"index": "https://github.com/libexpat/libexpat/releases/...",
                            "pattern": "expat-(?P<v>[0-9.]+)\\\\.tar\\\\.(?:gz|xz|bz2)",
                            "releases": {"2.5.0": {"url": ..., "sha256": ..., "size": ...}}}}}

``list`` reads each index and records every release it offers (the release list is upstream's own, so the project
is marked complete); ``fetch`` downloads the tarballs and pins their SHA-256 (a later download that differs is
refused); ``extract`` reads the C and C++ sources of every tarball, in memory, and writes for each release the
feature keys of

- string literals, adjacent literals joined as the compiler joins them, escapes decoded; and
- the names of functions defined at file scope that are not ``static`` (the names a binary can export),

normalised and hashed exactly as the scanner does (``fingerprints.normalize_string`` and ``feature_hash``). A
string in source need not be compiled in: ``build_fingerprints.py --source-features`` treats these features as
weight when found and never as a penalty when absent.

Nothing is unpacked to disk and no file of a tarball is executed. Nothing here reads the bench corpora.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import lzma
import re
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

SOURCE_SUFFIXES = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".inc")
MAX_SOURCE = 4 << 20  # bytes of one source file read (generated tables beyond this carry no identity)
_KEYWORDS = frozenset("if while for switch return sizeof do else case goto defined __attribute__ typeof "
                      "_Static_assert static_assert alignof __declspec".split())
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ESC = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a", "b": "\b", "f": "\f", "v": "\v",
        "\\": "\\", "'": "'", '"': '"', "?": "?"}


def _decode(body: str) -> str:
    out = []
    i = 0
    while i < len(body):
        c = body[i]
        if c != "\\" or i + 1 >= len(body):
            out.append(c)
            i += 1
            continue
        n = body[i + 1]
        if n == "x":
            m = re.match(r"[0-9A-Fa-f]{1,2}", body[i + 2:])
            if m:
                out.append(chr(int(m.group(0), 16)))
                i += 2 + len(m.group(0))
                continue
        if n in "01234567":
            m = re.match(r"[0-7]{1,3}", body[i + 1:])
            out.append(chr(int(m.group(0), 8) & 0xFF))
            i += 1 + len(m.group(0))
            continue
        if n == "\n":  # line continuation inside a literal
            i += 2
            continue
        out.append(_ESC.get(n, n))
        i += 2
    return "".join(out)


def scan_c(text: str) -> tuple[list[str], list[str]]:
    """(string literals, non-static functions defined at file scope) of one C or C++ source file.

    A small tokenizer, not a parser: comments and character constants are skipped, ``#include`` lines too; string
    literals separated only by whitespace and comments are joined; a definition is an identifier, a balanced
    parenthesised list and an opening brace at brace depth 0 (a name wrapped in a macro, ``API(name)(...)``, is
    the inner name). Old-style (K&R) definitions, with parameter declarations before the brace, are missed."""
    strings: list[str] = []
    funcs: list[str] = []
    i, n = 0, len(text)
    depth = 0
    pending: list[str] | None = None  # pieces of the literal being joined
    last_ident = None  # identifier just before a "(" at depth 0
    candidate = None  # the name whose parameter list just closed
    is_static = False  # "static" seen in the current file-scope declaration
    paren = 0
    paren_start = 0
    line_start = True

    def flush():
        nonlocal pending
        if pending is not None:
            strings.append("".join(pending))
            pending = None

    while i < n:
        c = text[i]
        if c in " \t\r\f\v":
            i += 1
            continue
        if c == "\n":
            line_start = True
            i += 1
            continue
        if line_start and c == "#":
            # a preprocessor line: #include names a file, not a string of the program; other directives
            # (#define NAME "text") keep their literals
            j = i
            while True:
                e = text.find("\n", j)
                if e < 0:
                    e = n
                if e > 0 and text[e - 1] == "\\" and e < n:
                    j = e + 1
                    continue
                break
            directive = text[i:e]
            if not re.match(r"#\s*(include|import|pragma|error|warning|line)\b", directive):
                # \w* (not \w+): a null directive ("#" alone, "# 12") is stripped too, so the body always shrinks
                s, _ = scan_c(re.sub(r"^#\s*\w*\s*", "", directive).replace("\\\n", " "))
                strings.extend(s)
            i = e
            continue
        line_start = False
        if text.startswith("//", i):
            e = text.find("\n", i)
            i = n if e < 0 else e
            continue
        if text.startswith("/*", i):
            e = text.find("*/", i + 2)
            i = n if e < 0 else e + 2
            continue
        if c == '"' or (c in "LuU8" and re.match(r'(?:L|u8|u|U)"', text[i:i + 3])):
            q = text.index('"', i)
            j = q + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            body = text[q + 1:j]
            if pending is None:
                pending = []
            pending.append(_decode(body))
            i = j + 1
            continue
        flush()
        if c == "'":
            j = i + 1
            while j < n and text[j] != "'" and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            i = j + 1
            continue
        m = _IDENT.match(text, i)
        if m:
            word = m.group(0)
            if depth == 0 and paren == 0:
                if word == "static":
                    is_static = True
                elif word not in _KEYWORDS:
                    last_ident = word
                candidate = None
            i = m.end()
            continue
        if c == "(":
            if depth == 0 and paren == 0:
                if last_ident:
                    candidate = last_ident
                paren_start = i
            paren += 1
        elif c == ")":
            paren = max(0, paren - 1)
            if depth == 0 and paren == 0:
                # a name wrapped in a macro, BZ_API(BZ2_bzCompressInit) (...): the inner name is the function's
                inner = text[paren_start + 1:i].strip()
                if _IDENT.fullmatch(inner) and inner not in _KEYWORDS and inner != "void":
                    last_ident = inner
        elif c == "{":
            if depth == 0 and paren == 0 and candidate and not is_static:
                funcs.append(candidate)
            depth += 1
            candidate = None
        elif c == "}":
            depth = max(0, depth - 1)
            if depth == 0:
                is_static, last_ident, candidate = False, None, None
        elif c == ";" and depth == 0 and paren == 0:
            is_static, last_ident, candidate = False, None, None
        elif c in "=," and depth == 0 and paren == 0:
            candidate = None
        i += 1
    flush()
    return strings, funcs


def tarball_keys(path: Path) -> set[int]:
    """Feature keys of every C/C++ source in one release tarball (read in memory)."""
    from firmbom.analyze.detectors.fingerprints import feature_hash, normalize_string
    keys: set[int] = set()
    with tarfile.open(path, mode="r:*") as tf:
        for m in tf:
            if not m.isreg() or not m.name.lower().endswith(SOURCE_SUFFIXES) or m.size > MAX_SOURCE:
                continue
            low = m.name.lower()
            if any(part in low for part in ("/test", "/tests/", "/example", "/demo", "/fuzz", "/bench", "/doc")):
                continue  # code that is not built into the library
            f = tf.extractfile(m)
            if f is None:
                continue
            text = f.read().decode("utf-8", "replace")
            try:
                strs, funcs = scan_c(text)
            except (RecursionError, ValueError) as e:  # one file the tokenizer cannot read is skipped, not fatal
                print(f"  skipped {path.name}:{m.name}: {type(e).__name__}", flush=True)
                continue
            for s in strs:
                v = normalize_string(s)
                if v is not None:
                    keys.add(feature_hash("s", v))
            for name in funcs:
                if len(name) >= 4:
                    keys.add(feature_hash("y", name))
    return keys


# --- release lists and downloads ----------------------------------------------------------------------------

# Hosts with an official mirror network tried when the primary does not answer (same paths; the sha256 pinned on
# first fetch still decides).
MIRRORS = {"ftp.gnu.org": "ftpmirror.gnu.org"}


def mirror_urls(url: str) -> list[str]:
    parts = urllib.parse.urlsplit(url)
    alt = MIRRORS.get(parts.hostname or "")
    return [url] + ([urllib.parse.urlunsplit(parts._replace(netloc=alt))] if alt else [])


def _get(url: str, timeout: int = 120) -> bytes:
    last: Exception | None = None
    for u in mirror_urls(url):
        for attempt in range(4 if u == url and len(mirror_urls(url)) == 1 else 2):
            try:
                req = urllib.request.Request(u, headers={"User-Agent": "firmbom-kb-builder"})
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    return r.read()
            except (urllib.error.URLError, TimeoutError) as e:
                last = e
                time.sleep(2 + 4 * attempt)
    raise RuntimeError(f"{url}: {last}")


def releases_in_index(page: str, base: str, pattern: str) -> dict[str, str]:
    """version -> tarball URL of every link in an index page whose file name matches ``pattern`` (group ``v``).
    One tarball per release: .xz before .bz2 before .gz."""
    rx = re.compile(pattern)
    rank = {"xz": 0, "bz2": 1, "gz": 2}
    best: dict[str, tuple[int, str]] = {}
    for href in re.findall(r'href=["\']([^"\']+)["\']', page, re.I):
        href = html.unescape(href)
        fname = urllib.parse.unquote(href.rsplit("/", 1)[-1].split("?", 1)[0])
        m = rx.fullmatch(fname)
        if not m:
            continue
        r = rank.get(fname.rsplit(".", 1)[-1], 3)
        url = urllib.parse.urljoin(base, href)
        v = m.group("v")
        if v not in best or r < best[v][0]:
            best[v] = (r, url)
    return {v: u for v, (_r, u) in best.items()}


def cmd_list(pins: dict, only: set[str] | None) -> None:
    for name, p in sorted(pins["projects"].items()):
        if only and name not in only:
            continue
        found = {}
        for idx in ([p["index"]] if isinstance(p["index"], str) else p["index"]):
            try:
                found.update(releases_in_index(_get(idx).decode("utf-8", "replace"), idx, p["pattern"]))
            except RuntimeError as e:
                print(f"  {name}: {e}", flush=True)
        rel = p.setdefault("releases", {})
        for v, url in found.items():
            if v not in rel:
                rel[v] = {"url": url, "sha256": None, "size": None}
            elif rel[v]["url"] != url and rel[v].get("sha256") is None:
                rel[v]["url"] = url
        p["complete"] = bool(found)  # upstream's own index: every release it offers
        print(f"  {name}: {len(rel)} releases", flush=True)


def cmd_fetch(pins: dict, cache: Path, only: set[str] | None) -> None:
    cache.mkdir(parents=True, exist_ok=True)
    for name, p in sorted(pins["projects"].items()):
        if only and name not in only:
            continue
        for v, r in sorted(p.get("releases", {}).items()):
            dest = cache / name / urllib.parse.unquote(r["url"].rsplit("/", 1)[-1])
            if not dest.exists():
                try:
                    blob = _get(r["url"], timeout=600)
                except RuntimeError as e:
                    print(f"  FAILED {name} {v}: {e}", flush=True)
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(blob)
            digest = hashlib.sha256(dest.read_bytes()).hexdigest()
            if r.get("sha256") and r["sha256"] != digest:
                raise SystemExit(f"{dest}: sha256 {digest} differs from the pinned {r['sha256']}")
            r["sha256"], r["size"] = digest, dest.stat().st_size
        print(f"  fetched {name}", flush=True)


def cmd_extract(pins: dict, cache: Path, out: Path, only: set[str] | None) -> None:
    doc = {"format": "firmbom-fp-source/1", "generator": "tools/fp_source_features.py", "projects": {}}
    if out.exists():
        doc = json.loads(lzma.decompress(out.read_bytes()))
    for name, p in sorted(pins["projects"].items()):
        if only and name not in only:
            continue
        got = doc["projects"].setdefault(name, {"releases": {}})
        got["complete"] = bool(p.get("complete"))
        for v, r in sorted(p.get("releases", {}).items()):
            dest = cache / name / urllib.parse.unquote(r["url"].rsplit("/", 1)[-1])
            if v in got["releases"] or not dest.exists() or not r.get("sha256"):
                continue
            try:
                got["releases"][v] = sorted(tarball_keys(dest))
            except (tarfile.TarError, OSError, EOFError, lzma.LZMAError) as e:
                print(f"  {name} {v}: unreadable ({e})", flush=True)
                continue
            print(f"  {name} {v}: {len(got['releases'][v])} features", flush=True)
        out.write_bytes(lzma.compress(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["list", "fetch", "extract"])
    ap.add_argument("--pins", type=Path, required=True)
    ap.add_argument("--cache", type=Path, default=Path("D:/firmbom-work/fp/src-cache"))
    ap.add_argument("-o", "--output", type=Path)
    ap.add_argument("--only", nargs="+")
    a = ap.parse_args(argv)
    pins = json.loads(a.pins.read_text(encoding="utf-8"))
    only = set(a.only) if a.only else None
    if a.cmd == "list":
        cmd_list(pins, only)
    elif a.cmd == "fetch":
        cmd_fetch(pins, a.cache, only)
    else:
        if not a.output:
            ap.error("extract needs -o")
        cmd_extract(pins, a.cache, a.output, only)
        return 0
    a.pins.write_text(json.dumps(pins, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
