"""Front-end libraries bundled into web assets, by their licence banners.

Minifiers keep "/*! ... */" and "@license" comments, and webpack moves them into "<bundle>.LICENSE.txt",
so a vendored or bundled library still names itself there::

    /*! jQuery v3.6.0 | (c) OpenJS Foundation and other contributors | jquery.org/license */
    /** @license React v17.0.2
    /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): ...

Only those preserved comments are read, only in .js/.mjs/.cjs/.css files and webpack licence files, and only
outside node_modules (an installed npm package is identified by its package.json). Names map to npm
package names (lower case, a few well-known renames).

One more comment is read (``header_banner``): the leading one of a file whose own name is the library's
("Sea.js 3.0.3" in sea.js), where the two agreeing names stand in for the "v" the general banner needs.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from ...model import ORIGIN_OSS, Candidate, Evidence
from ._util import item

ASSET = re.compile(r"\.(?:m?js|cjs|css)$|\.(?:m?js|css)\.LICENSE(?:\.txt)?$", re.I)
MAX_READ = 4 << 20
MAX_COMMENTS = 400

_COMMENT = re.compile(r"/\*(?P<body>[!*].{0,800}?)\*/", re.S)
# a release with a pre-release tag, attached ("2.0.0beta12") or hyphenated ("3.0.0-rc.1")
_VER = r"(?P<ver>\d+\.\d+(?:\.\d+)?(?:-[\w.]+|(?:alpha|beta|rc|pre)\d*)?)\b"
_LICENSE_TAG = re.compile(r"@license\s+(?P<name>[A-Za-z@][\w.@/-]*)\s+v?" + _VER)
_TITLE = re.compile(r"^[\s*!]*(?:@(?:license|preserve)\s+)?(?P<name>[A-Za-z@][\w.@/-]*(?:\s+[A-Za-z][\w.-]*){0,3}?)"
                    r"\s+(?:-\s+)?v" + _VER)
_WEBPACK = re.compile(r"^!\s*(?P<name>@?[a-z0-9][\w.-]*(?:/[\w.-]+)?)\s+--\s+Copyright.*?--\s+license\s+\((?P<lic>[^)]+)\)",
                      re.S)
_SPDX = re.compile(r"(?i)(?:\b(?:licen[cs]e[sd]?(?:\s+under)?|released\s+under)|\|)\s*(?:the\s+)?\(?"
                   r"(?P<lic>MIT|BSD-[23]-Clause|Apache-2\.0|ISC|MPL-2\.0|0BSD)\b(?!\s+and\b)")
_BUILD_FILE = re.compile(r"^[\s*]*(?P<pkg>[a-z0-9][\w-]*)\.(?:production|development|profiling)(?:\.min)?\.js\s*$", re.M)
_GENERIC_WORDS =re.compile(r"(?i)\s+(?:javascript|js|library|framework|plugin|component|polyfill)\b")
# Banner titles whose npm package name differs from the lower-cased title.
NPM_NAMES = {
    "vue.js": "vue", "angularjs": "angular", "moment.js": "moment", "underscore.js": "underscore",
    "backbone.js": "backbone", "knockout": "knockout", "jquery ui": "jquery-ui", "d3.js": "d3",
    "three.js": "three", "handlebars.js": "handlebars", "require.js": "requirejs", "requirejs": "requirejs",
    "ember.js": "ember-source", "highcharts js": "highcharts", "popper.js": "popper.js", "chart.js": "chart.js",
    "video.js": "video.js", "socket.io": "socket.io-client", "sizzle css selector engine": "sizzle",
    "font awesome free": "@fortawesome/fontawesome-free", "font awesome": "font-awesome", "viewer.js": "viewerjs",
    "html5 shiv": "html5shiv", "sea.js": "seajs", "uri.js": "urijs",
}
_NOT_NAMES = frozenset({"version", "copyright", "license", "licensed", "build", "for", "see", "the", "this", "with",
                        "date", "released", "author", "file"})


def _npm_name(title: str) -> str | None:
    t = " ".join(title.split()).strip(" -:")
    low = t.lower()
    if low in NPM_NAMES:
        return NPM_NAMES[low]
    t = _GENERIC_WORDS.sub("", t).strip()
    low = t.lower()
    if low in NPM_NAMES:
        return NPM_NAMES[low]
    if " " in low or not re.fullmatch(r"@?[a-z0-9][\w.-]*(?:/[\w.-]+)?", low) or low in _NOT_NAMES:
        return None
    return low


def banners(text: str) -> list[tuple[str, str | None, str | None, int, str]]:
    """[(npm name, version, licence, offset, quote)] from the preserved comments of a JS/CSS text."""
    out: list[tuple[str, str | None, str | None, int, str]] = []
    for i, m in enumerate(_COMMENT.finditer(text)):
        if i >= MAX_COMMENTS:
            break
        body = m.group("body")
        if not (body.startswith("!") or "@license" in body or "@preserve" in body):
            continue
        head = "\n".join(body.splitlines()[:4])
        lic_m = _SPDX.search(body)
        lic = lic_m.group("lic") if lic_m else None
        quote = " ".join(head.split())[:160]
        w = _WEBPACK.match(body)
        if w:
            name = _npm_name(w.group("name"))
            if name:
                out.append((name, None, w.group("lic").strip() or lic, m.start(), quote))
            continue
        hit = _LICENSE_TAG.search(head) or _TITLE.search(head)
        if hit:
            build = _BUILD_FILE.search(head, hit.end())  # "@license React v0.20.2 * scheduler.production.min.js"
            name = _npm_name(build.group("pkg") if build else hit.group("name"))
            if name:
                out.append((name, hit.group("ver"), lic, m.start(), quote))
    return out


# A distribution file's own header: "/*! Sea.js 3.0.3 | seajs.org/LICENSE.md */" in sea.js, "layer-v3.1.1" in
# layer.js, "JQuery zTree core v3.5.29" in ztree.js. The "v" and the space may be missing there because the
# file's own name confirms what the words name. Three-part releases only ("2.0" is as likely a licence version).
_HEADER_LEAD = re.compile(r"\A﻿?(?:\s|;|!|[\"']use strict[\"'])*/\*")
_HEADER_OPEN_SOURCE = re.compile(r"(?i)\b(?:MIT|BSD|GPL|LGPL|MPL|Apache)\b[^\n]{0,40}\blicen[cs]e|"
                                 r"\blicen[cs]ed?\b[^\n]{0,60}\b(?:MIT|BSD|GPL|LGPL|MPL|Apache)\b")
_HEADER_RELEASE = r"(?P<ver>\d+\.\d+\.\d+(?:-(?:alpha|beta|rc|pre)\.?\d*|(?:alpha|beta|rc)\d*)?)"
_HEADER_TITLE = re.compile(r"^(?P<title>[A-Za-z][\w.]*(?:[ -][A-Za-z][\w.]*){0,3}?)[ -]+v?" + _HEADER_RELEASE
                           + r"(?![\w.])")
_HEADER_NAME_ONLY = re.compile(r"^(?P<title>[A-Za-z][\w.]{2,40})(?:\s+-\s+.*)?$")
_HEADER_VERSION_ONLY = re.compile(r"^(?:@version\s+|version:?\s+|v)" + _HEADER_RELEASE + r"$", re.I)
_STEM_SUFFIXES = re.compile(r"(?:[.-](?:min|slim|full|bundle|pkgd|pack|debug|all))+$")
_TITLE_FILLER = frozenset({"core", "plugin", "library"})
_JQUERY_UI_MODULE = re.compile(r"jquery-ui-(?:widget|mouse|position|draggable|droppable|resizable|selectable|sortable|"
                               r"accordion|autocomplete|button|datepicker|dialog|menu|progressbar|slider|spinner|"
                               r"tabs|tooltip|effects?(?:-\w+)?)$")
# file names any application gives its own scripts and sheets: a header agreeing with one names no library
_GENERIC_STEMS = frozenset({"app", "admin", "api", "base", "bundle", "chunk", "common", "config", "custom", "global",
                            "index", "init", "login", "main", "runtime", "script", "scripts", "site", "style",
                            "styles", "theme", "util", "utils", "vendor", "web"})


def _stem_key(words: list[str]) -> str:
    """The comparable form of a library's name: letters and digits, without "jQuery" in front and "js" behind."""
    key = re.sub(r"[^a-z0-9]", "", "".join(words).lower())
    key = re.sub(r"^jquery(?=.)", "", key)
    return re.sub(r"(?<=.)js$", "", key)


def header_banner(rel: str, text: str) -> tuple[str, str, str | None, int, str] | None:
    """(npm name, version, licence, offset, quote): the release the header comment of a JS/CSS file states for
    the library the file is named after, or None. The comment must be a kept one (/*!, @license, @preserve) or
    name an open-source licence, and its own words for the name must be the file's name: a vendor's script
    with a version header has neither."""
    base = rel.rsplit("/", 1)[-1].lower()
    stem, dot, ext = base.rpartition(".")
    if not dot or ext not in ("js", "css", "mjs", "cjs"):
        return None
    stem = _STEM_SUFFIXES.sub("", stem)
    want = _stem_key([stem])
    lead = _HEADER_LEAD.match(text)
    if len(want) < 3 or want in _GENERIC_STEMS or lead is None:
        return None
    end = text.find("*/", lead.end())
    body = text[lead.end():end if 0 <= end < lead.end() + 4000 else lead.end() + 1500]
    if not (body.startswith("!") or "@license" in body or "@preserve" in body or _HEADER_OPEN_SOURCE.search(body)):
        return None
    lines = []
    for raw in body.splitlines()[:8]:
        line = re.sub(r"^[\s*!]*(?:@(?:license|preserve)\b)?\s*", "", raw).strip()
        if line:
            lines.append(line)
    named = None  # the name alone on a line, its release on a line of its own ("Plupload - ...", "v2.1.0")
    for line in lines[:4]:
        hit = _HEADER_TITLE.match(line)
        title, version = (hit.group("title"), hit.group("ver")) if hit else (None, None)
        if not hit:
            only = _HEADER_NAME_ONLY.match(line)
            alone = _HEADER_VERSION_ONLY.match(line)
            if only and named is None:
                named = only.group("title")
                continue
            if not alone or named is None:
                continue
            title, version = named, alone.group("ver")
        words = [w for w in re.split(r"[ -]", title) if w.lower() not in _TITLE_FILLER]
        if _stem_key(words) != want:
            continue
        name = "-".join(words).lower()
        name = NPM_NAMES.get(" ".join(words).lower(), NPM_NAMES.get(name, name))
        if _JQUERY_UI_MODULE.match(name):  # jQuery UI's own files are its release, not packages of their own
            name = "jquery-ui"
        lic = _SPDX.search(body)
        return name, version, lic.group("lic") if lic else None, lead.end() - 2, " ".join(line.split())[:160]
    return None


@lru_cache(maxsize=1)
def _js_libs_raw() -> dict:
    return json.loads((Path(__file__).resolve().parents[2] / "data" / "js_libs.json").read_text(encoding="utf-8"))


def _purl_type(name: str) -> str:
    """The package type of a library's purl: npm unless its js_libs.json entry says otherwise (a script that
    was never published as a package, such as Paul Johnston's md5.js)."""
    e = _js_libs_raw().get(name)
    return (e.get("purl_type") if isinstance(e, dict) else None) or "npm"


@lru_cache(maxsize=1)
def _js_libs() -> list[tuple[str, re.Pattern | None, list[re.Pattern], tuple[str, ...], re.Pattern | None]]:
    """(npm name, file name pattern, content patterns, required strings, directory name pattern) from
    data/js_libs.json."""
    raw = _js_libs_raw()
    out = []
    for name, e in raw.items():
        if name.startswith("_"):
            continue
        stems = "|".join(re.escape(s) for s in e.get("file", []))
        fre = re.compile(rf"^(?:{stems})[-._]v?(?P<v>\d+\.\d+(?:\.\d+)?)(?:[-.](?:min|slim|bundle|full|esm|umd|pkgd|pack))*"
                         rf"\.(?:m?js|css)$", re.I) if stems else None
        dirs = "|".join(re.escape(s) for s in e.get("dir", []))
        dre = re.compile(rf"^(?:{dirs})[-_]v?(?P<v>\d+\.\d+(?:\.\d+)?)$", re.I) if dirs else None
        out.append((name, fre, [re.compile(p) for p in e.get("content", [])], tuple(e.get("requires", [])), dre))
    return out


def _constant_matches(text: str) -> dict[str, re.Match]:
    """Each library's content match in ``text``. One constant is one library's: where a library and its companion
    (vue, vue-router) both read the same release literal, it is the companion's, whose name is the more specific."""
    found: dict[str, re.Match] = {}
    for name, _, pats, requires, _ in _js_libs():
        if requires and not all(r in text for r in requires):
            continue
        m = next(filter(None, (p.search(text) for p in pats)), None)
        if m:
            found[name] = m
    literal = {n: m.span("v") for n, m in found.items() if m.groupdict().get("v")}
    return {n: m for n, m in found.items()
            if not any(k.startswith(n + "-") and span == literal.get(n) for k, span in literal.items())}


def library_constants(rel: str, text: str) -> list[tuple[str, str | None, str, int, str]]:
    """[(npm name, version, basis, offset, quote)]: a library named by a versioned file name or by the release
    constant it defines (jquery-1.8.3.min.js; ``$.fn.jquery = "1.8.3"``). A content pattern without a ``v``
    group is text only that library defines (ExplorerCanvas's ``G_vmlCanvasManager = G_vmlCanvasManager_``):
    it names the library without a release. A library its text names without a release takes the release of
    its distribution folder when the entry lists that folder's stem (``dir``: Sencha's "ext-5.0.1/ext-all.js")."""
    out = []
    parts = rel.rsplit("/", 2)
    base = parts[-1]
    parent = parts[-2] if len(parts) > 1 else ""
    found = _constant_matches(text)
    for name, fre, _, _, dre in _js_libs():
        fm = fre.match(base) if fre is not None else None
        const = None
        m = found.get(name)
        if m:
            v = m.groupdict().get("v")
            const = (name, v, "version constant" if v else "identifying text", m.start(),
                     " ".join(m.group(0).split())[:120])
        dm = dre.match(parent) if dre is not None and const and not const[1] else None
        if dm:  # identified by its text, released as the folder says
            const = (name, dm.group("v"), "identifying text and directory name", const[3], f"{parent}/{base}: {const[4]}")
        # the file name's release unless the constant inside states it more fully (jquery-1.8.js defining 1.8.3)
        if fm and not (const and const[1] and const[1].startswith(fm.group("v") + ".")):
            out.append((name, fm.group("v"), "file name", 0, base))
        elif const:
            out.append(const)
    return out


BLOB_READ = 32 << 20
_RIGHTS = re.compile(r"(?i)\bcopyright\b|\(c\)\s*\d{4}|\blicen[cs]ed\b")
BLOB_MIN = 64 << 10  # an image, not a page: a small HTML file is a page of its own, not a blob holding pages
_HTML_PAGE = re.compile(rb"<!DOCTYPE html|<html[\s>]", re.I)


def _blob_web_text(view, node) -> str | None:
    """The text of a firmware blob that embeds its web interface (an RTOS image holding its HTML pages and
    scripts as raw bytes, with no file system: Tenda's eCos images): a file of no known format, not an ELF
    program, that holds an HTML page and a preserved comment. None for anything else."""
    if getattr(node, "fmt", None) not in (None, "data") or not BLOB_MIN <= (node.size or 0) <= BLOB_READ:
        return None
    try:
        data = view.read(node, BLOB_READ)
    except OSError:
        return None
    if b"/*" not in data or not _HTML_PAGE.search(data):
        return None
    return data.decode("latin-1")


def detect_web_assets(view, facts) -> list[Candidate]:
    found: dict[tuple[str, str | None], Candidate] = {}
    # (all files, not only leaves: a decompressed RTOS image whose embedded zlib streams were carved out is not a
    # leaf, and its pages and scripts are raw bytes of its own)
    for node in view.files():
        with item(facts, node.path):
            rel = node.rel or node.path
            if "/node_modules/" in rel or node.meta.get("false_carve"):
                continue
            if ASSET.search(rel) or (rel.lower().endswith(".jar") and getattr(node, "fmt", None) == "text"):
                # (a ".jar" that is text, not a zip, is a renamed script: DrayTek serves "jit-yc.jar", the
                # YUI-compressed JavaScript InfoVis Toolkit, under that name)
                if node.extracted:
                    continue
                try:
                    text = view.read(node, MAX_READ).decode("utf-8", "replace")
                except OSError:
                    continue
            else:
                text = _blob_web_text(view, node)
                if text is None:
                    continue
                rel = ""  # (no file name to read a release from)
            seen_here = {(n, v) for n, v, *_ in banners(text)}
            for name, version, basis, off, quote in library_constants(rel, text):
                if any(n == name and (v == version or (v and version and v.startswith(version + ".")))
                       for n, v in seen_here):
                    continue  # the banner of the same file already said it (or said it more fully)
                key = (name, version)
                ev = Evidence("web-asset:" + basis.replace(" ", "-"), f"{basis} of a bundled web asset",
                              f"{node.path}#0x{off:x}", quote,
                              {"version constant": 0.8, "identifying text and directory name": 0.8,
                               "identifying text": 0.7}.get(basis, 0.6))
                c = found.get(key)
                if c is None:
                    found[key] = Candidate(
                        name=name, version=version, type="library", origin=ORIGIN_OSS, licenses=[],
                        purl_type=_purl_type(name),
                        files=[node.path], evidence=[ev], group_key=f"npm-asset:{name}", owns_files=False,
                        properties={"firmbom:embedded": "true", "firmbom:category": "web"})
                else:
                    if node.path not in c.files:
                        c.files.append(node.path)
                    if len(c.evidence) < 5:
                        c.evidence.append(ev)
            stated = banners(text)
            own = header_banner(rel, text) if rel else None
            if own and not any(n == own[0] for n, *_ in stated):
                stated.append(own)
            for name, version, lic, off, quote in stated:
                if not rel and not lic and not _RIGHTS.search(quote):
                    # in a firmware blob, only a banner that states a licence or copyright: a third-party library carries
                    # one, the vendor's own scripts in the same blob (Tenda's "REasy UI") need not
                    continue
                key = (name, version)
                c = found.get(key)
                ev = Evidence("web-asset:banner", "licence banner preserved in a bundled web asset",
                              f"{node.path}#0x{off:x}", quote, 0.7 if version else 0.5)
                if c is None:
                    found[key] = Candidate(
                        name=name, version=version, type="library", origin=ORIGIN_OSS,
                        licenses=[lic] if lic else [], purl_type="npm", files=[node.path], evidence=[ev],
                        group_key=f"npm-asset:{name}", owns_files=False,
                        properties={"firmbom:embedded": "true", "firmbom:category": "web"})
                else:
                    if node.path not in c.files:
                        c.files.append(node.path)
                    if len(c.evidence) < 5:
                        c.evidence.append(ev)
    return [found[k] for k in sorted(found, key=lambda k: (k[0], k[1] or ""))]


DETECTORS = [detect_web_assets]
