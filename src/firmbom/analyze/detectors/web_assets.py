"""Front-end libraries bundled into web assets, by their licence banners.

Minifiers keep "/*! ... */" and "@license" comments, and webpack moves them into "<bundle>.LICENSE.txt",
so a vendored or bundled library still names itself there::

    /*! jQuery v3.6.0 | (c) OpenJS Foundation and other contributors | jquery.org/license */
    /** @license React v17.0.2
    /*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): ...

Only those preserved comments are read, only in .js/.mjs/.cjs/.css files and webpack licence files, and only
outside node_modules (an installed npm package is identified by its package.json). Names map to npm
package names (lower case, a few well-known renames).
"""

from __future__ import annotations

import re

from ...model import ORIGIN_OSS, Candidate, Evidence

ASSET = re.compile(r"\.(?:m?js|cjs|css)$|\.(?:m?js|css)\.LICENSE(?:\.txt)?$", re.I)
MAX_READ = 4 << 20
MAX_COMMENTS = 400

_COMMENT = re.compile(r"/\*(?P<body>[!*].{0,800}?)\*/", re.S)
_LICENSE_TAG = re.compile(r"@license\s+(?P<name>[A-Za-z@][\w.@/-]*)\s+v?(?P<ver>\d+\.\d+(?:\.\d+)?(?:-[\w.]+)?)\b")
_TITLE = re.compile(r"^[\s*!]*(?:@(?:license|preserve)\s+)?(?P<name>[A-Za-z@][\w.@/-]*(?:\s+[A-Za-z][\w.-]*){0,3}?)"
                    r"\s+(?:-\s+)?v(?P<ver>\d+\.\d+(?:\.\d+)?(?:-[\w.]+)?)\b")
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


def detect_web_assets(view, facts) -> list[Candidate]:
    found: dict[tuple[str, str | None], Candidate] = {}
    for node in view.leaf_files():
        rel = node.rel or node.path
        if not ASSET.search(rel) or "/node_modules/" in rel:
            continue
        try:
            text = view.read(node, MAX_READ).decode("utf-8", "replace")
        except OSError:
            continue
        for name, version, lic, off, quote in banners(text):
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
