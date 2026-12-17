"""npm packages named by the module paths a bundler keeps in a bundled JavaScript file.

esbuild writes a comment before each module it inlines ("// node_modules/lodash/lodash.js"), and webpack's
development output names each module by a quoted id ("./node_modules/react/index.js": ...). A bundle that
keeps these names ships the package even when no package.json and no licence banner survive. The version
is not in those markers, so the component has none, unless a licence banner of the same file names the same
package: then web_assets reports it with its version and nothing is reported here.
"""

from __future__ import annotations

import re

from ...model import ORIGIN_UNKNOWN, Candidate, Evidence
from .web_assets import banners
from ._util import item

JS = re.compile(r"\.(?:m?js|cjs)$")
MAX_READ = 4 << 20
_ESBUILD = re.compile(r"^// node_modules/((?:@[\w.-]+/)?[\w.-]+)/", re.M)
_WEBPACK = re.compile(r'"\./node_modules/((?:@[\w.-]+/)?[\w.-]+)/[^"\n]*":')


def detect_js_bundle_modules(view, facts) -> list[Candidate]:
    found: dict[str, Candidate] = {}
    for node in view.leaf_files():
        with item(facts, node.path):
            rel = node.rel or node.path
            if not JS.search(rel) or "/node_modules/" in rel:
                continue
            try:
                text = view.read(node, MAX_READ).decode("utf-8", "replace")
            except OSError:
                continue
            names = set(_ESBUILD.findall(text)) | set(_WEBPACK.findall(text))
            if not names:
                continue
            banned = {name for name, *_ in banners(text)}  # a banner of this file gives the version: web_assets
            for name in sorted(names - banned):
                c = found.get(name)
                if c is None:
                    ev = Evidence("web-asset:module-path", "module path kept by a bundler in a JavaScript file",
                                  node.path, f"// node_modules/{name}/", 0.5)
                    found[name] = Candidate(
                        name=name, version=None, type="library", origin=ORIGIN_UNKNOWN, licenses=[],
                        purl_type="npm", files=[node.path], evidence=[ev], group_key=f"npm-asset:{name}",
                        owns_files=False, properties={"firmbom:embedded": "true", "firmbom:category": "web"})
                elif node.path not in c.files:
                    c.files.append(node.path)
    return [found[k] for k in sorted(found)]


DETECTORS = [detect_js_bundle_modules]
