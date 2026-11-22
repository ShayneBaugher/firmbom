"""Language ecosystems found in leaf files: Python, npm, Maven (pom.properties and jar manifests).

Walks ``view.leaf_files()`` by path pattern. Jar and apk members appear as
``<archive>.jar/META-INF/...`` because the engine unpacks zips, so a jar's own file node is the
owner of its metadata.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import posixpath

from ...model import Candidate, Evidence, Node
from ._util import SMALL_LIMIT, classify_origin, parse_kv, parse_paragraphs

log = logging.getLogger("firmbom.detect.lang")

MAX_RECORD_ROWS = 100_000


def detect_lang(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    index: dict[str, Node] | None = None
    pom_jars: set[str] = set()
    manifests: list[Node] = []

    def paths() -> dict[str, Node]:
        nonlocal index
        if index is None:
            index = {n.path: n for n in view.tree.nodes if n.kind in ("file", "symlink")}
        return index

    for node in view.leaf_files():
        path = node.path
        try:
            if path.endswith("/METADATA") and ".dist-info/" in path:
                c = _python(view, node, paths(), dist_info=True)
            elif path.endswith("/PKG-INFO") and ".egg-info/" in path:
                c = _python(view, node, paths(), dist_info=False)
            elif path.endswith("/package.json"):
                c = _npm(view, node)
            elif path.endswith("/pom.properties") and "/META-INF/maven/" in path:
                c = _maven_pom(view, node, paths())
                if c is not None and _jar_of(path):
                    pom_jars.add(_jar_of(path))  # type: ignore[arg-type]
            elif path.endswith("/META-INF/MANIFEST.MF") and _jar_of(path):
                manifests.append(node)
                continue
            else:
                continue
        except Exception:  # noqa: BLE001 - one bad file must not stop the others
            log.debug("skipping %s", path, exc_info=True)
            continue
        if c is not None:
            out.append(c)

    for node in manifests:
        try:
            jar = _jar_of(node.path)
            if jar in pom_jars:  # the pom.properties of the same jar already gave a better identity
                continue
            c = _manifest(view, node, jar, paths())
            if c is not None:
                out.append(c)
        except Exception:  # noqa: BLE001
            log.debug("skipping manifest %s", node.path, exc_info=True)
    return out


DETECTORS = [detect_lang]


def _jar_of(path: str) -> str | None:
    i = path.find(".jar/")
    return path[: i + 4] if i >= 0 else None


def _text(view, node: Node, limit: int = SMALL_LIMIT) -> str:
    return view.read(node, limit).decode("utf-8", "replace")


def _candidate(*, name: str, version: str | None, purl_type: str, namespace: str | None, supplier: str | None,
               licenses: list[str], method: str, location: str, quote: str, files: list[str] | None = None,
               owns: bool = False, ctype: str = "library", confidence: float = 0.9) -> Candidate:
    lic = [x for x in licenses if x]
    key = f"{namespace + '/' if namespace else ''}{name}@{version}"
    return Candidate(
        name=name,
        version=version or None,
        type=ctype,
        supplier=supplier or None,
        origin=classify_origin(lic),
        licenses=lic,
        purl_type=purl_type,
        namespace=namespace,
        files=list(files or []),
        evidence=[Evidence(method=method, detail=f"{name} {version or ''} from {location}".strip(),
                           location=location, quote=quote, confidence=confidence)],
        group_key=f"pkg:{purl_type}:{key}",
        owns_files=owns,
    )


# --- Python ----------------------------------------------------------------------------

def _python(view, node: Node, index: dict[str, Node], dist_info: bool) -> Candidate | None:
    paras = parse_paragraphs(_text(view, node))
    if not paras:
        return None
    head = paras[0]
    name = head.get("Name", "").strip()
    if not name:
        return None
    version = head.get("Version", "").strip() or None
    lic = head.get("License-Expression", "") or head.get("License", "")
    if lic.strip().upper() in ("UNKNOWN", ""):
        lic = ""
    supplier = head.get("Author", "") or None
    files: list[str] = []
    owns = False
    if dist_info:
        dist_dir = posixpath.dirname(node.path)
        base = posixpath.dirname(dist_dir)  # site-packages
        rec = index.get(dist_dir + "/RECORD")
        if rec is not None:
            owns = True
            files = _record_files(view, rec, base, index)
            if node.path not in files:
                files.insert(0, node.path)
    quote = f"Name: {name}\nVersion: {version or ''}"
    return _candidate(
        name=name, version=version, purl_type="pypi", namespace=None, supplier=supplier,
        licenses=[lic] if lic else [], method="package-metadata:pypi", location=node.path, quote=quote,
        files=files, owns=owns,
    )


def _record_files(view, rec: Node, base: str, index: dict[str, Node]) -> list[str]:
    out: list[str] = []
    text = _text(view, rec, 64 << 20)
    for i, row in enumerate(csv.reader(io.StringIO(text))):
        if i >= MAX_RECORD_ROWS:
            break
        if not row or not row[0].strip():
            continue
        p = posixpath.normpath(posixpath.join(base, row[0].strip()))
        n = index.get(p)
        if n is not None and n.kind == "file" and p not in out:
            out.append(n.path)
    return out


# --- npm -------------------------------------------------------------------------------

def _npm(view, node: Node) -> Candidate | None:
    in_modules = "/node_modules/" in node.path
    try:
        data = json.loads(_text(view, node, 2 << 20))
    except (ValueError, UnicodeError):
        return None
    if not isinstance(data, dict):
        return None
    name = data.get("name")
    version = data.get("version")
    if not isinstance(name, str) or not name.strip():
        return None
    if not in_modules and not isinstance(version, str):
        return None  # a stray package.json outside node_modules needs both name and version
    lic = _npm_license(data)
    author = data.get("author")
    supplier = author.get("name") if isinstance(author, dict) else author if isinstance(author, str) else None
    return _candidate(
        name=name.strip(), version=version if isinstance(version, str) else None, purl_type="npm", namespace=None,
        supplier=supplier if isinstance(supplier, str) else None, licenses=lic,
        method="package-metadata:npm", location=node.path,
        quote=f'"name": "{name}"' + (f', "version": "{version}"' if isinstance(version, str) else ""),
    )


def _npm_license(data: dict) -> list[str]:
    lic = data.get("license")
    if isinstance(lic, dict):
        lic = lic.get("type")
    if isinstance(lic, str):
        return [lic]
    out = []
    for item in data.get("licenses") or []:
        if isinstance(item, dict) and isinstance(item.get("type"), str):
            out.append(item["type"])
    return out


# --- Maven -----------------------------------------------------------------------------

def _maven_pom(view, node: Node, index: dict[str, Node]) -> Candidate | None:
    props = parse_kv(_text(view, node))
    group, artifact, version = props.get("groupId"), props.get("artifactId"), props.get("version")
    if not artifact:
        return None
    jar = _jar_of(node.path)
    files = []
    if jar and jar in index:
        files = [jar]
    return _candidate(
        name=artifact, version=version, purl_type="maven", namespace=group or None, supplier=None,
        licenses=[], method="package-metadata:maven-pom", location=node.path,
        quote=f"groupId={group or ''}\nartifactId={artifact}\nversion={version or ''}",
        files=files, owns=bool(files), ctype="library",
    )


def _manifest(view, node: Node, jar: str | None, index: dict[str, Node]) -> Candidate | None:
    paras = parse_paragraphs(_text(view, node))
    if not paras:
        return None
    head = paras[0]
    bsn = head.get("Bundle-SymbolicName", "").split(";")[0].strip()
    title = head.get("Implementation-Title", "").strip()
    version = head.get("Implementation-Version", "").strip() or head.get("Bundle-Version", "").strip() or None
    name = bsn or title or (posixpath.basename(jar)[:-4] if jar else "")
    if not name:
        return None
    files = [jar] if jar and jar in index else []
    quote_keys = [k for k in ("Implementation-Title", "Implementation-Version", "Implementation-Vendor",
                              "Bundle-SymbolicName", "Bundle-Version") if head.get(k)]
    quote = "\n".join(f"{k}: {head[k]}" for k in quote_keys)
    return _candidate(
        name=name, version=version, purl_type="maven", namespace=None,
        supplier=head.get("Implementation-Vendor") or None, licenses=[],
        method="package-metadata:jar-manifest", location=node.path, quote=quote,
        files=files, owns=bool(files), ctype="library", confidence=0.8,
    )
