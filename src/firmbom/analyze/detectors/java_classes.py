"""Java/Kotlin libraries compiled into DEX files and jars, identified by the packages of the classes defined.

Android apps (and AOSP framework jars) carry their libraries as classes inside classes*.dex, with no build
metadata left: OkHttp is the ``okhttp3/`` classes, Bouncy Castle ``org/bouncycastle/``. The prefix table is
data (``data/java_packages.json``: package prefix -> Maven coordinates, licence, supplier, optional
version pattern over the DEX string pool). Jars without a pom contribute their ``.class`` member paths.

A library is reported when at least MIN_CLASSES of its classes are defined. Relocated (shaded) copies
("com/acme/shaded/com/google/gson/") match multi-segment prefixes after any package boundary and are marked
``firmbom:relocated``.
"""

from __future__ import annotations

import json
import posixpath
import re
from functools import lru_cache
from pathlib import Path

from ...model import ORIGIN_UNKNOWN, Candidate, Evidence
from .. import dex
from ._util import classify_origin

DATA = Path(__file__).resolve().parent.parent.parent / "data" / "java_packages.json"
MIN_CLASSES = 2
MAX_DEX = 128 << 20


@lru_cache(maxsize=1)
def _table() -> tuple[list[dict], dict[str, int]]:
    entries = json.loads(DATA.read_text(encoding="utf-8"))
    for e in entries:
        if e.get("version_pattern"):
            e["_vrx"] = re.compile(e["version_pattern"])
    index = {e["prefix"]: i for i, e in enumerate(entries)}
    return entries, index


_MULTI_RELEASE = re.compile(r"^META-INF/versions/\d+/")


def match_package(path: str) -> tuple[int, bool] | None:
    """Table index for a class path ("okhttp3/internal/Util"): the longest prefix at the start, else the
    longest multi-segment prefix after a package boundary (relocated copy)."""
    entries, index = _table()
    # a multi-release jar keeps per-Java-version copies under META-INF/versions/<n>/: the same package, not moved
    path = _MULTI_RELEASE.sub("", path, count=1)
    parts = path.split("/")[:-1]
    best = None
    for j in range(len(parts), 0, -1):
        i = index.get("/".join(parts[:j]) + "/")
        if i is not None:
            return i, False
    for start in range(1, len(parts)):
        for j in range(len(parts), start + 1, -1):  # at least two segments
            i = index.get("/".join(parts[start:j]) + "/")
            if i is not None and (best is None or j - start > best[1]):
                best = (i, j - start)
        if best:
            return best[0], True
    return None


def _count(paths) -> dict[tuple[int, bool], list[str]]:
    hits: dict[tuple[int, bool], list[str]] = {}
    for p in paths:
        m = match_package(p)
        if m is not None:
            hits.setdefault(m, []).append(p)
    return hits


def _candidates(container: str, kind: str, hits: dict[tuple[int, bool], list[str]],
                pool: list[str] | None) -> list[Candidate]:
    entries, _ = _table()
    merged: dict[int, tuple[list[str], bool]] = {}
    for (i, relocated), classes in hits.items():
        prev, rel = merged.get(i, ([], True))
        merged[i] = (prev + classes, rel and relocated)
    out = []
    for i in sorted(merged):
        classes, relocated = merged[i]
        if len(classes) < MIN_CLASSES:
            continue
        e = entries[i]
        version = None
        rx = e.get("_vrx")
        if rx is not None and pool:
            for s in pool:
                m = rx.search(s)
                if m:
                    version = m.group(1)
                    break
        lic = [e["license"]] if e.get("license") else []
        origin = e.get("origin") or classify_origin(lic) or ORIGIN_UNKNOWN
        props = {"firmbom:java_classes": str(len(classes)), "firmbom:java_package": e["prefix"].rstrip("/")}
        if relocated:
            props["firmbom:relocated"] = "true"
        purl_type = e.get("purl_type") or "maven"
        sample = sorted(classes)[0]
        out.append(Candidate(
            name=e["artifact"], version=version, type="library", supplier=e.get("supplier") or None,
            origin=origin, licenses=lic, purl_type=purl_type,
            namespace=e["group"] if purl_type == "maven" else None, cpe=e.get("cpe") or None,
            files=[container], owns_files=False, group_key=f"pkg:maven:{e['group']}/{e['artifact']}",
            evidence=[Evidence(f"java-classes:{kind}", f"{len(classes)} classes defined under {e['prefix']}",
                               container, sample, 0.8 if not relocated else 0.7)],
            properties=props))
    return out


def _jar_of(path: str) -> str | None:
    i = path.find(".jar/")
    return path[: i + 4] if i >= 0 else None


def detect_java_classes(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    seen: set[str] = set()
    jars: dict[str, list[str]] = {}
    for n in view.leaf_files():
        if n.fmt == "dex" or (n.path.endswith(".dex") and (n.size or 0) >= 0x70):
            if not n.sha256 or n.sha256 in seen or (n.size or 0) > MAX_DEX:
                continue
            seen.add(n.sha256)
            try:
                buf = view.read(n, MAX_DEX)
            except OSError:
                continue
            classes = [d[1:-1] for d in dex.defined_classes(buf) if d.startswith("L") and d.endswith(";")]
            hits = _count(classes)
            if not hits:
                continue
            entries, _ = _table()
            need_pool = any(entries[i].get("_vrx") is not None for i, _r in hits)
            out.extend(_candidates(n.path, "dex", hits, dex.strings(buf) if need_pool else None))
        elif n.path.endswith(".class"):
            jar = _jar_of(n.path)
            if jar:
                jars.setdefault(jar, []).append(n.path[len(jar) + 1:-6])
    for jar in sorted(jars):
        hits = _count(jars[jar])
        if hits:
            out.extend(_candidates(jar, "jar", hits, None))
    return out


DETECTORS = [detect_java_classes]
