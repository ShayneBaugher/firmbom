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

from ...model import ORIGIN_OSS, ORIGIN_UNKNOWN, Candidate, Evidence
from ...core import dex
from ._util import classify_origin, item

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


# AndroidX kept the "android.support.v4" names for classes that other code (AIDL stubs, Parcelizers, the media
# session API) still refers to by them: androidx.core carries INotificationSideChannel, ResultReceiver, the
# *Parcelizer classes, androidx.media the whole media package. They are not the old support-v4 library.
_ANDROIDX_V4_NAMES = re.compile(
    r"^android/support/v4/(?:app/(?:INotificationSideChannel|RemoteActionCompatParcelizer)"
    r"|graphics/drawable/IconCompatParcelizer|os/(?:IResultReceiver2?|ResultReceiver)|media/)")


def _count(paths) -> dict[tuple[int, bool], list[str]]:
    hits: dict[tuple[int, bool], list[str]] = {}
    for p in paths:
        if _ANDROIDX_V4_NAMES.match(p):
            continue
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
            name=e.get("name") or e["artifact"], version=version, type="library", supplier=e.get("supplier") or None,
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


# A library whose classes R8 renamed away can still state its release in a string constant: OkHttp's user
# agent ("okhttp/5.3.2"). (artifact, group, supplier, pattern over the string pool)
_STRING_ONLY = (
    ("okhttp", "com.squareup.okhttp3", "Square, Inc.", re.compile(r"^okhttp/(\d+\.\d+\.\d+(?:-[\w.]+)?)$")),
    ("media3-common", "androidx.media3", "Google LLC",
     re.compile(r"\[AndroidXMedia3/(\d+\.\d+\.\d+(?:-[\w.]+)?)\]")),
    # Retrofit's parameter check for @Url (no release anywhere in it)
    ("retrofit", "com.squareup.retrofit2", "Square, Inc.",
     re.compile(r"@Url must be okhttp3\.HttpUrl, String, java\.net\.URI, or android\.net\.Uri type")),
)


def _string_only(container: str, pool: list[str], have: set[str]) -> list[Candidate]:
    out = []
    for artifact, group, supplier, rx in _STRING_ONLY:
        if artifact in have or (artifact == "media3-common" and "media3-exoplayer" in have):
            continue
        for s in pool:
            m = rx.search(s)
            if m:
                out.append(Candidate(
                    name=artifact, version=m.group(1) if m.re.groups else None, type="library", supplier=supplier,
                    origin=ORIGIN_OSS,
                    licenses=["Apache-2.0"], purl_type="maven", namespace=group, files=[container], owns_files=False,
                    group_key=f"pkg:maven:{group}/{artifact}",
                    evidence=[Evidence("java-strings:dex", f"release string {s!r} in the DEX string pool "
                                       "(the library's classes are renamed)", container, s, 0.75)],
                    properties={"firmbom:version_basis": "dex-string"}))
                break
    return out


# AboutLibraries (and the Google OSS licences plugin) write the app's dependency list into a JSON resource:
# {"libraries": [{"uniqueId": "group:artifact", "artifactVersion": "1.2.3", ...}]}. It lists test and build
# dependencies too, so it only states the release of a library whose classes the DEX defines.
MAX_MANIFEST = 8 << 20


def _manifest_versions(view) -> dict[str, dict[str, str]]:
    """apk path -> {"group:artifact": version} from AboutLibraries JSON resources inside each APK."""
    out: dict[str, dict[str, str]] = {}
    for n in view.leaf_files():
        p = n.path
        if ".apk/" not in p or not p.lower().endswith(".json") or not (2048 <= (n.size or 0) <= MAX_MANIFEST):
            continue
        try:
            raw = view.read(n, MAX_MANIFEST)
            if b'"artifactVersion"' not in raw or b'"uniqueId"' not in raw:
                continue
            libs = json.loads(raw.decode("utf-8", "replace")).get("libraries")
        except (OSError, ValueError, AttributeError):
            continue
        versions = {}
        for lib in libs if isinstance(libs, list) else []:
            uid, ver = (lib.get("uniqueId"), lib.get("artifactVersion")) if isinstance(lib, dict) else (None, None)
            if isinstance(uid, str) and ":" in uid and isinstance(ver, str) and ver.strip():
                versions[uid] = ver.strip()
        if versions:
            out.setdefault(p[: p.find(".apk/") + 4], {}).update(versions)
    return out


def _with_manifest_versions(found: list[Candidate], container: str, manifests: dict[str, dict[str, str]]):
    apk = container[: container.find(".apk/") + 4] if ".apk/" in container else None
    table = manifests.get(apk or "")
    if not table:
        return found
    for c in found:
        if c.version:
            continue
        group = (c.group_key or "").removeprefix("pkg:maven:").partition("/")[0]
        for uid, ver in table.items():
            g, _, a = uid.partition(":")
            base = _artifact_of(c)
            if g == group and a.startswith(base):
                c.version = ver
                c.properties["firmbom:version_basis"] = "aboutlibraries"
                c.evidence.append(Evidence("package-metadata:aboutlibraries", f"{uid} {ver} in the app's AboutLibraries data",
                                           container, f"{uid}={ver}", 0.8))
                break
    return found


def _artifact_of(c: Candidate) -> str:
    gk = c.group_key or ""
    return gk.rpartition("/")[2] or c.name


def detect_java_classes(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    seen: set[str] = set()
    jars: dict[str, list[str]] = {}
    manifests = _manifest_versions(view)
    for n in view.leaf_files():
        with item(facts, n.path):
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
                pool = dex.strings(buf)
                found = _candidates(n.path, "dex", hits, pool) if hits else []
                found.extend(_string_only(n.path, pool, {c.name for c in found}))
                out.extend(_with_manifest_versions(found, n.path, manifests))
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
