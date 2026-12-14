"""iOS app bundles and frameworks from their Info.plist (XML or binary).

* ``<x>.app/Info.plist``: the application. Named by CFBundleIdentifier (as Android names an APK by its
  package), versioned by CFBundleShortVersionString, falling back to CFBundleVersion; CFBundleDisplayName
  (or CFBundleName) is kept as the label.
* ``<x>.framework/Info.plist``: an embedded framework (CocoaPods, Swift Package Manager and Carthage all
  ship them). Named by the framework's own name, since bundle ids are often generic vendor prefixes.
* ``<x>.appex/Info.plist`` (app extensions) is read like an application.

Plists that do not parse, or lack the identifying keys, add nothing. Mac ``Contents/Info.plist`` bundles
are not matched.
"""

from __future__ import annotations

import logging
import re

from ...model import ORIGIN_UNKNOWN, Candidate, Evidence
from ..mobileprovision import MAX_PROFILE as MAX_PROVISION
from ..mobileprovision import provision_facts
from ..plist import MAX_DOCUMENT, parse_plist

log = logging.getLogger("firmbom.detect.ios")

BUNDLE_PLIST = re.compile(r"(?:^|/)([^/]+)\.(app|appex|framework)/Info\.plist$")
MAX_PLIST = MAX_DOCUMENT


def _text(v: object) -> str | None:
    """A plist string that holds something; numbers and blanks are absent."""
    if isinstance(v, str) and v.strip():
        return v.strip()
    return None


def _fairplay(mf: dict | None) -> bool:
    """True when a Mach-O file, or any slice of a fat one, has its code encrypted (LC_ENCRYPTION_INFO cryptid 1)."""
    if not isinstance(mf, dict):
        return False
    slices = mf.get("archs") if mf.get("fat") else [mf]
    if not isinstance(slices, list):
        return False
    for s in slices:
        enc = s.get("encryption") if isinstance(s, dict) else None
        if isinstance(enc, dict) and enc.get("cryptid") == 1:
            return True
    return False


MAX_ENTITLEMENT_TEXT = 4000

# Where a framework came from: the dependency manager's build layout, checked after the bundle identifier
_ECOSYSTEM_PATHS = (("carthage", "/Carthage/Build/"), ("spm", "/checkouts/"), ("spm", "/.build/"),
                    ("spm", "/SourcePackages/"), ("cocoapods", "/Pods/"))


def _ecosystem(path: str, bundle_id: str | None) -> str | None:
    """cocoapods for the org.cocoapods.* identifiers CocoaPods writes; otherwise the build layout names the
    manager (Carthage/Build, SwiftPM checkouts and .build, Xcode SourcePackages, Pods). None when neither says."""
    if bundle_id and bundle_id.startswith("org.cocoapods."):
        return "cocoapods"
    for eco, marker in _ECOSYSTEM_PATHS:
        if marker in path:
            return eco
    return None


_PACKAGE_PRODUCT = re.compile(r"(.+?)_[0-9A-F]{16}_PackageProduct")
_OPENSSL_BANNER = re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]?) \d{1,2} [A-Z][a-z]{2} \d{4}")
MAX_WRAPPED_BINARY = 32 << 20


def _wrapped_release(view, binary, bundle_id: str | None, stem: str) -> str | None:
    """The release a framework that merely wraps a C library states in the library's own banner (OpenSSL)."""
    if binary is None or not (stem == "OpenSSL" or (bundle_id or "").endswith(".OpenSSL")):
        return None
    try:
        m = _OPENSSL_BANNER.search(view.read(binary, MAX_WRAPPED_BINARY))
    except OSError:
        return None
    return m.group(1).decode() if m else None


def _entitlements_of(mf: dict | None) -> dict | None:
    """The entitlements of a thin Mach-O file or of its first fat slice that has a signature with entitlements."""
    if not isinstance(mf, dict):
        return None
    slices = mf.get("archs") if mf.get("fat") else [mf]
    if not isinstance(slices, list):
        return None
    for s in slices:
        ents = s.get("entitlements") if isinstance(s, dict) else None
        if isinstance(ents, dict):
            return ents
    return None


def _bundle(view, node, facts, by_path: dict) -> Candidate | None:
    m = BUNDLE_PLIST.search(node.path)
    if m is None:
        return None
    stem, kind = m.group(1), m.group(2)
    doc = parse_plist(view.read(node, MAX_PLIST))
    if not isinstance(doc, dict):
        return None
    short = _text(doc.get("CFBundleShortVersionString"))
    build = _text(doc.get("CFBundleVersion"))
    version = short or build
    bundle_id = _text(doc.get("CFBundleIdentifier"))
    label = _text(doc.get("CFBundleDisplayName")) or _text(doc.get("CFBundleName"))
    min_os = _text(doc.get("MinimumOSVersion"))
    props: dict[str, str] = {}
    if bundle_id:
        props["firmbom:bundle_id"] = bundle_id
    if build and build != version:
        props["firmbom:build"] = build
    if min_os:
        props["firmbom:minimum_os"] = min_os
    files = [node.path]  # the plist, and the bundle's own executable: it is this component's code
    exe = _text(doc.get("CFBundleExecutable"))
    if exe and "/" not in exe:
        binary = by_path.get(f"{node.path[: -len('/Info.plist')]}/{exe}")
        if binary is not None and kind != "framework":
            files.append(binary.path)
        mf = facts.macho(binary) if binary is not None else None
        if _fairplay(mf):
            # the code is encrypted: its components and symbols cannot be read from this image
            props["firmbom:fairplay_encrypted"] = "true"
        ents = _entitlements_of(mf)
        if ents:
            props["firmbom:entitlements"] = ",".join(sorted(ents))[:MAX_ENTITLEMENT_TEXT]
            if ents.get("get-task-allow") is True:
                props["firmbom:get_task_allow"] = "true"  # a debug build: the process accepts debuggers
    if kind in ("app", "appex"):
        prov = by_path.get(f"{node.path[: -len('/Info.plist')]}/embedded.mobileprovision")
        if prov is not None and (prov.size or 0) <= MAX_PROVISION:
            try:
                props.update(provision_facts(view.read(prov, MAX_PROVISION)) or {})
            except (OSError, ValueError):
                log.debug("unreadable provisioning profile %s", prov.path)
    if kind == "framework":
        # no version in the plist: the framework binary's install name carries the library's current version
        binary = by_path.get(f"{node.path[: -len('/Info.plist')]}/{stem}")
        mf = facts.macho(binary) if binary is not None else None
        if binary is not None:
            files.append(binary.path)
        dylib = mf.get("dylib_id") if isinstance(mf, dict) else None
        if version is None and isinstance(dylib, dict) and isinstance(dylib.get("current_version"), str):
            version = dylib["current_version"]
        eco = _ecosystem(node.path, bundle_id)
        if eco:
            props["firmbom:ecosystem"] = eco
        banner = _wrapped_release(view, binary, bundle_id, stem)
        if banner:
            # the Swift package that wraps a C library numbers its own releases (OpenSSL.framework "3.6.2000"
            # wraps OpenSSL 3.6.2): the library's own banner is the release
            if version and version != banner:
                props["firmbom:bundle_version"] = version
            version = banner
        product = _PACKAGE_PRODUCT.fullmatch(stem)
        if product:
            # SwiftPM's dynamic product framework "KeychainAccess_<hash>_PackageProduct" is stamped with the
            # app's version number, not the package's release
            if version:
                props["firmbom:bundle_version"] = version
            version = None
            stem = product.group(1)
            props["firmbom:swiftpm_product"] = "true"
        if not bundle_id and not version:
            return None
        return Candidate(
            name=stem, version=version, type="library", origin=ORIGIN_UNKNOWN, purl_type="generic",
            namespace="ios", files=files, owns_files=True,
            # the same framework at the same release in the app and in its extensions (or inside a nested app) is
            # one component with all its copies; a different release is another one
            group_key=f"ios-framework:{bundle_id or stem}:{version or ''}",
            evidence=[Evidence(method="package-metadata:ios-plist",
                               detail="Info.plist of an embedded framework",
                               location=node.path, quote=f"{stem}.framework "
                               f"{bundle_id or ''} {version or ''}".strip(), confidence=0.85)],
            properties=props,
        )
    if not bundle_id:
        return None  # an app without an identifier is not named
    if label:
        props["firmbom:label"] = label
    return Candidate(
        name=bundle_id, version=version, type="application",
        origin=ORIGIN_UNKNOWN, purl_type="generic", namespace="ios", files=files, owns_files=True,
        group_key=f"ios-app:{bundle_id}",
        evidence=[Evidence(method="package-metadata:ios-plist",
                           detail=f"Info.plist of {stem}.{kind}", location=node.path,
                           quote=f"CFBundleIdentifier={bundle_id}"
                           + (f" CFBundleShortVersionString={short}" if short else "")
                           + (f" CFBundleVersion={build}" if build else ""),
                           confidence=0.9)],
        properties=props,
    )


def detect_ios_meta(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    leaves = list(view.leaf_files())
    by_path = {n.path: n for n in leaves}
    for node in leaves:
        if not node.path.endswith("/Info.plist"):
            continue
        try:
            c = _bundle(view, node, facts, by_path)
        except ValueError:
            log.debug("skipping %s: not a usable property list", node.path)
            continue
        except Exception:  # noqa: BLE001 - one bad plist must not end the scan
            log.debug("skipping %s", node.path, exc_info=True)
            continue
        if c is not None:
            out.append(c)
    return out


DETECTORS = [detect_ios_meta]
