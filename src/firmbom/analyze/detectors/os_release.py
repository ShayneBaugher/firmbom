"""Operating system, distribution, build and device identity per filesystem root.

Sources: os-release (authoritative), openwrt_release, lsb-release, the distro version files,
Yocto /etc/build, Android build.prop, and QNX markers. Weaker sources only add evidence to an
identity found elsewhere in the same root; /etc/issue is used only when nothing else identifies
the root (low confidence). Versions are taken only from text that states them.
"""

from __future__ import annotations

import logging
import re

from ...model import ORIGIN_OSS, ORIGIN_PROPRIETARY, ORIGIN_UNKNOWN, Candidate, Evidence
from ._util import SMALL_LIMIT, detection_roots, is_file, location, node_at, parse_kv, read_text

_LAYER_LINE = re.compile(r"^\s*(meta[\w.-]*|[\w.-]+-layer|poky|openembedded-core)\s*=\s*(\S+:\S+)(?:\s+--\s*(modified))?",
                         re.M)


def yocto_layers(text: str) -> list[tuple[str, str]]:
    """Layer Revisions of a Yocto buildinfo: 'meta-poky = kirkstone:4f2b... -- modified'."""
    return [(m.group(1), m.group(2) + (" (modified)" if m.group(3) else "")) for m in _LAYER_LINE.finditer(text)]

log = logging.getLogger("firmbom.detect.os")

OS_RELEASE_PATHS = ("/etc/os-release", "/usr/lib/os-release")
ANDROID_PROP_FILES = ("/system/build.prop", "/build.prop", "/vendor/build.prop",
                      "/product/etc/build.prop", "/system/etc/prop.default")

DISTRO_PURL = {"debian": "deb", "ubuntu": "deb", "openwrt": "opkg", "alpine": "apk",
               "fedora": "rpm", "rhel": "rpm", "centos": "rpm", "suse": "rpm", "opensuse": "rpm"}
OS_CPE = {"openwrt": "openwrt:openwrt", "debian": "debian:debian_linux", "ubuntu": "canonical:ubuntu_linux",
          "buildroot": "buildroot:buildroot", "yocto": "yoctoproject:yocto", "alpine": "alpinelinux:alpine_linux",
          "fedora": "fedoraproject:fedora", "rhel": "redhat:enterprise_linux", "centos": "centos:centos",
          "android": "google:android", "qnx-neutrino": "blackberry:qnx_neutrino_rtos"}
ALIASES = {"poky": "yocto"}
# Distributions that are themselves open-source projects.
OSS_DISTROS = {"openwrt", "debian", "ubuntu", "buildroot", "yocto", "alpine", "fedora", "centos", "opensuse",
               "arch", "archarm", "gentoo", "raspbian", "lede", "android", "linuxmint", "rocky", "almalinux"}
QNX_VERSION_RE = re.compile(r"QNX\s+Neutrino\s+(\d+(?:\.\d+)+)", re.I)
# libc soname per QNX SDP release (QNX 8.0/7.1 build-file docs; 6.x kept libc.so.3)
QNX_LIBC_SERIES = {"libc.so.3": "6", "libc.so.4": "7.0", "libc.so.5": "7.1", "libc.so.6": "8.0"}


def detect_os(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for root in detection_roots(view):
        for fn in (_os_root, _android, _qnx):
            try:
                out.extend(fn(root))
            except Exception:  # noqa: BLE001
                log.exception("%s failed on %s", fn.__name__, root.label)
    return out


DETECTORS = [detect_os]


def _norm(ident: str) -> str:
    ident = ident.strip().lower()
    return ALIASES.get(ident, ident)


def _ver(s: str | None) -> str | None:
    s = (s or "").strip()
    return s if s and s[0].isdigit() else None


def _lines(text: str, keys: tuple[str, ...]) -> str:
    out = []
    for ln in text.splitlines():
        s = ln.strip()
        if "=" in s and s.partition("=")[0].strip() in keys:
            out.append(s)
    return "\n".join(out)


def _ev(root, method: str, path: str, detail: str, quote: str | None, conf: float) -> Evidence:
    return Evidence(method=method, detail=detail, location=location(root, path), quote=quote or None,
                    confidence=conf)


def _os_root(root) -> list[Candidate]:
    found: dict[str, Candidate] = {}

    def add(ident: str, *, name: str | None, version: str | None, ev: Evidence,
            props: dict[str, str] | None = None) -> None:
        ident = _norm(ident)
        if not ident:
            return
        cand = found.get(ident)
        if cand is None:
            cand = Candidate(
                name=name or ident,
                version=version or None,
                type="operating-system",
                origin=ORIGIN_OSS if ident in OSS_DISTROS else ORIGIN_UNKNOWN,
                purl_type=DISTRO_PURL.get(ident, "generic"),
                namespace=ident if ident in DISTRO_PURL else None,
                cpe=OS_CPE.get(ident),
                group_key=f"os:{ident}",
                owns_files=False,
            )
            found[ident] = cand
        else:
            if version and not cand.version:
                cand.version = version
            if name and cand.name == ident:
                cand.name = name
        for k, v in (props or {}).items():
            if v:
                cand.properties.setdefault(k, v)
        cand.evidence.append(ev)

    # 1. os-release: the authoritative identity
    for p in OS_RELEASE_PATHS:
        text = read_text(root, p, SMALL_LIMIT)
        if text is None:
            continue
        kv = parse_kv(text)
        ident = kv.get("ID", "")
        if ident:
            add(ident, name=kv.get("NAME") or None, version=kv.get("VERSION_ID") or None,
                ev=_ev(root, "fs:os-release", p, f"ID={ident} VERSION_ID={kv.get('VERSION_ID', '')}",
                       _lines(text, ("NAME", "ID", "VERSION_ID", "BUILD_ID", "VERSION_CODENAME")), 0.95),
                props={"firmbom:os_id": ident, "firmbom:build_id": kv.get("BUILD_ID", ""),
                       "firmbom:codename": kv.get("VERSION_CODENAME", "")})
        break

    # 2. OpenWrt
    text = read_text(root, "/etc/openwrt_release", SMALL_LIMIT)
    if text is not None:
        kv = parse_kv(text)
        did = kv.get("DISTRIB_ID", "")
        if did:
            add(did, name=did, version=kv.get("DISTRIB_RELEASE") or None,
                ev=_ev(root, "fs:openwrt-release", "/etc/openwrt_release",
                       f"DISTRIB_ID={did} DISTRIB_RELEASE={kv.get('DISTRIB_RELEASE', '')}",
                       _lines(text, ("DISTRIB_ID", "DISTRIB_RELEASE", "DISTRIB_REVISION", "DISTRIB_TARGET")), 0.95),
                props={"firmbom:revision": kv.get("DISTRIB_REVISION", ""),
                       "firmbom:target": kv.get("DISTRIB_TARGET", "")})
    text = read_text(root, "/etc/openwrt_version", 4096)
    if text and text.strip():
        first = text.strip().splitlines()[0].strip()
        add("openwrt", name="OpenWrt", version=_ver(first),
            ev=_ev(root, "fs:openwrt-version", "/etc/openwrt_version", f"version file: {first}", first, 0.6))

    # 3. lsb-release, distro version files
    text = read_text(root, "/etc/lsb-release", SMALL_LIMIT)
    if text is not None:
        kv = parse_kv(text)
        did = kv.get("DISTRIB_ID", "")
        if did:
            add(did, name=did, version=_ver(kv.get("DISTRIB_RELEASE")),
                ev=_ev(root, "fs:lsb-release", "/etc/lsb-release", f"DISTRIB_ID={did}",
                       _lines(text, ("DISTRIB_ID", "DISTRIB_RELEASE", "DISTRIB_CODENAME")), 0.7))
    text = read_text(root, "/etc/debian_version", 256)
    if text and text.strip():
        first = text.strip().splitlines()[0].strip()
        add("debian", name="Debian GNU/Linux", version=_ver(first),
            ev=_ev(root, "fs:debian_version", "/etc/debian_version", f"version file: {first}", first, 0.6))
    text = read_text(root, "/etc/alpine-release", 256)
    if text and text.strip():
        first = text.strip().splitlines()[0].strip()
        add("alpine", name="Alpine Linux", version=_ver(first),
            ev=_ev(root, "fs:alpine-release", "/etc/alpine-release", f"version file: {first}", first, 0.7))
    text = read_text(root, "/etc/redhat-release", 512)
    m = re.match(r"^(.*?)\s+release\s+(\d[\d.]*)", text or "")
    if m:
        name = m.group(1).strip()
        ident = "rhel" if "red hat" in name.lower() else name.split()[0].lower()
        add(ident, name=name, version=m.group(2),
            ev=_ev(root, "fs:redhat-release", "/etc/redhat-release", text.strip().splitlines()[0],
                   text.strip().splitlines()[0], 0.8))

    # 4. Yocto build info (image-buildinfo class: /etc/buildinfo since 3.x, /etc/build before)
    build_path = "/etc/buildinfo" if is_file(root, "/etc/buildinfo") else "/etc/build"
    text = read_text(root, build_path, SMALL_LIMIT)
    if text is not None:
        kv = parse_kv(text)
        distro = kv.get("DISTRO", "")
        if distro:
            props = {"firmbom:machine": kv.get("MACHINE", "")}
            for k, v in kv.items():
                if re.search(r"LAYER|_REV|REVISION", k):
                    props[f"firmbom:layer:{k}"] = v
            for layer, rev in yocto_layers(text):
                props[f"firmbom:layer:{layer}"] = rev
            for k in ("TARGET_SYS", "TUNE_FEATURES", "BB_VERSION"):
                if kv.get(k):
                    props[f"firmbom:yocto_{k.lower()}"] = kv[k]
            add(distro, name=distro, version=kv.get("DISTRO_VERSION") or None,
                ev=_ev(root, "fs:yocto-build", build_path, f"DISTRO={distro}",
                       _lines(text, ("DISTRO", "DISTRO_VERSION", "MACHINE")), 0.9),
                props=props)
            stamp = read_text(root, "/etc/version", 256)
            if stamp and stamp.strip() and "yocto" in found:
                found["yocto"].properties.setdefault("firmbom:build_stamp", stamp.strip().splitlines()[0])

    # 5. /etc/issue only when nothing else identified the root
    if not found:
        text = read_text(root, "/etc/issue", 1024)
        if text and text.strip():
            first = re.sub(r"\\[a-zA-Z]", "", text.strip().splitlines()[0]).strip()
            if first:
                m2 = re.search(r"\d+(?:\.\d+)+", first)
                add(first.split()[0], name=first, version=m2.group(0) if m2 else None,
                    ev=_ev(root, "fs:issue", "/etc/issue", "login banner (low confidence)", first, 0.3))

    return list(found.values())


def evidence_for(props: dict[str, str], src: dict[str, str], root, keys: list[str], detail: str) -> list[Evidence]:
    by_path: dict[str, list[str]] = {}
    for k in keys:
        if props.get(k):
            by_path.setdefault(src[k], []).append(f"{k}={props[k]}")
    return [Evidence(method="fs:build.prop", detail=detail, location=location(root, p),
                     quote="\n".join(lines), confidence=0.9) for p, lines in by_path.items()]


def _android(root) -> list[Candidate]:
    props: dict[str, str] = {}
    src: dict[str, str] = {}
    for p in ANDROID_PROP_FILES:
        text = read_text(root, p, SMALL_LIMIT)
        if text is None:
            continue
        for k, v in parse_kv(text).items():
            if k not in props:
                props[k] = v
                src[k] = p
    release = props.get("ro.build.version.release", "")
    fingerprint = props.get("ro.build.fingerprint", "")
    model = props.get("ro.product.model") or props.get("ro.product.name", "")
    # Treble: the vendor partition has its own patch level (vendor CVEs are judged against it)
    vendor_props = {"firmbom:vendor_security_patch": props.get("ro.vendor.build.security_patch", ""),
                    "firmbom:vendor_fingerprint": props.get("ro.vendor.build.fingerprint", "")}
    vendor_props = {k: v for k, v in vendor_props.items() if v}
    if not (release or fingerprint or model):
        if not vendor_props:
            return []
        # a separate vendor partition: a versionless sighting that merges into the Android OS component
        return [Candidate(name="android", version=None, type="operating-system", origin=ORIGIN_OSS,
                          purl_type="generic", cpe=OS_CPE["android"], group_key="os:android", owns_files=False,
                          properties=vendor_props,
                          evidence=evidence_for(props, src, root, ["ro.vendor.build.security_patch",
                                                                    "ro.vendor.build.fingerprint"],
                                                "vendor partition patch level"))]
    manufacturer = props.get("ro.product.manufacturer", "") or None

    def evidence(keys: list[str], detail: str) -> list[Evidence]:
        by_path: dict[str, list[str]] = {}
        for k in keys:
            if props.get(k):
                by_path.setdefault(src[k], []).append(f"{k}={props[k]}")
        return [Evidence(method="fs:build.prop", detail=detail, location=location(root, p),
                         quote="\n".join(lines), confidence=0.9) for p, lines in by_path.items()]

    out: list[Candidate] = []
    if release or fingerprint:
        os_keys = ["ro.build.version.release", "ro.build.fingerprint", "ro.build.version.security_patch",
                   "ro.build.version.sdk"]
        os_props = {"firmbom:fingerprint": fingerprint,
                    "firmbom:security_patch": props.get("ro.build.version.security_patch", ""),
                    "firmbom:sdk": props.get("ro.build.version.sdk", ""), **vendor_props}
        out.append(Candidate(
            name="android",
            version=release or None,
            type="operating-system",
            supplier=manufacturer,
            origin=ORIGIN_OSS,
            purl_type="generic",
            cpe=OS_CPE["android"],
            group_key="os:android",
            owns_files=False,
            properties={k: v for k, v in os_props.items() if v},
            evidence=evidence(os_keys, "Android platform version and fingerprint"),
        ))
    if model:
        dev_keys = ["ro.product.model", "ro.product.name", "ro.product.brand", "ro.product.manufacturer",
                    "ro.build.id", "ro.build.incremental"]
        build_id = props.get("ro.build.id") or props.get("ro.build.incremental") or None
        out.append(Candidate(
            name=model,
            version=build_id,
            type="application",
            supplier=manufacturer,
            origin=ORIGIN_PROPRIETARY,
            purl_type="generic",
            group_key=f"android-device:{model}",
            owns_files=False,
            properties={"firmbom:brand": props.get("ro.product.brand", ""),
                        "firmbom:fingerprint": fingerprint,
                        "firmbom:incremental": props.get("ro.build.incremental", "")},
            evidence=evidence(dev_keys, "Android device model and build"),
        ))
    return out


def _qnx(root) -> list[Candidate]:
    info = root.container.meta.get("format_info") or {}
    hint_text = " ".join(str(v) for v in info.values()) if isinstance(info, dict) else ""
    fmt = root.container.fmt or ""
    markers = []
    if node_at(root, "/etc/system/config") is not None:
        markers.append("/etc/system/config")
    if node_at(root, "/proc/boot") is not None:
        markers.append("/proc/boot")
    if "qnx" in hint_text.lower() or "qnx" in fmt.lower():
        markers.append("image format info")
    if not markers:
        return []

    version = None
    where = None
    quote = None
    sources: list[tuple[str, str]] = [("format_info", hint_text)] if hint_text else []
    for p, _n in root.glob("/etc/system/config/*")[:20]:
        t = read_text(root, p, 64 << 10)
        if t:
            sources.append((p, t))
    for p in ("/etc/version", "/etc/build", "/etc/motd"):
        t = read_text(root, p, 64 << 10)
        if t:
            sources.append((p, t))
    for where_path, t in sources:
        m = QNX_VERSION_RE.search(t)
        if m:
            version = m.group(1)
            quote = m.group(0)
            where = where_path if where_path != "format_info" else root.container.path
            break

    props = {}
    if version is None:
        # the C library soname changed with each SDP release: the series, when nothing states the version
        for d in ("/proc/boot", "/lib", "/usr/lib", "/system/lib"):
            hit = next((so for so in sorted(QNX_LIBC_SERIES) if node_at(root, f"{d}/{so}") is not None), None)
            if hit:
                version = QNX_LIBC_SERIES[hit]
                where, quote = f"{d}/{hit}", hit
                props = {"firmbom:version_basis": f"C library soname {hit} (SDP {version} series)"}
                break
    ev = Evidence(method="fs:qnx", detail="QNX markers: " + ", ".join(markers),
                  location=location(root, where) if where and where.startswith("/") else (where or root.container.path),
                  quote=quote, confidence=0.9 if version and not props else 0.7 if version else 0.6)
    return [Candidate(
        properties=props,
        name="qnx-neutrino",
        version=version,
        type="operating-system",
        origin=ORIGIN_UNKNOWN,
        purl_type="generic",
        cpe=OS_CPE["qnx-neutrino"],
        group_key="os:qnx-neutrino",
        owns_files=False,
        evidence=[ev],
    )]
