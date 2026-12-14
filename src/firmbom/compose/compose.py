"""Turn detector sightings into an SBOM component list.

1. Package-database entries (and other file-owning sightings) become components that own their files.
2. Signature/metadata sightings merge into the owning package when the names agree, otherwise they become
   their own component, recorded as embedded in the file's owner (statically linked or vendored copies).
3. Every executable no one claims becomes a proprietary (or unidentified open-source) component, grouped
   by vendor directory and copyright holder, so proprietary software is listed too, not silently dropped.
4. ELF DT_NEEDED edges become component dependencies.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import lzma
import posixpath
import re
import struct
import zlib
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import islice
from pathlib import Path
from typing import Any, Iterable

from ..analyze.facts import FactCache
from ..analyze.view import ScanView
from ..extract.identify import EXECUTABLE_FORMATS
from ..analyze.changelog import PROPERTY as CHANGELOG_CVES, debian_fixed_cves, is_debian_changelog
from ..vulns.versions import cmp_dpkg
from ..tiers import CONFIRMED_MIN, LEAD, tier_of
from ..vulns import product_map
from ..model import (ORIGIN_OSS, ORIGIN_PROPRIETARY, ORIGIN_UNKNOWN, YIELDS_NAME_ONLY, YIELDS_TO_IDENTIFIED,
                     Candidate, Component, Evidence, Node)

DATA = Path(__file__).resolve().parent.parent / "data"


def _load_aliases() -> tuple[dict[str, set[str]], dict[str, tuple[str, ...]]]:
    try:
        raw = json.loads((DATA / "aliases.json").read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}, {}
    exact: dict[str, set[str]] = {}
    prefix: dict[str, tuple[str, ...]] = {}
    for k, v in raw.items():
        if k.startswith("_") or not isinstance(v, list):
            continue
        exact[k] = {_base(a) for a in v if not a.endswith("*")}
        prefix[k] = tuple(a[:-1].lower() for a in v if a.endswith("*"))
    return exact, prefix


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9+]", "", (s or "").lower())


def _base(s: str) -> str:
    s = _norm(s)
    s = re.sub(r"^lib(?=[a-z0-9]{2})", "", s)
    s = re.sub(r"(\d+(\.\d+)*)$", "", s) or s
    return s


ALIASES, ALIAS_PREFIXES = _load_aliases()

VENDOR_DIR = re.compile(r"^/(opt|usr/local|app|apps|usr/share/[^/]+/bin|home/[^/]+)/([^/]+)/")
LIB_EXT = re.compile(r"(\.so(\.\d+)*|\.a|\.dll|\.dylib|\.ko|\.exe)$", re.I)
PKG_STATE_DIR = re.compile(r"^/(usr/lib/opkg|var/lib/opkg|var/lib/dpkg|var/lib/rpm|usr/lib/sysimage/rpm|lib/apk|"
                           r"var/lib/apk|etc/apk|var/lib/pacman|var/db/pkg|var/cache)/")
# licence texts per package: Yocto/Fedora/Arch /usr/share/licenses/<pkg>/, Debian /usr/share/doc/<pkg>/copyright
_LICENSE_FILE = re.compile(r"^/usr/share/(?:licenses|doc|licences)/(?P<pkg>[^/]+)/(?:[^/]+/)?"
                           r"(?:COPYING|LICEN[CS]E|NOTICE|COPYRIGHT|copyright|license|licence|generic_[^/]*)"
                           r"(?:[._-][^/]*)?$")
MAX_LICENSE_TEXT = 1 << 20
# a Debian-family package's own changelog: /usr/share/doc/<binary>/changelog.Debian.gz, whose first entry is
# "<source> (<version>) <suite>; urgency=..."; only the head of the file is read
_DOC_DEBIAN_CHANGELOG = re.compile(r"^/usr/share/doc/(?P<binary>[^/]+)/changelog\.Debian\.gz$")
_CHANGELOG_HEAD = re.compile(r"^(?P<src>[a-z0-9][a-z0-9+.\-]*) \((?P<ver>[^()\s]+)\) [^;]+; urgency=")
MAX_CHANGELOG_SIZE = 4 << 20
MAX_CHANGELOG_HEAD = 512
# copyright notices in binaries: the first files of a component, each scanned up to this size and string count
MAX_BINARY_COPYRIGHT_FILES = 16
MAX_BINARY_SCAN = 64 << 20
MAX_BINARY_STRINGS = 200000
_ART_OUT = re.compile(r"\.(?:odex|vdex|oat|art)$")
_ANDROID_ABI = re.compile(r"\.(?:apk|aab|xapk|apks|apex)/(?:[^/]+/)*?lib/(arm64-v8a|armeabi-v7a|armeabi|x86_64|x86|"
                          r"mips64|mips|riscv64)/[^/]+\.so$")
_ART_DEX = re.compile(r"^(?P<d>.*)/oat/[^/]+/(?P<x>[^/@]+)\.(?:odex|vdex|art)$")
_ART_BOOT = re.compile(r"^(?P<d>.*/framework)/(?:[^/]+/)?boot-(?P<x>[^/@]+)\.(?:oat|vdex|art)$")
_ART_APEX = re.compile(r"/apex@(?P<m>[^@/]+)@[^/]*$")


_APEX_JAVALIB = re.compile(r"/javalib/[^/]+\.jar$")
_ART_APEX_JAR = re.compile(r"/apex@(?P<m>[^@/]+)@(?P<inner>(?:[^@/]+@)*[^@/]+\.jar)@classes\.(?:odex|vdex|art)$")


def _art_apex_jars(rel: str, javalib: dict[str, list[str]]) -> list[str]:
    """Jars inside APEX payloads an ART output was compiled from: ``apex@<module>@javalib@X.jar@classes.odex``
    (the jar of that module) and ``boot-X.oat`` (the boot-classpath jar X, when one APEX ships it)."""
    m = _ART_APEX_JAR.search(rel)
    if m:
        mod = m.group("m")
        return [p for p in javalib.get(m.group("inner").replace("@", "/"), [])
                if f"/{mod}.apex/" in p or f"/{mod}.capex/" in p or f"/{mod}/" in p]
    m = _ART_BOOT.match(rel)
    if m:
        hits = javalib.get(f"javalib/{m.group('x')}.jar", [])
        return hits if len(hits) == 1 else []
    return []


def _art_sources(rel: str) -> list[str]:
    """Shipped files an ART output file was compiled from, most specific first."""
    m = _ART_APEX.search(rel)
    if m:
        mod = m.group("m")
        return [f"/system/apex/{mod}.apex", f"/system/apex/{mod}.capex", f"/system/apex/{mod}_compressed.apex"]
    m = _ART_DEX.match(rel)
    if m:
        return [f"{m.group('d')}/{m.group('x')}.jar", f"{m.group('d')}/{m.group('x')}.apk"]
    m = _ART_BOOT.match(rel)
    if m:
        return [f"{m.group('d')}/{m.group('x')}.jar"]
    return []
FIRMWARE_DIR = re.compile(r"^/(?:usr/)?lib/firmware/|^/(?:system/)?vendor/firmware(?:_mnt/image)?/|"
                          r"^/(?:system/)?etc/firmware/|^/firmware/image/|^/odm/firmware/")
FIRMWARE_SKIP = re.compile(r"(?i)^(?:WHENCE|LICEN[CS]E|README|NOTICE|COPYING)|\.(?:txt|md|sh|py|pl|html?|pdf)$")
# linux-firmware layout (WHENCE): first directory or file-name prefix -> supplier, what loads it
FIRMWARE_VENDORS = [(re.compile(p), s, d) for p, s, d in (
    (r"^(?:brcm|brcmfmac|bcm\d|BCM)", "Broadcom / Cypress (Infineon)", "Broadcom FullMAC Wi-Fi / Bluetooth firmware"),
    (r"^cypress$|^cyw", "Infineon Technologies (Cypress)", "Cypress/Infineon Wi-Fi / Bluetooth firmware"),
    (r"^(?:ath9k_htc|ath10k|ath11k|ath12k|ath3k|ath6k|ar3k|htc_)", "Qualcomm Atheros", "Qualcomm Atheros Wi-Fi / Bluetooth firmware"),
    (r"^(?:qca|qcom|qcn|a\d{3}_|venus|adreno)", "Qualcomm", "Qualcomm SoC / connectivity firmware"),
    (r"^(?:iwlwifi|intel|ibt-|i915|ipu)", "Intel Corporation", "Intel Wi-Fi / Bluetooth / GPU firmware"),
    (r"^(?:rtlwifi|rtl_bt|rtl_nic|rtw88|rtw89|rtl\d|rtl8)", "Realtek Semiconductor", "Realtek Wi-Fi / Bluetooth / NIC firmware"),
    (r"^(?:mediatek|mt7\d|mt6\d|mt8\d|mt76)", "MediaTek", "MediaTek Wi-Fi / Bluetooth / SoC firmware"),
    (r"^(?:ti-connectivity|ti_|wl1\d|wl12|ti-keystone)", "Texas Instruments", "TI WiLink / SoC firmware"),
    (r"^(?:imx|nxp|sdma|mrvl|mwlwifi|libertas|mwl8k)", "NXP / Marvell", "NXP / Marvell Wi-Fi / SoC firmware"),
    (r"^(?:amdgpu|radeon|amd|amdtee|amd-ucode)", "Advanced Micro Devices, Inc.", "AMD GPU / platform firmware"),
    (r"^nvidia", "NVIDIA Corporation", "NVIDIA GPU / Tegra firmware"),
    (r"^(?:rockchip|rk\d)", "Rockchip", "Rockchip SoC firmware"),
    (r"^(?:mali|arm$)", "Arm Limited", "Arm GPU / platform firmware"),
    (r"^(?:regulatory\.db|regulatory)", "wireless-regdb", "Wi-Fi regulatory database"),
    (r"^(?:rsi|rs9113)", "Redpine Signals (Silicon Labs)", "Redpine Wi-Fi / Bluetooth firmware"),
    (r"^(?:silabs|wfx)", "Silicon Labs", "Silicon Labs Wi-Fi firmware"),
    (r"^(?:raspberrypi|rpi)", "Raspberry Pi Ltd", "Raspberry Pi firmware"),
    (r"^(?:meson|amlogic)", "Amlogic", "Amlogic SoC firmware"),
    (r"^(?:allwinner|sun\d)", "Allwinner Technology", "Allwinner SoC firmware"),
    (r"^(?:renesas|rcar)", "Renesas Electronics", "Renesas SoC firmware"),
    (r"^(?:cadence|mhdp)", "Cadence Design Systems", "Cadence IP firmware"),
    (r"^(?:mellanox|mlx)", "NVIDIA Mellanox", "Mellanox NIC firmware"),
    (r"^(?:bnx2|tigon|qed|ql2)", "Broadcom / QLogic / Marvell", "Server NIC / HBA firmware"),
)]
# brcmfmac/CYW banner: "43455c0-roml/7_45_96_s1 ... Version: 7.45.241 (1a2f2fa CY) CRC: ... Date: ..."
_FW_VERSION = re.compile(r"\bVersion: (\d+\.\d+\.\d+(?:\.\d+)?) \((?:[^)]*)\) CRC: ")
# A release in a firmware file name: "RadioA_v4.2.7.bin", "dsp-fw-2.3.bin" (dotted, so model
# numbers and build counters never qualify).
_SO_RELEASE = re.compile(r"\.so\.(\d+\.\d+(?:\.\d+){0,2})$")
_FILENAME_VERSION = re.compile(r"(?:^|[_\- ])[vV]?(\d+(?:\.\d+){1,3})(?=[_\- ]|$)")


def filename_version(basename: str) -> str | None:
    stem = basename.rsplit(".", 1)[0] if re.search(r"\.[A-Za-z]\w{0,5}$", basename) else basename
    found = {m.group(1) for m in _FILENAME_VERSION.finditer(stem)}
    return found.pop() if len(found) == 1 else None


# Absolute source paths compiled into a binary (__FILE__ in asserts and logs, debug info) name the build tree it
# came from: binaries that no package owns but that were built in the same tree are one project.
# Only compiled sources count: a header path says what was included (Boost headers in every application),
# not what was built.
_SRC_PATH = re.compile(r"^(?:[A-Za-z]:[\\/]|/)[^\x00-\x1f\"<>|*?]{1,300}\.(?:c|cc|cpp|cxx|c\+\+|s|asm|rs|go)$", re.I)
# the directory that holds a project's sources
_ROOT_MARKERS = frozenset("src source sources lib libs include inc app apps components component modules module "
                          "platform code sw firmware framework middleware services service".split())
# directories that never name a project
_ROOT_GENERIC = frozenset("build builds home work workspace workspaces jenkins tmp temp users user ws opt usr var "
                          "data out obj root project projects repo repos git sources source b s c d e f mnt srv "
                          "agent agents runner runners checkout ci build-agent buildbot bamboo development dev "
                          "software trunk branches branch main master release releases svn cvs hg p4 perforce sandbox sandboxes "
                          "automation workdir builddir w wc".split())
# trees of other projects compiled into this one, and toolchain/system trees
_FOREIGN = re.compile(r"(?i)[\\/](?:usr[\\/]include|usr[\\/]src[\\/]debug|output[\\/]build|build_dir|tmp[\\/]work|"
                      r"work-shared|sysroots?|toolchains?|prebuilts?|external|third[_-]?party|3rd[_-]?party|"
                      r"thirdparty|contrib|vendor[\\/]bundle|node_modules|lib[\\/]gcc|gcc-[\d.]+|newlib|glibc|"
                      r"bionic|llvm|qnx\d+[\\/]target|ndk|"
                      # package managers' source caches: every crate or module the program depends on
                      r"\.cargo[\\/](?:registry|git)|\.rustup|go[\\/]pkg[\\/]mod|cargo[\\/]vendor|"
                      # Rust's standard library, remapped to the compiler's commit ("/rustc/05f9846f.../library/core")
                      r"rustc[\\/][0-9a-f]{7,40})[\\/]")
_NAME_VERSION = re.compile(r"^[A-Za-z][\w+.]*?[-_]v?\d+(?:[._]\d+)+$")


def build_root(strings, skip_names: frozenset[str] = frozenset()) -> str | None:
    """The project build tree the absolute source paths in ``strings`` point into: the path up to the first
    sources directory (``/home/ci/acme-hmi`` of ``/home/ci/acme-hmi/src/ui/main.cpp``), the most frequent one
    when there are several. None when the paths are other projects' (third-party, toolchain, distribution build
    trees) or the tree has no distinctive name."""
    counts: dict[str, int] = {}
    for s in strings:
        if len(s) > 400 or not _SRC_PATH.match(s) or _FOREIGN.search(s):
            continue
        segs = [p for p in re.split(r"[\\/]", s) if p]
        if segs and re.fullmatch(r"[A-Za-z]:", segs[0]):
            segs = segs[1:]
        cut = next((i for i, p in enumerate(segs[:-1]) if p.lower() in _ROOT_MARKERS), None)
        if cut is None or cut < 2:
            continue
        last = segs[cut - 1]
        if last.lower() in _ROOT_GENERIC or last.lower().endswith(("-workspace", "_workspace")) or _NAME_VERSION.match(last) or len(last) < 3 or last.lower() in skip_names:
            continue  # ``skip_names``: known open-source projects (their own trees, not the vendor's)
        root = "/" + "/".join(segs[:cut])
        counts[root] = counts.get(root, 0) + 1
    if not counts:
        return None
    return max(sorted(counts), key=counts.get)


def firmware_vendor(label: str) -> tuple[str, str] | None:
    for rx, supplier, desc in FIRMWARE_VENDORS:
        if rx.search(label):
            return supplier, desc
    return None
CODE_EXT = re.compile(r"\.(lua|luac|htm|html|js|mjs|py|pyc|sh|php|pl|pm|rb|cgi|tcl|jsp|asp|ucode|uc)$")
# Directory names that say where code lives, not whose it is.
_GENERIC_DIRS = frozenset("""
usr lib lib64 share local bin sbin etc opt var www htdocs html web webroot cgi-bin static assets resources res
lua luci controller view model cbi admin_status admin_system admin_network tools scripts script js css img images
init.d rc.d hotplug.d uci-defaults config default defaults modules module plugins plugin libexec include
python python2 python3 site-packages dist-packages node_modules vendor src app apps data conf overlay rom
template templates theme themes ucode rpcd acl.d menu.d applications public private common core util utils
""".split())


_BIN_DIRS = frozenset("bin sbin lib lib32 lib64 libexec usr local opt boot firmware modules xbin system vendor "
                      "proc app apps data tmp hw".split())  # Android hw/: HALs of different vendors
# Debian multiarch library directories (/usr/lib/x86_64-linux-gnu, /lib/arm-linux-gnueabihf): as generic as lib/
_MULTIARCH_DIR = re.compile(r"^[a-z0-9_]+-(?:[a-z0-9_]+-)?(?:linux|kfreebsd|hurd|gnu|none)(?:-[a-z0-9_]+)*$")


# An interpreter's own library tree: the perl, python, ruby and lua library directories of a distribution
# (/usr/share/perl/5.36.0/, /usr/lib/python3.11/, /usr/share/lua/5.1/). Its modules are the interpreter's files.
_INTERPRETER_LIB = re.compile(r"^/usr/(?:local/)?(?:share|lib(?:64)?|lib/[a-z0-9_]+-linux-gnu)/"
                              r"(?:perl5?/\d[\d.]*|python\d+\.\d+|ruby/\d[\d.]*|lua/\d[\d.]*)(?:/|$)")
# A separately installed module's own metadata
_MODULE_METADATA = re.compile(r"(?:^|/)(?:META\.(?:json|yml)|MYMETA\.json|\.packlist|METADATA|[^/]+\.gemspec)$"
                              r"|\.dist-info/|\.egg-info/")


def _under_any(path: str, dirs: set[str]) -> bool:
    """True when ``path`` lies in one of the directories (or below one)."""
    d = posixpath.dirname(path)
    while d:
        if d in dirs:
            return True
        parent = posixpath.dirname(d)
        if parent == d:
            break
        d = parent
    return False


def _app_dir(rel: str) -> str | None:
    parts = rel.strip("/").split("/")[:-1]
    for p in reversed(parts):
        q = p.lower()
        if (q in _GENERIC_DIRS or re.fullmatch(r"(python|lua|perl|php)?[\d.]+", q) or len(q) < 3 or q.startswith(".")
                or _MULTIARCH_DIR.match(q)):
            continue
        return p
    return None


VERSION_CONF_MARGIN = 0.25  # how much stronger a release's pooled evidence must be to replace a version already held


def _pooled(methods: dict[str, float]) -> float:
    """The support of one release: independent detectors that agree add up (noisy-OR); each counts once, however
    many files it saw."""
    miss = 1.0
    for conf in methods.values():
        miss *= 1.0 - min(max(conf, 0.0), 0.99)
    return 1.0 - miss


@dataclass
class _Comp:
    key: tuple[str, str]
    name: str
    version: str | None
    type: str
    origin: str
    supplier: str | None = None
    licenses: list[str] = field(default_factory=list)
    purl_type: str | None = None
    namespace: str | None = None
    cpe: str | None = None
    files: set[str] = field(default_factory=set)
    evidence: list[Evidence] = field(default_factory=list)
    properties: dict[str, str] = field(default_factory=dict)
    owner: bool = False
    group_key: str = ""
    description: str | None = None
    conflicts: set[str] = field(default_factory=set)
    embedded_in: set[tuple[str, str]] = field(default_factory=set)
    other_names: set[str] = field(default_factory=set)
    cpe_part: str | None = None
    copyright: list[str] = field(default_factory=list)
    support: dict[str, dict[str, float]] = field(default_factory=dict)  # release -> {detector: confidence}

    def __post_init__(self) -> None:
        if self.version:
            self._back(self.version, self.evidence)

    def _back(self, version: str, evidence: list) -> None:
        methods = self.support.setdefault(version, {})
        for e in evidence:
            methods[e.method] = max(e.confidence, methods.get(e.method, 0.0))

    def _support(self, version: str) -> float:
        """Pooled support of ``version``, counting the sightings of releases that agree with it."""
        methods: dict[str, float] = {}
        for v, m in self.support.items():
            if v == version or versions_agree(v, version):
                for k, conf in m.items():
                    methods[k] = max(conf, methods.get(k, 0.0))
        return _pooled(methods)

    def absorb(self, c: Candidate) -> None:
        if self.version and not self.support.get(self.version):
            # a release set, or evidence added, after the component was made: what it holds backs that release
            self._back(self.version, self.evidence)
        if c.version:
            self._back(c.version, c.evidence)
        self.files.update(c.files)
        self.evidence.extend(c.evidence)
        for lic in c.licenses:
            if lic and lic not in self.licenses:
                self.licenses.append(lic)
        self.supplier = self.supplier or c.supplier
        self.cpe = self.cpe or c.cpe
        self.description = self.description or c.description
        for k, v in c.properties.items():
            self.properties.setdefault(k, v)
        if self.origin == ORIGIN_UNKNOWN and c.origin != ORIGIN_UNKNOWN:
            self.origin = c.origin
        if c.version and self.version and not versions_agree(self.version, c.version):
            if not self.owner and self._support(c.version) >= self._support(self.version) + VERSION_CONF_MARGIN:
                # a release with clearly more support (a build path against a soname guess, or two detectors against
                # one) wins whatever arrived first; the displaced one stays visible as a conflict
                self.conflicts.add(self.version)
                self.conflicts.discard(c.version)
                self.version = c.version
            else:
                self.conflicts.add(c.version)
        elif c.version and not self.version:
            self.version = c.version
        elif (c.version and len(c.version) > len(self.version or "") and c.version.startswith(self.version or "")
              and self.properties.get("firmbom:signature")
              and any(e.method == f"signature:{self.properties['firmbom:signature']}" for e in c.evidence)):
            # the same signature's fuller statement of the same release: openssh's "OpenSSH_9.8p1" beside a
            # tool's "OpenSSH_9.8" (a package database's version is never replaced)
            self.version = c.version
        if c.name != self.name:
            self.other_names.add(c.name)
        if c.namespace and not self.namespace and c.purl_type == self.purl_type and _base(c.name) == _base(self.name):
            self.namespace = c.namespace  # a jar manifest names no Maven group; its classes do
        if c.type == "operating-system":
            # the CPE part follows the sighting (kernel CVEs are filed against cpe:2.3:o:linux:linux_kernel);
            # the component type only when the package *is* the OS (the "kernel" package, not kmod-*)
            self.cpe_part = "o"
            if self.type in ("library", "application") and (
                    _base(self.name) == _base(c.name) or _base(self.name) in ALIASES.get(c.name, set())):
                self.type = "operating-system"


# Package ecosystems whose identity is (namespace, name, version) wherever the package sits in the image.
LANG_PURLS = frozenset({"maven", "npm", "pypi", "gem", "nuget", "cargo", "golang", "composer", "hex", "cocoapods",
                        "pub", "swift", "conan", "luarocks"})

# Facts a sighting carries about the software itself (build configuration, applets, boot security):
# they stay with whatever component the sighting merges into. Identity properties (signature id,
# file hints) do not.
FACT_PROPS = ("firmbom:kernel_", "firmbom:busybox_", "firmbom:avb_", "firmbom:secure_boot", "firmbom:fit_",
              "firmbom:uboot_", "firmbom:version_floor", "firmbom:vxworks_")


def _facts(c: Candidate) -> dict[str, str]:
    return {k: v for k, v in c.properties.items() if k.startswith(FACT_PROPS)}


def _series_only(c: Candidate) -> bool:
    """The candidate's version is a release series, not a release (firmbom:version_basis says "series")."""
    return "series" in str(c.properties.get("firmbom:version_basis", ""))


def _note_series(c: Candidate) -> None:
    """Drop a series version in favour of the full release; the series stays as a property."""
    c.properties["firmbom:release_series"] = str(c.version)
    c.properties.pop("firmbom:version_basis", None)
    c.version = None


def _add_prop(comp: "_Comp", key: str, value: str) -> None:
    vals = [v for v in comp.properties.get(key, "").split(", ") if v]
    if value not in vals:
        vals.append(value)
    comp.properties[key] = ", ".join(vals[:10])


def _soname_agrees(binary: str, files: Iterable[str]) -> bool:
    """False when the binary package's name ends in a SONAME major (libnsl2 -> .so.2) and the component's shared
    objects carry only other majors (libnsl.so.1). Components without shared objects, and binary packages whose
    name has no trailing number, agree."""
    m = re.search(r"(\d+)$", binary)
    if not m:
        return True
    majors = {mm.group(1) for f in files for mm in re.finditer(r"\.so\.(\d+)(?=\.|$)", str(f).rsplit("/", 1)[-1])}
    return not majors or m.group(1) in majors


def _changelog_entry(path: Path) -> tuple[str, str] | None:
    """(source package, version) named by the first entry of a Debian changelog (gzip), or None without such an
    entry. The source is the package the changelog belongs to: a binary package's documentation directory carries
    its source's changelog (libaudit1 ships the "audit" changelog)."""
    try:
        with gzip.open(path, "rb") as f:
            head = f.read(MAX_CHANGELOG_HEAD).decode("utf-8", "replace")
    except (OSError, EOFError, zlib.error):  # a valid gzip header over a corrupt deflate body raises zlib.error
        return None
    m = _CHANGELOG_HEAD.match(head.splitlines()[0]) if head.strip() else None
    return (m.group("src"), m.group("ver")) if m else None


KNOWLEDGE_BASIS = "knowledge-base"


@lru_cache(maxsize=1)
def _knowledge_licences() -> dict[str, tuple[str, str]]:
    """lower-case project name -> (licence, project) for the open-source projects firmbom's knowledge base names:
    the signature pack's open-source entries and the fingerprint pack's projects (the signature entry wins)."""
    import lzma

    from ..analyze.signatures import DATA_FILE as SIG_FILE

    PACK_FILE = Path(__file__).resolve().parents[1] / "data" / "fingerprints.json.xz"
    out: dict[str, tuple[str, str]] = {}
    for p in json.loads(lzma.decompress(PACK_FILE.read_bytes()).decode("utf-8")).get("projects", []):
        if p.get("license") and p.get("name"):
            out.setdefault(str(p["name"]).lower(), (p["license"], p["name"]))
    for s in json.loads(SIG_FILE.read_text(encoding="utf-8")):
        if s.get("origin") != "open-source" or not s.get("license"):
            continue
        for key in {str(s.get("name") or "").lower(), str(s.get("id") or "").lower()} - {""}:
            out[key] = (s["license"], s.get("name") or key)
    return out


def _add_basis(comp: "_Comp", lic: str, basis: str) -> None:
    """Record on which evidence a licence found in the image rests: ``firmbom:licence_basis`` lists
    "<licence>: <basis>" entries. A licence from package metadata has no entry: its basis is the database."""
    key = "firmbom:licence_basis"
    entry = f"{lic}: {basis}"
    vals = [v for v in comp.properties.get(key, "").split(" | ") if v]
    if entry not in vals:
        vals.append(entry)
    comp.properties[key] = " | ".join(vals)


def _strip_epoch_rev(v: str) -> str:
    v = v.split(":", 1)[1] if re.match(r"^\d+:", v) else v
    return v


_PKG_REV = re.compile(r"^(?P<up>\d[\w.~]*?)(?:[-+](?:r?\d+[\w.~+-]*|[a-z0-9.]*(?:ubuntu|deb|el|fc|yocto|openwrt|git)[\w.+~-]*))$", re.I)


def upstream_version(v: str) -> str:
    """Strip epoch and distribution revision: '1:1.28.4-2' -> '1.28.4', '4.9.152-1-7887' -> '4.9.152'."""
    v = _strip_epoch_rev(v)
    # a distribution's repack markers are not part of the upstream release: "2.58.0+dfsg-1", "1.2.3+ds2-1",
    # "1.0.2k-fips"
    v = re.sub(r"[+~.](?:dfsg|ds|repack|debian)\d*(?=$|[-+~.])", "", v)
    v = re.sub(r"(?<=\d|[a-z])-fips$", "", v)
    # Alpine/OpenWrt write a patch level with an underscore: OpenSSH "9.9_p2" is upstream's "9.9p2"
    v = re.sub(r"(?<=\d)_(p\d+)(?=$|[-+~.])", r"\1", v)
    if re.match(r"^\d{4}-\d{2}-\d{2}", v):  # date-based snapshot versions stay as they are,
        snap = re.match(r"^(\d{4}-\d{2}-\d{2}-[0-9a-f]{7,40})-\d+$", v)
        return snap.group(1) if snap else v  # less a package release after the commit (OpenWrt "-1")
    # a release followed by the snapshot it was built from: "2.4.9.git-2021-01-04", "1.2.3+git20210104"
    git = re.match(r"^(\d+(?:\.\d+)+)[.+~-]?(?:git|svn|cvs|hg)[.+~-]?(?:\d{4}-?\d{2}-?\d{2}|[0-9a-f]{7,40})\b", v)
    if git:
        return git.group(1)
    m = _PKG_REV.match(v)
    return m.group("up") if m else v


def _note_upstream(comp, version: str) -> None:
    """The upstream release a merged sighting states, for the CPE: only when it agrees with the package's own
    version (libglib-2.0-0 1:2.78.6-r0 is not release "2.0"; a disagreeing sighting is another copy or noise)."""
    own = getattr(comp, "version", None)
    if own:
        up = upstream_version(own)
        if re.match(r"^\d{4}-\d{2}-\d{2}", up) and re.match(r"^v?\d+\.\d", version) and \
                not re.match(r"^\d{4}[-.]\d{2}[-.]\d{2}", version):
            # a package versioned by the date of the commit it was built from (OpenWrt wpad 2018-05-21-62566bc2):
            # vulnerability data names releases, so the release the program states ("hostapd v2.7-devel") keys the
            # CPE; the package version stays the component's version
            if "firmbom:upstream_version" not in comp.properties:
                comp.properties["firmbom:upstream_version"] = version.lstrip("v")
                comp.properties["firmbom:upstream_version_basis"] = "release stated by the program (snapshot package)"
            return
        if not versions_agree(up, version):
            return
        if up.startswith(version) and re.match(r"(?:\.\d|p\d|[a-z]\b|[a-z]\d)", up[len(version):]):
            return  # the package states the release more precisely (9.6p1-r0 against a sighting "OpenSSH_9.6")
    comp.properties.setdefault("firmbom:upstream_version", version)


def _below_floor(version: str, c: Candidate) -> bool:
    """``version`` is older than the release the sighting's own symbol versions require
    (``firmbom:version_floor``): it cannot be this copy's release."""
    floor = c.properties.get("firmbom:version_floor")
    if not floor or not version:
        return False
    from ..analyze.detectors.symbol_versions import vkey
    return _older(vkey(upstream_version(version)), vkey(floor))


def _older(have: tuple, need: tuple) -> bool:
    """have < need on their common prefix only ("1.2" is not older than "1.2.12": it may be abbreviated);
    a letter against a number ends the comparison."""
    for a, b in zip(have, need):
        if type(a) is not type(b):
            return False
        if a != b:
            return a < b
    return False


# OpenWrt 24.10 writes a dated snapshot "2024.10.16~38eccbb1" where earlier releases and the program itself write
# "2024-10-16-38eccbb1": one release
_DATED_SNAPSHOT = re.compile(r"^(\d{4})\.(\d{2})\.(\d{2})~")


def versions_agree(a: str, b: str) -> bool:
    a, b = _strip_epoch_rev(a).lower().lstrip("v"), _strip_epoch_rev(b).lower().lstrip("v")
    a, b = _DATED_SNAPSHOT.sub(r"\1-\2-\3-", a), _DATED_SNAPSHOT.sub(r"\1-\2-\3-", b)
    if a == b:
        return True
    short, long_ = sorted((a, b), key=len)
    return long_.startswith(short) and (len(long_) == len(short) or not long_[len(short)].isdigit())


def _variant_names(sid: str | None) -> tuple[str, ...]:
    """Names of the API-compatible forks of signature ``sid`` (data: ``variant_of``)."""
    if not sid:
        return ()
    from ..analyze.signatures import get_database
    db = get_database()
    out: set[str] = set()
    for v in db.variants.get(sid, ()):
        out.update((v, db.signatures[v].name))
    return tuple(sorted(out))


def _two_projects(a: str, b: str) -> bool:
    """Two different names that are each a project the signatures know: open2300 is not open62541 and gnupg1
    is not gnupg, though their names agree once trailing digits are dropped."""
    na, nb = _norm(a), _norm(b)
    known = _oss_signature_names()
    return na != nb and na in known and nb in known


def names_match(sig_name: str, pkg: _Comp) -> bool:
    s = _base(sig_name)
    if not s:
        return False
    names = {pkg.name, *pkg.other_names}
    src = pkg.properties.get("firmbom:source_package")
    if src:
        names.add(_recipe_of(src) or src)
    for n in names:
        b = _base(n)
        if not b:
            continue
        lang = _RECIPE_PREFIX.match(n.lower())
        if lang and _base(n.split("-", 1)[0]) == s:
            continue  # python3-requests is a Python module, not Python (python3-core's recipe "python3" is)
        if (b == s or (len(s) >= 4 and (b.startswith(s) or s.startswith(b) and len(b) >= 4))) and not \
                _two_projects(sig_name, n):
            return True
        al = ALIASES.get(sig_name) or ALIASES.get(s)
        if al and (b in al or _norm(n) in al):
            return True
        pre = ALIAS_PREFIXES.get(sig_name) or ()
        if pre and n.lower().startswith(pre):
            return True
    return False


_GENERIC_NAMES = re.compile(r"^(@0x[0-9a-f]+\..*|decompressed.*|.*\.out|payload|data|seg_[0-9a-f]+\.bin|p\d+-[0-9a-f]+\.img)$", re.I)
_PLAIN_EXT = re.compile(r"\.(img|bin|elf|gz|xz|lzma|bz2|zst|lz4|lzo|ub|uimage|raw|fw|hex|srec|s19|axf|out)$", re.I)


def meaningful_name(path: str) -> str:
    """The file name that identifies a file, skipping carved/decompressed wrapper names."""
    parts = path.split("/")
    for p in reversed(parts):
        if p and not _GENERIC_NAMES.match(p):
            return p
    return parts[-1]


_RECIPE_PREFIX = re.compile(r"^(?:python3?|perl|ruby|nodejs|node|lua|php|rust|go)-(.+)$")


def _recipe_of(source: str) -> str:
    """Source recipe/package name of a package-DB source field: Yocto "sudo_1.9.17p2.bb" -> "sudo",
    Debian/OpenWrt "openssl" -> "openssl"."""
    s = source.strip().rsplit("/", 1)[-1]
    if s.endswith(".bb"):
        s = s[:-3]
        name, sep, ver = s.rpartition("_")
        if sep and (ver[:1].isdigit() or ver in ("git", "svn")):
            s = name
    return s.lower()


def _own_banner(c: Candidate) -> bool:
    return c.properties.get("firmbom:identity_basis") == "own-banner"


def _kernel_part(c: Candidate) -> bool:
    """An in-tree kernel module attributed to the kernel: a loadable piece of the kernel build itself, not a copy
    of the kernel compiled into another program, so the kernel release the image states (its module tree, boot
    files) is the module's release too."""
    return c.cpe == "linux:linux_kernel" and bool(c.properties.get("firmbom:kernel_module"))


def file_relates(sig: Candidate, path: str) -> bool:
    """Does the file's name say it *is* this component (rather than embedding it)?"""
    if sig.properties.get("firmbom:identity_basis") == "own-banner":
        return True  # the project's package banner in a program linked to the project's own library
    base = meaningful_name(path).lower()
    stem = _base(_PLAIN_EXT.sub("", LIB_EXT.sub("", base)))
    s = _base(sig.name)
    if not stem or not s:
        return False
    if stem == s or (len(s) >= 4 and stem.startswith(s)):
        return True
    al = ALIASES.get(sig.name) or set()
    if stem in al:
        return True
    hints = sig.properties.get("firmbom:file_hints", "")
    return any(hint_in_name(h, base) for h in hints.split(","))


_SO_FULL_RELEASE = re.compile(r"/lib[\w+-]+\.so\.((\d+)\.(\d+)\.\d+)$")
_SHARED_LIB_NAME = re.compile(r"\.(?:so|dll|dylib)(?:\.[\d.]+)?$|\.so\.", re.I)
_SO_NUMBER = re.compile(r"(lib[\w+-]+?)\.so\.(\d+)(?:\.[\d.]+)?$")
_MAJOR_ONLY = re.compile(r"\d{2,3}")
_EXEC_FMTS = frozenset({"elf", "pe", "mz", "macho", "macho-fat", "coff"})
_HEADER_BYTES = 64


def _soname_release_line(files: Iterable[str], lst: list[Candidate]) -> "str | bool | None":
    """The release of a versionless sighting's libraries read off a sibling build whose soname number is its
    release major (ICU: libicudata.so.58 is ICU 58, so libicuuc.so.58 is 58 and libicuuc.so.49 is not): that
    release when exactly one sibling line matches, False when the family is there but on other lines only,
    None when nothing says."""
    mine = [m for f in files for m in [_SO_NUMBER.search(f.rsplit("/", 1)[-1])] if m]
    if not mine:
        return None
    family = False
    found: set[str] = set()
    for o in lst:
        if not o.version:
            continue
        major = o.version.split(".", 1)[0]
        if len(major) < 2 or not major.isdigit():
            continue
        for f in o.files:
            m = _SO_NUMBER.search(f.rsplit("/", 1)[-1])
            if not m or m.group(2) != major:
                continue
            for x in mine:
                if len(posixpath.commonprefix([x.group(1), m.group(1)])) >= 6:
                    family = True
                    if x.group(2) == major:
                        found.add(o.version)
    if len(found) == 1:
        return found.pop()
    return False if family and not found else None


def _other_soname(files: Iterable[str], path: str) -> bool:
    """``path`` is a shared library whose name another of ``files`` has with a different soname number."""
    m = re.fullmatch(r"(.+?\.so)\.(\d+)(?:\.[\d.]+)?", path.rsplit("/", 1)[-1])
    if not m:
        return False
    for f in files:
        o = re.fullmatch(r"(.+?\.so)\.(\d+)(?:\.[\d.]+)?", f.rsplit("/", 1)[-1])
        if o and o.group(1) == m.group(1) and o.group(2) != m.group(2):
            return True
    return False


def _signature_lists(c: Candidate, path: str) -> bool:
    """The sighting's signature names the file as one of the project's own (a member or hint file: pfctl for
    pf, awk for gawk), however unlike the project's name the file name is."""
    sid = c.properties.get("firmbom:signature")
    if not sid:
        return False
    from ..analyze.signatures import get_database
    sig = get_database().signatures.get(sid)
    if sig is None:
        return False
    base = path.rsplit("/", 1)[-1]
    return Composer._is_member_file(sig, path) or any(rx.fullmatch(base.lower()) for rx in sig.hint_files)


def hint_in_name(hint: str, base: str) -> bool:
    """Long hints match as substrings; short ones ("tx", "ip", "ff") only as a whole name token
    (optionally followed by digits), so "context.so" is not ThreadX."""
    hint = hint.strip().lower().strip("_-.")
    if not hint:
        return False
    base = base.lower()
    if len(hint) >= 4:
        return hint in base
    return any(t == hint or (t.startswith(hint) and t[len(hint):].isdigit())
               for t in re.split(r"[^a-z0-9]+", base))


def _combine_conf(evs: Iterable[Evidence]) -> float:
    p = 1.0
    for e in evs:
        p *= 1.0 - max(0.0, min(0.99, e.confidence))
    return round(1.0 - p, 3)


# Identity bases that name a file's package exactly (the file's own bytes or build id match a recorded release).
EXACT_BASES = frozenset({"known-file hash", "build-id (debuginfod)"})
# Properties a fingerprint sighting states about its own evidence; recounted when that evidence changes.
FINGERPRINT_PROPS = ("firmbom:fingerprint", "firmbom:fingerprint_score", "firmbom:fingerprint_margin",
                     "firmbom:fingerprint_matched", "firmbom:fingerprint_unique", "firmbom:fingerprint_shared",
                     "firmbom:possible_versions", "firmbom:fingerprint_version", "firmbom:fingerprint_family",
                     "firmbom:fingerprint_literal_near")


def _is_exact(comp: "_Comp") -> bool:
    """A component whose files an exact identity names: a recorded file hash or build id, or a package database."""
    if comp.properties.get("firmbom:identity_basis") in EXACT_BASES:
        return True
    return any(e.method == "known-file" or e.method.startswith("package-db") for e in comp.evidence)


def _fingerprint_only(x: "Candidate | _Comp") -> bool:
    """A sighting made by feature fingerprints (it names a project, but not a release). A component keeps the mark
    when other sightings of the same project joined it (a signature's sighting of its library file); the mark
    goes when the fingerprint evidence does (``_recount``)."""
    return x.properties.get("firmbom:fingerprint") == "true"


def _identified_by_more(c: "_Comp") -> bool:
    """A component some other kind of sighting names too (a signature, a package record, a version string), not
    a fingerprint sighting alone."""
    return not _fingerprint_only(c) or any(not e.method.startswith("binary:fingerprint:") for e in c.evidence)


def _same_upstream(a: "_Comp", b: "_Comp") -> bool:
    """Two components of one upstream project: the same CPE vendor and product (libxtables, a part of the
    netfilter iptables source, is "netfilter:iptables" like iptables itself)."""
    def vp(c: "_Comp") -> tuple[str, str] | None:
        # (a full CPE name "cpe:2.3:a:vendor:product:...", or the signature pack's "vendor:product")
        parts = (c.cpe or "").split(":")
        if parts[0] == "cpe":
            parts = parts[3:]
        return (parts[0], parts[1]) if len(parts) > 1 and parts[0] and parts[1] not in ("", "*") else None
    x, y = vp(a), vp(b)
    return x is not None and x == y


# A fingerprint sighting whose coverage of its project is below this is a weak resemblance (HTTP reason phrases,
# option names): on a file another component already names it adds nothing (libmicrohttpd in lighttpd).
WEAK_FINGERPRINT = 0.15
# Below this a fingerprint is a partial resemblance: it yields a file that a package record of another project
# names exactly (the package database is the better reading of what that file is).
PARTIAL_FINGERPRINT = 0.3
# The version bases of a release read from the fingerprinted file's own version literal (fingerprints.
# _version_from_literals): one of the releases the features allow, a release of the project the pack knows, a release
# on one of its lines next to what the features allow. The first and last tie the literal to the features' releases.
_LITERAL_BASES = ("fingerprint-and-version-string", "fingerprint-project-and-version-string",
                  "fingerprint-project-line-and-version-string")


def _static_copy(c) -> bool:
    """A fingerprint that covers most of its project (PARTIAL_FINGERPRINT) with features mostly its own: an embedded
    copy of the project, not a resemblance through code it shares with another one."""
    p = c.properties
    try:
        score = float(p.get("firmbom:fingerprint_score", ""))
        matched, unique = int(p.get("firmbom:fingerprint_matched", "")), int(p.get("firmbom:fingerprint_unique", ""))
    except ValueError:
        return False
    return score >= PARTIAL_FINGERPRINT and matched > 0 and unique >= 0.5 * matched


def _evidence_file(e: Evidence) -> str:
    """The file an evidence item is located in ("path#0x<offset>" or "path")."""
    return (e.location or "").split("#0x", 1)[0]


class Composer:
    def __init__(self, view: ScanView, facts: FactCache, options: dict[str, Any] | None = None):
        self.view = view
        self.facts = facts
        self.opts = options or {}
        self.comps: dict[tuple[str, str], _Comp] = {}
        self.file_owner: dict[str, tuple[str, str]] = {}
        self.nodes_by_path: dict[str, Node] = {n.path: n for n in view.nodes}
        self.file_compilers: dict[str, set[str]] = {}
        self.declared: list[Candidate] = []  # packages listed by SBOMs shipped in the image
        # a build/name group that gave files to an identified project -> that project's component key
        self._yielded_to: dict[tuple[str, str], tuple[str, str]] = {}
        self._doc_dirs: dict[tuple[str, str], set[str]] = {}  # component -> /usr/share/doc/<pkg> it was linked to
        self._changelogs: dict[str, list[Node]] = {}  # /usr/share/doc/<pkg> -> its changelog.Debian[.<arch>].gz
        self._listers: dict[str, list[tuple[str, str]]] | None = None  # path -> the packages listing it

    # --------------------------------------------------------------- helpers
    def _key(self, c: Candidate) -> tuple[str, str]:
        return (c.group_key or f"name:{_norm(c.name)}", (c.version or "").strip())

    def _in_code(self, c: Candidate) -> bool:
        """Whether a sighting was made in an executable."""
        return any((n := self.nodes_by_path.get(f)) is not None and n.fmt in _EXEC_FMTS for f in c.files)

    def _header_statement(self, c: Candidate) -> bool:
        """Whether a sighting is only a statement in the first bytes of non-executable files."""
        if not c.evidence or self._in_code(c):
            return False
        for e in c.evidence:
            off = (e.location or "").rpartition("#0x")[2]
            if not off or not re.fullmatch(r"[0-9a-f]+", off) or int(off, 16) >= _HEADER_BYTES:
                return False
        return True

    def _new(self, c: Candidate, owner: bool) -> _Comp:
        k = self._key(c)
        comp = _Comp(key=k, name=c.name, version=c.version, type=c.type, origin=c.origin, supplier=c.supplier,
                     licenses=list(dict.fromkeys(x for x in c.licenses if x)), purl_type=c.purl_type,
                     namespace=c.namespace, cpe=c.cpe, files=set(c.files), evidence=list(c.evidence),
                     properties=dict(c.properties), owner=owner, group_key=k[0], description=c.description)
        self.comps[k] = comp
        return comp

    # ----------------------------------------------------------------- phases
    def run(self, cands: list[Candidate]) -> list[_Comp]:
        for c in cands:
            src = c.properties.get("firmbom:source_package")
            if src and "/" in src:  # OpenWrt "package/libs/ustream-ssl" -> "ustream-ssl"
                c.properties["firmbom:source_path"] = src
                c.properties["firmbom:source_package"] = src.rstrip("/").rsplit("/", 1)[-1]
        owners = [c for c in cands if c.owns_files]
        others = [c for c in cands if not c.owns_files]
        # 1. owners
        for c in sorted(owners, key=lambda c: -max((e.confidence for e in c.evidence), default=0)):
            if c.properties.pop("firmbom:only_if_unowned", None) and c.files:
                # a fallback identity (a .NET assembly's own name, the Android platform for AOSP interface
                # libraries): it takes only the files no stronger owner listed
                free = [f for f in c.files if f not in self.file_owner]
                if not free:
                    if c.properties.pop("firmbom:nested_if_owned", None):
                        # its own identity inside the package that ships it (a Wi-Fi firmware blob of a
                        # firmware package): reported as a component embedded in that package
                        others.append(Candidate(**{**c.__dict__, "owns_files": False}))
                    continue
                c.properties.pop("firmbom:nested_if_owned", None)
                c = Candidate(**{**c.__dict__, "files": free})
            k = self._key(c)
            comp = self.comps.get(k)
            if comp is None:
                comp = self._new(c, owner=True)
            else:
                comp.absorb(c)
            for f in c.files:
                self.file_owner.setdefault(f, k)
        # 1b. files unpacked from an owned file (members of libfoo.a, entries of an .apk/.jar, a kernel
        #     image's decompressed payload) belong to the same component
        self._inherit_ownership()
        self._derived_ownership()
        self._regroup_member_libraries(others)
        gone = {id(c) for c in self._drop_other_projects_literals(others)}
        others = [c for c in others if id(c) not in gone]
        # 2. versionless sightings merge into a single versioned sibling (an owner's version counts too)
        by_group: dict[str, list[Candidate]] = {}
        for c in others:
            by_group.setdefault(c.group_key or f"name:{_norm(c.name)}", []).append(c)
        owner_versions: dict[str, set[str]] = {}
        for c in owners:
            if c.version:
                owner_versions.setdefault(c.group_key or f"name:{_norm(c.name)}", set()).add(c.version)
        for g, lst in by_group.items():
            full = {c.version for c in lst if c.version and not _series_only(c)} | owner_versions.get(g, set())
            for c in lst:
                if c.version and _series_only(c) and any(v.startswith(c.version + ".") for v in full):
                    # a release series read off an ABI marker ("6" from QNX's libc.so.3) beside the full release
                    # of the same series stated elsewhere: one component, the full release
                    _note_series(c)
            for c in lst:
                if c.version and _MAJOR_ONLY.fullmatch(c.version):
                    # a release major read off a data-file name or soname ("58" from icudt58l) beside the one
                    # full release of that major stated elsewhere ("58.2"): the full release
                    longer = {v for v in full if v.startswith(c.version + ".")}
                    if len(longer) == 1:
                        c.properties.setdefault("firmbom:release_series", c.version)
                        c.version = longer.pop()
            code = {c.version for c in lst if c.version and self._in_code(c)}
            if len(code) == 1 and g.startswith("sig:"):
                main = next(iter(code))
                for c in lst:
                    if c.version and c.version != main and self._header_statement(c):
                        # a release in the header of a data file (a configuration image the project's tool
                        # wrote) beside the one release the project's code states: the code's component; the
                        # data file's statement says which tool release wrote it, not a second release of the
                        # project, and is kept as a property
                        c.properties["firmbom:data_file_version"] = f"{c.version} (header of {c.files[0]})"
                        c.version = main
            line_blocked: set[int] = set()
            for c in lst:
                if not c.version:
                    line = _soname_release_line(c.files, lst)
                    if isinstance(line, str):
                        c.version = line
                    elif line is False:
                        line_blocked.add(id(c))
            same_file: set[int] = set()  # releases taken from a sibling in the same file: never a banner's own
            for c in lst:
                if c.version or not c.files or \
                        c.properties.get("firmbom:identity_basis") == "header-instantiation":
                    continue
                # the release a sibling sighting states in the very same files: one copy of the project seen
                # twice (bzip2's fingerprint and its "1.0.5, 10-Dec-2007" in one static program), not a second,
                # unversioned component; taken only when every file of it carries one release. A fingerprint's
                # possible releases do not veto it: the pack's feature sets come from distribution builds, and a
                # static build of another configuration misses or adds features (corpus C: libjpeg-turbo 3.0.4
                # and 2.1.5.1, Mbed TLS 3.6.5 all read as a neighbouring release the pack also holds)
                same = [o for o in lst if o.version and o is not c and set(o.files) & set(c.files)]
                rels = {o.version for o in same}
                if len(rels) != 1 or not all(any(f in o.files for o in same) for f in c.files):
                    continue
                c.version = next(iter(rels))
                c.properties["firmbom:version_basis"] = "release stated in the same file"
                same_file.add(id(c))
            versions = {c.version for c in lst if c.version} | owner_versions.get(g, set())
            # a program identified by its own version format takes a sibling's release only from the same
            # kind of evidence: "GCC: (...) 12.4.0" in some file says what compiled that file, not which
            # gcc an unversioned gcc driver elsewhere in the image is
            own_versions = {c.version for c in lst if c.version and _own_banner(c) and id(c) not in same_file} | \
                owner_versions.get(g, set())
            if len(versions) != 1:
                continue  # several releases of it in the image (gcc 12 and 13): which one is unknown
            # (a library of another ABI series is another release line: libssl.so.3 beside the "OpenSSL 1.1.1w"
            # of libssl.so.1.1)
            versioned = [f for c in lst if c.version for f in c.files]
            # the one release is stated by a file the project installs beside its programs (detect_version_files,
            # found only where the image holds the project's own files): its unversioned sightings take it
            release_file = any(c.version and c.properties.get("firmbom:version_basis") == "release file" for c in lst)
            for c in lst:
                if c.properties.get("firmbom:identity_basis") == "header-instantiation":
                    continue  # headers compiled into this program: another file's release is not this one's
                if _fingerprint_only(c):
                    continue  # a fingerprint names the project only: a sibling's release is not read into it
                if not c.version and c.files and self._in_code(c) and not release_file and not _kernel_part(c) and \
                        not any(file_relates(c, f) for f in c.files):
                    continue  # a copy compiled into another program: the system library's release is not its own
                if not c.version and (own_versions == versions or not _own_banner(c)):
                    if (_other_series(self._with_sonames(c.files), self._with_sonames(versioned))
                            or id(c) in line_blocked):
                        continue
                    if _below_floor(next(iter(versions)), c):
                        # its own symbol versions need a later release (Bitdefender's bundled libgcc_s defines
                        # GCC_7.0.0 beside the system's gcc 4.5.3): another build of the project
                        continue
                    c.version = next(iter(versions))
                    if c.files and not set(c.files) & set(versioned):
                        # (a fileless sighting, facts about the project such as kernel module signing, has no
                        # file of its own to be another build: it keeps only facts, so it can join a package)
                        # the release was seen in other files only: a statically linked copy can be another
                        # release than the shared library next to it, so say how this version was reached
                        c.properties["firmbom:version_basis"] = "inferred-from-sibling-file"
        # 3. non-owning sightings; those that state a release first, so that an unversioned sighting of the
        #    same file folds into it instead of the release spreading to every unversioned file of the group
        #    (among those, the better-evidenced first: a tie used to fall to detector module order, so a soname
        #    guess could win over a build path; the sort is stable, so equal evidence keeps its order)
        for c in sorted(others, key=lambda c: (not c.version, -max((e.confidence for e in c.evidence), default=0.0))):
            self._place(c)
        self._merge_module_twins()
        self._merge_kernel_module_signatures()
        self._releases_in_member_names()
        self._merge_same_package()
        self._merge_signature_into_maven()
        self._fork_over_parent()
        self._merge_renamed_packages()
        self._merge_distro_language_twins()
        self._merge_archive_members()
        self._derived_ownership(listed=True)  # again: sources placed in step 3 (a jar named by its own manifest)
        self._members_leave_build_groups()
        self._yield_to_exact()  # W4: a generic sighting never keeps a file an exact identity names
        self._yield_fingerprints()
        self._yield_instantiations()
        self._yield_code_matches()
        # a versionless sighting in the project's own library joins the project's one other component before
        # sightings read releases of their own
        self._fold_fingerprint_members()
        self._read_fingerprint_releases()
        self._realname_release_versions()
        # again: a fingerprint sighting that held a file outside the archive (libcurl.a's url.o beside ookla) is
        # left with archive members only once the fingerprints yielded
        self._merge_archive_members()
        # (one component per identified project before unattributed files look for their project's component)
        self._merge_split_projects()
        # 4. unattributed executables
        self._proprietary()
        self._merge_split_projects()  # W4: one project's files sighted apart in one place are one component
        for f, labels in self.file_compilers.items():
            k = self.file_owner.get(f)
            if k in self.comps:
                for label in sorted(labels):
                    _add_prop(self.comps[k], "firmbom:compiler", label)
        # 5. finalize
        for comp in self.comps.values():
            if comp.owner:
                for f in comp.files:
                    self.file_owner.setdefault(f, comp.key)
        # 6. licence texts shipped in the image (/usr/share/licenses/<pkg>/COPYING ...)
        self._license_files()
        self._debian_changelog_versions()
        self._binary_copyright()
        self._knowledge_declared()
        self._doc_changelogs()
        self._changelog_fixes()
        # 7. SBOMs shipped in the image: corroborate what was detected, report what was not
        self._reconcile_declared()
        # 8. a version below the release its own symbol versions require cannot be right
        self._check_version_floors()
        # 9. a package's library whose file name states another release of the same series
        self._file_name_releases()
        # 10. a framework's own component directories are parts of the framework
        self._nest_framework_parts()
        return list(self.comps.values())

    def _nest_framework_parts(self) -> None:
        """ESP-IDF's own component directories (hal, esp_wifi, nvs_flash: idf-component:* sightings) are parts of
        the framework, not projects of their own. Each sits in the one esp-idf component that shares its file or
        its host, so the SBOM nests it there (CycloneDX containment, firmbom:part_of) instead of listing it beside
        the framework as a separate identity. Upstream projects IDF vendors (lwip, mbedtls, freertos) keep their
        own identity and place."""
        frameworks = [c for c in self.comps.values() if c.group_key == "sig:esp_idf"]
        if not frameworks:
            return
        for c in self.comps.values():
            if not c.group_key.startswith("idf-component:"):
                continue
            hosts = [h for h in frameworks if (h.files & c.files) or (h.embedded_in & c.embedded_in)]
            if len(hosts) != 1:
                continue
            c.embedded_in = {hosts[0].key}
            c.properties["firmbom:part_of"] = hosts[0].name

    def _realname_release_versions(self) -> None:
        """An identified project without a release (found by its code or symbols, not a version string) owning its
        own shared libraries whose real names state a full release (libmbedtls.so.2.28.9): that release, when the
        project is one that names its libraries by release (data/so_release.json: Mbed TLS, zlib, ncurses) and
        every such library agrees. Most projects put an ABI number there instead (libmnl.so.0.2.0 is libmnl 1.0.5,
        libxml2.so.16.1.3 is libxml2 2.15.3), so a real name says nothing of the release for a project not listed;
        a two-part number (libfoo.so.1.3) may be a soname series and is not used either."""
        from ..analyze.signatures import get_database
        db = get_database()
        named: dict[str, list[_Comp]] = {}
        for c in self.comps.values():
            named.setdefault(_norm(c.name), []).append(c)
        for comp in list(self.comps.values()):
            if comp.version or comp.type == "cryptographic-asset" or not comp.files or \
                    any(o.version for o in named.get(_norm(comp.name), ()) if o is not comp):
                continue
            sid = comp.properties.get("firmbom:signature")
            sigs = [s for s in db.signatures.values() if s.id == sid or _norm(s.name) == _norm(comp.name)]
            if not sigs:
                continue
            releases: dict[str, str] = {}
            for f in sorted(comp.files):
                if comp.owner and self.file_owner.get(f, comp.key) != comp.key:
                    continue  # listed, but another component owns it
                base = f.rsplit("/", 1)[-1]
                m = _SO_RELEASE.search(base)
                if m is None or base.startswith("ld-"):
                    continue
                rel = _major_in_name_release(base) or (
                    m.group(1) if _release_named(base.split(".so", 1)[0], m.group(1)) else None)
                if rel is None or rel.count(".") < 2:
                    continue
                low = base.lower()
                # the library is the project's own by name: a member or hint file, or a file hint in its name
                if any(self._is_member_file(s, f) or any(rx.fullmatch(low) for rx in s.hint_files)
                       or any(hint_in_name(h, low) for h in s.file_hints) for s in sigs):
                    releases[f] = rel
            if len(set(releases.values())) != 1:
                continue
            f, rel = min(releases.items())
            comp.version = rel
            comp.properties["firmbom:version_basis"] = "library file name"
            comp.evidence.append(Evidence("filename-version", "release in the real name of the project's library",
                                          location=f, quote=f.rsplit("/", 1)[-1], confidence=0.5))

    def _file_name_releases(self) -> None:
        """A package database entry (libmbedtls 2.14.1-1) owning a library whose file name states a full release
        of the same major but another minor (libmbedcrypto.so.2.12.0): the file was not built from the recorded
        release (a stale or hand-copied file); the conflict is recorded, the package version stays."""
        for comp in self.comps.values():
            if not comp.owner or not comp.version or not any(e.method.startswith("package-db")
                                                              for e in comp.evidence):
                continue
            up = upstream_version(comp.version).split(".")
            if len(up) < 2 or not (up[0].isdigit() and up[0] != "0"):
                continue
            for f in sorted(comp.files):
                m = _SO_FULL_RELEASE.search(f)
                if not m:
                    continue
                major, minor = m.group(2), m.group(3)
                rel = m.group(1)
                if major == up[0] and minor != re.match(r"\d*", up[1]).group(0) and \
                        not versions_agree(rel, upstream_version(comp.version)):
                    comp.conflicts.add(rel)
                    comp.evidence.append(Evidence("filename:soname", "library file name states another release",
                                                  f, rel, 0.3))



    def _merge_module_twins(self) -> None:
        """A build-module listing (Android NOTICE: ``curl_v_curl-8_0_1`` owning /system/bin/curl) and the
        signature component of the same project and version found in other files (a static copy inside
        another binary) are one component with several occurrences."""
        sigs: dict[tuple[str, str], list[_Comp]] = {}
        for comp in self.comps.values():
            # signature sightings and bundled-class sightings (classes.dex): same version, or neither versioned
            if comp.group_key.startswith("sig:") or (comp.evidence and all(
                    e.method.startswith("java-classes") for e in comp.evidence)):
                sigs.setdefault((_norm(comp.name), comp.version or ""), []).append(comp)
        moved: dict[tuple[str, str], tuple[str, str]] = {}
        modules: dict[str, list[_Comp]] = {}
        for comp in list(self.comps.values()):
            if not comp.group_key.startswith("android-module:"):
                continue
            modules.setdefault(_norm(comp.name), []).append(comp)
            for twin in sigs.get((_norm(comp.name), comp.version or ""), []):
                if twin.key not in self.comps or twin.key == comp.key:
                    continue
                self._fold(comp, twin)
                moved[twin.key] = comp.key
        # A platform build compiles every copy of a project from one source tree: when the build-module
        # listing gives the project a single version, the unversioned signature sightings of it (static copies
        # whose strings carry no version) and the versioned ones that agree with it are that module.
        for name, mods in modules.items():
            versions = {m.version for m in mods if m.version}
            if len(versions) != 1:
                continue
            v = next(iter(versions))
            comp = next(m for m in mods if m.version == v)
            for (sname, sver), twins in sigs.items():
                if sname != name or (sver and (sver == v or not versions_agree(sver.lstrip("rR"), v.lstrip("rR")))):
                    continue
                for twin in twins:
                    if twin.key not in self.comps or twin.key == comp.key or twin.key in moved:
                        continue
                    if not sver:
                        _add_prop(comp, "firmbom:version_basis", "build-module listing (unversioned copies)")
                    self._fold(comp, twin)
                    moved[twin.key] = comp.key
        # An unversioned module listing and the one versioned identification of the same name elsewhere
        # (a library's own version file, "firebase-messaging 21.0.1") are one component: the listing's files
        # and licences join the versioned one.
        by_name: dict[str, list[_Comp]] = {}
        for comp in self.comps.values():
            if comp.version and comp.type != "cryptographic-asset" and not comp.group_key.startswith("android-module:"):
                by_name.setdefault(_norm(comp.name), []).append(comp)
        for name, mods in modules.items():
            if any(m.version for m in mods):
                continue
            versioned = [c for c in by_name.get(name, []) if c.key not in moved]
            if len({c.version for c in versioned}) != 1 or len(versioned) != 1:
                continue
            target = versioned[0]
            for m in mods:
                if m.key in self.comps and m.key not in moved:
                    self._fold(target, m)
                    moved[m.key] = target.key
        self._redirect(moved)

    def _merge_kernel_module_signatures(self) -> None:
        """An out-of-tree module reported from its modinfo (kmod-tfat 3015.1.29.5_1) and the signature of the
        project that names that module file among its members (Tuxera FAT: tfat.ko) are one component under
        the project's name. The modinfo release may carry a "v" the project's banner does not (lctserial's
        "v0.03"); a release that disagrees keeps them apart. A library compiled into a module (zlib inside a
        vendor driver) does not list the module as its member and stays a component of its own."""
        from ..analyze.signatures import get_database
        db = get_database()
        by_file: dict[str, list[_Comp]] = {}
        for comp in self.comps.values():
            if comp.group_key.startswith("sig:") and comp.group_key != "sig:linux_kernel":
                for f in comp.files:
                    by_file.setdefault(f, []).append(comp)
        moved: dict[str, str] = {}
        for comp in list(self.comps.values()):
            if not comp.group_key.startswith("kmod:") or comp.key in moved or not comp.files:
                continue
            twins = {t.key: t for f in comp.files for t in by_file.get(f, ())
                     if t.key in self.comps and t.key not in moved}
            owners = []
            for t in twins.values():
                sig = db.signatures.get(t.group_key[4:])
                if sig is not None and sig.members and all(self._is_member_file(sig, f) for f in comp.files):
                    owners.append(t)
            if len(owners) != 1:
                continue
            target = owners[0]
            mine, theirs = (comp.version or "").lstrip("vV"), (target.version or "").lstrip("vV")
            if mine and theirs and mine != theirs and not versions_agree(mine, theirs):
                continue
            if not target.version and comp.version:
                target.version = mine
            self._fold(target, comp)
            moved[comp.key] = target.key
        self._redirect(moved)

    def _releases_in_member_names(self) -> None:
        """A project that installs its libraries under their release (uClibc's libuClibc-0.9.33.2.so,
        ld-uClibc-0.9.33.2.so, libm-0.9.33.2.so) states the release in the file names its signature lists as
        members. An unversioned component whose release-named members all name one release is that release.
        Files of other content without a release name beside them (the system's libc.so.0 next to an add-on
        package's libuClibc-0.9.28.so) are another build: the release-named ones become a component of their
        own. Several releases among the names say nothing."""
        from ..analyze.signatures import get_database
        db = get_database()
        for comp in list(self.comps.values()):
            if comp.version or not comp.group_key.startswith("sig:") or comp.key not in self.comps:
                continue
            sig = db.signatures.get(comp.group_key[4:])
            if sig is None or not sig.members:
                continue
            named: dict[str, str] = {}
            for f in comp.files:
                m = _MEMBER_RELEASE_SO.search(f.rsplit("/", 1)[-1])
                if m and self._is_member_file(sig, f):
                    named[f] = m.group(1)
            # the project's own library must be among them (libuClibc-0.9.28.so): a vendor SDK that suffixes its
            # libraries with its toolchain's C library release (Ralink's libnvram-0.9.28.so) states no release
            # of its own
            if len(set(named.values())) != 1 or not any(
                    rx.fullmatch(f.rsplit("/", 1)[-1]) for f in named for rx in sig.owner_files):
                continue
            release = next(iter(named.values()))
            sha = {f: getattr(self.nodes_by_path.get(f), "sha256", None) for f in comp.files}
            named_sha = {sha[f] for f in named} - {None}
            rest = [f for f in comp.files if f not in named and not (sha[f] and sha[f] in named_sha)]
            ev = Evidence("filename-version", "release in the file names of the project's libraries",
                          location=min(named), quote=min(named).rsplit("/", 1)[-1], confidence=0.6)
            if not rest:
                comp.version = release
                comp.properties["firmbom:version_basis"] = "library file name"
                comp.evidence.append(ev)
                continue
            moved = set(named) | {f for f in comp.files if sha[f] and sha[f] in named_sha}
            key = (comp.group_key, release)
            twin = self.comps.get(key)
            if twin is None:
                twin = _Comp(key=key, name=comp.name, version=release, type=comp.type, origin=comp.origin,
                             supplier=comp.supplier, licenses=list(comp.licenses), purl_type=comp.purl_type,
                             namespace=comp.namespace, cpe=comp.cpe, owner=comp.owner, group_key=comp.group_key,
                             description=comp.description, cpe_part=comp.cpe_part,
                             properties={k: v for k, v in comp.properties.items()
                                         if k in ("firmbom:signature", "firmbom:category", "firmbom:origin")})
                self.comps[key] = twin
            twin.files |= moved
            twin.evidence += [e for e in comp.evidence if (e.location or "").split("#", 1)[0] in moved] + [ev]
            twin.properties["firmbom:version_basis"] = "library file name"
            comp.files -= moved
            comp.evidence = [e for e in comp.evidence if (e.location or "").split("#", 1)[0] not in moved]
            for f in moved:
                if self.file_owner.get(f) == comp.key:
                    self.file_owner[f] = key

    def _with_sonames(self, files: Iterable[str]) -> list[str]:
        """The paths plus the ELF sonames of the libraries among them and the libraries they link: a
        release-named file states its ABI series only in its soname (ld-uClibc-1.0.22.so is ld-uClibc.so.1),
        and a library of one build links that build's own loader (uClibc 0.9's libc.so.0 needs ld-uClibc.so.0,
        uClibc-ng's libc.so.0 needs ld-uClibc.so.1)."""
        out = list(files)
        for f in out[:]:
            n = self.nodes_by_path.get(f)
            if n is not None and n.fmt == "elf":
                ef = self.facts.elf(n) or {}
                so = ef.get("soname")
                if so and so != f.rsplit("/", 1)[-1]:
                    out.append(str(so))
                out.extend(str(x) for x in ef.get("needed") or () if x)
        return out

    def _fold(self, comp: "_Comp", twin: "_Comp") -> None:
        """``twin`` is another listing of ``comp``: its occurrences and facts join ``comp``."""
        comp.files |= twin.files
        comp.evidence.extend(twin.evidence)
        comp.embedded_in |= twin.embedded_in
        for lic in twin.licenses:
            if lic not in comp.licenses:
                comp.licenses.append(lic)
        for k, v in twin.properties.items():
            comp.properties.setdefault(k, v)
        comp.cpe = comp.cpe or twin.cpe
        comp.supplier = comp.supplier or twin.supplier
        if (comp.purl_type or "generic") == "generic" and (twin.purl_type or "generic") != "generic":
            # the build-module listing names no ecosystem; the classes or crate found say which one it is
            comp.purl_type, comp.namespace = twin.purl_type, twin.namespace
        comp.namespace = comp.namespace or twin.namespace
        comp.conflicts |= twin.conflicts
        if comp.origin == ORIGIN_UNKNOWN:
            comp.origin = twin.origin
        comp.owner = comp.owner or twin.owner
        del self.comps[twin.key]

    def _merge_same_package(self) -> None:
        """One language-ecosystem package (same type, name and version) found in several places (a jar in one
        app, the same classes dexed into another) is one component with several occurrences. A listing
        without a namespace (a jar manifest has no Maven group) joins the namespaced one when there is
        exactly one; different namespaces stay apart."""
        groups: dict[tuple[str, str, str], list[_Comp]] = {}
        for comp in self.comps.values():
            if comp.purl_type in LANG_PURLS and not comp.properties.get("firmbom:origin_basis"):
                groups.setdefault((comp.purl_type, comp.name.lower(), comp.version or ""), []).append(comp)
        moved: dict = {}
        for _, comps in sorted(groups.items()):
            if len(comps) < 2:
                continue
            spaces = sorted({(c.namespace or "").lower() for c in comps} - {""})
            for space in spaces or [""]:
                members = [c for c in comps if (c.namespace or "").lower() == space or
                           (not c.namespace and len(spaces) <= 1)]
                if len(members) < 2:
                    continue
                members.sort(key=lambda c: (not c.namespace, not c.owner, -len(c.files), str(c.key)))
                for twin in members[1:]:
                    if twin.key in self.comps:
                        self._fold(members[0], twin)
                        moved[twin.key] = members[0].key
        self._redirect(moved)

    def _merge_signature_into_maven(self) -> None:
        """An app's Java classes and its native libraries can name the same project (React Native: the
        ``com/facebook/react`` classes in classes.dex and the signature of ``libreactnative.so``). A generic
        signature sighting and a Maven listing of the same name, one release at most between them, are one
        component with both sets of files, not a listing and a duplicate."""
        maven: dict[str, list[_Comp]] = {}
        for comp in self.comps.values():
            # (an iOS framework's Info.plist names the library the app's executable also links by module name)
            if (comp.purl_type == "maven" and not comp.owner) or (comp.group_key or "").startswith("ios-framework:"):
                maven.setdefault(_norm(comp.name), []).append(comp)
        moved: dict = {}
        for comp in sorted(self.comps.values(), key=lambda c: str(c.key)):
            if comp.key not in self.comps or not (comp.group_key or "").startswith("sig:") or comp.owner:
                continue
            twins = maven.get(_norm(comp.name), [])
            if len(twins) != 1 or twins[0].key not in self.comps or twins[0].key == comp.key:
                continue
            twin = twins[0]
            if comp.version and twin.version and comp.version != twin.version:
                continue
            twin.version = twin.version or comp.version
            self._fold(twin, comp)
            moved[comp.key] = twin.key
        self._redirect(moved)

    def _fork_over_parent(self) -> None:
        """BoringSSL keeps OpenSSL's algorithm tables and API names, so a fingerprint of OpenSSL's code matches the
        same file that carries BoringSSL's own markers (Conscrypt's libconscrypt_jni.so). The release-less
        OpenSSL sighting of a file a BoringSSL sighting names is that fork, not a second library."""
        forks = [c for c in self.comps.values() if c.group_key == "sig:boringssl"]
        if not forks:
            return
        own = set().union(*(c.files for c in forks))
        moved: dict = {}
        for comp in sorted(self.comps.values(), key=lambda c: str(c.key)):
            if comp.group_key != "sig:openssl" or comp.version or comp.owner or not (comp.files & own):
                continue
            comp.files -= own
            if not comp.files:
                moved[comp.key] = forks[0].key
                del self.comps[comp.key]
        self._redirect(moved)

    def _yield_to_exact(self) -> None:
        """W4, one component per real thing: a generic sighting (fingerprint or signature, versionless or not) of a
        project gives up every file that an exact identity of the same project names, with the evidence located in
        that file. Its fingerprint statistics and release are then recounted from the evidence that remains, and
        the sighting is removed when nothing remains of it."""
        ordered = sorted(self.comps.values(), key=lambda c: str(c.key))
        # exact identities are never removed here (only generic sightings are), so one list serves every sighting
        exact = [e for e in ordered if _is_exact(e) and e.files]
        if not exact:
            return
        for g in ordered:
            if g.key not in self.comps or g.owner or _is_exact(g):
                continue
            for e in exact:
                if not names_match(g.name, e):
                    continue
                own = set(e.files)
                if not (g.files & own) and not any(_evidence_file(ev) in own for ev in g.evidence):
                    continue
                g.files -= own
                g.evidence = [ev for ev in g.evidence if _evidence_file(ev) not in own]
                self._recount(g)
                if g.key not in self.comps:
                    break

    def _yield_fingerprints(self) -> None:
        """A fingerprint sighting claims the files nothing else names. It gives up a file that
        (a) another identified component of the same project holds (openssl's 1.0.2a copy found by its version
            string beside the fingerprint of OpenSSL in the same file),
        (b) is a library named for the sighted project that another identified component owns or lists as its
            member (Debian's iptables package ships libxtables.so.10; a kernel module is no member file of
            "zlib" for being listed by the kernel's signature, so only a file named for the project counts), or
        (c) is not named for the sighted project, when the fingerprint is a weak resemblance (coverage below
            WEAK_FINGERPRINT): a few shared strings make no embedded copy (libxtables in the iptables program,
            libmicrohttpd in lighttpd), and the file is left to the project that ships it.
        A sighting left with no file is removed. A fingerprint on a file nothing else names, or a strong one in
        another project's file (a static copy of readline in bash), stays."""
        from ..analyze.signatures import get_database
        db = get_database()
        sightings = [g for g in sorted(self.comps.values(), key=lambda c: str(c.key))
                     if _fingerprint_only(g)]
        if not sightings:
            return
        identified = [h for h in self.comps.values() if _identified_by_more(h) and h.type != "cryptographic-asset"]
        for g in sightings:
            if g.key not in self.comps:
                continue
            try:
                weak = float(g.properties.get("firmbom:fingerprint_score", "1")) < WEAK_FINGERPRINT
            except ValueError:
                weak = False
            # a release the binary states, which the features allow or which lies on a release line next to theirs,
            # is a second reading: not a weak resemblance (a static xz 5.4.6 in a program covers 0.07 of the pack's
            # xz builds and states "5.4.6" on xz's 5.4 line). A literal that is merely some release of the project,
            # however far from what the features allow, is not: OpenSSH's sshd resembles libssh2 (0.09, the SSH
            # protocol's names) and carries zlib's ZLIB_VERSION "1.2.8", a libssh2 release too
            basis = g.properties.get("firmbom:version_basis", "")
            stated = basis.startswith("fingerprint-and-version-string") or (
                g.properties.get("firmbom:fingerprint_literal_near") == "true" and basis.startswith(_LITERAL_BASES))
            weak = weak and not stated
            # a partial resemblance (libksba's ASN.1 code read as a fifth of libtasn1) or a sibling family's strings
            # only: no claim on a file a package record names exactly. A static copy covers most of its project.
            try:
                partial = float(g.properties.get("firmbom:fingerprint_score", "1")) < PARTIAL_FINGERPRINT
            except ValueError:
                partial = False
            ambiguous = not stated and (partial or g.properties.get("firmbom:fingerprint_shared") == "true")
            # files another kind of sighting also names (a signature's sighting merged into this component) stay
            solid = {_evidence_file(e) for e in g.evidence if not e.method.startswith("binary:fingerprint:")}
            give_up: set[str] = set()
            files = sorted(g.files | {_evidence_file(e) for e in g.evidence})
            for f in files:
                if f in solid:
                    continue
                named = file_relates(Candidate(name=g.name), f)
                if not named and not weak and not stated and 1 < len(files) <= 200:
                    # the sighting's coverage is its best file's; this file alone may be a weak resemblance
                    # (the iptables program beside the libxtables library)
                    from ..analyze.detectors import fingerprints
                    try:
                        own = fingerprints.reidentify(self.view, self.facts, [f], g.name)
                        file_weak = not own or float(
                            own[0].properties.get("firmbom:fingerprint_score", "1")) < WEAK_FINGERPRINT
                    except Exception:  # noqa: BLE001 - the file's own coverage is unknown: the sighting's stands
                        file_weak = False
                    if file_weak:
                        give_up.add(f)
                        continue
                if weak and not named:
                    give_up.add(f)
                    continue
                holder = self.comps.get(self.file_owner.get(f))
                if named and holder is not None and holder is not g and _identified_by_more(holder) \
                        and holder.type != "cryptographic-asset":
                    give_up.add(f)
                    continue
                if ambiguous and holder is not None and holder is not g and _is_exact(holder):
                    give_up.add(f)
                    continue
                for h in identified:
                    if h is g:
                        continue
                    sig = db.signatures.get(h.group_key[4:]) if h.group_key.startswith("sig:") else None
                    # (a project's later name: mbed TLS features in a file stating "PolarSSL 1.2.3")
                    renamed = sig is not None and h.version is not None and any(
                        names_match(n, g) for n in sig.renamed_to)
                    if (names_match(g.name, h) or _same_upstream(g, h) or renamed) and (
                            f in h.files or any(_evidence_file(e) == f for e in h.evidence)):
                        give_up.add(f)
                        break
                    if sig is not None and sig.members and not names_match(g.name, h) \
                            and self._is_member_file(sig, f) and named:
                        give_up.add(f)
                        break
            if not give_up:
                continue
            g.files -= give_up
            g.evidence = [ev for ev in g.evidence if _evidence_file(ev) not in give_up]
            for f in give_up:
                if self.file_owner.get(f) == g.key:
                    del self.file_owner[f]
            self._recount(g)

    def _yield_instantiations(self) -> None:
        """A versionless header-instantiation sighting (Boost's templates compiled into a program) gives up a file
        that a sighting of the same project with a release names (ookla's "re_detail_106900" is Boost 1.69.0): the
        file's headers are that release's. A sighting left with no file is removed."""
        inst = [g for g in sorted(self.comps.values(), key=lambda c: str(c.key))
                if not g.version and g.properties.get("firmbom:identity_basis") == "header-instantiation"]
        if not inst:
            return
        versioned = [h for h in self.comps.values() if h.version]
        for g in inst:
            held: set[str] = set()
            for h in versioned:
                if h is not g and names_match(g.name, h):
                    held |= h.files | {_evidence_file(e) for e in h.evidence}
            gone = (g.files | {_evidence_file(e) for e in g.evidence}) & held
            if not gone:
                continue
            g.files -= gone
            g.evidence = [ev for ev in g.evidence if _evidence_file(ev) not in gone]
            for f in gone:
                if self.file_owner.get(f) == g.key:
                    del self.file_owner[f]
            self._recount(g)

    def _yield_code_matches(self) -> None:
        """A sighting made by code-level matching alone does not claim a shared library that is named for another
        project and held by an identified component of it: lz4's liblz4.so.1.8.3 matched zstd's hash and match
        functions (both projects carry xxHash) and was reported as zstd (closed-source bench, ASUS and Ubiquiti).
        A code match in a program, or in a library named for the matched project, stays. A sighting left with no
        file is removed."""
        def code_only(c: "_Comp") -> bool:
            return bool(c.evidence) and all(e.method.startswith("binary:code:") for e in c.evidence)

        for g in [c for c in sorted(self.comps.values(), key=lambda c: str(c.key)) if code_only(c)]:
            if g.key not in self.comps:
                continue
            gone: set[str] = set()
            for f in sorted(g.files | {_evidence_file(e) for e in g.evidence}):
                if not _SHARED_LIB_NAME.search(f.rsplit("/", 1)[-1]) or file_relates(Candidate(name=g.name), f):
                    continue
                if any(h is not g and h.type != "cryptographic-asset" and not code_only(h) and _identified_by_more(h)
                       and (f in h.files or any(_evidence_file(e) == f for e in h.evidence))
                       and (file_relates(Candidate(name=h.name), f) or _is_exact(h))
                       for h in self.comps.values()):
                    gone.add(f)
            if not gone:
                continue
            g.files -= gone
            g.evidence = [ev for ev in g.evidence if _evidence_file(ev) not in gone]
            for f in gone:
                if self.file_owner.get(f) == g.key:
                    del self.file_owner[f]
            if not g.files and not g.evidence:
                del self.comps[g.key]
                self.file_owner = {f: k for f, k in self.file_owner.items() if k != g.key}

    def _read_fingerprint_releases(self) -> None:
        """A fingerprint names the project, not its release (the pack holds one distribution's releases). When the
        project's own strings state the release beside its name ("SSH-2.0-libssh2_1.6.0"), the sighting has that
        release: what the binary says outranks a feature count."""
        for g in sorted(self.comps.values(), key=lambda c: str(c.key)):
            if g.version or not g.files or not _fingerprint_only(g) or g.key not in self.comps:
                continue
            labels = [g.name]
            for f in sorted(g.files)[:20]:
                n = self.nodes_by_path.get(f)
                so = (self.facts.elf(n) or {}).get("soname") if n is not None and n.fmt == "elf" else None
                base = f.rsplit("/", 1)[-1]
                # a library's file name is the project's (libssh2.so.1.0.1); a program's is its own: bash holding a
                # static readline states "Bash version 5.2.15", which is no release of readline
                lib = so or _SHARED_LIB_NAME.search(base)
                for alt in (_stem(so) if so else None, _stem(base) if lib else None):
                    if alt and alt not in labels:
                        labels.append(alt)
            found: tuple[str, str, str] | None = None
            for f in sorted(g.files)[:20]:
                n = self.nodes_by_path.get(f)
                if n is None or (n.size or 0) >= (256 << 20):
                    continue
                strs = [s for _, s in self.facts.strings(n)][:200000]
                for lab in labels:
                    v = self._guess_version(lab, strs)
                    if v:
                        quote = next((s for s in strs if v in s and lab.split("-", 1)[0].lower() in s.lower()), "")
                        found = (v, f, quote[:200])
                        break
                if found:
                    break
            method, basis, why = "version-string", "version-string", \
                "release stated next to the project's name in its strings"
            if found is None:
                # the library files' own names state one release the features allow (libmbedtls.so.2.13.0)
                allowed = set(g.properties.get("firmbom:possible_versions", "").split(","))
                named = {m.group(1): f for f in sorted(g.files) for m in [_SO_FULL_RELEASE.search(f)] if m}
                if len(named) != 1 or next(iter(named)) not in allowed:
                    continue
                v = next(iter(named))
                found = (v, named[v], named[v].rsplit("/", 1)[-1])
                method, basis, why = "filename-version", "library file name", \
                    "release in the file name of the project's library, one the features allow"
            version, path, quote = found
            old, new = g.key, (g.group_key, version)
            g.version = version
            g.properties["firmbom:version_basis"] = basis
            g.evidence.append(Evidence(method, why, location=path, quote=quote, confidence=0.5))
            twin = self.comps.get(new)
            if twin is not None and twin is not g:
                self._fold(twin, g)
            else:
                del self.comps[old]
                g.key = new
                self.comps[new] = g
            self._redirect({old: new})

    def _fold_fingerprint_members(self) -> None:
        """A versionless fingerprint sighting of a project in the project's own library (libgssapi_krb5.so named
        krb5 by its features) beside the project's one other component (krb5 from its soname and changelog) is
        that component, not a second build: it folds in. Left apart, the image held two krb5 components and the
        project's other libraries (libk5crypto, libkrb5support) joined neither. Only the project's own files move
        (a member file its signature lists, or a shared library named for the project, libtirpc.so.3 for
        libtirpc): a copy compiled into another program can be another release and stays apart."""
        from ..analyze.signatures import get_database

        def fingerprint_only(c: "_Comp") -> bool:
            return (not c.version and not c.owner and bool(c.files)
                    and any(e.method.startswith("binary:fingerprint:") for e in c.evidence)
                    and all(e.method.startswith("binary:fingerprint:") or e.method == "project-member"
                            for e in c.evidence))

        sigs_by_name: dict[str, list] = {}
        for sid, sig in sorted(get_database().signatures.items()):
            sigs_by_name.setdefault(_norm(sig.name), []).append(sig)

        def own_file(name: str, sigs: list, path: str) -> bool:
            if any(sig.members and self._is_member_file(sig, path) for sig in sigs):
                return True
            base = path.rsplit("/", 1)[-1].lower()
            m = re.fullmatch(r"(.+?)(?:-[\d.]+)?\.so(?:\.\d+)*", base)
            return bool(m) and _norm(m.group(1)) in (_norm(name), "lib" + _norm(name))

        moved: dict = {}
        for c in sorted(self.comps.values(), key=lambda c: str(c.key)):
            if c.key not in self.comps or not fingerprint_only(c):
                continue
            sigs = sigs_by_name.get(_norm(c.name), [])
            ids = {s.id for s in sigs}
            rest = [o for o in self.comps.values() if o.key != c.key and o.type != "cryptographic-asset"
                    and o.purl_type not in LANG_PURLS and not fingerprint_only(o)
                    and (_norm(o.name) == _norm(c.name) or o.properties.get("firmbom:signature") in ids)]
            if len(rest) != 1:
                continue
            target = rest[0]
            own = {f for f in c.files if own_file(c.name, sigs, f)}
            if own:
                if own == c.files:
                    self._fold(target, c)
                    moved[c.key] = target.key
                    continue
                # the project's own files go to its component; the sighting keeps the rest (libtirpc's features
                # also in glibc's libc.so.6, which carries Sun RPC code) and is recounted from what it keeps
                target.files |= own
                target.evidence.extend(e for e in c.evidence if _evidence_file(e) in own)
                for f in own:
                    if self.file_owner.get(f) == c.key:
                        self.file_owner[f] = target.key
                c.files -= own
                c.evidence = [e for e in c.evidence if _evidence_file(e) not in own]
                self._recount(c)
        if moved:
            self._redirect(moved)
            self._members = None  # the member index lists components that are gone

    def _recount(self, g: "_Comp") -> None:
        """Recount a generic sighting from the evidence it keeps (see ``_yield_to_exact``)."""
        from ..analyze.detectors import fingerprints
        fp = [ev for ev in g.evidence if ev.method.startswith("binary:fingerprint:")]
        other = [ev for ev in g.evidence if not ev.method.startswith("binary:fingerprint:")]
        if fp:
            paths = sorted({_evidence_file(ev) for ev in fp})
            cands = fingerprints.reidentify(self.view, self.facts, paths, g.name)
            best = min(cands, key=lambda c: (-len(c.files), c.version or "")) if cands else None
            if g.properties.get("firmbom:version_basis", "").startswith(_LITERAL_BASES):
                g.version = best.version if best else None  # the release rested on the removed evidence
            for k in FINGERPRINT_PROPS:
                g.properties.pop(k, None)
            if best is not None:
                g.properties.update({k: v for k, v in best.properties.items() if k in FINGERPRINT_PROPS
                                     or k == "firmbom:version_basis"})
                g.evidence = other + list(best.evidence)
            else:
                g.evidence = other
                g.properties.pop("firmbom:version_basis", None)
        if not g.files and not g.evidence:
            del self.comps[g.key]
            self.file_owner = {f: k for f, k in self.file_owner.items() if k != g.key}
            for other_comp in self.comps.values():
                other_comp.embedded_in.discard(g.key)

    def _merge_renamed_packages(self) -> None:
        """A shipped package a vendor renamed (ASUS's ipk "asuslibcurl" 7.24.0-1 holding curl 7.24.0's program
        and library) is the project its files identify: one component, the project's, with the package's name and
        version kept as properties. Only when the package name contains the project's, exactly one project
        identified in its files has a release, and that release is the package's upstream version."""
        sigs = [c for c in self.comps.values() if c.group_key.startswith("sig:") and c.version and c.files]
        moved: dict = {}
        for pkg in list(self.comps.values()):
            if not pkg.group_key.startswith("pkgfile:") or not pkg.version or not pkg.files:
                continue
            pname, up = _norm(pkg.name), upstream_version(pkg.version)
            inside = [s for s in sigs if s.key in self.comps and s.files <= pkg.files]
            hits = [s for s in inside if _norm(s.name) != pname and _norm(s.name) in pname
                    and (s.version == up or up.startswith(s.version + "."))]
            if len(hits) != 1 or len({s.version for s in inside if _norm(s.name) in pname}) != 1:
                continue
            sig = hits[0]
            purl = (sig.purl_type, sig.namespace)
            self._fold(sig, pkg)
            sig.purl_type, sig.namespace = purl
            sig.properties["firmbom:package_name"] = pkg.name
            sig.properties["firmbom:package_version"] = pkg.version
            moved[pkg.key] = sig.key
        self._redirect(moved)

    def _merge_distro_language_twins(self) -> None:
        """A distribution package of a language library (Debian's python-beaker 1.8.1-1) and the library's own
        metadata inside it (Beaker-1.8.1.egg-info) are one component: the distribution's, which says how it was
        built and patched, with the ecosystem's name and version kept as properties. Only when the package's
        name is the library's under the ecosystem prefix, the package lists the metadata, and the versions
        agree."""
        listers: dict[str, list[_Comp]] = {}
        for comp in self.comps.values():
            if comp.owner and comp.group_key.startswith("pkg:") and comp.purl_type not in LANG_PURLS:
                for f in comp.files:
                    listers.setdefault(f, []).append(comp)
        moved: dict = {}
        for lang in list(self.comps.values()):
            if lang.purl_type not in LANG_PURLS or not lang.files or lang.key not in self.comps:
                continue
            found = {id(p): p for f in lang.files for p in listers.get(f, ())
                     if p.key in self.comps and (m := _RECIPE_PREFIX.match(p.name.lower()))
                     and _norm(m.group(1)) == _norm(lang.name)
                     and (not lang.version or not p.version or versions_agree(p.version, lang.version))}
            if len(found) != 1:
                continue
            pkg = next(iter(found.values()))
            purl = (pkg.purl_type, pkg.namespace)
            name, version = lang.name, lang.version
            self._fold(pkg, lang)
            pkg.purl_type, pkg.namespace = purl
            pkg.properties["firmbom:ecosystem_package"] = f"{lang.purl_type}:{name}@{version or ''}".rstrip("@")
            moved[lang.key] = pkg.key
        self._redirect(moved)

    _ARCHIVE_MEMBER = re.compile(r"^(?P<archive>.*?\.a)/[^/]+$")

    def _merge_archive_members(self) -> None:
        """The members of one static library archive are one build of one project: a project found without a
        release in some members (libcurl.a's url.o, strerror.o) is the release another member of the same archive
        states (version.o's "libcurl/7.36.0"), when exactly one is stated there."""
        versioned: dict[tuple[str, str], set] = {}
        for c in self.comps.values():
            if c.group_key.startswith("sig:") and c.version:
                for f in c.files:
                    m = self._ARCHIVE_MEMBER.match(f)
                    if m:
                        versioned.setdefault((c.group_key, m.group("archive")), set()).add(c.key)
        moved: dict = {}
        for c in list(self.comps.values()):
            if not c.group_key.startswith("sig:") or c.version or not c.files:
                continue
            found = [self._ARCHIVE_MEMBER.match(f) for f in c.files]
            if not all(found):
                continue  # some file is not an archive member
            archives = {m.group("archive") for m in found}
            if not all(versioned.get((c.group_key, a)) for a in archives):
                continue
            targets = set().union(*(versioned[(c.group_key, a)] for a in archives))
            if len(targets) == 1:
                target = self.comps.get(next(iter(targets)))
                if target is not None and target.key != c.key:
                    self._fold(target, c)
                    moved[c.key] = target.key
        self._redirect(moved)

    def _redirect(self, moved: dict) -> None:
        if not moved:
            return
        for f, k in list(self.file_owner.items()):
            if k in moved:
                self.file_owner[f] = moved[k]
        for other in self.comps.values():
            hit = {k for k in other.embedded_in if k in moved}
            if hit:
                other.embedded_in = (other.embedded_in - hit) | {moved[k] for k in hit}
                other.embedded_in.discard(other.key)

    # properties that describe how a component was found, not the software: a split sighting folded into its
    # project's component does not bring them along
    _SIGHTING_PROPS = ("firmbom:origin_basis", "firmbom:grouping", "firmbom:version_basis", "firmbom:identity_basis",
                       "firmbom:abi_version", "firmbom:cpe_basis", "firmbom:version_ambiguous", *FINGERPRINT_PROPS)

    def _install_root(self, f: str) -> str:
        """Where a file is installed, for telling copies apart: the filesystem it is in, and a self-contained
        application tree under it (/opt/<app>, /srv/<app>, /home/<user>) as a place of its own."""
        n = self.nodes_by_path.get(f)
        rel = (n.rel or "").strip("/") if n is not None else ""
        if not rel or not f.endswith(rel):
            return f.rsplit("/", 1)[0]
        parts = rel.split("/")
        root = f[:len(f) - len(rel)]
        if parts[0] in ("opt", "srv", "home", "app") and len(parts) > 2:
            return root + "/".join(parts[:2])
        return root

    @staticmethod
    def _lone_release(comp: "_Comp") -> bool:
        """The component's release rests only on lone strings its signature read: a release-shaped string its
        version format prints ("tc utility, iproute2-%s" with the file's only "0.1") or a bare release string in its
        own file; not a banner that states the project and its release together, a package database, a file hash,
        a fingerprint or a library's real name."""
        from ..analyze.signatures import RELEASE_FORMAT
        if not comp.version or _is_exact(comp):
            return False
        if str(comp.properties.get("firmbom:version_basis", "")).startswith(("fingerprint", "build-module")):
            return False  # matched against a recorded release's code, or a platform build's module listing
        lone = False
        for e in comp.evidence:
            q = (e.quote or "").strip()
            if not e.method.startswith("signature:") or comp.version not in q:
                continue
            if q.startswith(RELEASE_FORMAT) or q == comp.version or re.fullmatch(r"v?[\d.]+[a-z]?", q):
                lone = True
                continue
            return False
        # (a release read another way, from a library's real name or a release directory, is no lone string)
        return lone

    def _merge_split_projects(self) -> None:
        """W4, one component per real thing: one project's files in one place of an image are one component, though
        they were sighted apart (iproute2's ip and tc unversioned beside the other iproute2 programs at 6.9.0, the
        file group "perl" of /usr/bin/perl beside perl 5.38.5 identified in perl5.38.5 and libperl.so, the iproute2
        programs a debug link names beside those its signature found).

        Components merge when they have the same name, are installed in the same place (see ``_install_root``) and
        are no copy inside other software (embedded in another component or file). Their releases are voted on: a
        release that rests only on a lone string (see ``_lone_release``) and contradicts the release the project's
        other files state is rejected when those files are more (tc's lone "0.1" against "6.9.0"); releases that
        both rest on more evidence are two builds and stay apart. Unversioned sightings then join the one release
        left, unless their libraries are another soname series of it (libnsl.so.1 is not libnsl.so.2's build). A
        toolchain is left alone: "GCC: (...) 12.3.0" in some file says what compiled it, not which gcc ships. A
        sighting found only by its file name (an unattributed group) joins only when its files are the project's
        own by name (a member, hint file or file hint of the project's signature)."""
        from ..analyze.signatures import get_database
        sigs = get_database().signatures
        groups: dict[tuple[str, str], list[_Comp]] = {}
        for c in sorted(self.comps.values(), key=lambda c: str(c.key)):
            if c.type in ("cryptographic-asset", "firmware", "operating-system") or not c.files or c.embedded_in \
                    or c.purl_type in LANG_PURLS or c.properties.get(YIELDS_TO_IDENTIFIED) \
                    or c.properties.get("firmbom:declared_only") or c.cpe == "linux:linux_kernel" \
                    or c.properties.get("firmbom:identity_basis") == "header-instantiation":
                continue
            if any(self.file_owner.get(f, c.key) != c.key for f in c.files):
                continue  # a sighting in files another component owns
            roots = {self._install_root(f) for f in c.files}
            if len(roots) != 1:
                continue
            groups.setdefault((_norm(c.name), roots.pop()), []).append(c)
        moved: dict[tuple[str, str], tuple[str, str]] = {}
        for (_name, _root), comps in sorted(groups.items()):
            if len(comps) < 2 or not any(c.version for c in comps):
                continue
            toolchain = any(c.properties.get("firmbom:category") == "toolchain" or getattr(
                sigs.get(c.properties.get("firmbom:signature") or ""), "category", None) == "toolchain" for c in comps)
            if toolchain:
                # a compiler's release seen in a file may say what compiled it: only sightings that state the
                # same release merge, and no unversioned one takes it
                comps = [c for c in comps if c.version]
                if len(comps) < 2:
                    continue
            # release clusters: releases that agree ("5.15.0", "5.15.0-1ubuntu2") are one
            clusters: list[list[_Comp]] = []
            for c in sorted((c for c in comps if c.version), key=lambda c: (-len(c.files), str(c.key))):
                for cl in clusters:
                    if versions_agree(upstream_version(cl[0].version), upstream_version(c.version)):
                        cl.append(c)
                        break
                else:
                    clusters.append([c])
            if len(clusters) > 1 and toolchain:
                continue
            if len(clusters) > 1:
                strong = [cl for cl in clusters if any(not self._lone_release(c) for c in cl)]
                size = sorted(((len(set().union(*(c.files for c in cl))), i) for i, cl in enumerate(clusters)),
                              reverse=True)
                if len(strong) == 1:
                    # (lone strings that agree in more files than the banner's are no minority to reject)
                    n_win = len(set().union(*(c.files for c in strong[0])))
                    # (strictly more: one file's lone "6.29" against one kernel module's build path "ipset-6.30" is
                    # two builds, the userland tool and the module, not a minority to reject)
                    lone_files = len(set().union(*(c.files for cl in clusters if cl is not strong[0] for c in cl)))
                    win = strong[0] if n_win >= size[0][0] and n_win > lone_files else None
                elif not strong:
                    win = clusters[size[0][1]] if size[0][0] >= 2 and size[0][0] > size[1][0] else None
                else:
                    win = None
                if win is None:
                    continue  # several builds of the project, or no majority: nothing is merged
                for cl in clusters:
                    if cl is win:
                        continue
                    for c in cl:  # (every other cluster rests on lone strings only)
                        c.properties["firmbom:rejected_version"] = (
                            f"{c.version} (a lone string in {sorted(c.files)[0].rsplit('/', 1)[-1]}; the project's "
                            f"other files state {win[0].version})")
                        c.conflicts.add(c.version)
                        c.version = None
                clusters = [win]
            cl = clusters[0]
            target = min(cl, key=lambda c: (not _is_exact(c), not c.owner, -len(c.files),
                                            c.properties.get("firmbom:origin_basis") is not None, str(c.key)))
            sig = sigs.get(target.properties.get("firmbom:signature") or "")
            for c in comps:
                if c is target or c.key not in self.comps:
                    continue
                if not c.version:
                    if _other_series(c.files, target.files):
                        continue
                    if c.properties.get("firmbom:origin_basis") and not c.properties.get("firmbom:signature") and \
                            not all(self._named_own_file(sig, target, f) for f in c.files):
                        continue
                elif not any(c is x for x in cl):
                    continue
                for p in self._SIGHTING_PROPS:
                    c.properties.pop(p, None)
                if c.version and c.version != target.version and not versions_agree(c.version, target.version or ""):
                    c.conflicts.add(c.version)
                self._fold(target, c)
                target.other_names.update(c.other_names)
                moved[c.key] = target.key
                target.evidence.append(Evidence("project-member", f"files of {target.name} sighted apart, in the same "
                                                "place of the image", location=sorted(c.files)[0],
                                                quote=sorted(c.files)[0].rsplit("/", 1)[-1], confidence=0.5))
        for k, v in list(moved.items()):
            while v in moved:
                v = moved[v]
            moved[k] = v
        self._redirect(moved)

    @staticmethod
    def _named_own_file(sig: Any, comp: "_Comp", path: str) -> bool:
        """``path`` is one of the project's own files by name: a member, hint file or file hint of its signature,
        or (without one) a file named exactly as the component."""
        base = path.rsplit("/", 1)[-1].lower()
        if sig is None:
            return _base(_SO_SUFFIX.sub("", base)) == _base(comp.name)
        return Composer._is_member_file(sig, path) or any(rx.fullmatch(base) for rx in sig.hint_files) or \
            any(h and _base(_SO_SUFFIX.sub("", base)) == _base(h) for h in sig.file_hints)

    def _check_version_floors(self) -> None:
        """A version below the release the component's own symbol versions require cannot be its release. A
        package database's version, or a release the component's own evidence states, stays (the conflict is
        recorded); a release taken from elsewhere (gcc 11.4.0 from other files' compiler banners, given to a
        libgcc_s.so.1 that defines GCC_12.0.0) is dropped for the one other stated release that satisfies the
        floor, or for none."""
        from ..analyze.detectors.symbol_versions import vkey
        for comp in self.comps.values():
            floor = comp.properties.get("firmbom:version_floor")
            if not floor or not comp.version:
                continue
            if _older(vkey(upstream_version(comp.version)), vkey(floor)):
                comp.properties["firmbom:version_conflict"] = (
                    f"{comp.version} is older than {floor}, the release its symbol versions require "
                    f"({comp.properties.get('firmbom:version_floor_basis', 'ELF version node')})")
                if _is_exact(comp) or any(comp.version in (e.quote or "") for e in comp.evidence):
                    # (a release the component's own files state stays: a distribution backports symbol versions,
                    # Ubuntu's OpenSSL 3.0.2 defines OPENSSL_3.0.3)
                    continue
                ok = sorted(v for v in comp.conflicts if not _older(vkey(upstream_version(v)), vkey(floor)))
                comp.properties["firmbom:rejected_version"] = comp.version
                comp.conflicts.add(comp.version)
                comp.version = ok[0] if len(ok) == 1 else None
                if comp.version:
                    comp.conflicts.discard(comp.version)
                    comp.properties["firmbom:version_basis"] = "the one stated release at or above the symbol-version floor"
                else:
                    comp.properties.pop("firmbom:upstream_version", None)
                    comp.properties.pop("firmbom:version_basis", None)

    def _reconcile_declared(self) -> None:
        if not self.declared:
            return
        index: dict[str, list[_Comp]] = {}
        for comp in self.comps.values():
            names = {comp.name, *comp.other_names}
            src = comp.properties.get("firmbom:source_package")
            if src:
                names.add(_recipe_of(src))
            for n in names:
                index.setdefault(_base(n), []).append(comp)
        for c in self.declared:
            c.properties.pop("firmbom:declared", None)
            where = c.properties.get("firmbom:declared_in", "")
            matches = [m for m in index.get(_base(c.name), []) if m.type != "cryptographic-asset"
                       and names_match(c.name, m)
                       and (not c.version or not m.version
                            or versions_agree(upstream_version(c.version), upstream_version(m.version)))]
            if c.version and any(m.version for m in matches):
                # the record is the versioned package; unversioned sightings of the same name are other
                # copies (static zlib inside the bootloader), not what the manifest lists
                matches = [m for m in matches if m.version]
            if matches:
                for m in sorted(matches, key=lambda m: m.key):
                    m.evidence.extend(c.evidence)
                    _add_prop(m, "firmbom:declared_in", where)
                    if c.cpe and not m.cpe:
                        m.cpe = c.cpe
                if len(matches) == 1 and c.version and not matches[0].version:
                    # one detected component of that name that states no release: the vendor's declaration gives it
                    matches[0].version = c.version
                    matches[0].properties["firmbom:version_basis"] = f"declared in {where}"
                continue
            if c.version:
                # the same package detected with another release than the one declared: the two disagree, and a
                # reader must see both, not a declared-only entry beside a detected one that look unrelated
                for m in index.get(_base(c.name), []):
                    if m.type != "cryptographic-asset" and names_match(c.name, m) and m.version:
                        _add_prop(m, "firmbom:declared_version_conflict", f"{c.version} (declared in {where})")
            k = self._key(c)
            if k in self.comps:
                self.comps[k].absorb(c)
            else:
                comp = self._new(c, owner=False)
                comp.properties["firmbom:declared_only"] = "true"

    def _license_files(self) -> None:
        try:
            from ..analyze.licenses import MAX_STATEMENTS, copyright_statements, licence_findings, merge_statements
        except Exception:  # noqa: BLE001
            return
        index: dict[str, list[Node]] = {}
        for n in self.view.leaf_files():
            m = _LICENSE_FILE.search(n.rel or "")
            if m and 0 < (n.size or 0) <= MAX_LICENSE_TEXT:
                index.setdefault(_base(m.group("pkg")), []).append(n)
            elif 0 < (n.size or 0) <= MAX_LICENSE_TEXT:
                cm = _DOC_CHANGELOG.search(n.path)  # the .gz, or the file unpacked from it
                if cm:
                    self._changelogs.setdefault(n.path[:cm.start("log")].rstrip("/"), []).append(n)
        if not index:
            return
        cache: dict[str, tuple[list[str], list[str]]] = {}
        for comp in self.comps.values():
            if comp.type in ("cryptographic-asset", "firmware") or comp.embedded_in:
                continue  # a copy inside another program: the package's licence directory documents the package
            declared = list(comp.licenses)
            keys = [_base(comp.name), _base(comp.properties.get("firmbom:source_package", "") or "")]
            nodes = next((index[k] for k in keys if k and k in index), None)
            if not nodes:
                continue
            for n in sorted(nodes, key=lambda n: n.path):
                if n.path not in cache:
                    try:
                        text = self.view.blob_path(n).read_bytes()[:MAX_LICENSE_TEXT].decode("utf-8", "replace")
                    except OSError:
                        text = ""
                    # Debian's machine-readable copyright file in the package's doc directory: packaging of a
                    # Debian-family distribution, which built the package
                    dep5 = bool(_DOC_COPYRIGHT.search(n.path)) and text.lstrip().startswith("Format:") and \
                        "copyright-format" in text[:300]
                    cache[n.path] = (licence_findings(text), copyright_statements(text), dep5)
                found, statements, dep5 = cache[n.path]
                if _DOC_COPYRIGHT.search(n.path):
                    self._doc_dirs.setdefault(comp.key, set()).add(posixpath.dirname(n.path))
                if dep5:
                    comp.properties.setdefault("firmbom:distro_copyright", n.path)
                if statements:
                    comp.copyright = merge_statements(comp.copyright + statements, MAX_STATEMENTS)
                if not found:
                    continue
                _add_prop(comp, "firmbom:license_file", n.path)
                for lic, basis in found:
                    if declared:  # a declared licence stays; the shipped text is reported beside it
                        if lic not in declared:
                            _add_prop(comp, "firmbom:license_file_licenses", lic)
                    elif lic not in comp.licenses:
                        comp.licenses.append(lic)
                    _add_basis(comp, lic, f"{basis} in {n.path}")
                comp.evidence.append(Evidence("license:file", "licence text shipped in the image", n.path,
                                              ", ".join(lic for lic, _ in found)[:200], 0.6))

    def _debian_changelog_versions(self) -> None:
        """A Debian-family package whose dpkg database is absent still states its release in its own changelog: the
        first entry of /usr/share/doc/<binary>/changelog.Debian.gz, which names the source package and its version.
        A versionless component named as that source (base name, as the licence pass matches: libcap-ng0 ships
        "libcap-ng", the component "libcap-ng") takes the release of the first entry (evidence method
        ``debian:changelog``). A source with several releases in the image (gcc-12 and gcc-13) gives no release.
        Only versionless components take it; no component is added, and a component with a release from any other
        evidence keeps it."""
        # source base name -> [(release, binary package name, node)]
        releases: dict[str, list[tuple[str, str, Node]]] = {}
        # the changelog is a gzip file the scan unpacks (extracted): its own blob is the compressed file, read here
        for n in self.view.files():
            m = _DOC_DEBIAN_CHANGELOG.search(n.rel or "")
            if not m or not 0 < (n.size or 0) <= MAX_CHANGELOG_SIZE:
                continue
            entry = _changelog_entry(self.view.blob_path(n))
            if entry:
                src, ver = entry
                releases.setdefault(_base(src), []).append((ver, m.group("binary"), n))
        if not releases:
            return
        for comp in self.comps.values():
            if comp.version or comp.type in ("cryptographic-asset", "firmware") or comp.embedded_in:
                continue
            keys = [_base(comp.name), _base(comp.properties.get("firmbom:source_package", "") or "")]
            entries = next((releases[k] for k in keys if k and k in releases), None)
            if not entries:
                continue
            # a binary package named by its SONAME ("libnsl2" ships libnsl.so.2): a component whose shared objects
            # all carry another major is not that package's library
            shown = [e for e in entries if _soname_agrees(e[1], comp.files)]
            versions = {ver for ver, _, _ in shown}
            if len(versions) != 1:
                continue  # no changelog of that source, several releases of it, or no agreeing package
            release, _, n = shown[0]
            comp.version = release
            comp.evidence.append(Evidence("debian:changelog", "release of the first entry in the source package's "
                                          "Debian changelog", n.path, release, 0.7))

    def _binary_copyright(self) -> None:
        """Copyright notices inside the executables a component owns ("deflate 1.2.13 Copyright 1995-2022 Jean-loup
        Gailly" in its strings) name the component's copyright holders: merged per holder into its statements."""
        try:
            from ..analyze.licenses import MAX_STATEMENTS, binary_copyright_statements, merge_statements
        except Exception:  # noqa: BLE001
            return
        for comp in self.comps.values():
            if comp.type in ("cryptographic-asset", "firmware") or comp.embedded_in or \
                    len(comp.copyright) >= MAX_STATEMENTS:
                continue
            found: list[str] = []
            for f in sorted(comp.files)[:MAX_BINARY_COPYRIGHT_FILES]:
                n = self.nodes_by_path.get(f)
                if n is None or n.fmt not in EXECUTABLE_FORMATS or not (0 < (n.size or 0) <= MAX_BINARY_SCAN):
                    continue
                found.extend(binary_copyright_statements(
                    s for _, s in islice(self.facts.strings(n), MAX_BINARY_STRINGS)))
            if found:
                comp.copyright = merge_statements(comp.copyright + found, MAX_STATEMENTS)

    def _knowledge_declared(self) -> None:
        """An identified open-source component with no licence from its metadata or its shipped text gets the
        licence of its project in firmbom's knowledge base, as declared (evidence method ``knowledge-base``), so it
        is told apart from a licence concluded from text found in the image (see ``_add_basis``)."""
        kb = _knowledge_licences()
        for comp in self.comps.values():
            if comp.licenses or comp.origin != ORIGIN_OSS or comp.type in ("firmware", "cryptographic-asset"):
                continue
            hit = kb.get(comp.name.lower()) or (kb.get(_base(comp.name)) if comp.name else None)
            if hit is None:
                continue
            lic, project = hit
            comp.licenses.append(lic)
            comp.evidence.append(Evidence(KNOWLEDGE_BASIS, f"licence of the {project} project in firmbom's knowledge base",
                                          comp.name, lic, 0.5))
            _add_basis(comp, lic, f"{KNOWLEDGE_BASIS}: licence of project {project}, not read from the image")

    def _doc_changelogs(self) -> None:
        """No package database, but a Debian-family package's doc directory keeps its changelog: the first entry
        of ``/usr/share/doc/<pkg>/changelog.Debian.gz`` ("dash (0.5.12-12) unstable; ...") names the source
        package and the exact version of the binary package (a binNMU's ``changelog.Debian.<arch>.gz`` the
        rebuilt one). A component tied to that directory by its copyright file, whose names agree with the source
        package and whose stated release (if any) is the one packaged, is that distribution package."""
        if not self._doc_dirs or not self._changelogs:
            return
        os_ids = {c.properties["firmbom:os_id"].lower() for c in self.comps.values()
                  if c.type == "operating-system" and c.properties.get("firmbom:os_id")}
        if len(os_ids) != 1 or next(iter(os_ids)) not in _DEBIAN_FAMILY:
            return
        ns = next(iter(os_ids))
        entries: dict[str, tuple[str, str, str, str] | None] = {}
        for key, dirs in sorted(self._doc_dirs.items()):
            comp = self.comps.get(key)
            if comp is None or (comp.purl_type or "generic") != "generic" or \
                    comp.type in ("cryptographic-asset", "operating-system", "firmware"):
                continue
            found = {}
            for d in sorted(dirs):
                if d not in entries:
                    entries[d] = self._changelog_entry(d)
                if entries[d]:
                    found[d] = entries[d]
            if len({(e[0], e[1]) for e in found.values()}) != 1:
                continue  # none, or directories of two source packages: which one is unknown
            src, version, where, line = next(iter(found.values()))
            names = {_base(x) for x in (comp.name, *comp.other_names,
                                        comp.properties.get("firmbom:source_package") or "") if x}
            if _base(src) not in names | ALIASES.get(comp.name, set()):
                continue
            if comp.version:
                # the binaries state a release: the package is theirs only when it packages that release
                # (OpenSSH_10.0p2 is no build of 1:10.0p1-7); then its version carries the distribution's
                # backported fixes, which the tracker knows and the NVD's upstream ranges do not
                if not versions_agree(comp.version, upstream_version(version)):
                    continue
                comp.properties.setdefault("firmbom:binary_version", comp.version)
            pkgs = sorted(posixpath.basename(d) for d in found)
            pkg = next((p for p in pkgs if _base(p) in names), pkgs[0])
            comp.version = version
            comp.purl_type, comp.namespace = "deb", ns
            comp.properties.setdefault("firmbom:source_package", src)
            comp.properties["firmbom:upstream_version"] = upstream_version(version)
            comp.properties["firmbom:version_basis"] = "distribution package changelog"
            comp.properties["firmbom:purl"] = f"pkg:deb/{_pq(ns)}/{_pq(pkg)}@{_pq(version)}"
            comp.evidence.append(Evidence("package-doc:debian-changelog", "first entry of the distribution "
                                          "package's changelog: source package and package version", where,
                                          line[:200], 0.85))

    def _changelog_fixes(self) -> None:
        """The CVEs each Debian-family package's own changelog says it fixed (firmbom.analyze.changelog)."""
        import gzip
        import zlib
        if not self._changelogs:
            return
        by_pkg: dict[str, list[Node]] = {}
        for doc_dir, nodes in self._changelogs.items():
            by_pkg.setdefault(posixpath.basename(doc_dir), []).extend(nodes)
        for comp in self.comps.values():
            if comp.purl_type != "deb":
                continue
            text = []
            for n in by_pkg.get(comp.name, [])[:3]:
                try:
                    with self.view.blob_path(n).open("rb") as fh:
                        if n.path.endswith(".gz"):
                            with gzip.GzipFile(fileobj=fh) as gz:
                                raw = gz.read(MAX_CHANGELOG)
                        else:
                            raw = fh.read(MAX_CHANGELOG)
                except (OSError, EOFError, zlib.error):
                    continue
                text.append(raw.decode("utf-8", "replace"))
            # the Debian-format changelog, tied to this package's release: its newest entry must be the installed
            # version (or its source's); an upstream ChangeLog beside it states nothing about this build
            versions = {comp.version or "", comp.properties.get("firmbom:source_version", "")}
            deb = next((t for t in text if is_debian_changelog(t)), None)
            ids = debian_fixed_cves(deb, versions, cmp_dpkg) if deb else []
            if ids:
                comp.properties[CHANGELOG_CVES] = " ".join(ids)

    def _changelog_entry(self, doc_dir: str) -> tuple[str, str, str, str] | None:
        import gzip
        import zlib
        # the binNMU changelog first: it carries the version of the rebuilt package
        nodes = sorted(self._changelogs.get(doc_dir, ()),
                       key=lambda n: (_DOC_CHANGELOG.search(n.path).group("log") == "changelog.Debian.gz", n.path))
        for n in nodes[:1]:
            try:
                with self.view.blob_path(n).open("rb") as fh:
                    if n.path.endswith(".gz"):  # not unpacked
                        with gzip.GzipFile(fileobj=fh) as gz:
                            head = gz.read(4096)
                    else:
                        head = fh.read(4096)
            except (OSError, EOFError, zlib.error):
                return None
            head = head.decode("utf-8", "replace")
            line = head.split("\n", 1)[0].strip()
            m = _CHANGELOG_HEAD.match(line)
            if m:
                return m.group("src"), m.group("ver"), n.path, line
        return None

    def _derived_ownership(self, listed: bool = False) -> None:
        """Files compiled on the device image from another shipped file belong to that file's owner:
        Android ART output (``oat/<isa>/X.odex|vdex|art`` from ``X.jar``/``X.apk``, ``boot-X.oat`` from
        ``framework/X.jar``, ``apex@<module>@...`` from the APEX package)."""
        by_rel: dict[tuple[int | None, str], str] = {}
        javalib: dict[str, list[str]] = {}  # "javalib/X.jar" -> jars inside APEX payloads
        art: list[Node] = []
        for n in self.view.files():  # sources are often containers (a jar is unpacked), outputs are leaves
            if n.rel:
                by_rel[(n.root, n.rel)] = n.path
                if not n.extracted and n.path not in self.file_owner and _ART_OUT.search(n.rel):
                    art.append(n)
            j = _APEX_JAVALIB.search(n.path)
            if j:
                javalib.setdefault(j.group(0).lstrip("/"), []).append(n.path)
        lister: dict[str, tuple[str, str]] = {}
        if listed:  # after placement: a component that lists the source file (a jar named by its own manifest)
            for comp in self.comps.values():
                # a sighting embedded in another component is a copy inside it, not the file's identity
                if comp.type != "cryptographic-asset" and all(k[0] == "file" for k in comp.embedded_in):
                    for f in comp.files:
                        lister.setdefault(f, comp.key)
        for n in art:
            paths = [by_rel.get((n.root, src)) for src in _art_sources(n.rel or "")]
            paths += _art_apex_jars(n.rel or "", javalib)
            for p in paths:
                k = (self.file_owner.get(p) or lister.get(p)) if p else None
                if k is not None and k in self.comps:
                    self.file_owner[n.path] = k
                    self.comps[k].files.add(n.path)
                    break

    def _inherit_ownership(self) -> None:
        nodes = self.view.tree.nodes
        memo: dict[int, tuple[str, str] | None] = {}

        def owner_of(nid: int) -> tuple[str, str] | None:
            chain = []
            cur: int | None = nid
            found = None
            while cur is not None:
                if cur in memo:
                    found = memo[cur]
                    break
                n = nodes[cur]
                k = self.file_owner.get(n.path)
                if k is not None and n.kind == "file":
                    found = k
                    break
                chain.append(cur)
                cur = n.parent
            for c in chain:
                memo[c] = found
            return found

        for n in self.view.leaf_files():
            if n.path in self.file_owner or n.parent is None:
                continue
            k = owner_of(n.parent)
            if k is not None and k in self.comps:
                self.file_owner[n.path] = k  # the component lists the container file, not every member

    def _place(self, c: Candidate) -> None:
        if c.properties.get("firmbom:declared"):
            self.declared.append(c)  # reconciled once everything detected is in place
            return
        if c.properties.pop("firmbom:only_if_unowned", None) and c.files and all(
                f in self.file_owner for f in c.files):
            return  # build metadata of a package that is already listed (pkg-config files of a -dev package)
        recipe = c.properties.pop("firmbom:build_recipe", None)
        built_by = bool(recipe)  # the files were built from this component's sources
        if recipe and c.files:
            rest = self._place_by_recipe(c, recipe)
            if not rest:
                return
            c = Candidate(**{**c.__dict__, "files": rest})
        if not c.files:
            # Image-level facts (OS release, build identity): keep as their own component.
            k = self._key(c)
            if k in self.comps:
                self.comps[k].absorb(c)
                return
            # Facts about software a package lists (module signing on a "kernel" package) go to it.
            twin = self._matching_owner(c) if c.properties and len(_facts(c)) == len(c.properties) else None
            if twin is not None:
                twin.absorb(Candidate(name=c.name, version=c.version, files=[], evidence=c.evidence,
                                      type=twin.type, properties=_facts(c)))
            else:
                self._new(c, owner=False)
            return
        if c.type == "cryptographic-asset":
            # certificates and keys are content of the files that hold them: they never own a file, so a
            # bundle compiled into /usr/bin/node does not take the node.js identity (or vice versa)
            k = self._key(c)
            comp = self.comps.get(k)
            if comp is None:
                comp = self._new(Candidate(**{**c.__dict__, "files": []}), owner=False)
            else:
                comp.absorb(Candidate(**{**c.__dict__, "files": []}))
            comp.files.update(c.files)
            for f in c.files:
                ok = self.file_owner.get(f)
                comp.embedded_in.add(ok if ok is not None else ("file", f))
            return
        owned: dict[tuple[str, str], list[str]] = {}
        unowned: list[str] = []
        for f in c.files:
            k = self.file_owner.get(f)
            if k is None:
                unowned.append(f)
            else:
                owned.setdefault(k, []).append(f)
        merged_somewhere = False
        separate_files: list[str] = []
        embedded_in: set[tuple[str, str]] = set()
        yielded_by: set[str] = set()
        yielded: set[str] = set()
        variants = _variant_names(c.properties.get("firmbom:signature"))
        if not variants:
            owned = self._to_named_lister(c, owned)
        for k, files in owned.items():
            pkg = self.comps[k]
            if variants and any(names_match(v, pkg) for v in variants):
                continue  # OpenSSL's API names inside BoringSSL's libcrypto are BoringSSL
            if pkg.properties.get(YIELDS_TO_IDENTIFIED) and not names_match(c.name, pkg):
                # an aggregate build-system group (every binary a platform vendor's build system stamped, QNX's
                # TAGID) lists third-party ports it built too: a file the sighting names as the project's own
                # library or program (libcurl.so for curl) is that project's, not the platform's
                mine = [f for f in files if file_relates(c, f) or _signature_lists(c, f)]
                for f in mine:
                    pkg.files.discard(f)
                    self.file_owner.pop(f, None)
                if mine:
                    unowned.extend(mine)
                    if pkg.properties[YIELDS_TO_IDENTIFIED] != YIELDS_NAME_ONLY:
                        yielded_by.add(pkg.name)
                    yielded.update(mine)
                    self._yielded_to.setdefault(pkg.key, self._key(c))
                    files = [f for f in files if f not in mine]
                    if not files:
                        continue
            # an image identified by its container header (MCUboot) is the whole application: a library or
            # RTOS sighted inside it stays a component of its own even when the image file shares its name
            # (a Rust/Go/Python package is never the same as a C project of a similar name: the xz2 crate is
            # not xz)
            if (names_match(c.name, pkg) or self._binding_recipe_of(c, pkg, files)) \
                    and pkg.properties.get("firmbom:identity_basis") != "image-header" \
                    and not (c.purl_type in LANG_PURLS and pkg.purl_type != c.purl_type):
                pkg.absorb(Candidate(name=c.name, version=c.version, licenses=c.licenses, supplier=None,
                                     origin=c.origin, cpe=c.cpe, files=[], evidence=c.evidence,
                                     properties=_facts(c), type=c.type, namespace=c.namespace,
                                     purl_type=c.purl_type))
                if c.cpe and not pkg.cpe:
                    pkg.cpe = c.cpe
                if c.version:
                    _note_upstream(pkg, c.version)
                merged_somewhere = True
            else:
                separate_files.extend(files)
                embedded_in.add(k)
        own_now: list[str] = []
        for f in unowned:
            # a language binding's extension module bundling a C library (YAML::XS's auto/.../LibYAML.so holds
            # libyaml, pycares' _cares.so c-ares) is the binding, not the library's own file, whatever its name
            binding = c.purl_type not in LANG_PURLS and bool(_BINDING_MODULE.search(f))
            # a crate compiled in from the Cargo registry is a dependency: the C-API library named for it whose
            # file name states another release (librustls.so.0.15.7 holding the rustls 0.23.46 crate) is the
            # binding project's own library, not the crate's
            fm = _FILE_RELEASE.search(f) if c.purl_type == "cargo" and c.version else None
            if fm and fm.group(1) != c.version:
                binding = True
            # ... and a Python extension module named for a registry crate (comrak.abi3.so holding the comrak
            # crate) is the Python binding: maturin builds the module's own crate from its source tree
            if c.purl_type == "cargo" and c.properties.get("firmbom:embedded") and _BINDING_MODULE.search(f):
                binding = True
            if (built_by or file_relates(c, f) or f in yielded) and not binding:
                own_now.append(f)
            else:
                separate_files.append(f)
                embedded_in.add(("file", f))
        if not own_now and not separate_files:
            return
        if c.properties.get("firmbom:category") == "toolchain" and not own_now:
            # "GCC: (...) 12.3.0" says what built the file, not what ships in it.
            label = f"{c.name} {c.version or ''}".strip()
            for k in embedded_in:
                if k[0] == "file":
                    self.file_compilers.setdefault(k[1], set()).add(label)
                elif k in self.comps:
                    _add_prop(self.comps[k], "firmbom:compiler", label)
            return
        if not own_now and c.type == "operating-system":
            # An OS kernel inside a firmware/boot image is the OS itself, not a vendored copy: when the
            # rootfs package DB lists it ("kernel" package), report it there.
            twin = self._matching_owner(c)
            if twin is not None:
                twin.absorb(Candidate(name=c.name, version=c.version, licenses=c.licenses, origin=c.origin,
                                      cpe=c.cpe, files=[], evidence=c.evidence, type=c.type,
                                      properties=_facts(c)))
                if c.version:
                    _note_upstream(twin, c.version)
                for f in separate_files:
                    n = self.nodes_by_path.get(f)
                    if n is not None and n.id != 0:  # never let the kernel claim the whole input image
                        twin.files.add(f)
                        self.file_owner.setdefault(f, twin.key)
                return
        if own_now:
            # The same software may already be listed by a package DB elsewhere in the image
            # (e.g. the boot-partition kernel image vs. the rootfs "kernel" package).
            twin = self._matching_owner(c)
            if (twin is not None and not c.version and twin.version and _own_banner(c)
                    and twin.properties.get("firmbom:identity_basis") != "own-banner"):
                # a program identified by its own version format, release unknown: the one release of the
                # project identified elsewhere in the image by other evidence (another toolchain's dated
                # version string) is not known to be this program's
                twin = None
            if twin is not None and not c.version and twin.version and _other_series(
                    self._with_sonames(own_now), self._with_sonames(twin.files)):
                twin = None  # libssl.so.3 is not the "OpenSSL 1.1.1w" of libssl.so.1.1 beside it
            if twin is not None and not c.version and twin.version and _below_floor(twin.version, c):
                twin = None  # a libgcc_s defining GCC_7.0.0 is not the gcc 4.5.3 build beside it
            if twin is not None:
                twin.absorb(Candidate(name=c.name, version=c.version, licenses=c.licenses, origin=c.origin,
                                      cpe=c.cpe, files=own_now, evidence=c.evidence, type=c.type,
                                      properties=_facts(c)))
                if c.version:
                    _note_upstream(twin, c.version)
                for f in own_now:
                    self.file_owner.setdefault(f, twin.key)
                own_now = []
                if not separate_files:
                    return
        k = self._key(c)
        comp = self.comps.get(k)
        if comp is None:
            comp = self._new(Candidate(**{**c.__dict__, "files": []}), owner=bool(own_now))
        else:
            comp.absorb(Candidate(**{**c.__dict__, "files": []}))
        comp.files.update(own_now)
        comp.files.update(separate_files)
        comp.embedded_in.update(embedded_in)
        if yielded_by and own_now:
            # the port keeps who built it: the platform's build system stamped these files
            _add_prop(comp, "firmbom:built_by", ", ".join(sorted(yielded_by)))
        if own_now:
            comp.owner = True
            for f in own_now:
                self.file_owner.setdefault(f, comp.key)
        if merged_somewhere and not own_now and not separate_files:
            self.comps.pop(k, None)

    def _to_named_lister(self, c: Candidate, owned: dict[tuple[str, str], list[str]]) -> dict[tuple[str, str], list[str]]:
        """Two installed packages may list one path (Ubiquiti's busybox package lists /bin/sed as an applet link,
        Debian's sed lists /bin/sed): the file on disk is one of them, and a signature naming the file's project
        says which. Files whose first lister is another project move to the package of that project's name that
        lists them too; the other package keeps no claim on them."""
        if not any(not names_match(c.name, self.comps[k]) for k in owned):
            return owned
        if self._listers is None:
            self._listers = {}
            for comp in self.comps.values():
                if comp.owner and comp.group_key.startswith(("pkg:", "pkgfile:")):
                    for f in comp.files:
                        self._listers.setdefault(f, []).append(comp.key)
        out: dict[tuple[str, str], list[str]] = {}
        for k, files in owned.items():
            for f in files:
                dest = k
                if not names_match(c.name, self.comps[k]):
                    named = [o for o in self._listers.get(f, ()) if o != k and o in self.comps
                             and names_match(c.name, self.comps[o])
                             and (not c.version or not self.comps[o].version
                                  or versions_agree(self.comps[o].version, c.version))]
                    if len(named) == 1:
                        dest = named[0]
                        self.file_owner[f] = dest
                        self.comps[k].files.discard(f)
                out.setdefault(dest, []).append(f)
        return out

    def _place_by_recipe(self, c: Candidate, recipe: str) -> list[str]:
        """A binary whose build path names source recipe R was built by R: installed packages built from R
        (package-DB source field) take the binary when no package owns it yet, and the sighting folds into
        them. Returns the files that belong to other packages (R statically linked into their code)."""
        want = recipe.lower()
        pkgs = [p for p in self.comps.values()
                if p.owner and _recipe_of(p.properties.get("firmbom:source_package") or "") == want
                and (not c.version or not p.version or versions_agree(p.version, c.version))]
        if not pkgs:
            if all(self._same_project(self.comps.get(self.file_owner.get(f)), want, c.version) for f in c.files):
                for k in sorted({self.file_owner[f] for f in c.files}):
                    self.comps[k].absorb(Candidate(name=c.name, version=c.version, files=[], evidence=c.evidence,
                                                   type=self.comps[k].type, properties=_facts(c)))
                return []
            return list(c.files)
        pkgs.sort(key=lambda p: (p.name.lower() != want, len(p.name), p.name, p.version or ""))
        rest: list[str] = []
        used: list[_Comp] = []
        for f in c.files:
            k = self.file_owner.get(f)
            if k is not None:
                if self.comps.get(k) in pkgs or self._same_project(self.comps.get(k), want, c.version):
                    used.append(self.comps[k])
                else:
                    rest.append(f)
                continue
            named = [p for p in pkgs if file_relates(Candidate(name=p.name), f)]
            p = max(named, key=lambda p: (len(p.name), p.name)) if named else pkgs[0]
            p.files.add(f)
            self.file_owner[f] = p.key
            used.append(p)
        for p in {id(p): p for p in used}.values():
            p.absorb(Candidate(name=c.name, version=c.version, licenses=c.licenses, origin=c.origin, cpe=c.cpe,
                               files=[], evidence=c.evidence, type=p.type, properties=_facts(c)))
            if c.cpe and not p.cpe:
                p.cpe = c.cpe
            if c.version:
                _note_upstream(p, c.version)
        return rest

    @staticmethod
    def _same_project(owner: "_Comp | None", recipe: str, version: str | None) -> bool:
        """Is ``owner`` (a language-ecosystem package such as pip ``cryptography``) the project that build
        recipe ``recipe`` (Yocto ``python3-cryptography``) packages? Same name after the ecosystem prefix, and
        the same version."""
        if owner is None or not owner.owner:
            return False
        m = _RECIPE_PREFIX.match(recipe)
        if not m or _norm(m.group(1)) != _norm(owner.name):
            return False
        return bool(version and owner.version and versions_agree(owner.version, version))

    def _matching_owner(self, c: Candidate) -> _Comp | None:
        best: tuple[int, _Comp] | None = None
        tied: set[str | None] = set()
        for comp in self.comps.values():
            if not comp.owner or comp.properties.get("firmbom:origin_basis"):
                continue
            basis = comp.properties.get("firmbom:identity_basis") or ""
            if basis in ("known-file hash", "build-id (debuginfod)") or basis.startswith("distribution file list"):
                # a package known only by the hashes of its files owns exactly those files: xxd, identified
                # so, is not where the unlisted vim binaries of the same source go, and clang-18 so known
                # is not where an unlisted libLLVM-17 goes; likewise a package a distribution's file list
                # names (OpenWrt's ppp-mod-pppoe ships pppoe.so, not the pppd that two packages list)
                continue
            if c.version and comp.version and not versions_agree(comp.version, c.version):
                continue
            # exact name or exact alias only (prefix aliases like kmod-* would pick a module package);
            # a package's own name beats its source-package name (kmod-* all come from source "linux")
            want = {_base(c.name)} | ALIASES.get(c.name, set())
            if _two_projects(c.name, comp.name):
                continue
            if _base(comp.name) == _base(c.name):
                score = 3
            elif _base(comp.name) in want:
                score = 2
            elif _base(comp.properties.get("firmbom:source_package", "") or "") in want:
                score = 1
            else:
                continue
            tied.add(upstream_version(comp.version) if comp.version else None)
            if best is None or score > best[0]:
                best = (score, comp)
        if best and not c.version and len(tied) > 1:
            return None  # several releases of it are installed (gcc-12, gcc-13): which one is unknown
        return best[1] if best else None

    def _join_archive_siblings(self, groups: dict[tuple[str, str], list[Node]]) -> dict[tuple[str, str], list[Node]]:
        """The members of one static library are one build of one project: the unidentified members of an
        archive whose other members exactly one identified component lists (liblzo2.a: lzo_util.o states "2.06",
        lzo1x_1.o states nothing) join that component."""
        out: dict[tuple[str, str], list[Node]] = {}
        by_dir: dict[str, set] | None = None
        for (kind, label), nodes in groups.items():
            archives = {n.path.rsplit("/", 1)[0] for n in nodes}
            if kind != "static-library" or len(archives) != 1:
                out[(kind, label)] = nodes
                continue
            if by_dir is None:
                by_dir = {}
                for f, k in self.file_owner.items():
                    by_dir.setdefault(f.rsplit("/", 1)[0], set()).add(k)
                for c in self.comps.values():
                    if c.version and c.group_key.startswith("sig:"):
                        for f in c.files:
                            by_dir.setdefault(f.rsplit("/", 1)[0], set()).add(c.key)
            owners = {k for k in by_dir.get(next(iter(archives)), ()) if k in self.comps}
            if len(owners) != 1:
                out[(kind, label)] = nodes
                continue
            comp = self.comps[next(iter(owners))]
            for n in nodes:
                comp.files.add(n.path)
                self.file_owner.setdefault(n.path, comp.key)
            comp.evidence.append(Evidence("archive-member", "another member of the static library this component "
                                          "was identified in", location=next(iter(archives)),
                                          quote=f"{len(nodes)} further member(s)", confidence=0.6))
        return out

    def _join_identified_copies(self, groups: dict[tuple[str, str], list[Node]]) -> dict[tuple[str, str], list[Node]]:
        """Another copy of an identified module (an Android vendor partition building the same library as
        system): a group named like an identified component, every one of whose files has the file name of a
        file that component already owns, joins that component as a further occurrence."""
        by_base: dict[str, set[str]] = {}
        for comp in self.comps.values():
            if comp.type == "cryptographic-asset":
                continue
            for f in comp.files:
                by_base.setdefault(f.rsplit("/", 1)[-1], set()).add(comp.key)
        out: dict[tuple[str, str], list[Node]] = {}
        for (kind, label), nodes in groups.items():
            keys = {k for n in nodes for k in by_base.get(n.path.rsplit("/", 1)[-1], {""})}
            comp = self.comps.get(next(iter(keys))) if len(keys) == 1 else None
            if kind not in ("soname", "file") or comp is None or _norm(comp.name) != _norm(label.split("#", 1)[0]):
                out[(kind, label)] = nodes
                continue
            for n in nodes:
                comp.files.add(n.path)
                self.file_owner.setdefault(n.path, comp.key)
            comp.evidence.append(Evidence("filename", "another copy of a file this component owns",
                                          location=nodes[0].path, quote=nodes[0].path.rsplit("/", 1)[-1],
                                          confidence=0.6))
        return out

    def _member_index(self) -> list[tuple[Any, list["_Comp"]]]:
        """(signature, its components in this image) for the signatures that list member files."""
        idx = getattr(self, "_members", None)
        if idx is None:
            from ..analyze.signatures import get_database
            idx = []
            for sid, sig in sorted(get_database().signatures.items()):
                if not sig.members:
                    continue
                comps = [c for c in self.comps.values() if c.type != "cryptographic-asset" and (
                    c.properties.get("firmbom:signature") == sid or _norm(c.name) == _norm(sig.name))
                    # a Rust/Go/Python package of the same name (the "iptables" crate inside netavark) is
                    # another project
                    and c.purl_type not in LANG_PURLS
                    # a sighting inside other software ("Apache/1.3.4 (Unix)" in ckermit) is in none of the
                    # project's own files: the project's other files are not that copy's
                    and self._in_own_file(sig, c)]
                idx.append((sig, comps))
            self._members = idx
        return idx

    @staticmethod
    def _binding_recipe_of(c: Candidate, pkg: "_Comp", files: list[str]) -> bool:
        """A distribution's language-module recipe ("python3-lxml") packaging the module a signature names
        ("lxml"), sighted in the module's own files (lxml/etree.so): the same component. A binding that
        bundles some C library (python3-zstd with libzstd inside) is not, since the library's signature does
        not list the binding's files."""
        sid = c.properties.get("firmbom:signature")
        if not sid:
            return False
        from ..analyze.signatures import get_database
        sig = get_database().signatures.get(sid)
        if sig is None or not sig.members or not all(Composer._is_member_file(sig, f) for f in files):
            return False
        names = {pkg.name, *pkg.other_names, pkg.properties.get("firmbom:source_package") or ""}
        return any((m := _RECIPE_PREFIX.match(x.lower())) and _norm(m.group(1)) == _norm(c.name) for x in names)

    def _in_own_file(self, sig: Any, c: "_Comp") -> bool:
        """The component owns a file, or was seen in a file that is the project's own by name (a member or a
        hint file: Apache's mod_ssl.so)."""
        for f in c.files:
            if self.file_owner.get(f) == c.key or self._is_member_file(sig, f):
                return True
            base = f.rsplit("/", 1)[-1].lower()
            if any(rx.fullmatch(base) for rx in sig.hint_files):
                return True
        return False

    @staticmethod
    def _is_member_file(sig: Any, path: str) -> bool:
        parts = path.split("/")
        return any(rx.fullmatch("/".join(parts[-(rx.pattern.count("/") + 1):])) for rx in sig.members)

    def _links_other_build(self, n: Node, sig: Any) -> bool:
        """``n`` links a library named for ``sig``'s project (a file hint in its name) that ``sig``'s members do
        not list but another signature's do: another project's build of the same names."""
        if n.fmt != "elf":
            return False
        from ..analyze.signatures import get_database
        libs = [x for x in (self.facts.elf(n) or {}).get("needed") or ()
                if any(hint_in_name(h, x) for h in sig.file_hints)
                and not any(rx.fullmatch(x) for rx in sig.members)]
        if not libs:
            return False
        return any(other.id != sig.id and any(rx.fullmatch(x) for rx in other.members for x in libs)
                   for other in get_database().signatures.values() if other.members)

    def _other_runtime(self, n: Node, sig: Any) -> bool:
        """``sig`` is a C runtime (its owner files name a dynamic loader) and ``n``'s program interpreter is
        another runtime's loader (ld-musl-x86_64.so.1 is musl's, not glibc's): ``n`` was built against that
        other runtime, so it is none of ``sig``'s programs."""
        if not sig.owner_files:
            return False
        interp = ((self.facts.elf(n) or {}).get("interp") or "").rsplit("/", 1)[-1]
        if not interp or any(rx.fullmatch(interp) for rx in (*sig.owner_files, *sig.members)):
            return False
        runtimes = getattr(self, "_runtime_sigs", None)
        if runtimes is None:
            from ..analyze.signatures import get_database
            runtimes = self._runtime_sigs = [o for o in get_database().signatures.values() if o.owner_files]
        return any(o.id != sig.id and any(rx.fullmatch(interp) for rx in o.owner_files) for o in runtimes)

    def _comps_in_file(self, path: str) -> list["_Comp"]:
        """Components with evidence located in ``path`` (indexed once, when first asked)."""
        idx = getattr(self, "_comps_by_loc", None)
        if idx is None:
            idx = {}
            for c in self.comps.values():
                for e in c.evidence:
                    loc = (e.location or "").split("#", 1)[0]
                    if loc and c not in idx.get(loc, ()):
                        idx.setdefault(loc, []).append(c)
            self._comps_by_loc = idx
        return idx.get(path, [])

    def _sibling_members(self, n: Node, sig: Any) -> set[str]:
        """Names of the ELF programs in ``n``'s directory that ``sig`` lists as member programs (not libraries)."""
        by_dir = getattr(self, "_elf_by_dir", None)
        if by_dir is None:
            by_dir = {}
            for x in self.view.leaf_files():
                if x.fmt == "elf":
                    d, _, b = x.path.rpartition("/")
                    by_dir.setdefault(d, set()).add(b)
            self._elf_by_dir = by_dir
        d = n.path.rpartition("/")[0]
        progs = [rx for rx in sig.members if "/" not in rx.pattern and r"\.so" not in rx.pattern]
        return {b for b in by_dir.get(d, ()) if any(rx.fullmatch(b) for rx in progs)}

    def _names_project(self, n: Node, sig: Any) -> bool:
        """``n``'s own text names ``sig``'s project as a word ("FUSE exfat %s" for fuse-exfat); symbol names
        (lowercase identifiers: libiconv_open) are another project's interface, not this program's text."""
        toks = [t for t in re.split(r"[-_ .]+", sig.name.lower()) if t]
        if len("".join(toks)) < 4 or (n.size or 0) >= (256 << 20):
            return False
        rx = re.compile(r"(?<![a-z0-9])" + r"[-_ ]?".join(map(re.escape, toks)) + r"(?![a-z0-9])")
        return any(rx.search(s.lower()) for _, s in self.facts.strings(n)
                   if not _SYMBOL_NAME.fullmatch(s))

    @staticmethod
    def _ships_programs(sid: str) -> bool:
        """The signature's project lists programs among its member files, or, without a member list, is no
        library."""
        from ..analyze.signatures import get_database
        sig = get_database().signatures.get(sid)
        if sig is None:
            return True
        if not sig.members:
            return sig.type != "library"
        return any(r"\.so" not in rx.pattern for rx in sig.members)

    def _members_leave_build_groups(self) -> None:
        """A file of a platform's aggregate build group (every binary its build system stamped, QNX's TAGID) that
        an identified project lists among its own files (omshell beside the isc-dhcp identified in dhclient) is
        that project's: it leaves the platform group, which is kept as the build that made it. A library of the
        project's name with another soname (libexpat.so.2 beside an identified libexpat.so.7) is another build: the
        project at an unknown release, not the identified one."""
        groups = sorted((c for c in self.comps.values() if c.properties.get(YIELDS_TO_IDENTIFIED)),
                        key=lambda c: c.key)
        for g in groups:
            for f in sorted(g.files):
                n = self.nodes_by_path.get(f)
                if n is None or self.file_owner.get(f) != g.key:
                    continue
                del self.file_owner[f]
                if self._join_project_member(n, any_series=True) is True:
                    comp = self.comps.get(self.file_owner.get(f, ""))
                    if comp is not None and comp is not g and not names_match(comp.name, g):
                        g.files.discard(f)
                        if _other_soname(comp.files - {f}, f):
                            # another build of the project's library: the project, release unknown
                            comp.files.discard(f)
                            ev = comp.evidence.pop() if comp.evidence and \
                                comp.evidence[-1].method == "project-member" else None
                            comp = self._unversioned_twin(comp)
                            comp.files.add(f)
                            if ev is not None:
                                comp.evidence.append(ev)
                            self.file_owner[f] = comp.key
                        if g.properties[YIELDS_TO_IDENTIFIED] != YIELDS_NAME_ONLY:
                            _add_prop(comp, "firmbom:built_by", g.name)
                        self._yielded_to.setdefault(g.key, comp.key)
                        continue
                    if comp is not None and comp is not g:  # undo the join
                        comp.files.discard(f)
                        if comp.evidence and comp.evidence[-1].method == "project-member":
                            comp.evidence.pop()
                self.file_owner[f] = g.key
        gone: dict[Any, Any] = {}
        for g in groups:
            if not g.files and g.type != "operating-system":
                # a product line whose every file was a port (a database line made only of an ICU build) is
                # not in the image; the platform itself stays
                self.comps.pop(g.key, None)
                gone[g.key] = self._yielded_to.get(g.key)
        if gone:
            # what was seen inside a group that gave all its files away is inside the component that took them
            for c in self.comps.values():
                hit = c.embedded_in & set(gone)
                if hit:
                    c.embedded_in -= hit
                    c.embedded_in |= {gone[k] for k in hit if gone[k] in self.comps and gone[k] != c.key}

    def _unversioned_twin(self, comp: "_Comp") -> "_Comp":
        """The component of ``comp``'s project with no known release (created when absent)."""
        k = (comp.key[0], "")
        twin = self.comps.get(k)
        if twin is None:
            props = {p: comp.properties[p] for p in ("firmbom:signature", "firmbom:category")
                     if p in comp.properties}
            twin = self._new(Candidate(name=comp.name, type=comp.type, supplier=comp.supplier, origin=comp.origin,
                                       licenses=list(comp.licenses), purl_type=comp.purl_type,
                                       namespace=comp.namespace, cpe=comp.cpe, group_key=comp.key[0],
                                       properties=props), owner=True)
        return twin

    @staticmethod
    def _drop_other_projects_literals(cands: list[Candidate]) -> list[Candidate]:
        """A release a fingerprint took from a bare version literal ("1.1.1") in a file where a sighting of another
        project states that same release is the other project's number: libnftables.so.1.1.0 fingerprints weakly
        as libnftnl and holds nftables' "1.1.1", which is not libnftnl's 1.2.8. The sighting stays, unversioned."""
        by_file: dict[str, list[Candidate]] = {}
        for c in cands:
            # another project identified in the file by its own strings or features (a signature or a
            # fingerprint), not a package entry: the file's own package (Debian's libnghttp3-9 1.8.0) states the
            # file's release, which agrees with the literal rather than taking it away
            if c.version and (c.group_key or "").startswith(("sig:", "fp:")):
                for f in c.files:
                    by_file.setdefault(f, []).append(c)
        from ..analyze.signatures import get_database
        sigs = get_database().signatures

        def same_project(o: Candidate, c: Candidate) -> bool:
            # the other sighting's project ships the fingerprinted library (iptables lists libxtables.so)
            s = sigs.get((o.group_key or "")[4:]) if (o.group_key or "").startswith("sig:") else None
            return bool(s) and any(rx.fullmatch(f"{c.name}.so") for rx in s.members)

        withdrawn: list[Candidate] = []
        for c in cands:
            basis = c.properties.get("firmbom:version_basis") or ""
            if not c.version or not (basis.startswith("fingerprint-") and basis.endswith("version-string")):
                continue
            taken = {f: o for f in c.files for o in by_file.get(f, ())
                     if o is not c and o.group_key != c.group_key and _norm(o.name) != _norm(c.name)
                     and o.version and o.version.strip().lower() == c.version.strip().lower()
                     and not same_project(o, c)}  # (o's literal may itself have been withdrawn above)
            # (the very release string: OpenSSL's "1.0.2a" in dcd is not protobuf-c's literal "1.0.2", though the
            # two agree as a less and a more precise form of one release elsewhere)
            if not taken:
                continue
            # the file is the other project's: the features shared with it (nghttp3's code beside nghttp2's,
            # libnftables beside libnftnl) named the wrong project there, and the literal was that project's.
            # A static copy is not: most of the project's features, mostly its own, name it whatever release
            # number the file also holds (ASUS bin/booster: protobuf-c at 0.53 with 24 features of its own, beside
            # PolarSSL's version string "1.2.3"); only the release was the other project's.
            other = next(iter(taken.values()))
            c.properties["firmbom:literal_of_other_project"] = (
                f"{c.version}: the release {other.name} states in {', '.join(sorted(taken))}")
            c.properties["firmbom:version_basis"] = "fingerprint (literal belongs to another project)"
            c.version = None
            if not _static_copy(c):
                c.files = [f for f in c.files if f not in taken]
            if not c.files:
                withdrawn.append(c)
        return withdrawn

    @staticmethod
    def _regroup_member_libraries(cands: list[Candidate]) -> None:
        """A shared library a fingerprint names by its distribution binary package (libxtables, from Debian's
        libxtables12) that exactly one project's member list ships (iptables' libxtables.so.12) is a sighting of
        that project: it groups with the project, so an identified release of it (xtables-nft-multi's 1.8.10)
        covers the library too. A sighting the pack already names as a signature project keeps its group."""
        from ..analyze.signatures import get_database
        sigs = get_database().signatures
        lib_members: list[tuple[str, re.Pattern]] | None = None
        for c in cands:
            # (versioned too: Alpine 3.22's libxtables fingerprint reads "1.8.11", iptables' release, and is
            # iptables' library either way)
            if not (c.group_key or "").startswith("fp:") or not c.files:
                continue
            if lib_members is None:
                lib_members = [(sid, rx) for sid, s in sorted(sigs.items()) for rx in s.members
                               if r"\.so" in rx.pattern and "/" not in rx.pattern]
            owners: set[str] = set()
            for f in c.files:
                base = f.rsplit("/", 1)[-1]
                if not base.startswith("lib") or ".so" not in base:
                    owners = set()
                    break
                hit = {sid for sid, rx in lib_members if rx.fullmatch(base)}
                if len(hit) != 1:
                    owners = set()
                    break
                owners |= hit
            if len(owners) != 1:
                continue
            sig = sigs[owners.pop()]
            if _norm(sig.name) == _norm(c.name):
                continue
            c.properties["firmbom:fingerprint_name"] = c.name
            c.name, c.group_key = sig.name, f"sig:{sig.id}"
            c.cpe = sig.cpe or c.cpe
            c.supplier = sig.supplier or c.supplier

    def _join_project_member(self, n: Node, any_series: bool = False) -> "bool | tuple[str, str] | None":
        """An unowned file that one project ships (its member file list names it): True when it joined that
        project's component (the image holds exactly one); a ("project", name) group key when the project
        was not identified but the file is one of its shared libraries (sonames are distinctive, program
        names such as "locale" are not); None otherwise. ``any_series``: a library of another ABI series
        joins too (the caller moves it to the project's unversioned twin itself)."""
        parts = n.path.split("/")
        # a panel or effect plugin directory (xfce4/panel/plugins/libcpufreq.so is xfce4-cpufreq-plugin) holds
        # plugins of many projects: a library name there is the plugin's, not that of a project's shared library
        plugin_dir = bool(_HOST_PLUGIN_DIR.search(n.path.rsplit("/", 1)[0]))
        hits = []
        for sig, comps in self._member_index():
            if plugin_dir:
                own = [rx for rx in sig.members if "/" in rx.pattern
                       and rx.fullmatch("/".join(parts[-(rx.pattern.count("/") + 1):]))]
                if own:
                    hits.append((sig, comps, max(own, key=lambda rx: rx.pattern.count("/"))))
                continue
            # each signature's most specific matching pattern ("security/pam_oath.so" over "pam_oath.so")
            own = [rx for rx in sig.members if rx.fullmatch("/".join(parts[-(rx.pattern.count("/") + 1):]))]
            if own:
                hits.append((sig, comps, max(own, key=lambda rx: rx.pattern.count("/"))))
        if hits and n.fmt == "elf":
            # a name the project ships only as a script: a compiled program of that name is someone else's
            hits = [h for h in hits if h[2].pattern not in h[0].scripts]
        if hits and n.fmt == "elf":
            # a program loaded by one C library's dynamic loader (Alpine's getconf, run by ld-musl-x86_64.so.1)
            # is not a program of another C library that names the same files (glibc's getconf)
            hits = [h for h in hits if not self._other_runtime(n, h[0])]
        if hits:  # a pattern naming the directory ("lighttpd/mod_x.so") beats a bare file name ("mod_x.so")
            depth = max(h[2].pattern.count("/") for h in hits)
            hits = [h for h in hits if h[2].pattern.count("/") == depth]
        if len(hits) > 1:
            # a project sighted in the file itself (collectd-apk's "registering plugin apk 0.2.0" in
            # collectd/apk.so, which collectd's own plugin pattern also lists)
            here = self._comps_in_file(n.path)
            sighted = [h for h in hits if any(c in here for c in h[1])]
            if len(sighted) == 1:
                hits = sighted
        if len(hits) > 1 and n.fmt == "elf" and r"\.so" not in hits[0][2].pattern:
            # a dynamically linked program whose name several projects ship (bgpd: FRRouting, Quagga, and
            # OpenBGPD, which lists none) is one of theirs only when it links that project's library
            # (FRRouting's daemons need libfrr.so.0, Quagga's libzebra.so); the standalone babeld links neither
            needed = (self.facts.elf(n) or {}).get("needed") or ()
            if needed:
                linking = [h for h in hits if any(
                    r"\.so" in m.pattern and m.fullmatch(x) for m in h[0].members for x in needed)]
                if linking:
                    hits = linking
                elif any(r"\.so" in m.pattern and m.pattern.startswith("lib") for h in hits for m in h[0].members):
                    # (a plugin a project ships, pptpd's pptpd-logwtmp.so, is no library its programs link)
                    return None
        if len(hits) > 1:
            # projects that ship the same program names (Quagga and its fork FRRouting both have ripngd): the
            # one identified in this image
            present = [h for h in hits if h[1]]
            if len(present) == 1:
                hits = present
            elif n.fmt == "elf":
                # ... or the one whose library the program links (MIT krb5's kinit needs libkrb5.so.3,
                # Heimdal's libkrb5.so.26)
                needed = (self.facts.elf(n) or {}).get("needed") or ()
                linking = [h for h in (present or hits) if any(
                    r"\.so" in m.pattern and m.fullmatch(x) for m in h[0].members for x in needed)]
                if len(linking) == 1:
                    hits = linking
        if len(hits) != 1:
            return None
        sig, comps, rx = hits[0]
        if not comps:
            # the project is here under a distribution package's name (glib as "libglib2.0-0t64", identified
            # by file content): this member is another package of the same build, at the same release
            sib = [c for c in self.comps.values() if c.version and c.type != "cryptographic-asset"
                   and any(e.method == f"signature:{sig.id}" for e in c.evidence)
                   and c.purl_type not in LANG_PURLS and self._in_own_file(sig, c)]
            lib = r"\.so" in rx.pattern and parts[-1].startswith("lib")
            # a program name ("locale", "gresource") is not distinctive: it is the project's own only when a
            # distribution built it (its debug link names a Debian binary package), not a vendor's binary
            distro_built = bool((self.facts.elf(n) or {}).get("debugaltlink")) if n.fmt == "elf" else False
            if sib and len({c.version for c in sib}) == 1 and (lib or distro_built):
                self._sibling_release = getattr(self, "_sibling_release", {})
                self._sibling_release[n.path] = (min(sib, key=lambda c: c.key), sig)
                if not (r"\.so" in rx.pattern and parts[-1].startswith("lib")):
                    return None
            # one of the project's programs ("named") that links one of its libraries (libisc-9.18.41.so) is
            # the project's too: a bare program name is not distinctive, the linked project library is
            needed = (self.facts.elf(n) or {}).get("needed") or () if n.fmt == "elf" else ()
            if (r"\.so" in rx.pattern and parts[-1].startswith("lib")) or any(
                    r"\.so" in m.pattern and m.pattern.startswith("lib") and m.fullmatch(x)
                    for m in sig.members for x in needed):
                self._project_sigs = getattr(self, "_project_sigs", {})
                self._project_sigs[sig.name] = sig
                # libraries whose real names are the project's release (libKF5Attica.so.5.116.0 beside
                # libKF6Attica.so.6.13.0) group by that release: two builds, not one
                rm = _SO_RELEASE.search(parts[-1])
                if rm and _release_named(parts[-1].split(".so", 1)[0], rm.group(1)):
                    return ("project", f"{sig.name}@{rm.group(1)}")
                return ("project", sig.name)
            # a member under a folder named for the project (usr/lib/heirloom-doctools/bin/col,
            # usr/lib/klibc-x86_64/bin/cat) is distinctive however generic its file name
            head = re.sub(r"\\(.)", r"\1", rx.pattern.split("/", 1)[0]).lower()
            if "/" in rx.pattern and len(sig.name) >= 4 and head.startswith(sig.name.lower()) \
                    and not self._links_other_build(n, sig):
                self._project_sigs = getattr(self, "_project_sigs", {})
                self._project_sigs[sig.name] = sig
                return ("project", sig.name)
            # several of the project's programs side by side (acpibin, acpidump and acpiexec in one bin
            # directory): one program name alone is not distinctive, a set of the project's names is
            # (or one program that names its project in its own text: hh's "HSTR configuration", monitor-sensor's
            # "iio-sensor-proxy appeared")
            if n.fmt == "elf" and (len(self._sibling_members(n, sig)) >= 2 or self._names_project(n, sig)):
                # ... unless the file states another identified project (Heimdal's kadmin and kdestroy print
                # "Heimdal 7.8.0"; MIT krb5 ships programs of the same names)
                # (a project with programs of its own; a library compiled in, apache-orc's tools' static zlib,
                # says nothing about whose program it is)
                if any(e.method.startswith("signature:") and e.method != f"signature:{sig.id}" and c.version
                       and (e.location or "").split("#", 1)[0] == n.path
                       and self._ships_programs(e.method.split(":", 1)[1])
                       for c in self._comps_in_file(n.path) for e in c.evidence):
                    return None
                # ... or links a library named for this project that another project's member list owns
                # (Heimdal's kadmin needs libkrb5.so.26; MIT krb5's is libkrb5.so.3)
                if self._links_other_build(n, sig):
                    return None
                self._project_sigs = getattr(self, "_project_sigs", {})
                self._project_sigs[sig.name] = sig
                return ("project", sig.name)
            return None
        # a member pattern naming the release series in the file name (libQt6Charts against Qt 5.15.10):
        # the file joins only a build of that series
        mm = rx.fullmatch("/".join(parts[-(rx.pattern.count("/") + 1):]))
        major = mm.groupdict().get("major") if mm else None
        rm = _SO_RELEASE.search(parts[-1])
        rel = rm.group(1) if rm and _release_named(parts[-1].split(".so", 1)[0], rm.group(1)) else None
        if rm and rel is None and _release_off_series(parts[-1].split(".so", 1)[0], rm.group(1)):
            # a library of the family's name whose real name states a release outside the family's series
            # (libQt5Usb.so.0.7.0, libQt5Feedback.so.0.0.0): an add-on module with its own numbering, not a
            # library of the project's build
            return None

        def other_build() -> "tuple[str, str] | None":
            # no identified build of this series or release: a library named by its release is that release's
            # build of the project (Qt 6 modules beside an identified Qt 5), grouped by release
            if rel and parts[-1].startswith("lib"):
                self._project_sigs = getattr(self, "_project_sigs", {})
                self._project_sigs[sig.name] = sig
                return ("project", f"{sig.name}@{rel}")
            return None

        if major:
            comps = [c for c in comps if not c.version or c.version.split(".", 1)[0] == major]
            if not comps:
                return other_build()
        # a library whose real name is its project's release (libKF6Attica.so.6.13.0) joins only a build at that
        # release: KDE Frameworks 5 and 6 side by side are two builds of the same names
        if rel and comps:
            same = [c for c in comps if not c.version or c.version == rel]
            if not same:
                # the one identified build's own minor line, at or before its release (apk-tools 2.14.4 ships
                # libapk.so.2.14.0): the real name keeps the line's first release, the file is this build's
                same = [c for c in comps if _same_line_not_newer(rel, c.version)] if len(comps) == 1 else []
            comps = same
            if not comps:
                # another release of the same series (libQt5Contacts.so.5.0.0 of a qtpim snapshot beside Qt
                # 5.15.10) is a module's own number, not a second build of the project
                return None
        named = _DASH_RELEASE_SO.search(parts[-1])
        if named and len(comps) > 1 and any(c.version == named.group(1) for c in comps):
            # a library whose file name states the release (libthread_db-1.0.22.so) joins that build
            comps = [c for c in comps if c.version == named.group(1)]
        if len(comps) > 1:
            # the project installed, beside sightings of it inside other files (glibc's code in a loader that
            # an unattributed group owns): the installed one
            installed = [c for c in comps if not c.embedded_in]
            if len(installed) == 1:
                comps = installed
        if len(comps) > 1 and n.fmt == "elf":
            # several builds of the project in the image (cross binutils next to the native one): the one
            # whose library this file links (libctf needs libbfd-2.42-system.so) is the file's build
            needed = set((self.facts.elf(n) or {}).get("needed") or ())
            linked = [c for c in comps if needed and any(f.rsplit("/", 1)[-1] in needed for f in c.files)]
            if not linked:
                # one build is the project installed (Apache's own mod_*.so), the others are sightings of it
                # inside other programs (a server banner in domoticz): the file is the installed build's
                linked = [c for c in comps if any(self._is_member_file(sig, f) for f in c.files)]
            comps = linked
        if comps and n.fmt == "elf" and not any_series:
            # a library of another ABI series than the identified build's (uClibc 0.9's ld-uClibc.so.0 beside
            # uClibc-ng 1.0.22, whose loader is ld-uClibc.so.1) is another build of the project
            mine = self._with_sonames([n.path])
            comps = [c for c in comps if not _other_series(mine, self._with_sonames(c.files))]
        if len(comps) > 1:
            # two builds of one series (the system's uClibc in lib/, an add-on package's uClibc 0.9.28 in its
            # own lib/): the file joins the build installed in its own directory
            here = n.path.rsplit("/", 1)[0]
            near = [c for c in comps if any(f.rsplit("/", 1)[0] == here for f in c.files)]
            if len(near) == 1:
                comps = near
        if len(comps) != 1:
            return None
        comp = comps[0]
        comp.files.add(n.path)
        self.file_owner.setdefault(n.path, comp.key)
        comp.evidence.append(Evidence("project-member", f"a file {sig.name} ships, in an image where {sig.name} "
                                      "was identified", location=n.path, quote=parts[-1], confidence=0.6))
        return True

    def _join_stated_project(self, label: str, nodes: list[Node], package: bool = True) -> bool:
        """The files of one distribution package (their debug link names it) are one build of one project.
        When the only project that states itself in them is an identified program ("free from procps-ng
        4.0.4" in the package procps), or a library these files are named after, the package is that
        project at that release: its files join it instead of forming an unversioned twin. A program banner
        counts only for a project of several programs (member list or own banner) that every file of the
        package states: one binary with "Mongoose 7.x" inside is a static copy. A library banner in a file
        named otherwise may be a linked or embedded copy and decides nothing. Without a package
        (``package`` False) only a file the project's signature names exactly ("ping" for iputils) joins."""
        from ..analyze.signatures import get_database
        idx = getattr(self, "_stated", None)
        if idx is None:
            idx = {}
            for c in self.comps.values():
                if not c.version or c.type == "cryptographic-asset":
                    continue
                for sid in sorted({e.method[10:] for e in c.evidence if e.method.startswith("signature:")}):
                    for f in c.files:
                        idx.setdefault(f, []).append((sid, c))
            self._stated = idx
        sigs = get_database().signatures
        found: dict[str, Any] = {}
        named: set = set()
        stated: dict[Any, set] = {}
        for n in nodes:
            base = n.path.rsplit("/", 1)[-1].lower()
            for sid, c in idx.get(n.path, ()):
                sig = sigs.get(sid)
                if sig is None:
                    continue
                if sig.purl_type not in LANG_PURLS and _BINDING_MODULE.search(n.path):
                    continue  # a binding's extension module is not the C library it bundles (YAML::XS, libyaml)
                if any(rx.fullmatch(base) for rx in sig.hint_files) or (package and any(
                        hint_in_name(h, base) for h in sig.file_hints)):
                    found[c.key] = c
                    named.add(c.key)
                elif package and sig.type == "application" and (sig.own_banner or sig.members):
                    found[c.key] = c  # a multi-program project (procps, util-linux), not an embeddable server
                else:
                    continue
                stated.setdefault(c.key, set()).add(n.path)
        if not found and package:
            # the project's own files elsewhere carry the same debug link (coreutils.debug for both /usr/bin/ls,
            # which states "GNU coreutils 9.7", and /usr/bin/test, which states nothing) and it is named as the
            # package: one binary package, so the rest of its files are that project's too
            for c in self._dwz_projects().get(label, ()):
                if _base(c.name) == _base(label):
                    found[c.key] = c
                    named.add(c.key)
        if not found and package:
            # dwz factored out only some of the package's programs (lessecho and lesskey link less.debug, less
            # itself does not): the package's namesake program, identified by its own strings as the project of
            # the package's name, is the rest of it
            root = nodes[0].path[: len(nodes[0].path) - len(nodes[0].rel or "")] if nodes[0].rel else None
            for c in sorted(self.comps.values(), key=lambda c: c.key):
                if c.version and c.type != "cryptographic-asset" and _norm(c.name) == _norm(label) and root and any(
                        f.startswith(root) and f.rsplit("/", 1)[-1] == label and (e.location or "").split("#", 1)[0] == f
                        for f in c.files for e in c.evidence if e.method.startswith("signature:")):
                    found[c.key] = c
                    named.add(c.key)
        if len(found) != 1:
            return False
        comp = next(iter(found.values()))
        if comp.key not in named and len(stated[comp.key]) != len(nodes):
            return False  # one program of the package states it (a static copy inside): not the package
        for n in nodes:
            comp.files.add(n.path)
            self.file_owner.setdefault(n.path, comp.key)
        if package:
            comp.properties.setdefault("firmbom:distro_package", label)
            comp.evidence.append(Evidence("debug-link", f"the files of the distribution package {label}, which "
                                          f"state {comp.name} {comp.version}", location=nodes[0].path, quote=label,
                                          confidence=0.6))
        return True

    def _dwz_projects(self) -> dict[str, list]:
        """Distribution binary package (dwz debug link) -> the versioned, signature-identified components with a
        file of that package."""
        idx = getattr(self, "_dwz_idx", None)
        if idx is None:
            idx = {}
            for c in sorted(self.comps.values(), key=lambda c: c.key):
                if not c.version or c.type == "cryptographic-asset" or \
                        not any(e.method.startswith("signature:") for e in c.evidence):
                    continue
                labels = set()
                for f in c.files:
                    n = self.nodes_by_path.get(f)
                    if n is not None and n.fmt == "elf":
                        m = _DWZ_PACKAGE.match((self.facts.elf(n) or {}).get("debugaltlink") or "")
                        if m:
                            labels.add(m.group(1))
                for lab in labels:
                    idx.setdefault(lab, []).append(c)
            self._dwz_idx = idx
        return idx

    def _join_unreadable(self, n: Node) -> bool:
        """A file whose content could not be read, named exactly as one identified component (aircrack-ng's
        own aircrack-ng beside its besside-ng that states 1.7): that component's file."""
        base = n.path.rsplit("/", 1)[-1]
        name = _SO_SUFFIX.sub("", base).lower()
        comps = [c for c in self.comps.values() if c.version and c.type != "cryptographic-asset"
                 and c.name.lower() == name]
        # (one release spelt twice before the merge, "1.7" and "1.7.0", is one component)
        if not comps or len({re.sub(r"(?:\.0)+$", "", c.version) for c in comps}) != 1:
            return False
        comp = max(comps, key=lambda c: (len(c.version), str(c.key)))
        comp.files.add(n.path)
        self.file_owner.setdefault(n.path, comp.key)
        comp.evidence.append(Evidence("filename", f"a file named {comp.name}, whose content could not be read",
                                      location=n.path, quote=base, confidence=0.4))
        comp.properties["firmbom:unreadable_files"] = str(int(comp.properties.get("firmbom:unreadable_files", "0")) + 1)
        return True

    # -------------------------------------------------------------- proprietary
    def _proprietary(self) -> None:
        try:
            from ..analyze.licenses import copyright_holders, detect_licenses, is_organization
        except Exception:  # noqa: BLE001
            copyright_holders = None  # type: ignore[assignment]
            detect_licenses = None  # type: ignore[assignment]
            is_organization = None  # type: ignore[assignment]
        groups: dict[tuple[str, str], list[Node]] = {}
        seen_sha: set[str] = set()
        for n in self.view.leaf_files():
            fw = self._firmware_dir_key(n)
            if fw is None and n.fmt not in EXECUTABLE_FORMATS and not self._is_firmware_blob(n) \
                    and not (n.fmt == "unreadable" and _UNREADABLE_PROGRAM.search(n.path)):
                continue
            if n.path in self.file_owner:
                continue
            if n.fmt == "elf" and self._is_kernel(n):
                continue
            if n.fmt == "unreadable" and self._join_unreadable(n):
                continue
            member = self._join_project_member(n) if fw is None else None
            if member is True:
                continue
            gkey = fw or member or self._group_for(n)
            groups.setdefault(gkey, []).append(n)
        groups = self._split_programs_from_modules(groups)
        groups = self._split_soname_series(groups)
        groups = self._group_plugin_dirs(groups)
        groups, roots = self._group_build_roots(groups)
        groups = self._group_application_images(groups)
        groups = self._join_identified_copies(groups)
        groups = self._join_archive_siblings(groups)
        for (kind, label), nodes in groups.items():
            gk_label = label
            if kind == "soname":
                label = label.split("#", 1)[0]  # one series of a library shipped in several (libjwt.so.2 beside .so.14)
            if kind in ("distro-package", "file", "soname") and self._join_stated_project(
                    label, nodes, package=kind == "distro-package"):
                continue
            # names the group's own strings may state its release under
            labels = [label]
            tool_labels: set[str] = set()
            if kind == "distro-package":
                for alt in [_deb_stem(label)] + sorted({_stem((self.facts.elf(n) or {}).get("soname")
                                                              or n.path.rsplit("/", 1)[-1]) for n in nodes[:20]}):
                    if alt and alt not in labels:
                        labels.append(alt)
            build_srcs: dict[str, str] = {}
            meson_srcs: dict[str, set[str]] = {}
            hdr_srcs: dict[str, str] = {}
            src_files: dict[str, set[str]] = {}  # build directory -> the group's files that name it
            holders: dict[str, int] = {}
            lic_found: list[str] = []
            version = None
            release_dir = None
            if kind == "release-directory":
                label, version = label.split("@", 1)
                labels = [label]
                release_dir = next(n.path.rsplit("/", 1)[0] for n in nodes)
            elif kind == "project" and "@" in label:
                label, version = label.split("@", 1)  # a project's release-named libraries of one release
                labels = [label]
            elif kind == "project":
                # the project's member programs print the release under their own names ("auditctl version %s")
                # (only through a format: a tool naming itself beside a number states the tool's own release,
                # hamlib's "rigctlcom Version 1.6", unless its name is the project's: "anytun-controld")
                proj = _norm(labels[0]) if labels else ""
                for alt in sorted({_stem(n.path.rsplit("/", 1)[-1]) for n in nodes[:20]}):
                    if alt and len(alt) >= 3 and alt not in labels:
                        labels.append(alt)
                        if proj and not _norm(alt).startswith(proj):
                            tool_labels.add(alt)
            guessed: tuple[str, str] | None = None  # (file, string) the release was read from
            xs_version: tuple[str, str] | None = None  # (file, XS_VERSION) of a Perl XS module
            fw_versions: dict[str, str] = {}
            signers: dict[str, int] = {}
            tool_rels: dict[str, tuple[str | None, str]] = {}  # member program -> (release it states, file)
            bare_rels: list[set[str]] = []  # a plugin directory's modules: the bare releases each stores
            bare_ctx: list[tuple[str, tuple[str, ...]]] = []  # ... and the strings around each
            for n in nodes[:50]:
                if n.sha256 in seen_sha:
                    continue
                seen_sha.add(n.sha256 or "")
                strs = [s for _, s in self.facts.strings(n)][:200000] if (n.size or 0) < (256 << 20) else []
                if kind == "firmware-directory":
                    fv = next((m.group(1) for s in strs if "CRC: " in s for m in [_FW_VERSION.search(s)] if m), None)
                    if fv:
                        fw_versions[n.path.rsplit("/", 1)[-1]] = fv
                if copyright_holders is not None:
                    for h in copyright_holders(strs):
                        holders[h] = holders.get(h, 0) + 1
                if detect_licenses is not None:
                    sample = "\n".join(s for s in strs if len(s) > 12 and ("icens" in s or "SPDX" in s))[:200000]
                    for lic in detect_licenses(sample):
                        if lic not in lic_found:
                            lic_found.append(lic)
                if version is None:
                    # (a project's member programs link the project's own library: getfacl needs libacl)
                    own_project = kind == "project"
                    version = next((v for v in (self._guess_version(x, strs) for x in labels if x not in tool_labels
                                                and (own_project or not self._links_project(n, x))) if v), None)
                    if version is None:
                        version = self._own_format_release(n, labels, own_project=own_project,
                                                           tool_labels=tool_labels)
                    # (one module's XS_VERSION is no release of a group holding several: List::Util's "1.70"
                    # beside Text::Soundex in a perl project group)
                    # (a distribution's sub-modules grouped under it: the parent module's own XS_VERSION is the
                    # distribution's release; Encode::CN's "2.03" is not Encode's 3.21)
                    xd = _PERL_AUTO_DIR.search(n.path)
                    if version is None and (len({m.group(1) for x in nodes
                                                 for m in [_PERL_AUTO_DIR.search(x.path)] if m}) <= 1
                                            or (xd and xd.group(1) == label.replace("::", "/"))):
                        version = self._perl_xs_version(n)
                        if version is not None:
                            xs_version = (n.path, version)
                    if version is None:
                        version = self._php_ext_version(n)
                    if version is None:
                        version = self._real_name_release(n)
                    if version is None:
                        version = self._rust_author_release(n)
                    if version is None:
                        version = self._version_function_release(n, labels)
                    # (not for a shared plugin directory's group: kf6/kio holds several projects' plugins)
                    if version is None and (kind != "directory" or len(nodes) == 1):
                        version = self._qt_plugin_release(n) or self._xorg_module_release(n) \
                            or self._metainfo_release(n, labels)
                    if version is not None and xs_version is None:
                        guessed = (n.path, next((s for s in strs if version in s), version))
                    stem = _stem(n.path.rsplit("/", 1)[-1])
                    if version is None and stem in tool_labels and stem not in tool_rels:
                        tool_rels[stem] = (self._guess_version(stem, strs)
                                           or self._own_format_release(n, [stem]), n.path)
                for st in strs:
                    # a header's path says what was included (dovecot's lib.h in a plugin built against it), not
                    # what was built
                    if st.startswith("../"):
                        bm = _MESON_SOURCE_DIR.match(st)
                        if bm:
                            meson_srcs.setdefault(bm.group(1).lower(), set()).add(bm.group(2))
                    if "/build/" in st or "build_dir/" in st or "/aports/" in st or "/usr/src/debug/" in st \
                            or "/builddir/" in st:
                        into = hdr_srcs if st.endswith((".h", ".hh", ".hpp", ".hxx", ".inl")) else build_srcs
                        for rx in (*_DEB_BUILD_DIRS, _OWRT_BUILD_DIR, _ALPINE_BUILD_DIR, _ARCH_BUILD_DIR,
                                   _RPM_DEBUG_DIR, _XBPS_BUILD_DIR):
                            for bm in rx.finditer(st):
                                # (an unpacked tarball keeps upstream's spelling: "MellowPlayer-3.6.8")
                                src = bm.group(1).lower() if rx is _XBPS_BUILD_DIR else bm.group(1)
                                into.setdefault(src, bm.group(2))
                                if into is build_srcs:
                                    src_files.setdefault(src, set()).add(n.path)
                if kind in ("directory", "project") and n.fmt == "elf" and n.path.endswith(".so"):
                    # (not a library's release a module checks for, "libgcrypt", a message, then "1.10.3", nor
                    # the release of another project's library it links, boca's "0.9.0" beside libsmooth-0.9.so.0)
                    own = _norm(labels[0]) if labels else ""
                    linked = [x for x in (self.facts.elf(n) or {}).get("needed") or () if own not in _norm(x)]
                    # (a module calling a library's version check, gcry_check_version, stores the release it
                    # requires: none of its bare releases is its host's)
                    checks = any(s.endswith("_check_version") for s in strs)
                    rels_here = {} if checks else {
                        m.group(1): tuple(strs[max(0, i - 2):i + 3])
                        for i, s in enumerate(strs) for m in [_BARE_RELEASE.fullmatch(s)]
                        if m and not any(_LIB_NAME.fullmatch(p) for p in strs[max(0, i - 2):i])
                        and not any(re.search(r"[-.]%s(?:\.|$)" % re.escape(
                            m.group(1).rsplit(".", 1)[0]), x) for x in linked)}
                    bare_rels.append(set(rels_here))
                    bare_ctx.extend(rels_here.items())
                if n.fmt == "pe":
                    pf = self.facts.pe(n) or {}
                    org = (pf.get("signer") or {}).get("subject_o")
                    if org:
                        signers[org] = signers.get(org, 0) + 1
                if version is None and n.fmt in ("pe", "mz"):
                    vi = (self.facts.pe(n) or {}).get("version_info") or {}
                    version = vi.get("ProductVersion") or vi.get("FileVersion")
            # several member programs each naming themselves beside one release ("login_duo 1.12.1",
            # "pam_duo/1.12.1"): one tool's number may be its own, the same number from two is the project's
            stated = {v for v, _ in tool_rels.values() if v}
            if version is None and len(stated) == 1 and sum(1 for v, _ in tool_rels.values() if v) >= 2:
                version = stated.pop()
                f = next(p for v, p in tool_rels.values() if v == version)
                guessed = (f, version)
            # a plugin directory's modules each stamped with their host's release as a string of its own
            # (syslog-ng's modules' "4.12.0.dirty", uwsgi's plugins' "2.0.31"): the one release two or more
            # modules state and none contradicts
            common = set.union(*bare_rels) if sum(1 for b in bare_rels if b) >= 2 and all(
                n.path.endswith(".so") for n in nodes) else set()
            # (not one library compiled into each module: liteide's plugins hold cmark's "0.29.0" among the same
            # strings every time, while a host stamps its release beside each module's own: "afamqp", "afmongodb")
            if len(common) == 1 and len({c for r, c in bare_ctx if r in common}) == 1:
                common = set()
            if version is None and len(common) == 1:
                version = common.pop()
                guessed = (nodes[0].path, version)
            if version is not None and guessed and kind == "project" and not _release_named(
                    guessed[0].rsplit("/", 1)[-1].split(".so", 1)[0], version):
                # a member library named otherwise than its project (util-linux's libblkid, OpenSSL's libcrypto)
                # stating its own library version (libblkid.so.1.1.0's "1.1.0") states no release of the project.
                # A library named for its project often carries the project's release (libz.so.1.3.1,
                # libncursesw.so.6.4, libxml2.so.2.9.14): those keep it.
                psig_ = getattr(self, "_project_sigs", {}).get(label.split("@", 1)[0])
                fname = guessed[0].rsplit("/", 1)[-1]
                rm = _SO_RELEASE.search(fname)
                lib, proj = _base(fname.split(".so", 1)[0]), _base(psig_.name) if psig_ else ""
                if rm and rm.group(1) == version and lib and proj and proj not in lib and lib not in proj:
                    version, guessed = None, None
            build_src = None
            # libgcc's and the C library's start-up code is linked into every program: its build directory
            # ("/aports/main/gcc/src/gcc-14.2.0/libgcc/...") says how the binary was built, not what it is
            from ..analyze.detectors.build_paths import TOOLCHAIN_RUNTIME
            build_srcs = {b: v for b, v in build_srcs.items() if b.lower() not in TOOLCHAIN_RUNTIME}
            stems = sorted({y for x in labels for y in (x.lower(), re.sub(r"^lib(?=[a-z0-9]{2})", "", x.lower()))})
            # ... and a language's standard library, in every program of that language (Arch's Rust std in
            # "/usr/src/debug/rust/rustc-1.100.0-src/library/"), unless the group is the language's own
            build_srcs = {b: v for b, v in build_srcs.items()
                          if b.lower() not in _LANG_RUNTIME_SRCS
                          # (the language's own: "rust", "rustc", "rust-std" -- not rust-kanban or rustypaste)
                          or any(x in (b.lower(), b.lower() + "c") or x.startswith(b.lower() + "-std") for x in stems)
                          or any(x in _LANG_RUNTIME_TOOLS for x in stems)}
            for b, v in hdr_srcs.items():  # a header path counts only for the group's own source
                if b not in build_srcs and any(x == b or x.startswith(b + "-") or b.startswith(x + "-")
                                               or _deb_stem(b) == x for x in stems):
                    build_srcs[b] = v
            if build_srcs:
                # Debian package builds run in /build/<source>-<random>/<source>-<version>/: the source this
                # group's own name belongs to, or the only one its files name (a Rust program also carries
                # the standard library's build path)
                own = sorted(b for b in build_srcs if any(x == b or x.startswith(b + "-") or b.startswith(x + "-")
                                                          or _deb_stem(b) == x for x in stems))
                pick = own[0] if len(own) == 1 else (next(iter(build_srcs)) if len(build_srcs) == 1 else None)
                if pick and pick not in own and _norm(pick) in _known_project_names() \
                        and not any(x.startswith(pick.lower()) for x in stems):
                    # the only build directory is another known project's (lite-xl links SDL3 statically, its
                    # objects built in aports' sdl3): that project's release, not this group's -- unless the
                    # group's name grows from it (moc's program mocp)
                    pick = None
                exact = pick is not None and any(x == pick.lower() or _deb_stem(pick) == x for x in stems)
                if pick and not exact and len(nodes) > 1 and len(src_files.get(pick, ())) < len(nodes):
                    # one file's build directory does not name a group of several (a plugin directory holding
                    # kamoso's gstkamosoqt5videosink.so beside GStreamer's own elements; fcitx5-rime's addon among
                    # the other fcitx5 addons of lib/fcitx5)
                    pick = None
                if pick:
                    build_src = (pick, build_srcs[pick])
                    bv = _build_dir_version(build_srcs[pick])
                    if version is None:
                        version = bv
                    elif bv and version != bv and guessed and xs_version is None and pick in own \
                            and kind != "release-directory":
                        # the distribution's build directory of the group's own source states the release
                        # ("/aports/main/kleopatra/src/kleopatra-25.04.2/"); a number read beside the
                        # program's name is weaker (kleopatra's "4.0.0.250402" component version)
                        version, guessed = bv, None
            if version is None and meson_srcs:
                # a meson source directory names no distribution package: it counts only when the group's own
                # name is one of its words ("../openAV-Luppp-release-1.2.1/" for luppp, not naxsi's
                # "../naxsi-1.7/" for the nginx module it builds or "../pycairo-1.29.2/" for _cairo)
                mv = {v for b, vs in meson_srcs.items() if set(re.split(r"[-.]", b)) & set(stems) for v in vs}
                if len(mv) == 1:
                    version = mv.pop()
            # a GHC library's file name states its Hackage package's release (libHShtml-1.0.1.2-<hash>-ghc9.6.7.so):
            # text inside it is not (html's "-//W3C//DTD HTML 3.2 FINAL//EN")
            ghc = {g.group("version") for n in nodes for g in [_GHC_LIBRARY.match(n.path.rsplit("/", 1)[-1])] if g}
            ghc_rel = next(iter(ghc)) if len(ghc) == 1 and xs_version is None else None
            if ghc_rel:
                version, guessed = None, None  # (stated again below, with the file name as its evidence)
            orgs = {h: k for h, k in holders.items() if is_organization is not None and is_organization(h)}
            supplier = max(orgs, key=orgs.get) if orgs else None
            fw_vendor = firmware_vendor(label) if kind == "firmware-directory" else None
            signer = max(sorted(signers), key=signers.get) if signers else None
            if supplier is None and signer:
                supplier = signer  # the publisher that signed the code (Authenticode)
            if supplier is None and fw_vendor:
                supplier = fw_vendor[0]
            oss_lic = [lic for lic in lic_found if not lic.lower().startswith("licenseref")]
            if oss_lic:
                origin = ORIGIN_OSS
            # (a community holder, "the VideoLAN VLC media player developers", "PowerDNS.COM B.V. and its
            # contributors", is no vendor: open-source projects credit their developers so)
            elif (supplier and not _COMMUNITY_HOLDER.search(supplier)) or kind in ("vendor-directory", "image"):
                origin = ORIGIN_PROPRIETARY
            else:
                origin = ORIGIN_UNKNOWN
            name = label
            xm = _XORG_DRIVER.search(nodes[0].path) if len(nodes) == 1 else None
            if xm:  # X.Org's driver projects: modules/drivers/amdgpu_drv.so is xf86-video-amdgpu
                name = f"xf86-{'video' if xm.group(1) == 'drivers' else 'input'}-{xm.group(2)}"
            lm = _LIBRETRO_CORE.search(nodes[0].path) if len(nodes) == 1 else None
            if lm:  # a libretro core: libretro/fceumm_libretro.so is the libretro-fceumm project
                name = f"libretro-{lm.group(1).replace('_', '-')}"
            typ = "firmware" if kind == "firmware-directory" or all(self._is_firmware_blob(n) for n in nodes) else (
                "library" if all(LIB_EXT.search(n.path.rsplit("/", 1)[-1]) for n in nodes) else "application")
            # Lead-only confidences (tiers.LEAD_ONLY_KINDS): each is the share right measured on tuning, so the
            # calibration band they fall in holds (unattributed 0 of 351 labelled, copyright 0 of 9, Perl XS 0 of 38,
            # version literal 8 of 55 on corpus A).
            ev = [Evidence("unattributed", f"{len(nodes)} executable file(s) not owned by any package or known "
                           f"component; grouped by {kind}", location=nodes[0].path, confidence=0.04)]
            if supplier and orgs:
                ev.append(Evidence("copyright", "copyright holder in strings", location=nodes[0].path,
                                   quote=supplier, confidence=0.02))
            props = {"firmbom:origin_basis": "unattributed-binaries", "firmbom:grouping": kind}
            unread = sum(1 for n in nodes if n.fmt == "unreadable")
            if unread:
                # listed by name and hash only: the content could not be read, so nothing in it was identified
                props["firmbom:unreadable_files"] = str(unread)
            code = [(n, self._code_blob(n)) for n in nodes if n.fmt in (None, "data")]
            if any(info for _, info in code):
                # firmware for other processors: which CPU each image's own boot structure names
                props["firmbom:code_architectures"] = ", ".join(sorted({i["architecture"] for _, i in code if i}))
                ev += [Evidence("raw-code", f"{info['boot_structure']} ({info['architecture']})", location=n.path,
                                confidence=0.6) for n, info in code if info][:5]
            psig = getattr(self, "_project_sigs", {}).get(label) if kind == "project" else None
            if psig is not None:
                # the libraries of a known project, by their file names: its licence and supplier
                ev = [Evidence("project-member", f"shared libraries {psig.name} ships, by file name",
                               location=nodes[0].path, quote=nodes[0].path.rsplit("/", 1)[-1], confidence=0.5)]
                origin = psig.origin
                supplier = supplier or psig.supplier
                oss_lic = oss_lic or ([psig.license] if psig.license else [])
                if psig.cpe and psig.cpe.count(":") == 1:
                    props["firmbom:signature"] = psig.id
            if release_dir:
                props["firmbom:version_basis"] = "install directory"
                ev.append(Evidence("install-path", "plugins installed in a directory named by the project's release",
                                   location=nodes[0].path, quote=release_dir, confidence=0.7))
            if guessed and version:
                ev.append(Evidence("version-string", "release stated next to the program's name in its strings",
                                   location=guessed[0], quote=guessed[1][:200], confidence=0.1))
            if xs_version and version == xs_version[1]:
                ev.append(Evidence("perl-xs-version", "the Perl XS module's XS_VERSION beside the perl API version "
                                   "it was built for", location=xs_version[0], quote=xs_version[1], confidence=0.02))
            if build_src:
                props["firmbom:source_package"] = build_src[0]
                if version == _build_dir_version(build_src[1]):
                    props["firmbom:version_basis"] = "build directory"
                ev.append(Evidence("build-path", "distribution package build directory names the source package "
                                   "and its version", location=nodes[0].path,
                                   quote=f"{build_src[0]} {build_src[1]}", confidence=0.8))
            if kind == "distro-package":
                props["firmbom:distro_package"] = label
                ev.append(Evidence("debug-link", "binary package named by the dwz debug link (.gnu_debugaltlink)",
                                   location=nodes[0].path,
                                   quote=(self.facts.elf(nodes[0]) or {}).get("debugaltlink"), confidence=0.8))
            if roots.get((kind, gk_label)):
                props["firmbom:build_root"] = roots[(kind, gk_label)]
            if signers:
                props["firmbom:code_signers"] = ", ".join(sorted(signers))
                ev.append(Evidence("code-signature", "Authenticode signer organization", location=nodes[0].path,
                                   quote=signer, confidence=0.7))
            if fw_vendor:
                props["firmbom:firmware_vendor_basis"] = "linux-firmware directory layout"
                ev.append(Evidence("firmware-layout", fw_vendor[1], location=nodes[0].path, quote=label, confidence=0.5))
            if fw_versions:
                props["firmbom:firmware_versions"] = "; ".join(f"{k} {v}" for k, v in sorted(fw_versions.items()))
                if version is None and len(set(fw_versions.values())) == 1:
                    version = next(iter(fw_versions.values()))
            if version is None:
                sibs = [getattr(self, "_sibling_release", {}).get(n.path) for n in nodes]
                rel = {x[0].version for x in sibs if x}
                if len(rel) == 1 and (kind == "distro-package" or all(sibs)):
                    owner, sig = min((x for x in sibs if x), key=lambda x: (x[0].key, x[1].id))
                    # a distribution package keeps the distribution's version; anything else the upstream one
                    version = owner.version if kind == "distro-package" else upstream_version(owner.version)
                    props["firmbom:version_basis"] = "package of the same build"
                    src = owner.properties.get("firmbom:source_package")
                    if src:
                        props.setdefault("firmbom:source_package", src)
                    ev.append(Evidence("project-member", f"a file {sig.name} ships; {owner.name} {owner.version} "
                                       f"in this image is {sig.name} of the same build",
                                       location=nodes[0].path, quote=nodes[0].path.rsplit("/", 1)[-1], confidence=0.6))
            if version is None and typ == "firmware":
                fnv = {filename_version(n.path.rsplit("/", 1)[-1]) for n in nodes}
                if len(fnv) == 1 and None not in fnv:
                    version = fnv.pop()
                    props["firmbom:version_basis"] = "file name"
                    ev.append(Evidence("filename-version", "release in the firmware file names",
                                       location=nodes[0].path, quote=version, confidence=0.5))
            if version is None and typ == "application":
                # a program installed under its name and release (screen-5.0.3, linked as screen), which stores
                # its release only as numbers (ges-launch-1.0 names an API series)
                pv = {m.group(1) if m else None for n in nodes
                      for m in [re.fullmatch(re.escape(label) + r"-(\d+\.\d+\.\d+(?:\.\d+)?)",
                                             n.path.rsplit("/", 1)[-1], re.I)]}
                if len(pv) == 1 and None not in pv:
                    version = pv.pop()
                    props["firmbom:version_basis"] = "program file name"
                    ev.append(Evidence("filename-version", "release in the program's file name",
                                       location=nodes[0].path, quote=nodes[0].path.rsplit("/", 1)[-1], confidence=0.5))
            if version is None and (typ == "library" or psig is not None):
                # a release inside the library's name (libbfd-2.42-system.so, libgallium-25.2.8-0ubuntu0.so);
                # "libfoo-2.0.so" is an API series, not a release. A known project's group (its libraries and
                # the programs linking them) takes its libraries' release.
                libs = [n for n in nodes if LIB_EXT.search(n.path.rsplit("/", 1)[-1])] if psig is not None else nodes
                nv = {(g.group("version") if g else m.group(1)) if g or m else None for n in libs
                      for b in [n.path.rsplit("/", 1)[-1]]
                      for g, m in [(_GHC_LIBRARY.match(b), _SO_NAME_RELEASE.match(b) or (
                          _LOADER_RELEASE.match(b) if psig is not None else None))]} or {None}
                if len(nv) == 1 and None not in nv and not re.fullmatch(r"\d+\.0", next(iter(nv))):
                    version = nv.pop()
                    props["firmbom:version_basis"] = "library file name"
                    ev.append(Evidence("filename-version", "release in the shared library file name",
                                       location=nodes[0].path, quote=nodes[0].path.rsplit("/", 1)[-1], confidence=0.5))
            if version is None and psig is not None and psig.real_name_releases:
                # a known project's library real name in the project's own table of real names per release
                rel = {psig.real_name_releases.get(m.group(1)) for n in nodes if LIB_EXT.search(n.path)
                       for m in [re.search(r"\.so\.(\d+(?:\.\d+)+)$", n.path)] if m} - {None}
                if len(rel) == 1:
                    version = rel.pop()
                    props["firmbom:version_basis"] = "library real name"
                    ev.append(Evidence("filename-version", "the project's table of library real names per release",
                                       location=nodes[0].path, quote=nodes[0].path.rsplit("/", 1)[-1], confidence=0.6))
            if version is None and psig is not None:
                # a known project's programs and libraries: the release one of its libraries names in its real name,
                # for the projects that name them by release (lksctp-tools' libsctp.so.1.0.19)
                rel = {m.group(1) for n in nodes for b in [n.path.rsplit("/", 1)[-1]]
                       for m in [_SO_RELEASE.search(b)] if m and _release_named(b.split(".so", 1)[0], m.group(1))}
                if len(rel) == 1:
                    version = rel.pop()
                    props["firmbom:version_basis"] = "library file name"
                    ev.append(Evidence("filename-version", "release in the real name of the project's library",
                                       location=nodes[0].path, quote=version, confidence=0.5))
            if version is None and psig is not None:
                # a known project's modules installed under its name and release:
                # usr/lib/GraphicsMagick-1.3.45/modules-Q16/coders/aai.so
                own_dir = re.compile(r"/lib(?:32|64)?/(" + re.escape(psig.name) + r"-(\d+\.\d+\.\d+))/", re.I)
                dv = {m.groups() for n in nodes for m in [own_dir.search(n.path)] if m}
                if len(dv) == 1:
                    d_name, version = dv.pop()
                    props["firmbom:version_basis"] = "install directory"
                    ev.append(Evidence("install-path", "modules installed in a directory named by the project's release",
                                       location=nodes[0].path, quote=d_name, confidence=0.6))
            if version is None and typ == "library":
                # libtool-style real names (libfoo.so.3.2.1) carry the library's release
                sov = {m.group(1) for n in nodes for m in [_SO_RELEASE.search(n.path.rsplit("/", 1)[-1])] if m}
                mov = {_major_in_name_release(n.path.rsplit("/", 1)[-1]) for n in nodes} - {None}
                if len(mov) == 1:
                    version = mov.pop()
                    props["firmbom:version_basis"] = "library file name"
                    ev.append(Evidence("filename-version", "release in the shared library name and real name",
                                       location=nodes[0].path, quote=nodes[0].path.rsplit("/", 1)[-1], confidence=0.5))
                elif len(sov) == 1 and not (any(_release_named(x) for x in labels) or any(
                        # (or by the file's own stem: the label drops an API series, librevenge-0.0.so.0.0.5)
                        _release_named(b.split(".so", 1)[0], next(iter(sov)))
                        for n in nodes for b in [n.path.rsplit("/", 1)[-1]] if _SO_RELEASE.search(b))):
                    # a library's real name carries its ABI (libtool) version, not the release: libxml2.so.16.1.3
                    # is libxml2 2.15.3, /usr/lib/x86_64-linux-gnu/libxcb.so.1.1.0 is libxcb 1.15, and across the
                    # OpenWrt x86_64 packages feed the real name equalled the release for 94 libraries and not
                    # for 265. Projects that do name their libraries by release are in data/so_release.json. The
                    # same number among the library's strings proves nothing (libapt-pkg.so.6.0.0 holds "6.0.0").
                    props["firmbom:abi_version"] = sov.pop()
                elif len(sov) == 1:  # (a copy named by the soname alone, libfoo.so.3, does not contradict it)
                    version = sov.pop()
                    props["firmbom:version_basis"] = "library file name"
                    ev.append(Evidence("filename-version", "release in the shared library file name",
                                       location=nodes[0].path, quote=nodes[0].path.rsplit("/", 1)[-1], confidence=0.5))
            if holders:
                props["firmbom:copyright_holders"] = ", ".join(sorted(holders, key=lambda h: -holders[h])[:10])
            # a group named by its GHC library (libHSaeson-2.2.5.0-<hash>-ghc9.6.7.so) is that Hackage package
            hackage = any(g and g.group("pkg") == name for n in nodes
                          for g in [_GHC_LIBRARY.match(n.path.rsplit("/", 1)[-1])])
            comp = self._new(Candidate(name=name, version=version, type=typ, supplier=supplier, origin=origin,
                                       licenses=oss_lic, purl_type="hackage" if hackage else "generic",
                                       files=[n.path for n in nodes],
                                       evidence=ev, group_key=f"unattributed:{kind}:{gk_label}",
                                       properties=props), owner=True)
            for n in nodes:
                self.file_owner.setdefault(n.path, comp.key)
            self._repoint_embedded(nodes, comp)
        self._unowned_code()

    def _repoint_embedded(self, nodes: list[Node], comp: "_Comp") -> None:
        """Embedded sightings recorded against these files now point at the component that owns them."""
        paths = {("file", n.path) for n in nodes}
        for other in self.comps.values():
            fixed = paths & other.embedded_in
            if fixed:
                other.embedded_in -= fixed
                other.embedded_in.add(comp.key)

    def _unowned_code(self) -> None:
        """Scripts and web code no package claims, grouped by the application directory they live in
        (e.g. /usr/lib/lua/luci/controller/acme/*.lua -> "acme"). Files without a meaningful directory
        stay unlisted rather than becoming one component per file."""
        # Only on package-managed filesystems: there an unowned script is an addition worth listing;
        # without a package DB every script is unowned and directory names say little.
        total: dict[int | None, int] = {}
        owned: dict[int | None, int] = {}
        for n in self.view.leaf_files():
            total[n.root] = total.get(n.root, 0) + 1
            if n.path in self.file_owner:
                owned[n.root] = owned.get(n.root, 0) + 1
        managed = {r for r, t in total.items() if r is not None and owned.get(r, 0) >= max(20, 0.3 * t)}
        groups: dict[str, list[Node]] = {}
        # Module metadata marks a separately installed module (META.json, .packlist, dist-info, gemspec): the
        # directories holding it are modules of their own. Other files of an interpreter's library tree are
        # the interpreter's (its stdlib or its distribution package), not a component per directory.
        leaves = [n for n in self.view.leaf_files() if n.rel is not None]
        meta_dirs = {posixpath.dirname(n.rel) for n in leaves if _MODULE_METADATA.search(n.rel)}
        for n in leaves:
            if n.path in self.file_owner or n.root not in managed:
                continue
            if PKG_STATE_DIR.search(n.rel):  # maintainer scripts of installed packages
                continue
            base = n.rel.rsplit("/", 1)[-1].lower()
            if not (n.fmt == "script" or CODE_EXT.search(base)):
                continue
            if _INTERPRETER_LIB.search(n.rel) and not _under_any(n.rel, meta_dirs):
                continue
            if self._join_project_member(n) is True:  # a script an identified project ships
                continue
            label = _app_dir(n.rel)
            if label:
                groups.setdefault(label, []).append(n)
        for label, nodes in groups.items():
            comp = self._new(Candidate(
                name=label, type="application", origin=ORIGIN_UNKNOWN, purl_type="generic",
                files=[n.path for n in nodes], group_key=f"unattributed:code-directory:{label}",
                evidence=[Evidence("unattributed", f"{len(nodes)} script/web file(s) not owned by any package; "
                                   "grouped by application directory", location=nodes[0].path, confidence=0.4)],
                properties={"firmbom:origin_basis": "unattributed-files", "firmbom:grouping": "code-directory"}),
                owner=True)
            for n in nodes:
                self.file_owner.setdefault(n.path, comp.key)
            self._repoint_embedded(nodes, comp)

    @staticmethod
    def _firmware_dir_key(n: Node) -> tuple[str, str] | None:
        """Device firmware loaded by drivers (/lib/firmware, Android /vendor/firmware): grouped by the first
        directory below the firmware root (brcm, ath10k, qcom), or by the file name before its first dot
        for files directly in it (venus.mdt + venus.b00..b07 are one image)."""
        rel = n.rel or ""
        m = FIRMWARE_DIR.match(rel)
        if not m or not (n.size or 0):
            return None
        rest = rel[m.end():]
        base = rest.rsplit("/", 1)[-1]
        if not base or base.startswith(".") or FIRMWARE_SKIP.search(base):
            return None
        first = rest.split("/", 1)[0] if "/" in rest else base.split(".", 1)[0]
        return ("firmware-directory", first) if first else None

    def _is_firmware_blob(self, n: Node) -> bool:
        if n.fmt not in (None, "data"):
            return False
        return ((n.size or 0) >= 4096 and n.id == 0) or self._code_blob(n) is not None

    def _code_blob(self, n: Node) -> dict | None:
        """A data file inside a file system that is code for some CPU (see raw_arch.identify_code): firmware a
        device loads into another processor (MikroTik's /etc RouterBOOT .fwf images and PoE/fan controller
        .stm32, .samd20, .atflash). Only a leaf: a file something was unpacked from (a CFE image and its LZMA
        body) is described by what is inside it."""
        cache = self.__dict__.setdefault("_code_blobs", {})
        if n.path in cache:
            return cache[n.path]
        info = None
        if (n.size or 0) >= 2048 and n.rel is not None and not self.view.tree.children.get(n.id):
            from ..analyze.raw_arch import identify_code
            try:
                info = identify_code(self.view.read(n, 1 << 20), n.size)
            except OSError:
                info = None
        cache[n.path] = info
        return info

    def _is_kernel(self, n: Node) -> bool:
        """The kernel, or a module reported with it or as a component of its own; an out-of-tree module that
        names no project is grouped like any other unattributed code."""
        ef = self.facts.elf(n) or {}
        if ef.get("kernel_banner"):
            return True
        if not ef.get("is_kernel_module"):
            return False
        from ..analyze.detectors.binary_meta import module_kind
        return module_kind(ef, n.path) != "other"

    @staticmethod
    def _split_programs_from_modules(groups: dict[tuple[str, str], list[Node]]) -> dict[tuple[str, str], list[Node]]:
        """A program and a loadable module that share a file stem (shadow's /usr/bin/passwd, Exim's
        lookups/passwd.so) are different software: each module leaves the program's group and stands alone,
        so a plugin directory can collect it."""
        out: dict[tuple[str, str], list[Node]] = {}
        for key, nodes in groups.items():
            if key[0] != "file" or len(nodes) < 2:
                out[key] = nodes
                continue
            mods = [n for n in nodes if re.search(r"\.so$", n.path)]
            progs = [n for n in nodes if not re.search(r"\.so$", n.path)]
            if not mods or not progs:
                out[key] = nodes
                continue
            out[key] = progs
            for n in mods:
                out.setdefault(("file", n.path.rsplit("/", 1)[-1]), []).append(n)
        return out

    def _split_soname_series(self, groups: dict[tuple[str, str], list[Node]]) -> dict[tuple[str, str], list[Node]]:
        """Libraries of one name with different sonames are different builds: a compatibility package ships the
        old series beside the current one (libjwt2's libjwt.so.2 from 2.1.1, libjwt's libjwt.so.14 from 3.2.1)."""
        out: dict[tuple[str, str], list[Node]] = {}
        for key, nodes in groups.items():
            if key[0] != "soname" or len(nodes) < 2:
                out[key] = nodes
                continue
            by_so: dict[str, list[Node]] = {}
            for n in nodes:
                by_so.setdefault((self.facts.elf(n) or {}).get("soname") or "", []).append(n)
            if len(by_so) < 2 or "" in by_so:
                # one soname in directories named for different releases (php8.2/modules/intl.so and
                # php8.4/modules/intl.so): a build per release
                by_dir: dict[str, list[Node]] = {}
                for n in nodes:
                    by_dir.setdefault(n.path.rsplit("/", 1)[0], []).append(n)
                if len(by_dir) >= 2 and len({_RELEASE_IN_DIR.sub("#", d) for d in by_dir}) == 1 \
                        and all(_RELEASE_IN_DIR.search(d) for d in by_dir):
                    for d, ns in sorted(by_dir.items()):
                        out[(key[0], f"{key[1]}#{d}")] = ns
                    continue
                out[key] = nodes
                continue
            for so, ns in sorted(by_so.items()):
                out[(key[0], f"{key[1]}#{so}")] = ns
        return out

    @staticmethod
    def _group_plugin_dirs(groups: dict[tuple[str, str], list[Node]]) -> dict[tuple[str, str], list[Node]]:
        """Single-file groups that share a specific directory (python3.12/lib-dynload, qml/QtQuick,
        a plugin folder) are one component: the files were shipped together. Generic directories
        (bin, sbin, lib, ...) keep their files apart."""
        by_dir: dict[str, list[tuple[str, str]]] = {}
        for key, nodes in groups.items():
            if key[0] in ("file", "soname") and len(nodes) == 1 and nodes[0].rel:
                d = nodes[0].rel.rsplit("/", 1)[0]
                by_dir.setdefault(d, []).append(key)
        out = dict(groups)
        for d, keys in sorted(by_dir.items()):
            # a project's plugins installed under its release: lib/libgphoto2/2.5.30/canon.so
            rd = _RELEASE_DIR.search(d)
            if rd and rd.group(1).lower() not in _NOT_PROJECT_DIRS:
                members = [n for k in keys for n in out.pop(k)]
                key = ("release-directory", f"{rd.group(1)}@{rd.group(2)}")
                out[key] = sorted(out.get(key, []) + members, key=lambda n: n.path)
                continue
            last = d.rsplit("/", 1)[-1].lower()
            # (a project's own module folder, usr/lib/captagent/modules, is specific although "modules" is not)
            up = d.lower().strip("/").split("/")
            own_modules = last == "modules" and len(up) >= 3 and up[-3] in ("lib", "lib64", "libexec", "lib32") \
                and up[-2] not in _BIN_DIRS and not _MULTIARCH_DIR.match(up[-2])
            parts = d.strip("/").split("/")
            # a package's folder in a language's module directory (vendor_perl/SPVM, vendor_perl/SPVM/Sync) is
            # that package's, however few files it holds; Perl's auto/ tree is named per module elsewhere
            # (the deepest such directory: lua/5.1/socket is socket's, not "5.1"'s)
            pkg = next((parts[k] for k in range(len(parts) - 1, 0, -1)
                        if _LANG_MODULE_DIR.search("/" + "/".join(parts[:k]))), None)
            if pkg == "auto":
                pkg = None
            if pkg and "-packages/" in d + "/":
                pkg = _py_imports().get(pkg, pkg)  # site-packages/cairo is pycairo's, not the C library's
            if not pkg and (len(keys) < 3 or (last in _BIN_DIRS and not own_modules) or not last
                            or _MULTIARCH_DIR.match(last)):
                continue
            if _LANG_MODULE_DIR.search("/" + d):
                continue  # a language's module directory (lib/lua: lpeg.so, luv.so): each module is its own project
            members = [n for k in keys for n in out.pop(k)]
            # usr/lib/collectd holds collectd's plugins: the folder under a library directory is the project's
            label = pkg or (parts[-1] if len(parts) >= 2 and parts[-2].lower() in ("lib", "lib64", "libexec", "lib32")
                            else parts[-2] if own_modules else "/".join(parts[-2:]))
            if not pkg and label.lower() in _PLATFORM_DIRS:
                # a platform's folder names no project (clang's runtime in lib/clang/21/lib/linux is not the
                # Linux kernel's): the nearest folder above that is neither generic nor a release
                label = next((p for p in reversed(parts[:-1]) if p.lower() not in _GENERIC_DIRS
                              and p.lower() not in _BIN_DIRS and p.lower() not in _PLATFORM_DIRS
                              and not re.fullmatch(r"[\d.]+", p)), "/".join(parts[-2:]))
            # (usr/lib/acme and usr/libexec/acme: one project's)
            out[("directory", label)] = sorted([*out.get(("directory", label), []), *members], key=lambda n: n.path)
        return out

    def _group_build_roots(self, groups: dict[tuple[str, str], list[Node]]
                           ) -> tuple[dict[tuple[str, str], list[Node]], dict[tuple[str, str], str]]:
        """Single-binary groups built in the same project tree (their source paths share a build root) are one
        project; every group whose binaries name a build root records it (``firmbom:build_root``)."""
        try:
            from ..analyze.signatures import get_database
            known = frozenset(n.lower() for s in get_database().signatures.values() for n in (s.name, s.id))
        except Exception:  # noqa: BLE001
            known = frozenset()
        roots: dict[tuple[str, str], str] = {}
        for key, nodes in sorted(groups.items()):
            if key[0] not in ("file", "soname", "directory", "static-library"):
                continue
            found = {}
            for n in nodes[:20]:
                if (n.size or 0) >= (256 << 20):
                    continue
                r = build_root((s for _, s in self.facts.strings(n)), known)
                if r:
                    found[r] = found.get(r, 0) + 1
            if found:
                roots[key] = max(sorted(found), key=found.get)
        groups = dict(groups)
        split: dict[str, tuple[str, str]] = {}  # build root -> its group split from a directory
        for key, nodes in sorted(groups.items()):
            if key[0] != "directory" or not 2 <= len(nodes) <= 400:
                continue
            # a directory of plugins from several projects (xfce4/panel/plugins: whiskermenu's, battery's, ...),
            # each built in its own tree: one group per tree; files naming none stay the directory's
            per: dict[str, list[Node]] = {}
            rest: list[Node] = []
            for n in nodes:
                r = build_root((s for _, s in self.facts.strings(n)), known) if (n.size or 0) < (256 << 20) else None
                (per.setdefault(r, []) if r else rest).append(n)
            if len(per) < 2:
                continue
            del groups[key]
            roots.pop(key, None)
            if rest:
                groups[key] = rest
            for r, ns in sorted(per.items()):
                if r in split:  # the same tree's files in another directory
                    groups[split[r]] = sorted([*groups[split[r]], *ns], key=lambda n: n.path)
                    continue
                deb = next((m for m in (rx.search(r + "/") for rx in _DEB_BUILD_DIRS) if m), None)
                new = ("build-root", deb.group(1) if deb else r.rsplit("/", 1)[-1])
                if new in groups:
                    new = ("build-root", "/".join(r.strip("/").split("/")[-2:]))
                groups[new] = sorted(ns, key=lambda n: n.path)
                roots[new] = r
                split[r] = new
        by_root: dict[str, list[tuple[str, str]]] = {}
        for key, r in roots.items():
            if key[0] in ("file", "soname"):
                by_root.setdefault(r, []).append(key)
        out = dict(groups)
        for r, keys in sorted(by_root.items()):
            if r in split:  # programs of a tree whose plugins were split from their directory join them
                out[split[r]] = sorted([*out[split[r]], *(n for k in keys for n in out.pop(k))], key=lambda n: n.path)
                continue
            if len(keys) < 2:
                continue
            label = r.rsplit("/", 1)[-1]
            deb = next((m for m in (rx.search(r + "/") for rx in _DEB_BUILD_DIRS) if m), None)
            if deb:  # a Debian package build: the project is the source package, not a subdirectory of it
                label = deb.group(1)
            new = ("build-root", label)
            if new in out:  # another tree of the same name: tell them apart by the parent directory
                new = ("build-root", "/".join(r.strip("/").split("/")[-2:]))
            out[new] = sorted((n for k in keys for n in out.pop(k)), key=lambda n: n.path)
            roots[new] = r
        return out, roots

    def _application_image(self, n: Node) -> str | None:
        """The application an unattributed file belongs to when it lies in an application image: an image file
        named for its main program, holding that program in a top-level folder of the same name (hmi.ifs with
        /hmi/bin/hmi). Images named otherwise (apps.img holding /apps/...) name no single application."""
        if n.root is None or not n.rel:
            return None
        parts = n.rel.strip("/").split("/")
        if len(parts) < 2:
            return None
        cache = self.__dict__.setdefault("_app_images", {})
        if n.root not in cache:
            app = None
            root = self.view.tree.nodes[n.root]
            segs = [s for s in root.path.split("/") if s and not s.startswith("@")]
            stem = segs[-1].split(".", 1)[0] if segs else ""
            mains = self.__dict__.get("_exec_mains")
            if mains is None:  # (root, top folder) of every executable named like its top-level folder
                mains = self._exec_mains = set()
                for x in self.view.leaf_files():
                    if x.root is not None and x.fmt in _EXEC_FMTS and x.rel:
                        xp = x.rel.strip("/").split("/")
                        if len(xp) >= 2 and xp[-1] == xp[0]:
                            mains.add((x.root, xp[0]))
            if len(stem) >= 3 and (n.root, stem) in mains:
                app = stem
            cache[n.root] = app
        app = cache[n.root]
        return app if app and parts[0] == app else None

    def _group_application_images(self, groups: dict[tuple[str, str], list[Node]]) -> dict[tuple[str, str], list[Node]]:
        """Unattributed binaries of an application image are one application, named for the image."""
        out: dict[tuple[str, str], list[Node]] = {}
        apps: dict[str, list[Node]] = {}
        for key, nodes in groups.items():
            if key[0] in ("firmware-directory", "release-directory", "distro-package", "project"):
                out[key] = nodes
                continue
            keep = []
            for n in nodes:
                app = self._application_image(n)
                (apps.setdefault(app, []) if app else keep).append(n)
            if keep:
                out[key] = keep
        for app, ns in sorted(apps.items()):
            k = ("application-image", app)
            out[k] = sorted([*out.get(k, []), *ns], key=lambda n: n.path)
        return out

    def _group_for(self, n: Node) -> tuple[str, str]:
        rel = n.rel or ""
        m = VENDOR_DIR.match(rel)
        if m:
            # /usr/local/lib/canhw/x.so -> "canhw": skip generic layout directories under the vendor root
            parts = rel[m.start(2):].split("/")[:-1]
            label = next((p for p in parts if p.lower() not in _GENERIC_DIRS and p.lower() not in _BIN_DIRS
                          and not _MULTIARCH_DIR.match(p.lower())), None)
            if label:
                return ("vendor-directory", label)
        if n.id == 0:
            return ("image", _stem(n.path.rsplit("/", 1)[-1]))
        # members of a static library (libgcc.a/__main.o) are one component: the library
        parent = self.view.tree.nodes[n.parent] if n.parent is not None else None
        if parent is not None and parent.fmt == "ar" and parent.kind == "file":
            return ("static-library", _stem(parent.path.rsplit("/", 1)[-1]))
        base = n.path.rsplit("/", 1)[-1]
        lua = _LUA_SUBMODULE.search(rel)
        if lua:
            return ("file", lua.group(1))  # lua/md5/core.so, lua/lzmq/timer.so: the module package's own files
        otp = _ERLANG_APP.search(rel)
        if otp:
            # an Erlang/OTP application is versioned on its own: lib/erlang/lib/asn1-5.0.17/priv/lib/asn1rt_nif.so
            return ("release-directory", f"erlang-{otp.group(1)}@{otp.group(2)}")
        tcl = _TCL_PACKAGE_DIR.search(rel)
        if tcl and re.sub(r"^lib|[\d.]+$", "", _SO_SUFFIX.sub("", base)).lower() == tcl.group(1).lower():
            # a Tcl package's directory, named by the package and its release with the library inside named for
            # the package: lib/tcltls1.7.22/tcltls.so, lib/pgtcl3.1/libpgtcl3.1.0.so (the real name's longer
            # release when it extends the directory's)
            ver = tcl.group(2)
            own = re.search(r"(\d+(?:\.\d+){1,3})$", _SO_SUFFIX.sub("", base))
            if own and own.group(1).startswith(ver + "."):
                ver = own.group(1)
            return ("release-directory", f"{tcl.group(1)}@{ver}")
        gem = _RUBY_GEM.search(rel)
        if gem:
            # a gem's native extension: gems/3.2/extensions/<arch>/3.2/rbs-2.8.2/rbs_extension.so is rbs 2.8.2
            return ("release-directory", f"{gem.group(1)}@{gem.group(2)}")
        py = _PY_EXTENSION.search(rel)
        if py:
            # site-packages/lxml/etree.cpython-311-x86_64-linux-gnu.so is lxml's; a top-level extension module
            # (netifaces.cpython-311-...so, _cffi_backend.abi3.so) is named by its module, without the ABI tag
            top = py.group(1)
            if "/" not in py.group(0)[1:].split("-packages/", 1)[1]:
                raw = _PY_ABI_TAG.sub("", top)
                top = _py_imports().get(raw) or raw.lstrip("_") or top
            # an import name that is another project's (cairo, the C library) names the distribution (pycairo)
            return ("file", _py_imports().get(top, top))
        if n.fmt == "elf":
            ef = self.facts.elf(n) or {}
            # Debian-family builds: dwz's shared debug file is named after the binary package
            m = _DWZ_PACKAGE.match(ef.get("debugaltlink") or "")
            if m:
                return ("distro-package", m.group(1))
            xs = _PERL_XS_PATH.search(n.path)
            if xs:
                # a Perl XS module is named by its module (XML::Parser::Expat), not its leaf file (Expat.so); a
                # sub-module whose parent module's XS file is in the same library tree, both built by one RPM
                # build (their debug links state one version-release), is part of the parent's distribution
                # (auto/Encode/CN/CN.so beside auto/Encode/Encode.so, both perl-Encode 3.21: Encode::CN is
                # Encode's). A parent alone is no proof: threads::shared (1.68) is a distribution of its own
                # beside threads (2.36)
                mod = xs.group(0)[len("/auto/"):].rsplit("/", 1)[0].replace("/", "::")
                tree = n.path[:xs.start()]
                parts = mod.split("::")
                built = self._rpm_build(n)
                for i in range(1, len(parts)):
                    parent = self._perl_xs_modules().get(tree, {}).get("::".join(parts[:i]))
                    if parent is not None and built is not None and self._rpm_build(parent) == built:
                        return ("file", "::".join(parts[:i]))
                return ("file", mod)
            ngx = _NGINX_MODULE.fullmatch(base)
            if ngx:
                # a third-party nginx dynamic module (nginx's own are members of nginx): named as distributions
                # name its package, from the module's own name (ngx_http_echo_module.so: nginx-mod-http-echo)
                return ("file", "nginx-mod-" + ngx.group(1).replace("_", "-"))
            so = ef.get("soname")
            if so:
                return ("soname", _stem(so))
        # a program in a project's own folder under a library directory (usr/lib/llvm15/bin/FileCheck): that
        # project's, kept apart from a same-named program of another build (usr/lib/llvm16/bin/FileCheck)
        own = _LIB_PROJECT_BIN.search(rel)
        if own and own.group(1).lower() not in _BIN_DIRS and own.group(1).lower() not in _GENERIC_DIRS \
                and not _MULTIARCH_DIR.match(own.group(1).lower()) and not self._claimed_elsewhere(rel, own.group(1)):
            return ("directory", own.group(1))
        return ("file", _stem(base))

    def _claimed_elsewhere(self, rel: str, folder: str) -> bool:
        """A signature not named for the folder claims the file (clang's own programs in usr/lib/llvm16/bin)."""
        sigs = getattr(self, "_member_sigs", None)
        if sigs is None:
            from ..analyze.signatures import get_database
            sigs = self._member_sigs = [s for s in get_database().signatures.values() if s.members]
        key = re.sub(r"[^a-z]", "", folder.lower())
        return any(self._is_member_file(s, rel) and not key.startswith(re.sub(r"[^a-z]", "", s.name.lower()) or "\0")
                   for s in sigs)

    def _links_project(self, n: Node, label: str) -> bool:
        """A file named after a project the signatures know that links the project's own library (PHP's
        openssl.so extension needs libssl): its banner of that project is the linked library's."""
        if n.fmt != "elf" or _norm(label) not in _oss_signature_names():
            return False
        needed = [x.lower() for x in (self.facts.elf(n) or {}).get("needed") or ()]
        if not needed:
            return False
        from ..analyze.signatures import get_database
        sigs = [s for s in get_database().signatures.values() if _norm(s.name) == _norm(label)
                or _norm(s.id.replace("_", "-")) == _norm(label)]
        return any(hint_in_name(h, lib) for s in sigs for h in s.file_hints for lib in needed)

    @staticmethod
    def _guess_version(label: str, strs: list[str]) -> str | None:
        if not label or len(label) < 3 or label.lower() in _PROTOCOL_NAMES:
            return None  # a program named after its protocol (apt's methods/http): "HTTP/1.1" is the protocol's
        # the version may carry a release suffix (1.2.3a, 1.2-rc1, 9.6p1) but not a file extension
        # ("libpython3.12.so" names a file, not version "3.12.so"); a development build's ".git" suffix
        # ("collectd 5.12.0.git") is no extension
        # ("acmethumb version: 2.2.3", "acmetop, version 0.17", 'This is acme2text, version "2.2.3"')
        # a hyphenated program name is written with a space in its banner ("claws-mail": "Claws Mail 4.3.1")
        spaced = re.escape(label).replace(r"\-", r"[\s_-]")
        # ("nm-acme-service (version 1.3.2) starting", and a project named in parentheses the GNU way:
        # "jsvc (Apache Commons Daemon) 1.6.1", "acme_command (ACME) 4.2.0")
        pat = re.compile(rf"(?i)\b{spaced}(?:[\s_/-]*|,\s(?=version)|\s\((?=version\s)|\s\([A-Za-z][A-Za-z .&+-]{{1,40}}\)\s)"
                         rf"(?:version:?\s*\"?|v)?"
                         rf"(\d+\.\d+(?:\.\d+){{0,3}}(?:-?(?:rc|alpha|beta|pre)\d*|p\d+|[a-z])?)"
                         rf"(?!(?!\.git(?![a-z0-9]))\.?[a-z0-9])")
        first = label.split("-", 1)[0].lower()
        for s in strs[:200000]:
            if first in s.lower():
                if _SYMVER_NODE.match(s):  # an ELF symbol-version node (LIBSELINUX_1.0, GLIB_2.0), not a release
                    continue
                if "\x1b" in s:  # a coloured banner: "\x1b[1;36macmetest version 1.10.0"
                    s = _ANSI_ESCAPE.sub("", s)
                elif s.startswith("[") and _ANSI_RESIDUE.match(s):
                    s = _ANSI_RESIDUE.sub("", s)  # ... whose escape byte the strings split off: "[1;36macmetest ..."
                for m in pat.finditer(s):
                    # prose about other releases: "only supported in Python 3.6 and greater", "post GDB 6.8"
                    if _PROSE_BEFORE.search(s, 0, m.start()) or _PROSE_AFTER.match(s, m.end()):
                        continue
                    # a QML import ("import org.kde.filelight 1.0"): the module's API version, not a release
                    if _QML_IMPORT.search(s, 0, m.start()):
                        continue
                    # ... or a qmldir type entry ("Iconexplorer 254.0 Iconexplorer.qml": Qt's any-version
                    # marker for a module type), not a release
                    if _QMLDIR_ENTRY.match(s, m.end()):
                        continue
                    # a hidden config directory's series (".liferea_1.4"), not the release
                    if s[m.start() - 1:m.start()] == ".":
                        continue
                    # an example value in a command's help ('/account set me clientid "Acme 0.42 (Dev)"')
                    if re.search(r"(?i)\bset\b[^\"]*\"$", s[:m.start()]):
                        continue
                    # a path component ("lib/python2.5/site-packages", "include/glib-2.0/") or an API series
                    # glued to the name ("gstreamer-1.0", "libapt-pkg6.0"), not a release
                    if s[m.start() - 1:m.start()] == "/" or s[m.end():m.end() + 1] == "/":
                        continue
                    if re.fullmatch(r"\d+\.0", m.group(1)) and s[m.start(1) - 1:m.start(1)] != " ":
                        continue
                    # a string that is only the name glued to a two-part number ("vte-2.91", the program
                    # installed under its API series) names the series -- when the series names other things
                    # too ("libvte-2.91.so.0", "vte-2.91.debug"); fio's lone "fio-3.34" is its release
                    if re.fullmatch(r"\d+\.\d+", m.group(1)) and s[m.start(1) - 1:m.start(1)] == "-" \
                            and m.start() == 0 and m.end() == len(s):
                        glued = re.compile(re.escape(s) + r"[./_-]")
                        if any(glued.search(o) for o in strs[:200000] if s in o and o != s):
                            continue
                    # "name/X.Y" that the program writes as a line or expects quoted is a file format's header
                    # (masscan's 'expeced "masscan/1.1"' and "masscan/1.1\ns:%u\n"), not the release
                    if re.fullmatch(r"\d+\.\d+", m.group(1)) and s[m.start(1) - 1:m.start(1)] == "/":
                        tok = s[m.start():m.end()]
                        if any(o != s and (f'"{tok}"' in o or (f"{tok}\n" in o and "%" in o)) for o in strs[:200000]
                               if tok in o):
                            continue
                    if _not_a_release(m.group(1), s[m.end(1):m.end(1) + 1]):
                        continue  # "iaxmodem 127.0.0.1", "nbtscan 192.168.1.25-137": an address
                    # an 8-byte immediate in x86-64 code ("butt 1.4" loaded by movabs) read on into the next
                    # instruction's REX prefix (0x48 "H", 0x49 "I", 0x4c "L"): "butt 1.4H" is a split banner
                    if m.group(1)[-1] in "HIL" and (m.end(1) - 1) % 8 == 0:
                        continue
                    return m.group(1)
        # the program's own versioned install directory: "/usr/share/groff/1.23.0/font"
        # (or a Haskell package's, which Cabal's Paths module compiles in: "/usr/lib/x86_64-linux-ghc-9.8.2/
        # alex-3.5.0.0-<unit hash>-alex", "/usr/libexec/x86_64-linux-ghc-9.8.2/alex-3.5.0.0")
        own_dir = re.compile(rf"/(?:share|lib|lib64|libexec)/{re.escape(label)}/(\d+\.\d+(?:\.\d+)?)(?=[/:]|$)"
                             rf"|/(?:share|lib|lib64|libexec)/[\w.-]+-ghc-[\d.]+/{re.escape(label)}-(\d+(?:\.\d+){{1,3}})"
                             rf"(?:-[A-Za-z0-9]{{16,}}(?:-[\w-]+)?)?$")
        for s in strs[:200000]:
            if "/" in s and label in s:
                m = own_dir.search(s)
                if m:
                    return m.group(1) or m.group(2)
        # the distribution's build directory of the program's own package, named for it: Alpine's
        # "/aports/community/gnome-tour/src/gnome-tour-48.1/" (an aport's other unpacked sources are named
        # otherwise; "j4-dmenu-desktop-r3.2" tags its releases with an "r")
        aport = re.compile(rf"/aports/(?:main|community|testing)/{re.escape(label)}/src/(?i:{re.escape(label)})"
                           rf"[-_][vr]?(\d+(?:\.\d+){{1,3}}[a-z]?)(?=[/~+]|$)")
        rels = {m.group(1) for s in strs[:200000] if "/aports/" in s for m in aport.finditer(s)}
        if len(rels) == 1:
            return rels.pop()
        # an SCCS what-string ("@(#)acmed build 4.2.1 (2026-10-01)") that names the program: the first
        # release after the name
        name_rx = re.compile(rf"(?i)(?<![\w.-]){re.escape(label)}(?![\w.-])")
        for s in strs[:200000]:
            if s.startswith("@(#)") and not _RCS_ID.search(s):  # "$File: file.c,v 1.215": a file revision
                m = name_rx.search(s)
                v = _WHAT_VERSION.search(s, m.end()) if m else None
                if v:
                    return v.group(1)
        # the program's own source tree in a __FILE__ path: "czmq-4.2.1/src/zactor.c" (not a header include
        # directory named by an API series, "include/glib-2.0/glib/gtypes.h")
        tree = re.compile(rf"(?i)(?:^|/)(?<!include/){re.escape(label)}-(\d+\.\d+(?:\.\d+){{0,3}}[a-z]?)"
                          rf"/(?:[\w.+-]+/)*[\w.+-]+\.(?:c|cc|cpp|cxx|h|hh|hpp|rs|go|s|S)$")
        for s in strs[:200000]:
            # (a Cargo registry's sources are dependencies: "registry/src/index.crates.io-*/comrak-0.54.0/src/..."
            # in comrak.abi3.so is the comrak crate the Python binding wraps)
            if label.lower() in s.lower() and "/" in s and "/registry/src/" not in s:
                m = tree.search(s)
                if m and not re.fullmatch(r"\d+\.0", m.group(1)):
                    return m.group(1)
        return None

    def _own_format_release(self, n: Node, labels: list[str], own_project: bool = False,
                            tool_labels: set[str] | frozenset = frozenset()) -> str | None:
        """_release_by_own_format over the file's C strings (NUL-terminated, newlines kept, 3+ characters),
        for the first label that gives one."""
        if n.fmt != "elf" or not 0 < (n.size or 0) <= MAX_OWN_FORMAT_READ:
            return None
        try:
            data = self.view.blob_path(n).read_bytes()
        except OSError:
            return None
        cstrs: list[tuple[int, int, str]] = [(m.start(), m.end(), m.group().decode("utf-8", "replace"))
                                             for m in _C_STRING.finditer(data)]
        # (a longer one only when its first line is a name and a version slot: "Xsct (%s)\nUsage: ..." opening
        # a long usage text)
        long_heads = [(m.start(), m.end(), m.group().decode("utf-8", "replace"))
                      for m in _LONG_HEAD_FORMAT.finditer(data) if m.end() - m.start() > 400]
        if long_heads:
            cstrs = sorted(cstrs + long_heads)
        # a plugin keeps its own name beside its host's version (exim's lookups/passwd.so: "passwd", "4.98")
        plugin = bool(re.search(r"\.so(?:\.[\d.]+)?$", n.path))
        needed = [x.lower() for x in (self.facts.elf(n) or {}).get("needed") or ()]
        linked = {r for so in needed for r in self._linked_releases().get(so, ())}
        wide: list[tuple[int, int, str]] | None = None
        kde = any(so.startswith(("libkf5", "libkf6")) for so in needed)
        for label in labels:
            if own_project or not self._links_project(n, label):
                v = self._release_by_own_format(label, cstrs, data, name_constant=not plugin, linked=linked,
                                                tool=label in tool_labels)
                if v and kde:
                    v = _gear_release(v)
                # a bare "2.0" that is the API series of a library the file links (libglib-2.0.so.0: GLib's
                # typelib namespace version in libgirepository) is that series, not the file's release
                if v and re.fullmatch(r"\d+\.0", v) and any(f"-{v}." in so for so in needed):
                    return None
                # a Qt program that prints the Qt it was compiled with ("Compiled with Qt %1 (using %2)") stores
                # QT_VERSION_STR ("5.15.7") among its about-box literals: a release of the linked Qt's major is Qt's
                if v and any(so.startswith(f"libqt{v.split('.', 1)[0]}core.so") for so in needed) \
                        and _QT_VERSION_FORMAT.search(data):
                    return None
                if v:
                    return v
                # a Qt 6 program's about data is QStringLiteral text, stored as UTF-16: kcalc keeps "25.04.2"
                # beside "kcalc", kate beside "org.kde.kate" -- the same identity layout, in wide strings
                if label not in tool_labels:
                    if wide is None:
                        wide = [(m.start(), m.end(), m.group().decode("utf-16-le"))
                                for m in _WIDE_C_STRING.finditer(data)]
                    if wide:
                        rels = _wide_about_releases(label.lower(), wide, data, bare_name=not plugin)
                        if len(rels) == 1:
                            return _gear_release(rels.pop()) if kde else rels.pop()
        # a KDE Gear program's about data states the Gear release as a QStringLiteral of its own ("25.04.2"), or
        # after the app's own version (KDE PIM's "6.4.2 (25.04.2)"); the file's only such string is its release
        if kde and labels:
            if wide is None:
                wide = [(m.start(), m.end(), m.group().decode("utf-16-le")) for m in _WIDE_C_STRING.finditer(data)]
            gear = {m.group(1) or m.group(2) for w in wide for m in [_GEAR_STRING.fullmatch(w[2])] if m}
            if len(gear) == 1:
                return gear.pop()
        return None

    def _rust_author_release(self, n: Node) -> str | None:
        """A Rust program's command-line metadata (clap's author and version, from CARGO_PKG_AUTHORS and
        CARGO_PKG_VERSION) stored back to back in its read-only data: "... <orhun@archlinux.org>0.4.4get-..." -- the
        package's release, when it is the only one so stored."""
        if n.fmt != "elf" or not 0 < (n.size or 0) <= MAX_OWN_FORMAT_READ:
            return None
        try:
            data = self.view.blob_path(n).read_bytes()
        except OSError:
            return None
        if b"/.cargo/registry/" not in data and b"rust_panic" not in data:
            return None
        # (a PyO3 extension module's attribute name packed beside its value: "unpackb__version__1.13.1Msgpack...")
        rels = {m.group(1).decode() for m in _PYO3_VERSION.finditer(data)}
        if not rels:
            rels = {m.group(1).decode() for m in _RUST_AUTHOR_RELEASE.finditer(data)}
        if not rels:
            # (the version first, then the author: "...openapi-tui0.10.2Hamed Zaghaghi <hamed@...>")
            rels = {m.group(1).decode() for m in _RUST_RELEASE_AUTHOR.finditer(data)}
        if not rels:
            # (no author: the version runs straight into clap's about text, "...Cli0.20.4Static site generator")
            rels = {m.group(1).decode() for m in _RUST_ABOUT_RELEASE.finditer(data)}
        return rels.pop() if len(rels) == 1 else None

    def _real_name_release(self, n: Node) -> str | None:
        """A shared library whose real name carries a release (libGLEW.so.2.2.0) and which also stores that
        release as a string of its own: the two agree, so it is the library's release and not a libtool
        interface number (libnetfilter_acct.so.1.0.0 stores no "1.0.0")."""
        m = re.search(r"\.so\.(\d+\.\d+(?:\.\d+){0,2})$", n.path)
        parent = n.path.rsplit("/", 2)[-2].lower() if n.path.count("/") >= 2 else ""
        # a Debian multiarch directory's real names are ABI numbers, and libapt-pkg.so.6.0.0 stores "6.0.0"
        # for its ABI check
        if n.fmt != "elf" or not m or re.fullmatch(r"[01](?:\.0)+", m.group(1)) or _MULTIARCH_DIR.match(parent) \
                or not 0 < (n.size or 0) <= MAX_OWN_FORMAT_READ:
            return None
        try:
            data = self.view.blob_path(n).read_bytes()
        except OSError:
            return None
        rel = re.escape(m.group(1).encode())
        if b"\x00" + m.group(1).encode() + b"\x00" not in data:
            return None
        # stored beside another release ("0.5.0" "0.2.2" in libjaylink.so.0.2.2: the package's release, then
        # the library's interface version that its real name also carries): the real name's number is the ABI's
        if re.search(rb"\x00\d+\.\d+(?:\.\d+){0,2}\x00{1,8}" + rel + rb"\x00|\x00" + rel + rb"\x00{1,8}\d+\.\d+(?:\.\d+){0,2}\x00",
                     data):
            return None
        return m.group(1)

    def _qt_plugin_release(self, n: Node) -> str | None:
        """A Qt 6 plugin's metadata (CBOR after the "QTMETADATA" marker) with the project's release under
        "Version": KDE's KPlugin block ("Version": "25.04.2"), a Designer plugin's ("Vendor", "Version")."""
        if n.fmt != "elf" or not re.search(r"\.so(?:\.\d+)*$", n.path) or not 0 < (n.size or 0) <= MAX_OWN_FORMAT_READ:
            return None
        try:
            data = self.view.blob_path(n).read_bytes()
        except OSError:
            return None
        # (Qt 6.3+ on ELF keeps it in a note owned by "qt-project!"; earlier, after a "QTMETADATA" string)
        at = data.find(b"qt-project!\x00")
        if at < 0:
            at = data.find(b"QTMETADATA")
        if at < 0:
            return None
        found = {m.group(2).decode() for m in _QT_META_VERSION.finditer(data, at, at + 65536)
                 if len(m.group(2)) == m.group(1)[0] - 0x60}
        if len(found) != 1:
            return None
        v = found.pop()
        needed = [x.lower() for x in (self.facts.elf(n) or {}).get("needed") or ()]
        return _gear_release(v) if any(so.startswith(("libkf5", "libkf6")) for so in needed) else v

    def _metainfo_release(self, n: Node, labels: list[str]) -> str | None:
        """The AppStream metainfo a program compiles into its resources: the first ``<release version=...>``
        of the document whose ``<id>`` names the program (org.sigxcpu.Livi for livi, org.gnome.Usage for
        gnome-usage)."""
        if n.fmt != "elf" or not 0 < (n.size or 0) <= MAX_OWN_FORMAT_READ:
            return None
        try:
            data = self.view.blob_path(n).read_bytes()
        except OSError:
            return None
        if b"<releases>" not in data:
            return None
        keys = {re.sub(r"[^a-z0-9]", "", lab.lower()) for lab in labels}
        found = set()
        for m in _METAINFO_RELEASES.finditer(data):
            start = data.rfind(b"\x00", max(0, m.start() - 65536), m.start())
            doc = data[start + 1:m.start()]
            # (older metainfo ids end in ".desktop": org.gnome.Polari.desktop is Polari's)
            ids = [re.sub(r"[^a-z0-9]", "", re.sub(rb"\.desktop$", b"", i).rsplit(b".", 1)[-1]
                          .decode("ascii", "replace").lower())
                   for i in re.findall(rb"<id>([\w.-]{3,100})</id>", doc)]
            if any(len(i) >= 4 and any(k == i or k.endswith(i) for k in keys) for i in ids):
                found.add(m.group(1).decode())
        return found.pop() if len(found) == 1 else None

    def _xorg_module_release(self, n: Node) -> str | None:
        """An X.org server module's XF86ModuleVersionInfo: after the two MODINFOSTRING magic words and the
        server ABI word, the module's own major, minor (one byte each) and patch level (two bytes): a driver's
        release (savage_drv.so 2.4.1). Only drivers: the server's other modules number themselves (libglx.so
        1.0.0, libexa.so 2.6.0), not the server's release."""
        if n.fmt != "elf" or not re.search(r"/modules/(?:drivers|input)/[^/]+_drv\.so$", n.path) \
                or not 0 < (n.size or 0) <= MAX_OWN_FORMAT_READ:
            return None
        try:
            data = self.view.blob_path(n).read_bytes()
        except OSError:
            return None
        found = set()
        for magic, order in ((b"\xc5\xfd\x23\xef\x3a\x02\xdc\x10", "<"), (b"\xef\x23\xfd\xc5\x10\xdc\x02\x3a", ">")):
            at = data.find(magic)
            while at >= 0 and len(found) < 2:
                if at + 16 <= len(data):
                    major, minor, patch = struct.unpack_from(order + "BBH", data, at + 12)
                    if major or minor or patch:
                        found.add(f"{major}.{minor}.{patch}")
                at = data.find(magic, at + 8)
        return found.pop() if len(found) == 1 else None

    def _version_function_release(self, n: Node, labels: list[str]) -> str | None:
        """A shared library that exports its own version call (dvdnav_version, gsasl_check_version,
        cdio_version_string, avifVersion) and stores a single release: the string that call returns."""
        if n.fmt != "elf" or not re.search(r"\.so(?:\.\d+)*$", n.path) or not 0 < (n.size or 0) <= MAX_OWN_FORMAT_READ:
            return None
        stems = {re.sub(r"^lib", "", _norm(x)) for x in labels if x}
        stems = {s for s in stems if len(s) >= 3}
        syms = (self.facts.elf(n) or {}).get("defined_symbols") or ()
        own = other = False
        for sym in syms:
            m = _VERSION_CALL.fullmatch(sym)
            # a call that returns the library's interface number (gpm's Gpm_GetLibVersion: "2.1.0" for
            # libgpm.so.2.1.0, release 1.20.7) is no release
            if m and not _ABI_VERSION_CALL.search(sym):
                pre = re.sub(r"^lib", "", _norm(m.group(1)))
                # (a longer name glued on is another component's call: libsass exports sass2scss_version,
                # the bundled converter's "1.1.1")
                raw = re.sub(r"^lib", "", m.group(1).lower())
                if pre and any(s.startswith(pre) or (raw.startswith(s) and raw[len(s):len(s) + 1] in ("", "_"))
                               for s in stems):
                    own = True
                elif pre and len(pre) >= 4 and any(pre.startswith(s) for s in stems):
                    other = True
        # ... whose lone stored release may be that component's, not the library's
        if other:
            return None
        if not own:
            return None
        try:
            data = self.view.blob_path(n).read_bytes()
        except OSError:
            return None
        from ..analyze.signatures import lone_release_bytes
        # a pre-release that spells the real name's numbers ("0.99.beta20" in libcaca.so.0.99.20): that one
        rn_nums = re.search(r"\.so\.(\d+(?:\.\d+){2,})$", n.path)
        if rn_nums:
            want = rn_nums.group(1).split(".")
            for mm in re.finditer(rb"(?<=\x00)v?(\d+(?:\.[a-z]*\d+){2,})(?=\x00)", data):
                s = mm.group(1).decode()
                if re.search(r"[a-z]", s) and re.findall(r"\d+", s) == want and _PRE_RELEASE_WORD.search(s):
                    return s
        rel = lone_release_bytes(data)
        # a bare "1.0" is more often a format or protocol version than a release (libglib holds one)
        if not rel or not _STANDALONE_RELEASE.fullmatch(rel) or _not_a_release(rel) or re.fullmatch(r"\d\.0", rel):
            return None
        # a shader or table float ("127.9961" in libFNA3D's GLSL source), not the library's release
        if re.fullmatch(r"\d+\.\d{4,}", rel):
            return None
        # a real name in GNOME libtool numbering (libglib-2.0.so.0.8400.4 is 2.84.4) must agree
        from ..analyze.signatures import realname_encodes
        base = n.path.rsplit("/", 1)[-1]
        rn = re.search(r"\.so\.\d+\.(\d+)(?:\.\d+)?$", base)
        if rn and int(rn.group(1)) >= 100 and not realname_encodes(base, rel):
            return None
        needed = [x.lower() for x in (self.facts.elf(n) or {}).get("needed") or ()]
        if any(rel in self._linked_releases().get(so, ()) for so in needed):
            return None  # a linked library's header constant (zlib's "1.2.13")
        # ... of a release in the series a linked library's name carries (libpng16.so.16: libsox passes
        # libpng's header "1.6.47" to png_create_write_struct), whatever release the image itself holds
        if any(rel.startswith(s + ".") for so in needed for s in [_needed_series(so)] if s):
            return None
        # ... or a call that takes the callee's header release (libffms2 passes zlib's "1.3.2" to inflateInit_):
        # with one imported, a lone release proves nothing
        # (imported: zlib and libpng define them)
        if any(c not in syms and b"\x00" + c.encode() + b"\x00" in data for c in _VERSION_CHECKED_CALLS):
            return None
        # the value of a named field the library writes ("ScriptType" "4.00" in libass, the subtitle format's
        # script version), not the release
        for fm in re.finditer(rb"([A-Z][a-z]+(?:[A-Z][a-z]+)+):?\x00{1,8}" + re.escape(rel.encode()) + rb"\x00", data):
            if b"Version" not in fm.group(1) and b"Release" not in fm.group(1):
                return None
        return rel

    def _perl_xs_modules(self) -> dict[str, dict[str, Node]]:
        """Perl library tree (the path before /auto/) -> the XS modules it holds (Encode, Encode::CN) -> the
        module's XS file."""
        if getattr(self, "_perl_xs_cache", None) is None:
            out: dict[str, dict[str, Node]] = {}
            for x in self.view.leaf_files():
                m = _PERL_XS_PATH.search(x.path)
                if m:
                    out.setdefault(x.path[:m.start()], {}).setdefault(
                        m.group(0)[len("/auto/"):].rsplit("/", 1)[0].replace("/", "::"), x)
            self._perl_xs_cache = out
        return self._perl_xs_cache

    def _rpm_build(self, n: Node) -> tuple[str, str, str] | None:
        """(version, release, arch) of the RPM build an ELF file's .gnu_debuglink names, if it names one."""
        from firmbom.analyze.distro_versions import parse_rpm_debuglink
        try:
            link = (self.facts.elf(n) or {}).get("debuglink") if self.facts is not None else None
        except Exception:  # noqa: BLE001 - an unreadable file names no build
            return None
        return parse_rpm_debuglink(link, (n.rel or n.path).rsplit("/", 1)[-1]) if link else None

    def _perl_xs_version(self, n: Node) -> str | None:
        """A Perl XS module (auto/Text/CharWidth/CharWidth.so) checks its own XS_VERSION against the .pm at
        load time: the version string sits right before the perl API version it was built for ("0.04",
        "v5.40.0"), two adjacent C strings."""
        if n.fmt != "elf" or not _PERL_XS_PATH.search(n.path) or not 0 < (n.size or 0) <= MAX_OWN_FORMAT_READ:
            return None
        try:
            data = self.view.blob_path(n).read_bytes()
        except OSError:
            return None
        # (a dotted-decimal XS_VERSION is written with its "v": "v0.910.0" is release 0.910.0)
        found = {m.group(1).decode("ascii").lstrip("v") for m in _PERL_XS_VERSION.finditer(data)}
        return found.pop() if len(found) == 1 else None

    def _php_ext_version(self, n: Node) -> str | None:
        """A PHP extension's zend_module_entry holds its version right before the build ID PHP checks at load
        time ("8.3.37", "API20230831,NTS"): PHP's release for a bundled extension (gd.so), the extension's own
        for a PECL one (imagick.so's "3.7.0")."""
        if n.fmt != "elf" or not _PHP_EXT_PATH.search(n.path) or not 0 < (n.size or 0) <= MAX_OWN_FORMAT_READ:
            return None
        try:
            data = self.view.blob_path(n).read_bytes()
        except OSError:
            return None
        found = {m.group(1).decode("ascii") for m in _PHP_EXT_VERSION.finditer(data)}
        return found.pop() if len(found) == 1 else None

    def _linked_releases(self) -> dict[str, set[str]]:
        """soname -> the releases its real names in the image carry (libz.so.1 -> {"1.2.13"} from
        libz.so.1.2.13). A program linking it carries that number as the library's header constant."""
        if getattr(self, "_linked_rel_cache", None) is None:
            out: dict[str, set[str]] = {}
            for n in self.view.leaf_files():
                base = n.path.rsplit("/", 1)[-1].lower()
                m = re.match(r"^(.+?\.so\.\d+)\.(\d+(?:\.\d+)*)$", base)
                if m:
                    major = m.group(1).rsplit(".", 1)[-1]
                    out.setdefault(m.group(1), set()).update({f"{major}.{m.group(2)}", m.group(2)})
            self._linked_rel_cache = out
        return self._linked_rel_cache

    @staticmethod
    def _release_by_own_format(label: str, cstrs: list[tuple[int, int, str]], data: bytes,
                               name_constant: bool = True, linked: set[str] | frozenset = frozenset(),
                               tool: bool = False) -> str | None:
        """A standalone release string next to the format that prints it: "2.8.5" beside "auditctl version
        %s\\n", "1.12" beside "%s version %s\\n" (the program's name and its release), "5.44" beside
        "%s-%s\\n"; or the release written into the format after the program's name ("%s version 3.0.3\\n").
        A format naming another project's version ("libasound version %s") does not count, and the release
        must be the only one so placed. Neighbours are C strings separated only by alignment padding.
        ``tool``: the label is one member program's name in a project of several, so only a format printing the
        release counts (the tool's name stored beside a number is the tool's own release)."""
        low = label.lower()
        if not low or low in _PROTOCOL_NAMES:
            return None
        found = set()
        named: set[str] = set()
        stated_other = False

        def adjacent(a: tuple[int, int, str], b: tuple[int, int, str]) -> bool:
            return 0 < b[0] - a[1] <= 8 and not data[a[1]:b[0]].strip(b"\x00")

        def tokened(j: int) -> bool:
            # "cpp-httplib/" then "0.15.3": a product token's release, joined at run time into a User-Agent,
            # is that product's (zerotier-one's own is not stored as a string)
            return j > 0 and adjacent(cstrs[j - 1], cstrs[j]) and bool(_PRODUCT_TOKEN.fullmatch(cstrs[j - 1][2])) \
                and cstrs[j - 1][2].lower().rstrip("/v") != low

        own_line = re.compile(r"%s:? (?:version |v)(\d+\.\d+(?:\.\d+){0,2}[a-z]?)(?![\w.])" % re.escape(low),
                              re.I)
        # ("version" itself is often tail-merged into a longer literal ending in it, so no string of its own)
        # (a plugin's own about dialog too: an Xfce panel plugin's "program-name", "1.1.6", "website" -- unlike a
        # lone number beside its name, the dialog's properties describe the plugin itself)
        about_dialog = b"version\x00" in data and sum(c[2] in _ABOUT_DIALOG_PROPS for c in cstrs) >= 2
        ident = set() if tool else _identity_releases(low, cstrs, adjacent, bare_name=name_constant)
        for i, (start, end, s) in enumerate(cstrs):
            if "$" in s:  # positional arguments ("%1$s %2$s\n", for translators) print like "%s %s\n"
                s = _POSITIONAL_ARG.sub("%", s)
            # "at version 3.2.2\nPlease report bugs...": a string opening with the program's name and release
            own = None if tool else own_line.match(s)
            if own and own.group(1).strip("0."):
                found.add(own.group(1))
                continue
            # "44.1" beside "version": a GObject property pair, the program's about dialog
            # (gtk_show_about_dialog (..., "version", VERSION, ...))
            # (the literals of one call are laid out in no fixed order: "copyright", "1.28.0", "program-name" -- any
            # about-dialog property beside a lone release, in a file that sets the dialog's "version")
            # (and a Python extension's module attribute: PyModule_AddStringConstant(m, "__version__", "1.5.1"))
            if (s in _ABOUT_VERSION_PROPS and name_constant) or (s in _ABOUT_DIALOG_PROPS and about_dialog) \
                    or (s == "__version__" and not tool):
                for j in (i - 1, i + 1):
                    if 0 <= j < len(cstrs):
                        o = cstrs[j]
                        # ("v4.3.1" beside bluealsa's D-Bus property "Version")
                        rel = _neighbour_release(o[2], v_prefix=True) if re.fullmatch(r"v?[\d.]+(?:-stable)?", o[2]) else None
                        if (adjacent(o, cstrs[i]) if j < i else adjacent(cstrs[i], o)) \
                                and rel and not re.fullmatch(r"[12]\.0", rel) and not tokened(j):
                            found.add(rel)
                continue
            # "--version" beside "0.4.4": the option and the release it prints (also across its short form:
            # "1.2.0", "-v", "--version")
            if s in ("--version", "-version") and name_constant and not tool:
                for j in (i - 1, i + 1):
                    if not 0 <= j < len(cstrs):
                        continue
                    o = cstrs[j]
                    gap = data[o[1]:cstrs[i][0]] if j < i else data[cstrs[i][1]:o[0]]
                    # (a short option, too short for a string of its own, may sit between: "\0-v\0")
                    # ("v1.9.0" beside "--version": the release as printed; X servers' "-version" beside
                    # "Version 24.1.9")
                    vo = re.fullmatch(r"(?i)version:? v?(\S+)", o[2].strip())
                    rel = _neighbour_release(vo.group(1) if vo else o[2], v_prefix=True)
                    if s == "-version" and not vo:
                        continue
                    # (a release between two long options, "--version", "6.4.1", "--getconfigfile", is a value
                    # in another program's option list: dhcpcd-ui's minimum dhcpcd, not its own release)
                    k = j - 1 if j < i else j + 1
                    if 0 <= k < len(cstrs) and cstrs[k][2].startswith("--") \
                            and (adjacent(cstrs[k], o) if k < j else adjacent(o, cstrs[k])):
                        continue
                    if 0 < len(gap) <= 8 and re.fullmatch(rb"\x00+(?:-[A-Za-z]\x00+)?", gap) \
                            and rel and "." in rel and not tokened(j):
                        found.add(rel)
                continue
            # "clazy version " then "1.15"; "aspcud" then " version " then "1.9.6"; "anytun-controld" then
            # " version 0.3.8": a version word joined at run time to the program's name and its release
            vw = _VERSION_WORD.fullmatch(s.strip()) if name_constant and len(s) < 80 and not tool else None
            if vw:
                who = (vw.group(1) or "").lower()
                named_here = (who == low or low.startswith(who + "-") or who.endswith(" " + low)) if who else \
                    (i > 0 and adjacent(cstrs[i - 1], cstrs[i]) and cstrs[i - 1][2].strip().lower() == low)
                if named_here:
                    rel = vw.group(2)
                    if rel is None and i + 1 < len(cstrs) and adjacent(cstrs[i], cstrs[i + 1]):
                        rel = cstrs[i + 1][2].strip()
                    # (or stored before it: "4.13" then " highlight version ")
                    if not _neighbour_release(rel or "", v_prefix=True) and vw.group(2) is None and who \
                            and i > 0 and adjacent(cstrs[i - 1], cstrs[i]):
                        rel = cstrs[i - 1][2].strip()
                    rel = _neighbour_release(rel or "", v_prefix=True)
                    if rel:
                        named.add(rel)
                        continue
                    if vw.group(2) and re.match(r"\d", vw.group(2)):
                        # "vpnc version 2022-05-17-5c0ea6a3": the program states a release that is no dotted
                        # number, so a lone number elsewhere (libgcrypt's minimum, "1.1.90") is not its own;
                        # a dated snapshot so stated is the release
                        stated_other = True
                        if _SNAPSHOT_RELEASE.fullmatch(vw.group(2)):
                            named.add(vw.group(2))
            # "esniper" beside "2.35.0": the package name and version constants side by side
            # (and "bspwm [-h|-v|-c CONFIG_PATH]": the usage synopsis printed beside the release)
            # (and gnulib's version_etc: "1.9" beside "GNU datamash")
            if s.strip().lower() in (low, "gnu " + low) or s.lower().startswith(low + " [-"):  # ("pdnsutil ")
                if not name_constant or tool:
                    continue
                for j in (i - 1, i + 1):
                    if 0 <= j < len(cstrs):
                        o = cstrs[j]
                        # (a pre-release or a sentence's full stop may follow: "1.5beta7", "1.1.0.")
                        rel = _neighbour_release(o[2])
                        if (adjacent(o, cstrs[i]) if j < i else adjacent(cstrs[i], o)) and rel and not tokened(j):
                            named.add(rel)
                continue
            # "fastd (Fast and Secure Tunnelling Daemon) v23 usage:": the name, what it is, and its release written
            # in (a whole number too, after the "v")
            lit = re.match(r"%s \([^()%%]{3,80}\) v(\d+(?:\.\d+){0,3}[a-z]?)(?=[\s:,]|$)"
                           % re.escape(low), s, re.I) if name_constant and not tool else None
            if lit and lit.group(1).strip("0."):
                found.add(lit.group(1))
                continue
            # (a first line that is only the name and the slot: "\nGWSocket - %s\n\n", "Xsct (%s)\nUsage: ...", which
            # may open a long usage text)
            first = s.strip().split("\n", 1)[0]
            head = re.fullmatch(r"%s(?: -)? (?:%%s|\(%%s\))" % re.escape(low), first, re.I) \
                if "%s" in s else None
            # (or a first line headed by the name that ends in a version slot, opening the usage text:
            # "fprobe: a NetFlow probe. Version %s\nUsage: fprobe [options] ...")
            headed = "%s" in s and len(first) < 120 and bool(re.fullmatch(
                r"\W*%s(?::|\s+-)\s[^%%]*\b[Vv](?:ersion:?\s*)?%%s\.?" % re.escape(low), first, re.I))
            if "%s" not in s or (len(s) > 400 and not head and not headed):
                continue
            # "%s 1.9.2": the whole format is the program's name and its release written in
            # (or opening a longer text: "%s 0.16.2\nCopyright (c) 2016-2021 ...")
            # (not a member tool's: netpbm's fiascotopnm prints FIASCO's own "%s 1.0")
            lit = re.match(r"%s:? v?(\d+\.\d+(?:\.\d+){0,2}[a-z]?)(?:\n|$)", s) if name_constant and not tool else None
            if lit and lit.group(1).strip("0."):
                found.add(lit.group(1))
                continue
            lit = _LITERAL_OWN_RELEASE.search(s)
            if lit and lit.group(1).strip("0."):
                found.add(lit.group(1))
                continue
            # "%s from %s %s\n" (iputils: "arping from iputils 20211215"): the program's name, its package and the
            # package's release, stored side by side just before the format
            if re.fullmatch(r"%s from %s %s\n?", s) and i >= 3:
                run = cstrs[i - 3:i + 1]
                if all(adjacent(a, b) for a, b in zip(run, run[1:])) and run[2][2].strip().lower() == low \
                        and re.fullmatch(r"[A-Za-z][\w+.-]{1,40}", run[1][2]):
                    rel = _neighbour_release(run[0][2])
                    if rel:
                        found.add(rel)
                continue
            # gnulib's version_etc: "%s (GNU %s) %s\n" ("csv2rec (GNU recutils) 1.9") beside the release it is given
            # "t1ascii (LCDF t1utils) %s\n": a tool's banner naming its package in parentheses; "sassc: %s\n"
            # (the program's name labelling the line, its release beside)
            # (and "fbgrab - takes screenshots using the framebuffer, v%s\n": headed by the name, a "v%s" slot)
            # (and a first line that is only the name and the slot: "head")
            # (the tool's name may be a slot too: harfbuzz's "%s (HarfBuzz) %s\n" beside "15.2.0")
            if name_constant and (re.fullmatch(r"(?:[\w.+-]+|%%s) \((?:[\w.+-]+ )*%s\) %%s\n?" % re.escape(low), s,
                                               re.I)
                                  or re.fullmatch(r"%s: %%s\n?" % re.escape(low), s, re.I) or head
                                  or (re.match(r"\W*%s(?::|,|\s+-)\s" % re.escape(low), s, re.I)
                                      and re.search(r"[\s,(]v%s(?![\w%])", s) and s.count("%") == 1)):
                for j in (i - 1, i + 1):
                    if 0 <= j < len(cstrs):
                        o = cstrs[j]
                        rel = _neighbour_release(o[2], v_prefix=bool(head))  # ("v2.4" beside "RTMPDump %s")
                        if (adjacent(o, cstrs[i]) if j < i else adjacent(cstrs[i], o)) and rel and not tokened(j):
                            found.add(rel)
                continue
            if _VERSION_ETC.fullmatch(s) and name_constant:
                for j in (i - 1, i + 1):
                    if 0 <= j < len(cstrs):
                        o = cstrs[j]
                        rel = _neighbour_release(o[2])
                        if (adjacent(o, cstrs[i]) if j < i else adjacent(cstrs[i], o)) and rel and not tokened(j):
                            found.add(rel)
                continue
            slot = _OWN_VERSION_SLOT.search(s)
            if slot is None:
                continue
            # a nameless version line commented into a file the program writes ("# Version %s\n" beside "0.4"
            # after "# FGFS Scenery\n") is that file format's version
            if s.startswith("#") and not (slot.group("who") or slot.group("who2") or slot.group("who3")):
                continue
            # "%s version %s (ICU version %s)": a later slot names the project, so the stored release beside the
            # format is the tool's own number (derb's "1.1"), not the project's
            # (for one member program's name, a later slot naming anything means the format tells the tool's
            # number from the project's: derb in ICU's tools)
            if (slot.group("who") or slot.group("who2") or "").lower() != low and any(
                    (w := (m.group("who") or m.group("who2") or m.group("who3") or "").lower()) == low
                    or (tool and w and w != "%s")
                    for m in _OWN_VERSION_SLOT.finditer(s, slot.end())):
                continue
            lab = _LABELLED_LINE.match(s)
            if lab and lab.end() <= slot.start() + 1 and lab.group(1).lower() not in _VERSION_WORDS \
                    and lab.group(1).lower() != low:
                continue  # mutt's "System: %s %s" (uname) and "ncurses: %s": another thing's release
            if slot.group("who3") is not None:  # a product token ("ChaosVPN/%s") must be the program's own name
                if low not in slot.group("who3").lower():
                    continue
            else:
                who = (slot.group("who") or slot.group("who2") or "").lower()
                # "Joe's Own Editor v%s": the word before the slot is not the name, but the format opens with it
                # (only for "<words> v%s"; "acmectl uses zlib version %s" names zlib's version)
                # (or the format is headed by the name: "fprobe: a NetFlow probe. Version %s")
                if who and who != "%s" and not (low in who or who in low) \
                        and not (slot.group("who2") and re.search(r"^\W*%s(?![\w-])" % re.escape(low),
                                                                  s[:slot.start("who2")], re.I)) \
                        and not re.match(r"\W*%s(?::|\s+-)\s" % re.escape(low), s, re.I):
                    continue
                # a nameless "Version: %s\n" among header formats ("User-Agent: %s/%s\n") is a message header
                # (an abuse report's "Version: 0.1"), not the program's banner
                if not who and any(_HEADER_FORMAT.match(cstrs[k][2]) for k in range(max(0, i - 2), i + 3)
                                   if k != i and k < len(cstrs)):
                    continue
                # ... or beside a format printing another thing's version: fig2dev's Gerber driver writes
                # "Version: %s" and "Driver version: %s" around its "0.1.1"
                if not who and any((fv := re.match(r"\s*([A-Za-z][\w .+-]{0,40}?)\s+[Vv]ersion:?\s*%s", cstrs[k][2]))
                                   and not _subject_names(fv.group(1), low)
                                   for k in range(max(0, i - 2), i + 3) if k != i and k < len(cstrs)):
                    continue
                # "version: %s from %s (%s)": a helper's own number within another package's release
                # (keyutils' key.dns_resolver says 1.0 "from keyutils-1.6.3")
                if not who and re.match(r"\s*from\s+%s", s[slot.end():]):
                    continue
                # "VER %s [%s-%s %s (%s)]\r\n": a CRLF-ended line is a protocol message sent to a server (ez-ipupdate's
                # "1.0" beside it is the protocol's version), not the program's banner
                if not who and s.endswith("\r\n"):
                    continue
            for j in (i - 1, i + 1):
                if not 0 <= j < len(cstrs):
                    continue
                o = cstrs[j]
                # ("v2.4" beside "RTMPDump %s": the release as printed)
                rel = _neighbour_release(o[2], v_prefix=True)
                if (adjacent(o, cstrs[i]) if j < i else adjacent(cstrs[i], o)) and rel and not tokened(j):
                    found.add(rel)
        # (an address is no release: "IAXmodem" beside "127.0.0.1", the default listen address)
        named = {r for r in named if not _not_a_release(r)}
        found = {r for r in found if not _not_a_release(r)}
        # the program's name stored beside a release outranks formats that print some release
        if len(named) == 1:
            return next(iter(named))
        found |= named
        # "5.2.0" and "2.3.3" on either side of "MOST version %s (S-Lang version %s)\n": the one that is a
        # linked library's release (libslang.so.2.3.3) is that library's
        if len(found) > 1 and found - set(linked):
            found -= set(linked)
        ident = {r for r in ident if not _not_a_release(r) and r not in linked}
        if not found and len(ident) == 1 and not stated_other:
            return next(iter(ident))
        if not found and not ident and name_constant and not tool and not stated_other:
            plain = _plain_version_lines(cstrs, adjacent) - set(linked)
            if len(plain) == 1:
                return next(iter(plain))
        if not found and name_constant and not tool and not stated_other:
            rel = _distant_own_release(low, cstrs, data)
            # a linked library's header constant (zlib's "1.2.13" for inflateInit_ beside libz.so.1.2.13)
            return None if rel in linked else rel
        return next(iter(found)) if len(found) == 1 else None


def _identity_releases(low: str, cstrs: list[tuple[int, int, str]], adjacent, bare_name: bool = True) -> set[str]:
    """Releases stored beside the program's identity, the way an application's about data is laid out
    (KAboutData, AdwAboutDialog): its name ("dconf Editor"), its home page ("https://cantor.kde.org/"), its
    application ID ("org.kde.elisa") or its icon in its Qt resources (":/buho.png"), next to the release or with a short description between them
    ("http://cervisia.kde.org", "A CVS frontend", "25.04.2"). ``bare_name``: the name alone counts (not in a
    plugin, which keeps its own name beside its host's release)."""
    key = re.sub(r"[^a-z0-9]", "", low)
    out: set[str] = set()
    if len(key) < 4:
        return out

    def identity(s: str) -> bool:
        t = s.strip()
        if len(t) > 120:
            return False
        url = re.fullmatch(r"https?://([^/\s]+)(/\S*)?", t)
        if url:
            # (the host, or a project page's last path segment: "https://gitlab.gnome.org/neithern/g4music")
            last = (url.group(2) or "").rstrip("/").rsplit("/", 1)[-1]
            return key in re.sub(r"[^a-z0-9]", "", url.group(1).lower()) \
                or re.sub(r"[^a-z0-9]", "", last.lower()) == key
        if re.fullmatch(r"(?:org|com|net|io|de|cc|dev|app|page)\.[\w-]+(?:\.[\w-]+)+", t):
            return re.sub(r"[^a-z0-9]", "", t.rsplit(".", 1)[-1].lower()) == key
        # a libpurple plugin's ID ("core-riba-carbons", "prpl-mm-sms"): its info struct stores the ID, the name
        # and the release together
        pid = re.fullmatch(r"(?:core|prpl|gtk|gnt)-([a-z0-9][\w-]{2,60})", t)
        if pid:
            return re.sub(r"[^a-z0-9]", "", pid.group(1).lower()).endswith(key)
        # the program's own icon in its Qt resources (":/buho.png", "://communicator.svg", ":/img/iaito.svg")
        res = re.fullmatch(r"(?:qrc)?:/{1,2}(?:[\w.-]+/)*([\w.-]+)\.(?:png|svgz?|ico|xpm)", t)
        if res:
            return bare_name and re.sub(r"[^a-z0-9]", "", res.group(1).lower()) == key
        return bare_name and len(t) <= 40 and re.sub(r"[^a-z0-9]", "", t.lower()) == key and not re.search(r"[%/\\]", t)

    def describes(s: str) -> bool:  # a short description between them
        return 8 <= len(s) <= 80 and " " in s and "%" not in s and not re.search(r"\d+\.\d", s)

    for i, c in enumerate(cstrs):
        if not identity(c[2]):
            continue
        for step in (-1, 1):
            j = i + step
            if not (0 <= j < len(cstrs) and (adjacent(cstrs[j], c) if step < 0 else adjacent(c, cstrs[j]))):
                continue
            rel = _neighbour_release(cstrs[j][2], v_prefix=True) if re.fullmatch(r"v?\d[\d.]*", cstrs[j][2]) else None
            # (or the program's name with a short suffix: "://assets/index.png", "index-fm", "4.0.0")
            variant = bare_name and re.fullmatch(rf"{re.escape(low)}[-_][a-z0-9]{{1,6}}", cstrs[j][2].lower())
            if rel is None and (describes(cstrs[j][2]) or identity(cstrs[j][2]) or variant):
                k = j + step
                if 0 <= k < len(cstrs) and (adjacent(cstrs[k], cstrs[j]) if step < 0 else adjacent(cstrs[j], cstrs[k])) \
                        and re.fullmatch(r"v?\d[\d.]*", cstrs[k][2]):
                    rel = _neighbour_release(cstrs[k][2], v_prefix=True)
            if rel and "." in rel and not re.fullmatch(r"[12]\.0", rel):
                out.add(rel)
    return out


_GEAR_COMPACT = re.compile(r"\d+\.\d+\.(1[4-9]|[23]\d)(04|08|12)(\d)")


_GEAR = r"(?:1[4-9]|[23]\d)\.(?:04|08|12)\.\d{1,2}"
_GEAR_STRING = re.compile(rf" ?({_GEAR})|\d+\.\d+(?:\.\d+)? \(({_GEAR})\)")


def _gear_release(v: str) -> str:
    """A KDE Gear application's version that ends in the release service's compact form, "<app>.<YYMMP>"
    (konversation "1.10.25042", kompare "4.2.25042"): the Gear release it ships in, "25.04.2" -- the release
    its source tarball, distribution package and advisories name. Gear releases in April, August and December."""
    m = _GEAR_COMPACT.fullmatch(v)
    return f"{m.group(1)}.{m.group(2)}.{m.group(3)}" if m else v


_REPORT_FIRST = re.compile(r"v?(\d+\.\d+(?:\.\d+)?)")
_REPORT_LINE = re.compile(r"[A-Za-z][\w.+-]* +(v?\d+\.\d+[\w.]*)? *")


def _wide_about_releases(low: str, wide: list[tuple[int, int, str]], data: bytes, bare_name: bool = True) -> set[str]:
    """Releases in a Qt 6 program's about data, held as UTF-16 literals: beside its identity (as
    _identity_releases; there a three-letter name counts too, "kdf" beside "25.04.2"), or -- in a program whose
    wide strings name it -- beside an e-mail address, the bug address or an author's ("25.04.2",
    "montel@kde.org"), the KAboutData fields set together."""
    def adjacent(a, b):
        return 0 < b[0] - a[1] <= 8 and not data[a[1]:b[0]].strip(b"\x00")
    key = re.sub(r"[^a-z0-9]", "", low)
    rels = _identity_releases(low, wide, adjacent, bare_name=bare_name)
    if rels or not bare_name:
        return rels
    # a version report: the release alone on its first line, then the libraries it runs with ("2.2.1\nliblxqt
    # 2.2.0\nQt      ", the Qt release filled in at run time) -- the first line is the program's own
    for w in wide:
        lines = w[2].split("\n")
        m = _REPORT_FIRST.fullmatch(lines[0]) if len(lines) >= 2 else None
        rest = [_REPORT_LINE.fullmatch(x) for x in lines[1:]]
        if m and all(rest) and any(x.group(1) for x in rest) and not re.fullmatch(r"[12]\.0", m.group(1)):
            rels.add(m.group(1))
    if rels or len(key) < 3:
        return rels
    names = {re.sub(r"[^a-z0-9]", "", w[2].lower()) for w in wide if len(w[2]) <= 40 and not re.search(r"[%/\\@]", w[2])}
    ids = {w[2].rsplit(".", 1)[-1].lower() for w in wide if re.fullmatch(r"(?:org|com|net|io|de|cc|dev|app)\.[\w-]+(?:\.[\w-]+)+", w[2])}
    if len(key) == 3:
        # (a three-letter name only right beside the release)
        for i, w in enumerate(wide):
            if w[2] == low:
                for j in (i - 1, i + 1):
                    if 0 <= j < len(wide) and (adjacent(wide[j], w) if j < i else adjacent(w, wide[j])) \
                            and re.fullmatch(r"\d[\d.]*", wide[j][2]):
                        rel = _neighbour_release(wide[j][2])
                        if rel and "." in rel and not re.fullmatch(r"[12]\.0", rel):
                            rels.add(rel)
        return rels
    if key not in names and key not in ids:
        return rels
    for i, w in enumerate(wide):
        if not re.fullmatch(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", w[2]):
            continue
        for j in (i - 1, i + 1):
            if 0 <= j < len(wide) and (adjacent(wide[j], w) if j < i else adjacent(w, wide[j])) \
                    and re.fullmatch(r"\d[\d.]*", wide[j][2]):
                rel = _neighbour_release(wide[j][2])
                if rel and "." in rel and not re.fullmatch(r"[12]\.0", rel):
                    rels.add(rel)
    return rels


_PLAIN_VERSION_LINE = re.compile(r"[ \t]*Version[ \t]*:[ \t]*v?(\d+\.\d+(?:\.\d+){0,2}[a-z]?)"
                                 r"(?:[ \t]+\([^()]{4,30}\))?[ \t]*")


def _plain_version_lines(cstrs: list[tuple[int, int, str]], adjacent) -> set[str]:
    """Releases a program states without its name: a line that is only "Version: 0.14.2" (its usage or about
    text: "Global key shortcuts daemon\\n\\nVersion: 2.2.0\\nLicense: ..."), or the release stored right before
    the "%s, git version: %s" that prints it."""
    out: set[str] = set()
    for i, (_, _, s) in enumerate(cstrs):
        for line in s.split("\n"):
            m = _PLAIN_VERSION_LINE.fullmatch(line)
            if m:
                out.add(m.group(1))
        if s.startswith("%s, git version: %s") and i > 0 and adjacent(cstrs[i - 1], cstrs[i]):
            rel = _neighbour_release(cstrs[i - 1][2])
            if rel:
                out.add(rel)
    return {r for r in out if "." in r and not re.fullmatch(r"\d+\.0", r) and not _not_a_release(r)}


def _subject_names(subject: str, low: str) -> bool:
    """A version format's subject that names the program: its name ("acmed version %s"), a word of its name
    ("USB mode daemon version: %s" for usb_moded) or its name's initials ("X File Write Version %s" for xfw)
    -- fig2dev's "Driver version: %s" names another thing."""
    sub = subject.lower()
    if low in sub:
        return True
    words = re.findall(r"[a-z0-9]+", sub)
    if len(words) >= 2 and "".join(w[0] for w in words) == re.sub(r"[^a-z0-9]", "", low):
        return True
    return any(t in words for t in re.split(r"[^a-z0-9]+", low) if len(t) >= 3)


def _distant_own_release(low: str, cstrs: list[tuple[int, int, str]], data: bytes) -> str | None:
    """The file's only standalone release, when a format elsewhere prints a release under the program's own
    name: yara's "4.2.0" two strings away from "YARA %s, the pattern matching swiss army knife.", redis-server's
    "6.2.6" and "Redis server v=%s sha=%s:%d". Without such a format a lone number proves nothing."""
    from ..analyze.signatures import lone_release_bytes
    name = re.compile(r"(?<![\w-])%s(?![\w-])" % re.escape(low).replace(r"\-", "[ _-]"), re.I)
    named = False
    # ... or a program taking "--version" whose only standalone release it must be (astyle's "3.6.12")
    version_option = any(s == "--version" for _, _, s in cstrs)
    for _, _, s in cstrs:
        if "%s" not in s or len(s) > 400:
            continue
        slot = _OWN_VERSION_SLOT.search(s) or _NAMED_V_SLOT.search(s)
        if slot is None:
            continue
        who = next((g for g in ("who", "who2", "who3") if g in slot.re.groupindex and slot.group(g)), None)
        text = slot.group(who) if who else ""
        # (any slot of the format: "started version %s (acme-glib version %s)" names it in the second)
        if any(name.fullmatch(t) for m in _OWN_VERSION_SLOT.finditer(s)
               for t in (m.group("who"), m.group("who2"), m.group("who3")) if t and t != "%s"):
            named = True
            break
        if name.match(s.lstrip()) and (not text or text == "%s" or name.search(text)) \
                and re.search(r"(?i)\bv(?:er(?:sion)?)?\b|\bv%s", slot.group(0)):
            named = True  # "Redis server v=%s": the format opens with the name
            break
    if not named and not version_option:
        # ... or the lone release stored right after a bare "Version:" label (appstream-util's "Version:"
        # "0.8.3" printed through "%s\t%s\n")
        rel = lone_release_bytes(data)
        if not rel or not any(s.strip() in ("Version:", "Version") and k + 1 < len(cstrs) and cstrs[k + 1][2] == rel
                              and 0 < cstrs[k + 1][0] - b <= 8 for k, (_, b, s) in enumerate(cstrs)):
            return None
    # a version printed from numbers ("Version: %u.%u.%u %s\n" in hev-socks5-server) is not stored as a string:
    # the lone one is some library's (its static libyaml's "0.2.2"). Only a line opening with the version word,
    # or with the program's name and then it: "Detected lrzip version %d.%d file." reads a file header and
    # "Runtime WebKit version: %d.%d.%d" another product's
    for _, _, s in cstrs:
        m = _NUMERIC_VERSION_FORMAT.search(s)
        if m is None:
            # ... or the name and the numbers alone ("qperf %d.%d.%d\n", its "2.5" an InfiniBand link rate)
            nm = re.match(r"\s*([A-Za-z][\w.+-]*)\s+v?%[udi]\.%[udi](?:\.%[udi])?\s*$", s)
            if nm and name.fullmatch(nm.group(1)):
                return None
            continue
        head = s[:m.start()].strip(" \t\n:-")
        if not head or name.fullmatch(head):  # ("  %s v%u.%u.%u\n" lists other things' versions)
            return None
    # a program "based on" another prints that one's release beside its own numbers ("%sBased on GNU Make %s:\n"
    # in kBuild's kmk, whose own version is "kBuild version %d.%d.%d"): the lone release is the base's
    for _, _, s in cstrs:
        m = re.search(r"(?:\b[Bb]|B)ased on ([A-Za-z][\w .+-]{1,40}?) v?%s", s)  # ("%sBased": no \b)
        if m and not name.search(m.group(1)):
            return None
    rel = lone_release_bytes(data)
    if not (rel and _STANDALONE_RELEASE.fullmatch(rel) and rel.strip("0.")) or _not_a_release(rel):
        return None
    # a release stored between two long options ("--version", "6.4.1", "--getconfigfile") is a value in an option
    # list passed to another program (dhcpcd-ui's minimum dhcpcd)
    for k in range(1, len(cstrs) - 1):
        if cstrs[k][2] == rel and cstrs[k - 1][2].startswith("--") and cstrs[k + 1][2].startswith("--") \
                and not data[cstrs[k - 1][1]:cstrs[k][0]].strip(b"\x00") \
                and not data[cstrs[k][1]:cstrs[k + 1][0]].strip(b"\x00"):
            return None
    # the same release inside another project's text is that project's ("deflate 1.2.13 Copyright 1995-2022
    # Jean-loup Gailly" beside zlib's standalone "1.2.13" in tincd, whose own "1.1pre18" is no dotted release)
    tok = re.compile(r"(?<![\w.])%s(?![\w.])" % re.escape(rel))
    if any(s != rel and tok.search(s) and not name.search(s) for _, _, s in cstrs):
        return None
    # stored right after a product token ("cpp-httplib/" "0.15.3"): that product's release
    if any(s == rel and k > 0 and 0 < a - cstrs[k - 1][1] <= 8 and _PRODUCT_TOKEN.fullmatch(cstrs[k - 1][2])
           and not name.fullmatch(cstrs[k - 1][2].rstrip("/v")) for k, (a, _, s) in enumerate(cstrs)):
        return None
    # ... or beside another thing's version label ("6.8.2" beside "Qt version" in spotify-qt's about page)
    for k, (a, b, s) in enumerate(cstrs):
        if s != rel:
            continue
        for o in (cstrs[k - 1] if k > 0 else None, cstrs[k + 1] if k + 1 < len(cstrs) else None):
            if o is None or not 0 < (a - o[1] if o[1] <= a else o[0] - b) <= 8:
                continue
            # (a label, not a format: "found version %d.%d error base %d" in metacity prints numbers of its own)
            vw = "%" not in o[2] and _VERSION_WORD.fullmatch(o[2].strip())
            if vw and vw.group(1) and not name.search(vw.group(1)):
                return None
            # ... or a format printing another thing's version: fig2dev's Gerber driver keeps "0.1.1" beside
            # "Driver version: %s"
            fv = "%" in o[2] and re.match(r"\s*([A-Za-z][\w .+-]{0,40}?)\s+[Vv]ersion:?\s*%s", o[2])
            if fv and not name.search(o[2]) and not _subject_names(fv.group(1), low):
                return None
            # ... or "With ncurses %s\n" (a68g lists the libraries it was built with, each beside its release)
            wf = "%" in o[2] and _BUILT_WITH_FORMAT.match(o[2])
            if wf and not name.search(wf.group(1)):
                return None
    # a pre-release elsewhere ("1.1pre18") makes it two; a call that passes a library's header version
    # (zlib's inflateInit_/deflateInit_ take ZLIB_VERSION, libpng's png_create_*_struct PNG_LIBPNG_VER_STRING)
    # puts that library's release among the program's strings (tincd's "1.2.13")
    if any(_PRE_RELEASE_STR.fullmatch(s) or s in _VERSION_CHECKED_CALLS for _, _, s in cstrs):
        return None
    major = rel.split(".", 1)[0]
    if any(major in _CHECK_VERSION_SERIES.get(s, ()) for _, _, s in cstrs):
        return None
    return rel


_PERL_AUTO_DIR = re.compile(r"/auto/(.+)/[^/]+\.so$")
_LUA_MODULE_FILE = re.compile(r"/(?:lua/\d+\.\d+|lualib|luajit[\w.-]*/lib)/(?:[\w.-]+/)*[\w.-]+\.so$")
_BINDING_MODULE = re.compile(r"/auto/(?:\w+/)*(\w+)/\1\.so$|\.cpython-\d+[^/]*\.so$|\.abi3\.so$"
                             r"|/lib(?:64)?/php[\w.-]*/(?:modules/|extensions/(?:[\w-]+-\d{8}/)?|\d{8}/)[^/]+\.so$")
_PHP_EXT_PATH = re.compile(r"/lib(?:64)?/php[\w.-]*/(?:modules/|extensions/(?:[\w-]+-\d{8}/)?|\d{8}/)[^/]+\.so$")
_PHP_EXT_VERSION = re.compile(rb"\x00(\d+\.\d+(?:\.\d+){0,2}(?:[-.]?(?:alpha|beta|RC|rc|dev)\d*)?)\x00{1,8}"
                              rb"API\d{8},N?TS(?:,debug)?\x00")
_LANG_RUNTIME_SRCS = frozenset({"rust", "rustc", "go", "golang", "ghc", "ocaml", "swift", "dmd", "ldc"})
# ... whose own tools the toolchain's source tree builds (Ubuntu's cargo comes from the rustc source package)
_LANG_RUNTIME_TOOLS = frozenset({"cargo", "rustdoc", "rustfmt", "cargo-fmt", "clippy-driver", "cargo-clippy",
                                 "gofmt", "ghc-pkg", "haddock", "hsc2hs", "runghc", "runhaskell", "ocamlc", "ocamlopt",
                                 "ocamlrun", "swiftc", "rdmd", "ldc2", "ldmd2"})
_PLATFORM_DIRS = frozenset({"linux", "darwin", "macos", "windows", "win32", "win64", "freebsd", "netbsd", "openbsd",
                            "android", "ios", "fuchsia", "wasi", "baremetal", "solaris", "aix", "haiku"})
_COMMUNITY_HOLDER = re.compile(r"(?i)\b(?:developers|contributors|authors|community)\b|^the [\w .+-]+ project$")
_ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]{0,16}[A-Za-z]")
_ANSI_RESIDUE = re.compile(r"\[\d{1,3}(?:;\d{1,3}){0,3}m")
_GHC_LIBRARY = re.compile(r"^libHS(?P<pkg>[A-Za-z][\w-]*?)-(?P<version>\d+(?:\.\d+)*)-[A-Za-z0-9]{16,24}(?:-[\w-]+?)?"
                          r"-ghc\d+(?:\.\d+)*\.so$")
# "Name <user@host.org>" (the last of CARGO_PKG_AUTHORS) running straight into CARGO_PKG_VERSION
_RUST_AUTHOR_RELEASE = re.compile(rb"<[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+>"
                                  rb"(\d{1,4}\.\d{1,4}\.\d{1,5}(?:-(?:alpha|beta|rc)[.\d]*)?)(?![\d.])")
_PYO3_VERSION = re.compile(rb"__version__(\d{1,4}\.\d{1,4}\.\d{1,5})(?![\d.])")
_RUST_RELEASE_AUTHOR = re.compile(rb"(?<=[A-Za-z)\n])(?<!IPv)(\d{1,4}\.\d{1,4}\.\d{1,5})(?![\d.])[A-Z][\w.'\x80-\xff-]{0,30}"
                                  rb"(?: [A-Za-z][\w.'\x80-\xff-]{0,30}){0,4} "
                                  rb"<[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+>")
# (packed after an argument's name or help, never after a user agent's "/": "ureq/3.5.1Unexpected bytes ...")
_BARE_RELEASE = re.compile(r"([1-9]?\d\.\d{1,3}\.\d{1,3})(?:\.dirty)?")
_SO_SERIES = re.compile(r"((?:lib|ld-)[\w+-]+)\.so\.(\d+)")
_DASH_RELEASE_SO = re.compile(r"-(\d+(?:\.\d+)+)\.so$")
# a release of three or more numbers in a library's file name (libm-0.9.33.2.so); "libfoo-2.0.so" is an API series
_MEMBER_RELEASE_SO = re.compile(r"-(\d+\.\d+\.\d+(?:\.\d+)?)\.so$")
_FILE_RELEASE = re.compile(r"/lib[\w+-]+(?:\.so\.|-)(\d+\.\d+\.\d+)(?:\.so)?$")
_RELEASE_IN_DIR = re.compile(r"\d+(?:\.\d+)*")
_QT_VERSION_FORMAT = re.compile(rb"\bQt (?:version )?%[1s\d]")


def _so_series(path: str) -> tuple[str, str] | None:
    """A shared library's name and ABI major from its file name: "libssl.so.1.1" -> ("libssl", "1")."""
    m = _SO_SERIES.match(path.rsplit("/", 1)[-1])
    return (m.group(1), m.group(2)) if m else None


def _other_series(files, versioned_files) -> bool:
    """A library among ``files`` of another ABI series than a library of the same name among
    ``versioned_files`` (libssl.so.3 against libssl.so.1.1): another release line of the project."""
    theirs = {s for f in versioned_files for s in [_so_series(f)] if s}
    return any(b == ob and v != ov for f in files for s in [_so_series(f)] if s for b, v in [s] for ob, ov in theirs)
_LIB_NAME = re.compile(r"lib[a-z][\w+-]{1,40}")
# (not a help text ending in a number, "Defaults to IPv4" + "0.1.17", nor an error message after a constant:
# "bwrap for version check0.3.0Failed to create base directory")
_RUST_ABOUT_RELEASE = re.compile(rb"(?<=[A-Za-z)\n])(?<!IPv)(\d{1,4}\.\d{1,4}\.\d{1,5})(?![\d.])"
                                 rb"(?!Failed|Unable|Could|Cannot|Can't|Error|Invalid|Unexpected|Missing|No |Not )"
                                 rb"[A-Z][a-z]{0,20}(?:,? [A-Za-z][\w'-]{0,30}){2,}")
_BUILT_WITH_FORMAT = re.compile(r"\s*(?:(?:[Bb]uilt|[Cc]ompiled|[Ll]inked)\s+(?:with|against)|[Ww]ith|[Uu]sing)\s+"
                                r"([A-Za-z][\w .+-]{0,40}?)\s+(?:[Vv]ersion:?\s*)?v?%s")
_POSITIONAL_ARG = re.compile(r"%\d{1,2}\$(?=[-+ #0-9.]*s)")
_NUMERIC_VERSION_FORMAT = re.compile(r"(?i)\bv(?:er(?:sion)?)?:?\s*v?%[udi]\.%[udi]")
# "System: %s %s", "ncurses: %s (compiled with %s)": a line labelled with what it prints
_LABELLED_LINE = re.compile(r"\s*([A-Za-z][\w+-]{1,40}):\s")
_VERSION_WORDS = frozenset({"version", "ver", "release", "build", "revision", "rev"})
# (and PulseAudio's/libcanberra's property list: "application.name", "48.1", "application.version")
_ABOUT_VERSION_PROPS = frozenset({"version", "Version", "application-version", "application.version"})
# the other properties of GTK's and libadwaita's about dialogs
_ABOUT_DIALOG_PROPS = frozenset({"program-name", "application-name", "copyright", "comments", "website",
                                 "website-label", "authors", "developers", "documenters", "artists", "designers",
                                 "translator-credits", "logo-icon-name", "application-icon", "license-type",
                                 "wrap-license", "developer-name", "issue-url", "support-url"})
# a library's own version call: dvdnav_version, gsasl_check_version, cdio_version_string, avifVersion
_VERSION_CALL = re.compile(r"(?i)([a-z][a-z0-9]*(?:_[a-z0-9]+)??)_?(?:get_?|check_?)?version(?:_?string|_str)?")
_ABI_VERSION_CALL = re.compile(r"(?i)(?:get_?|_)(?:lib|abi|api|so|server|protocol|proto)_?version")


_VERSION_CHECKED_CALLS = frozenset({"inflateInit_", "inflateInit2_", "deflateInit_", "deflateInit2_",
                                    "inflateBackInit_", "png_create_read_struct", "png_create_write_struct",
                                    "png_create_read_struct_2", "png_create_write_struct_2",
                                    })
# the minimum release a program asks of a library (vpnc's "1.1.90" for gcry_check_version): only a number in
# that library's own series is its (gsad's "24.2.2" beside gnutls_check_version is gsad's)
_CHECK_VERSION_SERIES = {"gcry_check_version": ("1",), "gpgme_check_version": ("1", "2"),
                         "gnutls_check_version": ("2", "3"), "gpg_error_check_version": ("1",),
                         "ksba_check_version": ("1",), "assuan_check_version": ("2", "3")}


# a dated snapshot, optionally with its commit: "2022-05-17-5c0ea6a3"
_SNAPSHOT_RELEASE = re.compile(r"(?:19|20)\d\d-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])(?:-[0-9a-f]{7,40})?")
_PRE_RELEASE_WORD = re.compile(r"\.(?:alpha|beta|rc|pre)\d+$")
_PRE_RELEASE_STR = re.compile(r"v?\d+\.\d+(?:\.\d+)*[-~.+]?(?:pre|rc|alpha|beta|dev|git)[\w.+-]*", re.I)


def _build_dir_version(v: str) -> str | None:
    """Upstream release of a Debian source directory version: "2.58.0+dfsg" -> "2.58.0" (and of an unpacked
    source tarball named "<name>-<version>-src": "upx-5.0.2-src" -> "5.0.2")."""
    v = re.sub(r"[-_.](?:src|source|sources|orig|dist)$", "", re.split(r"[+~]", upstream_version(v))[0], flags=re.I)
    # a commit hash ("svxlink-8b7fdf7c...") or a name part that starts with a digit ("indi-3rdparty-2.1.3"
    # read as source "indi" at "3rdparty-2.1.3") is no release
    if re.fullmatch(r"[0-9a-f]{12,40}", v) and re.search(r"[a-f]", v) or re.match(r"\d+[a-z]{3,}", v, re.I):
        return None
    return v


_PROTOCOL_NAMES = frozenset({"http", "https", "ftp", "ftps", "sftp", "tftp", "rtsp", "rtp", "sip", "sdp", "smtp",
                             "imap", "pop3", "ssh", "tls", "ssl", "dtls", "mqtt", "coap", "ldap", "snmp", "ntp",
                             "spdy", "quic", "http2", "http3", "websocket", "xmpp", "amqp", "stomp", "nfs", "smb"})
# Launchpad/older sbuild: /build/<source>-<random>/<source>-<version>/; sbuild since 2024 (the prefix map
# "-fdebug-prefix-map=/build/reproducible-path/wget-1.25.0=."): /build/reproducible-path/<source>-<version>/
_DEB_BUILD_DIRS = (re.compile(r"/build/([a-z0-9][a-z0-9+.-]*)-[A-Za-z0-9]{6}/\1-(\d[\w.+~:]*)(?=[/=])"),
                   re.compile(r"/build/reproducible-path/([a-z0-9][a-z0-9+.-]*?)-(\d[\w.+~:]*)(?=[/=])"))
# OpenWrt (and buildroot-style) package builds: build_dir/target-<arch>_<libc>/<source>-<version>/
# (the version may be a date: "tvheadend-2023-06-05" is source "tvheadend", not "tvheadend-2023-06" at "05")
_OWRT_BUILD_DIR = re.compile(r"build_dir/target-[\w.-]+/([a-z0-9][a-z0-9+._-]*?)-(\d[\w.+~-]*)(?=[/=])")
# Alpine abuild: /home/buildozer/aports/<repo>/<aport>/src/<tarball dir>/ - the aport is the source package, the
# unpacked directory names the release, often under another name ("c-blosc-1.21.6", "capnproto-c++-1.1.0")
# (or ends the string: cgdb keeps its source directory "/home/buildozer/aports/main/cgdb/src/cgdb-0.8.0"; galera's
# tarball unpacks to "galera-release_26.4.13")
# (the aport's own name is stripped first: "rtl_433-25.02" is 25.02, not "433-25.02")
_ALPINE_BUILD_DIR = re.compile(r"/aports/(?:main|community|testing)/([a-z0-9][\w+.-]*)/src/(?:\1[-_]|[^/]*?[-_])?v?"
                               r"(\d[\w.+~-]*(?=/)|\d+(?:\.\d+)+$)")
# Arch makepkg maps $srcdir to /usr/src/debug/<pkgbase>/: the unpacked tarball directory below it names the release
# ("/usr/src/debug/aws-c-common/aws-c-common-1.0.2/source/", "/usr/src/debug/llvm/llvm-project-23.1.5.src/",
# "/usr/src/debug/linux-tools/linux-7.3.7/tools/"); a dotted number, so a build directory ("build-x86_64") is none,
# and a named directory, so Yocto's "/usr/src/debug/openssl/3.5.9-r0/" (its own detector's) is not read here
_ARCH_DEBUG_ARCHES = r"(?:x86_64|aarch64|i[3-6]86|armv7hl|ppc64le|s390x|riscv64|noarch)"
_ARCH_BUILD_DIR = re.compile(r"(?:/usr/src/debug/(?![^/]*\." + _ARCH_DEBUG_ARCHES + r"/)|/build/(?=[^/]+/src/))"
                             r"([a-z0-9][\w+.@-]*)/(?:src/)?[A-Za-z][^/]*?[-_]v?(\d+(?:\.\d+)+[\w.+~-]*?)(?=/)")
# Void's xbps-src unpacks the release tarball at /builddir/<name>-<version>/ (Fedora's mock at
# /builddir/build/BUILD/<name>-<version>/): name parts start with a letter, so "foo-1.2-3" is foo 1.2-3
_XBPS_BUILD_DIR = re.compile(r"/builddir/(?:build/BUILD/)?([A-Za-z][\w+.]*(?:-[A-Za-z][\w+.]*)*?)-v?"
                             r"(\d+(?:\.\d+)+[\w.+~-]*?(?=/)|\d+(?:\.\d+)+$)")
# Fedora/RHEL debuginfo: /usr/src/debug/<name>-<version>-<release>.<arch>/
_RPM_DEBUG_DIR = re.compile(r"/usr/src/debug/([a-z0-9][\w+.-]*?)-(\d[\w.+~^]*)-\d[\w.+~^]*\." + _ARCH_DEBUG_ARCHES
                            + r"(?=/)")
# meson's build directory sits beside the unpacked tarball, so __FILE__ is relative to it:
# "../pycairo-1.29.2/cairo/context.c", "../openAV-Luppp-release-1.2.1/src/..." (a subproject's is
# "../subprojects/<name>/...", no release)
_MESON_SOURCE_DIR = re.compile(r"^\.\./([A-Za-z][\w+.]*(?:-[A-Za-z][\w+.]*)*?)-(?:release-)?v?(\d+(?:\.\d+)+)(?=/)")
# where a printf format prints a program's own release: "<who> version %s", "<who> v%s", "%s-%s\n"
_OWN_VERSION_SLOT = re.compile(r"(?i)(?:^|[\s(\[])(?P<who>%s|[a-z][\w.+-]*)?(?:\s*\([^)]*\))?[ :]*(?:version|ver\.?|release)"
                               r"\s*:?\s*%s|(?:^|[\s(\[])(?P<who2>%s|[a-z][\w.+-]*)[ -]v?%s(?:\.?(?:\s|$)|[,;)]|%s)|^%s[ -]v?%s\n?$"
                               r"|(?:^|[\s(\[])(?P<who3>[a-z][\w.+-]*)/v?%s(?:\s|$)")
# a product token awaiting its release ("cpp-httplib/", "Mozilla/"), stored apart from the number
# (the base64 alphabet "ABC...789+/" ends in a slash too: a product name is short)
_PRODUCT_TOKEN = re.compile(r"[A-Za-z][\w.+-]{0,40}/v?")
# "Redis server v=%s sha=%s": a key-value release slot after the program's name
_NAMED_V_SLOT = re.compile(r"(?i)\b(?:v|ver|version)=%s\b")
# a dotted release, or a date release (20250221) as some projects number theirs
def _neighbour_release(text: str, v_prefix: bool = False) -> str | None:
    """A stored string that is a release: "1.2.0", "1.1.0." (a sentence's stop), "1.2-r3" (the packager's
    revision appended to the release: Alpine's abuild sets VERSION to pkgver-rpkgrel), "1.5beta7", and with
    ``v_prefix`` "v1.9.0"."""
    rel = text.strip().rstrip(".")
    if v_prefix and rel[:1] == "v":
        rel = rel[1:]
    rel = re.sub(r"(?<=\d)-r\d{1,3}$", "", rel)
    rel = re.sub(r"(?<=\d)-stable$", "", rel)  # GNOME Boxes' "48.0-stable": the stable branch's release
    # "3.1.0-" before "Bim %s%s": the release and the joint to a suffix printed by the second slot
    rel = re.sub(r"(?<=\d)-$", "", rel)
    from ..analyze.signatures import _TIMESTAMP
    if _TIMESTAMP.fullmatch(rel.encode()):
        return None  # a build stamp ("2023.06.07.143001")
    if (_STANDALONE_RELEASE.fullmatch(rel) or _PRE_RELEASE.fullmatch(rel)) and rel.strip("0."):
        return rel
    return None


_VERSION_ETC = re.compile(r"%s \((?:GNU )?%s\) %s\n?")
_VERSION_WORD = re.compile(r"(?i)(?:([a-z][\w.+-]*(?: [a-z][\w.+-]*)?)\s+)?(?:version|ver\.)(?::?\s+v?(\S+))?:?")
_PRE_RELEASE = re.compile(r"\d+\.\d+(?:\.\d+){0,2}(?:alpha|beta|rc|pre)\d*")
_STANDALONE_RELEASE = re.compile(r"\d+\.\d+(?:\.\d+){0,2}[a-z]?|(?:19|20)\d\d(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])")
# "%s version 3.0.3\n", "%s v1.4.2": the program's name printed through %s, its release written into the format
_LITERAL_OWN_RELEASE = re.compile(r"(?:^|\s)%s:? (?:version |v)(\d+\.\d+(?:\.\d+){0,2}[a-z]?)(?![\w.])")
# (UTF-8 text counts: "%s %s, Copyright \xc2\xa9 2001-2022" is a format like any other)
_C_STRING = re.compile(rb"(?<=\x00)(?:[\x20-\x7e\t\r\n]|[\xc2-\xf4][\x80-\xbf]{1,3}){3,400}(?=\x00)")
_LONG_HEAD_FORMAT = re.compile(rb"(?<=\x00)\n*[A-Za-z][\w.+-]{1,40}(?:(?: -)? (?:%s|\(%s\))"
                               rb"|(?::|\s+-)\s[\x20-\x24\x26-\x7e]{0,80}\b[Vv](?:ersion:?\s*)?%s\.?)\n(?:[\x20-\x7e\t\r\n]|[\xc2-\xf4][\x80-\xbf]{1,3}){0,8000}(?=\x00)")
# ... and a UTF-16 one (Qt 6's QStringLiteral data: printable ASCII code points, two NUL bytes on each side)
_WIDE_C_STRING = re.compile(rb"(?<=\x00\x00)(?:[\x20-\x7e\t\r\n]\x00){3,200}(?=\x00)")
MAX_OWN_FORMAT_READ = 64 << 20
# <lib dir>/<project>/<x.y.z>: a plugin directory named by the project's release
# directories where a language runtime loads separately released modules from: Lua's C module path, Python's
# site-packages, Perl's vendor/site trees (PHP's extension directory mostly holds PHP's own extensions)
_XORG_DRIVER = re.compile(r"/xorg/modules/(drivers|input)/([a-z0-9]+)_drv\.so$")
_HOST_PLUGIN_DIR = re.compile(r"/(?:xfce4/panel/plugins|lib(?:64)?/(?:ladspa|dssi|libretro|frei0r-1|thunarx-\d))$")
_LIBRETRO_CORE = re.compile(r"/libretro/([a-z0-9][a-z0-9_]*?)_libretro\.so$")
# -- and the shared plugin directories of a host interface many projects implement: PAM modules, LADSPA/DSSI
# audio plugins, libretro emulator cores, libpurple protocols, OCaml C stubs, frei0r effects, Emacs modules
_LANG_MODULE_DIR = re.compile(r"/(?:lua(?:/\d+\.\d+)?|(?:site|dist)-packages|(?:vendor|site)_perl(?:/[\d.]+)?"
                              r"|lib(?:64)?/(?:security|ladspa|dssi|libretro|purple-[23]|frei0r-1|thunarx-\d)"
                              r"|xfce4/panel/plugins|xorg/modules/(?:drivers|input)|ocaml/stublibs|emacs/site-lisp"
                              # PostgreSQL's extension directory (Alpine lib/postgresql17, Debian
                              # lib/postgresql/17/lib): age, citus, pg_graphql are separate projects
                              r"|lib(?:64)?/postgresql\d+|lib(?:64)?/postgresql/\d+/lib"
                              # Qt's plugin tree (qt6/plugins/kf6/kio holds kio-extras', kdesdk-kio's and
                              # kamera's workers), GStreamer's element directory, GTK 2/3 theme engines and
                              # input methods: many projects' plugins side by side (libexec/gstreamer-1.0
                              # holds GStreamer's own helper programs)
                              r"|qt[56]/plugins(?:/[\w.-]+){0,3}|lib(?:64)?(?:/[\w-]+-linux-gnu\w*)?/gstreamer-[01]\.\d+"
                              r"|gtk-[234]\.0/[\d.]+/(?:engines|immodules|printbackends))$",
                              re.I)
# a Perl XS module: auto/<Module path>/<Leaf>.so, the leaf repeating the module's last name part
_RUBY_GEM = re.compile(r"/gems/\d+\.\d+(?:\.\d+)?/(?:extensions/[\w.-]+/[\d.]+(?:-static)?/|gems/)"
                       r"([A-Za-z][\w-]*?)-(\d+(?:\.\d+)+)/")
_ERLANG_APP = re.compile(r"(?:^|/)lib(?:64)?/erlang/lib/([a-z][a-z0-9_]*)-(\d+(?:\.\d+)+)/")
# a file whose content could not be read (see the extractor) that its place marks as a program or library
_UNREADABLE_PROGRAM = re.compile(r"(?:^|/)(?:s?bin|libexec)/[^/]+$|\.so(?:\.\d+)*$")
# a Tcl package directory directly under lib: the package's name glued to its release (tcltls1.7.22, nsf2.4.0)
_TCL_PACKAGE_DIR = re.compile(r"(?:^|/)lib(?:64)?/([A-Za-z][A-Za-z_]*[A-Za-z])(\d+\.\d+(?:\.\d+){0,2})/[^/]+\.so$")
_SO_SUFFIX = re.compile(r"\.so(?:\.\d+)*$")
# an nginx dynamic module's file: ngx_<module>_module.so
_NGINX_MODULE = re.compile(r"ngx_(\w+?)_module\.so")
# a CPython extension module in a package directory: its top-level package (or the module itself)
_PY_EXTENSION = re.compile(r"/(?:site|dist)-packages/([A-Za-z_][\w.-]*?)(?:/[\w.+-]+)*\.so$")
_PY_ABI_TAG = re.compile(r"\.(?:cpython-\d+[\w-]*|abi3|pypy\d*[\w-]*)$")
_PERL_XS_PATH = re.compile(r"/auto/(?:[\w]+/)*([\w]+)/\1\.so$")
# its XS_VERSION followed by the perl API version (XS_VERSION_BOOTCHECK / xs_handshake): "\0002.46\000v5.28.0\000"
_PERL_XS_VERSION = re.compile(rb"\x00(v?\d+\.\d+(?:\.\d+)?(?:_\d+)?)\x00v5\.\d+\.\d+\x00")
_LUA_SUBMODULE = re.compile(r"(?:^|/)lib(?:64)?/lua(?:/\d+\.\d+)?/([A-Za-z][\w-]*)/(?:[\w-]+/)*[\w-]+\.so$")
_RELEASE_DIR = re.compile(r"(?:^|/)(?:usr/)?(?:local/)?lib(?:32|64|exec)?/([A-Za-z][\w+.-]*?)/(\d+\.\d+\.\d+)$")
# CBOR: the text key "Version" (0x67), then a text value of up to 23 bytes (0x61-0x77) holding a release
# (three parts or more: a hand-written plugin version, "0.1" or "1.0", is the plugin's interface, not a release)
_METAINFO_RELEASES = re.compile(rb"<releases>\s*<release\b[^>]{0,200}?\bversion=\"(\d+(?:\.\d+){1,3})\"")
_QT_META_VERSION = re.compile(rb"gVersion([\x61-\x77])(\d+(?:\.\d+){2,3})")
_SYMBOL_NAME = re.compile(r"_Z\w+|[a-z_][A-Za-z0-9_]*(?:@@?[\w.]+)?")
_LIB_PROJECT_BIN = re.compile(r"(?:^|/)lib(?:32|64|exec)?/([A-Za-z][\w+.-]*)/s?bin/[^/]+$")
_NOT_PROJECT_DIRS = frozenset({"modules", "firmware", "debug", "python", "perl", "perl5", "ruby", "node_modules"})
_HEADER_FORMAT = re.compile(r"[A-Z][A-Za-z]*(?:-[A-Za-z]+)+: %s")
_SO_NAME_RELEASE = re.compile(r"^lib[A-Za-z0-9_+]+?-(\d+\.\d+(?:\.\d+){0,2})(?:[-.][\w.~+-]*)?\.so$")
# a known project's dynamic loader installed under the project's release (ld-uClibc-1.0.31.so) beside its
# libraries (libuClibc-1.0.31.so) states the same release, so it must not veto the group's release
_LOADER_RELEASE = re.compile(r"^ld-[A-Za-z0-9_+]+-(\d+\.\d+(?:\.\d+){0,2})\.so$")
_DWZ_PACKAGE = re.compile(r"/usr/lib/debug/\.dwz/[^/]+/([a-z0-9][a-z0-9+.-]+)\.debug$")
_SYMVER_NODE = re.compile(r"^(?:[A-Z][A-Z0-9_]*|[a-z][a-z0-9]*)_\d+(?:\.\d+)*$")  # GLIB_2.0, libnuma_1.1
_PROSE_BEFORE = re.compile(r"(?i)\b(?:post|pre|since|before|after|prior\s+to|than|until|as\s+of|from|in|with|for|requires?|"
                           r"needs?|(?:deprecated|removed|added|introduced)(?:\s+in)?"  # "(Deprecated NumPy 1.23)"
                           # another release the text is about: "Fixes building Merkaartor 0.14", "based on
                           # Simutrans 84.22.1", "an appearance similar to SpeedCrunch 0.12"
                           r"|building|based\s+on|similar\s+to|compatible\s+with|like)"
                           # (a product word may stand between: "will be removed in Dart Sass 2.0.0")
                           r"\s+(?-i:[A-Z][\w-]*\s+)?$"
                           r"|(?:>=?|<=?)\s*$"  # "devices >= MMC 4.5": a comparison names a spec level
                           r"|\d(?:\s*,|\s+(?:and|or|&))\s+$")  # "ElementTree 1.3 and lxml 2.0": a list of APIs
_PROSE_AFTER = re.compile(r"(?i)\s*(?:and|or)\s+(?:greater|later|newer|higher|above|up|earlier|older|below|lower)\b|\s*\+(?!\w)"
                          r"|\s+(?:removed|added|introduced|deprecated|dropped|changed|fixed)\b"  # changelog prose
                          # (release notes: "GNOME Calls 41.1 release brings updated translations", in the AppStream
                          # metainfo a program compiles in, describe past releases)
                          r"|\s+release\s+(?:brings|adds|includes|contains|fixes|features|is|was|has)\b"
                          r"|\s+(?:to|through|thru)\s+v?\d")  # a range: "libisofs-1.2.4 to 1.2.8 had a bug"
_RCS_ID = re.compile(r"\$\w+: [^$]*,v \d")
_QML_IMPORT = re.compile(r"(?:^|[\s;{])import\s+[\w.]*$")
_QMLDIR_ENTRY = re.compile(r"[ \t]+[\w./-]+\.(?:qml|m?js)(?![\w])")
_WHAT_VERSION = re.compile(r"(?<![\w.])v?(\d+\.\d+(?:\.\d+){0,3}(?:-?(?:rc|alpha|beta|pre)\d*|p\d+)?)(?![\w.])")


def _deb_stem(package: str) -> str:
    """A Debian binary package name without its ABI suffix: libxcb1 -> libxcb, libglib2.0-0t64 -> libglib,
    libevent-2.1-7t64 -> libevent, python3.12 -> python."""
    return re.sub(r"(?:-?\d+(?:\.\d+)*)*(?:t64)?$", "", package).rstrip("-.") or package


def _stem(base: str) -> str:
    # a GHC-built Haskell library: libHS<package>-<version>-<unit hash>[-<component>]-ghc<ghc version>.so
    m = _GHC_LIBRARY.match(base)
    if m:
        return m.group("pkg")
    s = LIB_EXT.sub("", base)
    s = re.sub(r"[-_.]?\d+(\.\d+)+$", "", s)
    return s or base


# ------------------------------------------------------------------ public api


_DISTRO_PURLS = {"opkg", "deb", "rpm", "apk", "alpm", "ebuild"}
_DOC_COPYRIGHT = re.compile(r"/usr/share/doc/[^/]+/copyright$")
_DOC_CHANGELOG = re.compile(r"/usr/share/doc/[^/]+/(?P<log>changelog\.Debian(?:\.[a-z0-9-]+)?\.gz)(?:/[^/]+)?$")
# Debian policy 4.4: "package (version) distribution(s); urgency=urgency"
_CHANGELOG_HEAD = re.compile(r"^(?P<src>[a-z0-9][a-z0-9+.-]+) \((?P<ver>(?:\d+:)?\d[A-Za-z0-9.+~-]*)\) "
                             r"[A-Za-z0-9 .-]+;")
_DEBIAN_FAMILY = {"debian", "ubuntu", "raspbian", "devuan", "kali", "linuxmint", "pop", "pureos", "trisquel"}
# purl namespace of distribution packages -> the organisation that distributes them
DISTRIBUTORS = {"openwrt": "OpenWrt", "lede": "OpenWrt", "debian": "Debian", "ubuntu": "Canonical Ltd.",
                "raspbian": "Raspberry Pi Ltd", "alpine": "Alpine Linux", "fedora": "Fedora Project",
                "centos": "CentOS Project", "rhel": "Red Hat, Inc.", "redhat": "Red Hat, Inc.",
                "rocky": "Rocky Enterprise Software Foundation", "almalinux": "AlmaLinux OS Foundation",
                "opensuse": "openSUSE Project", "sles": "SUSE LLC", "suse": "SUSE LLC", "arch": "Arch Linux",
                "archlinux": "Arch Linux", "amzn": "Amazon Web Services", "gentoo": "Gentoo Foundation",
                "photon": "VMware (Photon OS)", "mariner": "Microsoft (CBL-Mariner)", "azurelinux": "Microsoft (Azure Linux)",
                "wolfi": "Chainguard (Wolfi)", "postmarketos": "postmarketOS"}


def _hardening_summary(comp: Composer, files: Iterable[str]) -> str | None:
    """checksec-style counts over the component's own ELF executables and shared libraries."""
    rows = []
    for f in sorted(files):
        n = comp.nodes_by_path.get(f)
        if n is None or n.fmt != "elf" or n.extracted:
            continue
        h = (comp.facts.elf(n) or {}).get("hardening")
        if h:
            rows.append(h)
    if not rows:
        return None
    total = len(rows)

    def count(pred) -> int:
        return sum(1 for r in rows if pred(r))
    def known(key: str, label: str) -> None:
        # binaries that cannot show the mitigation (None) are left out of the denominator, not counted as lacking it
        sel = [r for r in rows if r.get(key) is not None]
        if sel:
            parts.append(f"{label} {sum(1 for r in sel if r[key])}/{len(sel)}")
    parts: list[str] = []
    known("nx", "NX")
    known("pie", "PIE")
    parts.append(f"RELRO full {count(lambda r: r['relro'] == 'full')}/{total}, "
                 f"partial {count(lambda r: r['relro'] == 'partial')}/{total}")
    known("canary", "canary")
    known("fortify", "FORTIFY")
    for key, label in (("cet_ibt", "CET-IBT"), ("cet_shstk", "CET-SHSTK"), ("bti", "BTI"), ("pac", "PAC")):
        applicable = [r for r in rows if key in r]  # only binaries of the architecture that has the feature
        if applicable:
            parts.append(f"{label} {sum(1 for r in applicable if r[key])}/{len(applicable)}")
    tr = count(lambda r: r["textrel"])
    if tr:
        parts.append(f"TEXTREL {tr}/{total}")
    weak = count(lambda r: r.get("insecure_rpath"))
    if weak:
        parts.append(f"insecure RPATH {weak}/{total}")
    return ", ".join(parts)


# loopback, link-local, private and multicast prefixes: no real four-part release starts so (Windows' 10.0.x.y
# and usb_moded's 0.86.0.68 do, so 10 and 0 count only with a range, prefix length or port after them)
_ADDRESS_QUAD = re.compile(r"(?:127|169|172|192|224|255)\.\d{1,3}\.\d{1,3}\.\d{1,3}")


@lru_cache(maxsize=1)
def _known_project_names() -> frozenset[str]:
    """Normalized names and ids of the signature database's projects."""
    from ..analyze.signatures import get_database
    return frozenset(_norm(x) for s in get_database().signatures.values() for x in (s.name, s.id))


_NEEDED_SERIES = re.compile(r"lib[a-z_+]*?[a-z](?:(\d+\.\d+)|(\d)(\d))\.so(?:\.|$)")


def _needed_series(so: str) -> str | None:
    """The release series a linked library's name carries: libpng16.so.16 is libpng 1.6, liblua5.4.so is
    Lua 5.4 (one digit, libxml2.so.2, names no series)."""
    m = _NEEDED_SERIES.fullmatch(so) or _NEEDED_SERIES.match(so)
    if not m:
        return None
    return m.group(1) or f"{m.group(2)}.{m.group(3)}"


def _not_a_release(v: str | None, after: str = "") -> bool:
    """A number that reads as a release but is not one: "0.0.0" (an unpublished crate's or a Go (devel)
    module's placeholder), or an IPv4 address in a usage text ("127.0.0.1", "192.168.1.25-137")."""
    if not v:
        return False
    v = v.lstrip("vV")
    if re.fullmatch(r"0(?:\.0)+", v):
        return True
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", v) and (_ADDRESS_QUAD.fullmatch(v) or after in ("-", "/", ":")):
        return True
    # an IEEE 802 standard ("802.1x" among iwlist's authentication suites, "802.11")
    if re.fullmatch(r"802\.\d{1,2}[a-zA-Z]{0,2}", v):
        return True
    # an "always newer" placeholder (gettext-tiny's msgfmt claims GNU gettext "99.9999.9999")
    if re.fullmatch(r"9+(?:\.9+)+", v) and v.count("9") >= 6:
        return True
    return False


def _fingerprint_versions(raw) -> None:
    """The lowest tier of version evidence, applied last: one release of upstream's full release list explains the
    binary's features (fingerprints.py). Only where nothing else gave the component a version, and only while the
    release is still among the candidates the remaining evidence allows."""
    for c in raw:
        fv = c.properties.get("firmbom:fingerprint_version")
        if fv and not c.version and fv in str(c.properties.get("firmbom:possible_versions", "")).split(","):
            c.version = fv
            c.properties["firmbom:version_basis"] = "fingerprint-single-release"


def build_components(view: ScanView, facts: FactCache, cands: list[Candidate],
                     options: dict[str, Any] | None = None, *, image: str = "") -> tuple[list[Component], dict[str, Any]]:
    comp = Composer(view, facts, options)
    raw = comp.run(cands)
    for c in raw:
        if c.type != "cryptographic-asset" and _not_a_release(c.version):
            c.properties["firmbom:stated_version"] = c.version
            c.version = None
    # versions without a package database: Debian doc-directory changelogs, RPM debug-link names
    from ..analyze.distro_versions import apply as _distro_versions
    _distro_versions(comp, raw)
    # the lowest tier: a fingerprint's single release, for components still without a version
    _fingerprint_versions(raw)
    _enrich_cpes(raw)
    _kernel_versions(raw)
    refs: dict[tuple[str, str], str] = {}
    out: list[Component] = []
    used: set[str] = set()
    os_ids = {c.properties["firmbom:os_id"].lower() for c in raw
              if c.type == "operating-system" and c.properties.get("firmbom:os_id")}
    for c in sorted(raw, key=lambda c: (c.name.lower(), c.version or "", c.key)):
        if c.type == "cryptographic-asset":  # certificates and keys: no package identity
            purl = None
            ref = f"crypto:{c.group_key}"
        else:
            purl = c.properties.pop("firmbom:purl", None) or make_purl(c)
            ref = purl or f"{c.name}@{c.version or 'unknown'}"
        if image:
            ref += "#image-" + hashlib.sha256(image.encode("utf-8", "surrogatepass")).hexdigest()[:16]
        base_ref, i = ref, 2
        while ref in used:
            ref = f"{base_ref}#{i}"
            i += 1
        used.add(ref)
        refs[c.key] = ref
        props = dict(c.properties)
        if image:
            props["firmbom:image"] = image
        props.pop("firmbom:file_hints", None)
        props.pop(YIELDS_TO_IDENTIFIED, None)
        dep5_doc = props.pop("firmbom:distro_copyright", None)
        for k in _DECLARED_PROPS:
            props.pop(k, None)
        hard = _hardening_summary(comp, c.files) if c.type != "cryptographic-asset" else None
        if hard:
            props["firmbom:binary_hardening"] = hard
        if c.other_names:
            props["firmbom:also_seen_as"] = ", ".join(sorted(c.other_names))
        supplier = c.supplier
        if not supplier and c.purl_type in _DISTRO_PURLS and (c.namespace or "").lower() in DISTRIBUTORS:
            # a distribution package whose metadata names no maintainer: the distribution supplies it
            supplier = DISTRIBUTORS[(c.namespace or "").lower()]
            props["firmbom:supplier_basis"] = "distribution"
        elif not supplier and len(os_ids) == 1 and next(iter(os_ids)) in DISTRIBUTORS and (
                props.get("firmbom:distro_package")
                or (dep5_doc and next(iter(os_ids)) in _DEBIAN_FAMILY)):
            # no package database, but the debug link names the distribution's binary package (coreutils.debug
            # in Debian's .dwz directory), or the package's doc directory holds Debian's machine-readable
            # copyright file: the image's one distribution built and supplies it
            supplier = DISTRIBUTORS[next(iter(os_ids))]
            props["firmbom:supplier_basis"] = "distribution package (" + (
                "debug link)" if props.get("firmbom:distro_package") else "packaging copyright file)")
        if supplier:
            supplier, email, url = split_contact(supplier)
            if email:
                props["firmbom:supplier_email"] = email
            if url:
                props["firmbom:supplier_url"] = url
        hashes = {}
        if len(c.files) == 1 and not c.embedded_in:  # an embedded copy is part of its host file, not that file
            n = comp.nodes_by_path.get(next(iter(c.files)))
            if n is not None and n.sha256:
                hashes["SHA-256"] = n.sha256
        combined = _combine_conf(c.evidence)
        # firmbom:tier (tiers.py): a lead names a file or a grouping, not an identity; it gets no findings
        props["firmbom:tier"] = tier_of([e.method for e in c.evidence], combined,
                                        shared_fingerprint=props.get("firmbom:fingerprint_shared") == "true")
        release = _snapshot_release(c) if c.cpe else None
        if release:
            props["firmbom:upstream_version"] = release
            props["firmbom:cpe_version_basis"] = "release stated by the files; the package version is a git snapshot"
        out.append(Component(bom_ref=ref, name=c.name, version=c.version or None, type=c.type, origin=c.origin,
                             supplier=supplier, licenses=c.licenses, purl=purl, cpe=make_cpe(c), files=sorted(c.files),
                             hashes=hashes, evidence=_dedupe_evidence(c.evidence), confidence=combined,
                             properties=props, description=c.description, version_conflicts=sorted(c.conflicts),
                             copyright=list(c.copyright)))
    by_ref = {o.bom_ref: o for o in out}
    # embedded-in relationships
    contains: dict[str, set[str]] = {}
    for c in raw:
        for k in c.embedded_in:
            if k[0] == "file":
                continue
            parent = refs.get(k)
            if parent and parent != refs[c.key]:
                contains.setdefault(parent, set()).add(refs[c.key])
    for parent, kids in contains.items():
        by_ref[parent].contains = sorted(kids)
    for c in raw:
        if c.embedded_in:
            names = sorted({by_ref[refs[k]].name for k in c.embedded_in if k in refs and k[0] != "file"} |
                           {k[1] for k in c.embedded_in if k[0] == "file"})
            if names:
                by_ref[refs[c.key]].properties["firmbom:embedded_in"] = ", ".join(names[:20])
    # A native library an Android app ships once per ABI (lib/arm64-v8a/libx.so, lib/x86/libx.so) is one
    # component with all its files; the ABIs it is present for are said once
    for placed in by_ref.values():
        abis = sorted({m.group(1) for f in placed.files if (m := _ANDROID_ABI.search(f))})
        if abis:
            placed.properties["firmbom:android_abis"] = ",".join(abis)
    # W3 (tiers.py): a library claimed inside a file an exact identity names (a package database entry, a recorded
    # file hash) is a lead unless it is strong, its combined confidence at tiers.CONFIRMED_MIN (94% right on tuning).
    # The host's package does not state what it bundles here: no Built-Using or Static-Built-Using field is read
    # from the package databases or the known-file index, so the strength bar is the only way above lead.
    for c in raw:
        if not c.embedded_in or c.type == "cryptographic-asset" or c.key not in refs:
            continue
        if not any(k[0] != "file" and k in comp.comps and _is_exact(comp.comps[k]) for k in c.embedded_in):
            continue
        out_c = by_ref[refs[c.key]]
        if out_c.confidence < CONFIRMED_MIN and out_c.properties.get("firmbom:tier") != LEAD:
            out_c.properties["firmbom:tier"] = LEAD
            out_c.properties["firmbom:tier_basis"] = "embedded in an exactly identified file, below the strong bar"
    deps, unresolved, ambiguous = _dependencies(view, facts, comp, refs)
    for ref, libs in ambiguous.items():
        # libraries of one name that several components ship, none on the binary's loader search path: no edge
        # is guessed (a wrong edge invents a licence conflict); the alternatives are listed
        by_ref[ref].properties["firmbom:ambiguous_needed"] = "; ".join(
            f"{lib}: {' | '.join(sorted(alts))}" for lib, alts in sorted(libs.items())[:30])
    for ref, libs in unresolved.items():
        # shared libraries this component's binaries load that the image does not ship (another partition
        # or the platform provides them): the scan covers only part of the system
        by_ref[ref].properties["firmbom:unresolved_needed"] = ", ".join(sorted(libs)[:30]) + (
            f" (+{len(libs) - 30} more)" if len(libs) > 30 else "")
    for src, dsts in _declared_dependencies(raw, refs).items():
        deps[src] = sorted(set(deps.get(src, [])) | dsts)
    file_owner = {f: refs[k] for f, k in comp.file_owner.items() if k in refs}
    # a file a reported component lists is owned by it when no claim survived (the claimant was merged away or
    # the file was added to the component's list without a claim): component files and ownership agree. A
    # cryptographic asset (an algorithm's constant tables, a certificate) is content of the file, never its owner
    # while a software component lists the file: it comes last
    for c in sorted(raw, key=lambda c: (c.type == "cryptographic-asset", bool(c.embedded_in), refs.get(c.key, ""))):
        if c.key in refs:
            for f in sorted(c.files):
                file_owner.setdefault(f, refs[c.key])
    return out, {"dependencies": deps, "file_owner": file_owner}


def _dedupe_evidence(evs: list[Evidence]) -> list[Evidence]:
    seen = set()
    out = []
    for e in sorted(evs, key=lambda e: -e.confidence):
        k = (e.method, e.location, e.quote)
        if k in seen:
            continue
        seen.add(k)
        out.append(e)
        if len(out) >= 50:
            break
    return out


def _dependencies(view: ScanView, facts: FactCache, comp: Composer, refs: dict[tuple[str, str], str]
                  ) -> tuple[dict[str, list[str]], dict[str, set[str]], dict[str, dict[str, set[str]]]]:
    """(component edges from DT_NEEDED / PE imports, ELF libraries each component needs that no file provides,
    ELF libraries several components ship that the loader search path does not decide between).

    An ELF import resolves as the dynamic loader would: libraries of the binary's class and machine only, first
    in the directories of its RUNPATH (else RPATH, with $ORIGIN), then the default and multiarch library
    directories. Off that path, one owning component decides; several are reported, not guessed."""
    deps: dict[str, set[str]] = {}
    unresolved: dict[str, set[str]] = {}
    ambiguous: dict[str, dict[str, set[str]]] = {}
    # a library another partition of the same image ships (vendor -> system) is not missing
    anywhere = {posixpath.basename(n.path) for n in view.nodes if n.kind in ("file", "symlink")}
    # ELF libraries of every filesystem: a vendor partition links system libraries, /system links the bionic
    # libraries inside the runtime APEX. Used when the library is not in the binary's own filesystem, and
    # only a library of the same ELF class and machine counts.
    elf_libs: dict[str, list[Node]] = {}
    for root in view.fs_roots:
        for p, n in root.files():
            if n.fmt == "elf":
                elf_libs.setdefault(posixpath.basename(p), []).append(n)
    for lst in elf_libs.values():
        lst.sort(key=lambda x: x.path)

    def elsewhere(src: Node, lib: str) -> list[str]:
        se = facts.elf(src) or {}
        out = []
        for t in elf_libs.get(lib, ()):
            te = facts.elf(t) or {}
            if te.get("class") == se.get("class") and te.get("machine") == se.get("machine"):
                out.append(t.path)
        return out

    def compatible(src: Node, t: Node) -> bool:
        se, te = facts.elf(src) or {}, facts.elf(t) or {}
        if not se.get("class") or not te.get("class"):
            return True  # an unparsed header decides nothing
        return te.get("class") == se.get("class") and te.get("machine") == se.get("machine")

    for root in view.fs_roots:
        by_base: dict[str, list[str]] = {}
        # basename -> (directory it is found in, the file it is): the loader looks a name up per directory
        located: dict[str, list[tuple[str, Node]]] = {}
        for p, n in root.files():
            by_base.setdefault(posixpath.basename(p), []).append(n.path)
            located.setdefault(posixpath.basename(p), []).append((posixpath.dirname(p), n))
        for p, n in root.nodes():
            if n.kind == "symlink":
                tgt = root.get(p)
                if tgt is not None and tgt.kind == "file":
                    by_base.setdefault(posixpath.basename(p), []).append(tgt.path)
                    located.setdefault(posixpath.basename(p), []).append((posixpath.dirname(p), tgt))

        def resolve_elf(src_rel: str, src: Node, lib: str) -> tuple[str | None, set[str] | None]:
            """(the owning component ref the loader's choice gives, or None; the alternatives when ambiguous)."""
            found = [(d, t) for d, t in located.get(lib, ()) if t.fmt == "elf" and compatible(src, t)]
            if not found:
                return None, None  # none of this class and machine here: another filesystem may ship it
            order = _loader_dirs(src_rel, facts.elf(src) or {})
            rank = {d: i for i, d in enumerate(order)}
            # multiarch directories (/usr/lib/x86_64-linux-gnu) are searched after the default ones
            on_path = sorted((rank.get(d, len(order)), t.path) for d, t in found if d in rank or _multiarch_dir(d))
            if on_path:
                k = comp.file_owner.get(on_path[0][1])  # the loader takes the first; an unowned first is no edge
                return (refs[k] if k and k in refs else None), set()
            owners = {refs[k] for _, t in found for k in [comp.file_owner.get(t.path)] if k and k in refs}
            if len(owners) == 1:
                return next(iter(owners)), set()
            return None, owners
        by_lower: dict[str, list[str]] | None = None
        for p, n in root.files():
            if n.fmt not in ("elf", "pe", "mz"):
                continue
            src_k = comp.file_owner.get(n.path)
            if src_k is None or src_k not in refs:
                continue
            if n.fmt == "elf":
                index, libs = by_base, list((facts.elf(n) or {}).get("needed") or [])
            else:
                # PE imports and .NET assembly references resolve case-insensitively by file name
                if by_lower is None:
                    by_lower = {}
                    for base, paths in by_base.items():
                        by_lower.setdefault(base.lower(), []).extend(paths)
                pf = facts.pe(n) or {}
                index = by_lower
                libs = [d.lower() for d in pf.get("imports") or []]
                for r in (pf.get("dotnet") or {}).get("refs") or ():
                    libs += [f"{r['name'].lower()}.dll", f"{r['name'].lower()}.exe"]
            for lib in libs:
                if n.fmt == "elf" and lib not in index and lib not in anywhere:
                    unresolved.setdefault(refs[src_k], set()).add(lib)
                if n.fmt == "elf" and any(t.fmt == "elf" for _, t in located.get(lib, ())):
                    dst, alts = resolve_elf(p, n, lib)
                    if alts is not None:
                        alts.discard(refs[src_k])
                        if dst and dst != refs[src_k]:
                            deps.setdefault(refs[src_k], set()).add(dst)
                        elif len(alts) > 1:
                            ambiguous.setdefault(refs[src_k], {})[lib] = alts
                        continue
                targets = (index.get(lib) if n.fmt != "elf" else None) or \
                    (elsewhere(n, lib) if n.fmt == "elf" and lib in elf_libs else [])
                for target in targets[:3]:
                    dst_k = comp.file_owner.get(target)
                    if dst_k and dst_k in refs and dst_k != src_k:
                        deps.setdefault(refs[src_k], set()).add(refs[dst_k])
                        break
    return {k: sorted(v) for k, v in deps.items()}, unresolved, ambiguous


_DEFAULT_LIB_DIRS = ("/lib", "/usr/lib", "/lib64", "/usr/lib64", "/lib32", "/usr/lib32", "/usr/local/lib",
                     "/system/lib64", "/system/lib", "/vendor/lib64", "/vendor/lib", "/apex/com.android.runtime/lib64",
                     "/apex/com.android.runtime/lib")
_MULTIARCH = re.compile(r"/(?:usr/)?lib/[a-z0-9_]+-linux-[a-z0-9_]+")


def _multiarch_dir(d: str) -> bool:
    return bool(_MULTIARCH.fullmatch(d))


def _loader_dirs(src_rel: str, ef: dict) -> list[str]:
    """The directories the dynamic loader searches for a binary's DT_NEEDED names, in order: RUNPATH (or, without
    one, RPATH) with $ORIGIN expanded, then the default directories (multiarch ones are matched apart)."""
    origin = posixpath.dirname(src_rel) or "/"
    raw = ef.get("runpath") or ef.get("rpath") or ""
    out: list[str] = []
    for d in raw.split(":"):
        d = d.replace("${ORIGIN}", origin).replace("$ORIGIN", origin).strip()
        if d.startswith("/"):
            out.append(posixpath.normpath(d))
    return out + [d for d in _DEFAULT_LIB_DIRS if d not in out]


_DECLARED_PROPS = ("firmbom:pkg_depends", "firmbom:pkg_provides", "firmbom:pkg_scope")


def _declared_dependencies(raw: list, refs: dict[tuple[str, str], str]) -> dict[str, set[str]]:
    """Edges from what package databases declare (Depends, D:, %DEPENDS%, requires). Names resolve against
    the packages and virtual provides of the same database; for alternatives (``a | b``) the first one
    installed wins, as the package manager would have chosen it. Unresolved names add nothing."""
    scopes: dict[str, dict[str, str]] = {}
    for c in raw:
        scope = c.properties.get("firmbom:pkg_scope")
        if not scope or c.key not in refs:
            continue
        idx = scopes.setdefault(scope, {})
        idx.setdefault(c.name, refs[c.key])
        for p in (c.properties.get("firmbom:pkg_provides") or "").split(","):
            if p:
                idx.setdefault(p, refs[c.key])
    out: dict[str, set[str]] = {}
    for c in raw:
        scope, depends = c.properties.get("firmbom:pkg_scope"), c.properties.get("firmbom:pkg_depends")
        if not scope or not depends or c.key not in refs:
            continue
        idx = scopes.get(scope, {})
        src = refs[c.key]
        for group in depends.split(","):
            for alt in group.split("|"):
                dst = idx.get(alt)
                if dst:
                    if dst != src:
                        out.setdefault(src, set()).add(dst)
                    break
    return out


_PURL_SAFE = re.compile(r"[^A-Za-z0-9.\-_~]")


def _pq(s: str) -> str:
    return _PURL_SAFE.sub(lambda m: "%" + "%".join(f"{b:02X}" for b in m.group(0).encode()), s)


def make_purl(c: _Comp) -> str | None:
    t = (c.purl_type or "generic").lower()
    name = c.name
    if t in ("golang", "swift") and not c.namespace and "/" in name:
        # Go modules and Swift packages (repository paths) are named by their full path; the purl namespace is every segment but the last
        ns_raw, _, name = name.rpartition("/")
        ns = "/".join(_pq(p) for p in ns_raw.split("/"))
    elif t in ("golang",) and c.namespace:
        ns = "/".join(_pq(p) for p in c.namespace.split("/"))
    elif t == "maven" and c.namespace:
        ns = _pq(c.namespace)
    else:
        ns = _pq(c.namespace) if c.namespace else ""
    if t == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    elif not ns and "/" in name and (t == "composer" or (t == "npm" and name.startswith("@"))):
        # components keep the full ecosystem name ("@scope/x", "vendor/pkg"); the purl splits it
        scope, _, name = name.partition("/")
        ns = _pq(scope)
    s = f"pkg:{t}/" + (ns + "/" if ns else "") + _pq(name)
    if c.version:
        s += "@" + _pq(c.version)
    arch = c.properties.get("firmbom:arch")
    qualifiers = []
    if arch and t in ("deb", "rpm", "opkg", "apk", "alpm"):
        qualifiers.append("arch=" + _pq(arch))
    source = c.properties.get("firmbom:source_package")
    source_version = c.properties.get("firmbom:source_version")
    if t in ("deb", "rpm") and source and source_version and (source != c.name or source_version != c.version):
        qualifiers.append("upstream=" + _pq(f"{source}@{source_version}"))
    if qualifiers:
        s += "?" + "&".join(qualifiers)
    return s


# Ecosystems whose vulnerability databases key on the purl, not a CPE.
_PURL_KEYED = frozenset({"npm", "pypi", "gem", "cargo", "golang", "nuget", "maven", "composer", "luarocks", "hex",
                         "pub", "cocoapods", "swift", "conan", "cpan", "hackage"})
# Packaging splits of one upstream project (Yocto/Debian/OpenWrt): "curl-dev", "hostapd-common", "openssh-client"
_SPLIT_SUFFIX = re.compile(r"-(?:dev|dbg|doc|staticdev|src|ptest|lic|locale(?:-[\w.@-]+)?|common|bin|data|client|server|"
                           r"daemon|libs?)$")
_CPE_INDEX: tuple[dict[str, str], dict[str, str], list[tuple[str, str]]] | None = None
_NO_CPE: set[str] = set()  # names cpe_products.json maps to null
_OS_CPES: set[str] = set()  # products NVD lists as operating systems (cpe part "o": the Linux kernel, QNX)
_CLAIMED: set[str] = set()  # names the signatures or cpe_products.json map (the generated map never overrides them)


def _cpe_index() -> tuple[dict[str, str], dict[str, str], list[tuple[str, str]]]:
    """Package-name keys -> CPE vendor:product, from the signature data and the package aliases: by exact
    normalised name ("pcre2", "libidn2"), then by base name (lib prefix and trailing digits dropped). Keys
    that point at two different products ("libc": glibc, musl, uClibc; base "pcre") are dropped."""
    global _CPE_INDEX
    if _CPE_INDEX is None:
        from ..analyze.signatures import get_database
        exact: dict[str, set[str]] = {}
        base: dict[str, set[str]] = {}
        prefixes: dict[str, set[str]] = {}
        for sid, s in get_database().signatures.items():
            if not s.cpe or s.cpe.count(":") != 1:
                continue
            cpe = s.cpe.lower()
            if s.type == "operating-system":
                _OS_CPES.add(cpe)
            for k in {_norm(sid), _norm(s.name)}:
                if k:
                    exact.setdefault(k, set()).add(cpe)
            for k in {_base(sid), _base(s.name), *ALIASES.get(sid, ())}:
                if k:
                    base.setdefault(k, set()).add(cpe)
            for p in ALIAS_PREFIXES.get(sid, ()):
                prefixes.setdefault(p, set()).add(cpe)

        for k, cpe in json.loads((DATA / "cpe_products.json").read_text(encoding="utf-8")).items():
            if k.startswith("_") or not _norm(k):
                continue
            if cpe is None:  # a distinct project whose name a lookup would otherwise map to another one
                _NO_CPE.add(_norm(k))
            else:
                exact.setdefault(_norm(k), set()).add(cpe.lower())

        def unique(d: dict[str, set[str]]) -> dict[str, str]:
            return {k: next(iter(v)) for k, v in d.items() if len(v) == 1}
        _CLAIMED.update(exact)  # names the signatures or the curated list name, even ambiguously: the map leaves them
        # (a one-letter base names nothing: x265's "x" is not libX11's)
        _CPE_INDEX = (unique(exact), {k: v for k, v in unique(base).items() if len(k) >= 2},
                      sorted((p, next(iter(v))) for p, v in prefixes.items() if len(v) == 1))
    return _CPE_INDEX


def _mapped(name: str) -> str | None:
    """The generated map's CPE for a package name (exact, or without a "lib" prefix), unless the signatures or
    the curated list already name it."""
    _cpe_index()
    m = _cpe_map_products()
    for k in (_norm(name), _norm(re.sub(r"^lib(?=[a-z0-9]{2})", "", name))):
        if k and k not in _CLAIMED and k in m:
            return m[k]
    return None


@lru_cache(maxsize=1)
def _cpe_map_products() -> dict[str, str]:
    """Reviewed public mappings (data/cpe_map.json.xz, built by tools/build_cpe_map.py): normalised name -> CPE, for
    the names whose sources agree. Two names that normalise alike with different CPEs are left out."""
    with lzma.open(DATA / "cpe_map.json.xz", "rt", encoding="utf-8") as f:
        products = json.load(f)["products"]
    # the sources' vendor names predate NVD's re-filing: data/cpe_map_rewrites.json maps them to what NVD uses
    from ..cpe_rewrites import rewrite
    seen: dict[str, set[str]] = {}
    for name, entry in products.items():
        if _norm(name):
            seen.setdefault(_norm(name), set()).add(rewrite(entry["cpe"]))
    return {k: next(iter(v)) for k, v in seen.items() if len(v) == 1}


@lru_cache(maxsize=1)
def _so_release_stems() -> frozenset[str]:
    return frozenset(json.loads((DATA / "so_release.json").read_text(encoding="utf-8"))["release"])


@lru_cache(maxsize=1)
def _py_imports() -> dict[str, str]:
    """Python import name -> distribution name, where they differ (data/py_imports.json)."""
    return {k: v for k, v in json.loads((DATA / "py_imports.json").read_text(encoding="utf-8")).items()
            if not k.startswith("_comment")}


@lru_cache(maxsize=1)
def _major_in_name_stems() -> frozenset[str]:
    return frozenset(json.loads((DATA / "so_release.json").read_text(encoding="utf-8")).get("major_in_name", ()))


_MAJOR_IN_NAME = re.compile(r"^lib([a-z0-9]+)-(\d+)\.so\.0\.(\d+)\.(\d+)$")
_SERIES_AFTER_SOVERSION = re.compile(r"^lib[a-z0-9+]+-(\d+)_(\d+)\.so\.\d+\.\1\.\2\.(\d+)$")
_SERIES_IN_NAME = re.compile(r"^lib([a-z0-9-]+?)-(\d+)\.(\d+)\.so\.\d+\.\d+\.(\d+)$")


@lru_cache(maxsize=1)
def _series_in_name_stems() -> frozenset[str]:
    return frozenset(json.loads((DATA / "so_release.json").read_text(encoding="utf-8")).get("series_in_name", ()))


@lru_cache(maxsize=1)
def _encoded_release_stems() -> tuple[frozenset[str], frozenset[str], frozenset[str], frozenset[str]]:
    d = json.loads((DATA / "so_release.json").read_text(encoding="utf-8"))
    return (frozenset(d.get("packed_revision", ())), frozenset(d.get("release_after_major", ())),
            frozenset(d.get("major_thousands", ())), frozenset(d.get("gear_compact", ())))


_PACKED_REVISION = re.compile(r"^lib([a-z0-9-]+)\.so\.\d+\.\d+\.([1-9])(\d)(\d\d)$")
_AFTER_MAJOR = re.compile(r"^lib([a-z0-9-]+)\.so\.0\.([1-9]\d*\.\d+(?:\.\d+)?)$")
_MAJOR_THOUSANDS = re.compile(r"^lib([a-z0-9-]+?)-\d+\.\d+\.so\.0\.([1-9]\d*?)(\d{3})\.(\d+)$")
_GEAR_IN_NAME = re.compile(r"^lib([a-z0-9-]+)\.so\.\d+\.\d+\.(1[4-9]|[23]\d)(04|08|12)(\d\d)$")


def _major_in_name_release(base: str) -> str | None:
    """Releases a library's real name encodes (data/so_release.json): APR's libtool scheme, the major in the
    name and the minor and patch in the real name (libaprutil-1.so.0.6.1 is apr-util 1.6.1, "major_in_name");
    acl's and attr's packed revision (libacl.so.1.1.2302 is acl 2.3.2, "packed_revision"); the release after
    a zero major (libwrap.so.0.7.6 is tcp_wrappers 7.6, "release_after_major"); major times 1000 plus minor,
    then micro (libvirt-glib-1.0.so.0.5000.0 is libvirt-glib 5.0.0, "major_thousands"); the KDE Gear release
    as YYMMPP (libKDEGames6.so.6.0.250402 is 25.04.2, "gear_compact")."""
    low = base.lower()
    m = _MAJOR_IN_NAME.match(low)
    if m is not None and m.group(1) in _major_in_name_stems():
        return f"{m.group(2)}.{m.group(3)}.{m.group(4)}"
    # the series in the name repeated after the soversion: libOpenEXR-3_3.so.32.3.3.11 is OpenEXR 3.3.11
    # (libImath-3_1.so.29.11.0 does not repeat it: no release there)
    m = _SERIES_AFTER_SOVERSION.match(low)
    if m is not None:
        return f"{m.group(1)}.{m.group(2)}.{m.group(3)}"
    # the Document Liberation Project's libraries: the series in the name, the patch level last in the real name
    # (libvisio-0.1.so.1.0.8 is libvisio 0.1.8; not GNOME's libglib-2.0.so.0.8400.4, hence the list)
    m = _SERIES_IN_NAME.match(low)
    if m is not None and m.group(1) in _series_in_name_stems():
        return f"{m.group(2)}.{m.group(3)}.{m.group(4)}"
    packed, after, thousands, gear = _encoded_release_stems()
    m = _GEAR_IN_NAME.match(low)
    if m is not None and m.group(1) in gear:
        return f"{m.group(2)}.{m.group(3)}.{int(m.group(4))}"
    m = _MAJOR_THOUSANDS.match(low)
    if m is not None and m.group(1) in thousands:
        return f"{int(m.group(2))}.{int(m.group(3))}.{m.group(4)}"
    m = _PACKED_REVISION.match(low)
    if m is not None and m.group(1) in packed:
        return f"{m.group(2)}.{m.group(3)}.{int(m.group(4))}"
    m = _AFTER_MAJOR.match(low)
    if m is not None and m.group(1) in after:
        return m.group(2)
    # a fixed series and the patch level as the minor: libdrm_intel.so.1.124.0 is libdrm 2.4.124 (libtool's
    # libdrm.so.2.4.0 of older builds names nothing, hence three digits)
    m = _MINOR_RELEASE.match(low)
    if m is not None and m.group(1) in _minor_release_series():
        return f"{_minor_release_series()[m.group(1)]}.{m.group(2)}"
    # SDL's binary age: the major in the name, 100*minor and the micro in the real name
    # (libSDL2_image-2.0.so.0.800.8 is SDL2_image 2.8.8)
    m = _BINARY_AGE.match(low)
    if m is not None and m.group(1) in _minor_release_series().get("binary_age", ()):
        return f"{m.group(2)}.{int(m.group(3))}.{m.group(4)}"
    # a zero major for the real one: libwayland-client.so.0.22.0 is wayland 1.22.0
    m = _ZERO_MAJOR.match(low)
    if m is not None and m.group(1) in _minor_release_series().get("zero_major", {}):
        return f"{_minor_release_series()['zero_major'][m.group(1)]}.{m.group(2)}.{m.group(3)}"
    # the release's minor as the libtool revision: liblcms2.so.2.0.14 is lcms2 2.14
    m = _REVISION_MINOR.match(low)
    if m is not None and m.group(1) in _minor_release_series().get("revision_minor", {}):
        return f"{_minor_release_series()['revision_minor'][m.group(1)]}.{m.group(2)}"
    return None


_MINOR_RELEASE = re.compile(r"^lib([a-z0-9_-]+)\.so\.\d+\.([1-9]\d{2})\.0$")
_REVISION_MINOR = re.compile(r"^lib([a-z0-9_-]+)\.so\.\d+\.0\.([1-9]\d*)$")
_ZERO_MAJOR = re.compile(r"^lib([a-z0-9_-]+)\.so\.0\.(\d+)\.(\d+)$")
_BINARY_AGE = re.compile(r"^lib([a-z0-9_-]+?)-(\d+)(?:\.0)?\.so\.0\.([1-9]\d*)00\.(\d+)$")


@lru_cache(maxsize=1)
def _minor_release_series() -> dict:
    d = json.loads((DATA / "so_release.json").read_text(encoding="utf-8"))
    return {**d.get("minor_release", {}), "binary_age": frozenset(d.get("binary_age", ())),
            "zero_major": dict(d.get("zero_major", {})), "revision_minor": dict(d.get("revision_minor", {}))}


def _release_named(name: str, release: str | None = None) -> bool:
    """Projects whose shared library real name carries the release (data/so_release.json). A family pattern
    naming the release series in the library name (libQt6Svg) holds only releases of that series: given the
    ``release``, libQt6Xdg.so.4.2.0 (libqtxdg) is not Qt 4.2.0."""
    bare = re.sub(r"^lib(?=[a-z0-9])", "", name.lower())
    stem = re.sub(r"-(?:\d+|posix)$", "", bare)
    if stem in _so_release_stems():
        # (a generic stem names that project only without an API suffix: ncurses' libpanel.so.6.4, not GNOME's
        # libpanel-1.so.1.0.0)
        return stem == bare or stem not in _so_release_exact_only()
    for rx in _so_release_family():
        m = rx.fullmatch(stem)
        if m:
            major = m.groupdict().get("major")
            return not (major and release and not release.startswith(major + "."))
    return False


@lru_cache(maxsize=1)
def _so_release_exact_only() -> frozenset[str]:
    return frozenset(json.loads((DATA / "so_release.json").read_text(encoding="utf-8")).get("exact_only", ()))


_LINE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?(?![\d.])")


def _same_line_not_newer(rel: str, version: str | None) -> bool:
    """``rel`` (a library real name's release) is on ``version``'s major.minor line and not past it: 2.14.0 for
    2.14.4, not 2.14.5 or 2.15.0."""
    a, b = _LINE.match(rel or ""), _LINE.match(version or "")
    if not a or not b or a.group(1, 2) != b.group(1, 2):
        return False
    return int(a.group(3) or 0) <= int(b.group(3) or 0)


_SO_SINGLE = re.compile(r"^lib(?P<stem>[\w+-]+)\.so\.(?P<n>\d+)$")


@lru_cache(maxsize=1)
def _soname_release_stems() -> frozenset[str]:
    return frozenset(json.loads((DATA / "so_release.json").read_text(encoding="utf-8")).get("soname_release", ()))


def _soname_is_release(base: str) -> str | None:
    """The release of a project whose library's single soname number is its release (data/so_release.json
    "soname_release": Wireless Tools builds libiw.so.$(WT_VERSION), libiw.so.29 for release 29)."""
    m = _SO_SINGLE.match(base.lower())
    return m.group("n") if m and m.group("stem") in _soname_release_stems() else None


def _release_off_series(name: str, release: str) -> bool:
    """A library named by a release-series family (libQt5Usb) whose real name states a release of another
    series (0.7.0): the name only borrows the family's prefix."""
    stem = re.sub(r"-(?:\d+|posix)$", "", re.sub(r"^lib(?=[a-z0-9])", "", name.lower()))
    for rx in _so_release_family():
        m = rx.fullmatch(stem)
        if m:
            major = m.groupdict().get("major")
            return bool(major and not release.startswith(major + "."))
    return False


@lru_cache(maxsize=1)
def _so_release_family() -> tuple[re.Pattern, ...]:
    """Library families whose every member's real name is the family release (KDE Frameworks:
    libKF6ColorScheme.so.6.13.0 is KDE Frameworks 6.13.0), as lower-case stem patterns; a "major" group is
    the release series the name carries."""
    pats = json.loads((DATA / "so_release.json").read_text(encoding="utf-8")).get("release_patterns") or []
    return tuple(re.compile(p) for p in pats)


def _known_project(name: str) -> bool:
    """A library name that the signature data, aliases or curated CPE list know as an open-source project
    ("libxml2", "libpcre2-8", "libnl-3") whose real file name carries an ABI version, not its release
    (data/so_release.json lists the projects where it is the release: libreadline.so.8.3, libz.so.1.3.1)."""
    exact, base, _ = _cpe_index()
    n = name.lower()
    if _release_named(n):
        return False
    oss = _oss_signature_names()
    for k in (n, re.sub(r"-(?:\d+|posix)$", "", n)):  # libpcre2-8, libpcre2-posix, libnl-3
        bare = re.sub(r"^lib(?=[a-z0-9]{2})", "", k)
        if exact.get(_norm(k)) or exact.get(_norm(bare)) or base.get(_base(k)):
            return True
        if _norm(k) in oss or _norm(bare) in oss:  # an open-source project NVD has no CPE for (libnftnl)
            return True
    return False


@lru_cache(maxsize=1)
def _oss_signature_names() -> frozenset[str]:
    from ..analyze.signatures import get_database
    out = set()
    for sid, sig in get_database().signatures.items():
        if sig.origin == ORIGIN_OSS:
            for x in (sig.name, sid.replace("_", "-")):
                out.update({_norm(x), _norm(re.sub(r"^lib(?=[a-z0-9]{2})", "", x.lower()))})
    return frozenset(out)


def _cpe_by_name(c: _Comp) -> str | None:
    """The CPE vendor:product of a package-database component, by its source recipe or package name."""
    exact, base, prefixes = _cpe_index()
    # a Lua C module is named by what it is required as ("cjson", "yaml", "zlib"): lua-cjson is not cJSON
    files = getattr(c, "files", None)
    if files and not c.properties.get("firmbom:source_package") and "lua" not in c.name.lower() \
            and all(_LUA_MODULE_FILE.search(f) for f in files):
        return None
    # ... and a PHP extension is named by its module ("gd.so", "tidy.so"): PHP's gd, not libgd
    if files and not c.properties.get("firmbom:source_package") and "php" not in c.name.lower() \
            and all(_PHP_EXT_PATH.search(f) for f in files):
        return None
    names = []
    src = c.properties.get("firmbom:source_package")
    if src:
        names.append(_recipe_of(src))
    names.append(c.name)
    # the generated map (Debian source packages, Yocto recipes) names packages: it is used only for a component a
    # package database declares, never for one named from a file ("builder", "mdns" are not those projects)
    pkgdb = bool(src) or any(getattr(e, "method", "").startswith("package-db:") for e in getattr(c, "evidence", ()))
    for n in names:
        n = n.lower()
        if _norm(n) in _NO_CPE:
            return None
        for _ in range(3):
            # the reviewed product map (V1) follows the same gate as the generated map: a package-database component
            # only, so a name taken from a file ("builder") is never named by it
            hit = exact.get(_norm(n)) or exact.get(_norm(re.sub(r"^lib(?=[a-z0-9]{2})", "", n))) \
                or (pkgdb and (product_map.cpe_for(n) or _mapped(n))) or base.get(_base(n))
            if hit:
                return hit
            stripped = _SPLIT_SUFFIX.sub("", n)
            if stripped == n or not stripped:
                break
            n = stripped
    if src:
        return None  # "kernel-module-8192eu" from the rtl8192eu recipe is not the kernel: the recipe decides
    vm = c.properties.get("firmbom:vermagic")
    if vm and c.version and not versions_agree(vm.split(" ")[0], c.version):
        return None  # an out-of-tree module with its own release (8192eu v5.6.4_...) is not the kernel
    if vm and not c.version:
        # a module found in the binaries (no package) that is not in-tree: in-tree modules are attributed to
        # the linux_kernel component itself; this one would only carry a versionless kernel CPE
        return None
    for p, cpe in prefixes:
        if c.name.lower().startswith(p):
            return cpe
    return None


_CONTACT_EMAIL = re.compile(r"\s*<\s*([^<>\s]+@[^<>\s]+)\s*>")
_CONTACT_URL = re.compile(r"\s*\(\s*(https?://[^()\s]+)\s*\)|\s*<\s*(https?://[^<>\s]+)\s*>")
_BARE_EMAIL = re.compile(r"^\s*([\w.+-]+@[\w-]+(?:\.[\w-]+)+)\s*$")


def split_contact(person: str) -> tuple[str, str | None, str | None]:
    """npm/PyPI/gem author strings "Name <email> (url)" -> (name, email, url). A bare email is kept as
    the name when nothing else names the supplier."""
    s = " ".join(person.split())
    email = url = None
    m = _CONTACT_URL.search(s)
    if m:
        url = m.group(1) or m.group(2)
        s = (s[:m.start()] + s[m.end():]).strip()
    m = _CONTACT_EMAIL.search(s)
    if m:
        email = m.group(1)
        s = (s[:m.start()] + s[m.end():]).strip()
    s = s.strip(" ,;")
    if email is None and _BARE_EMAIL.match(s):
        email = s.strip()
    if not s:
        s = email or url or person.strip()
    return s, email, url


def _enrich_cpes(comps: Iterable[_Comp]) -> None:
    for c in comps:
        if c.cpe or c.type == "cryptographic-asset" or c.origin == ORIGIN_PROPRIETARY:
            continue
        if (c.purl_type or "generic").lower() in _PURL_KEYED:
            continue
        cpe = _cpe_by_name(c)
        if cpe:
            c.cpe = cpe
            if cpe in _OS_CPES:
                c.cpe_part = "o"
            c.properties["firmbom:cpe_basis"] = "package-name"
        elif c.owner and c.files and _norm(c.name) not in _NO_CPE:
            sig = _owner_file_signature(c.files)
            if sig is not None:
                c.cpe = sig.cpe.lower()
                c.properties["firmbom:cpe_basis"] = "owned-file"
                c.properties.setdefault("firmbom:upstream_name", sig.name)
                if sig.license and sig.license not in c.licenses:
                    # the package declares its own build's licence (OpenWrt "toolchain": libgcc's); the C
                    # library it ships is under its project's licence
                    c.properties.setdefault("firmbom:upstream_license", sig.license)


def _purl_keyed(purl: str | None) -> bool:
    return bool(purl) and purl.lower().startswith("pkg:") and purl[4:].split("/", 1)[0] in _PURL_KEYED


def cpe_unmapped(comps: Iterable[Any]) -> dict[str, Any]:
    """The open-source components with neither a CPE nor a purl-keyed identity (npm, PyPI, ...): the gaps in the
    CPE data. ``count`` covers every such component; ``names`` lists the first 200 unique names, sorted."""
    oss = [c for c in comps if c.origin == ORIGIN_OSS and c.type != "cryptographic-asset"]
    gaps = [c for c in oss if not c.cpe and not _purl_keyed(c.purl)]
    names = sorted({c.name for c in gaps})
    return {"open_source": len(oss), "with_cpe": sum(1 for c in oss if c.cpe), "count": len(gaps),
            "names": names[:200]}


def _owner_file_signature(files: Iterable[str]):
    """The one signature with ``owner_files`` and a CPE whose file names the package ships, if exactly one."""
    from ..analyze.signatures import get_database
    sigs = [s for s in get_database().signatures.values() if s.owner_files and s.cpe and s.cpe.count(":") == 1]
    if not sigs:
        return None
    names = {f.rsplit("/", 1)[-1] for f in files}
    hit = {s.id: s for s in sigs for n in names if any(rx.fullmatch(n) for rx in s.owner_files)}
    return next(iter(hit.values())) if len(hit) == 1 else None


# (a localversion may follow the release directly: Broadcom's "2.6.36.4brcmarm+")
_KVER = re.compile(r"^(?P<up>\d+\.\d+(?:\.\d+){0,2}(?:-rc\d+)?)(?P<local>(?:[-+_~]|[a-z])[\w.+~-]*)$")
_GKI = re.compile(r"-android(?P<rel>\d+)-(?P<kmi>\d+)(?:-|$)")


def _kernel_versions(comps: Iterable[_Comp]) -> None:
    """A kernel release string is "<upstream><localversion>": "6.1.23-android14-4-00257-g7e35917775b8".
    The upstream part keys vulnerability lookups (CPE); the localversion is kept, and an Android GKI kernel
    also gets its branch ("android14-6.1") and KMI generation."""
    for c in comps:
        if c.cpe != "linux:linux_kernel" or not c.version:
            continue
        m = _KVER.match(c.version)
        if not m:
            continue
        c.properties.setdefault("firmbom:upstream_version", m.group("up"))
        c.properties.setdefault("firmbom:kernel_localversion", m.group("local"))
        g = _GKI.search(m.group("local"))
        if g:
            major_minor = ".".join(m.group("up").split("-")[0].split(".")[:2])
            c.properties.setdefault("firmbom:android_kernel_branch", "android" + g.group("rel") + "-" + major_minor)
            c.properties.setdefault("firmbom:android_kmi_generation", g.group("kmi"))


MAX_CHANGELOG = 4 << 20
_GIT_SNAPSHOT = re.compile(r"\d{4}-\d{2}-\d{2}[-~][0-9a-f]{7,}")
_NUMBERED_RELEASE = re.compile(r"\d{1,3}(?:\.\d{1,4}){1,3}[a-z]?")


def _snapshot_release(c: "_Comp") -> str | None:
    """The numbered release behind a package's git-snapshot version: OpenWrt packages hostapd as
    "2022-01-16-cff80b4f-3" while the binary states "2.10". The package version stays the component's; NVD's ranges are
    in upstream releases, so the CPE takes the one release the files state (none when they state several)."""
    if not c.version or not _GIT_SNAPSHOT.match(c.version):
        return None
    releases = {v for v in c.conflicts if _NUMBERED_RELEASE.fullmatch(v)}
    return releases.pop() if len(releases) == 1 else None


def make_cpe(c: _Comp) -> str | None:
    if not c.cpe:
        return None
    parts = c.cpe.split(":")
    if len(parts) != 2:
        return None
    # CPE 2.3 escapes other punctuation with a backslash (NVD's apache:xerces-c\+\+, mariadb:connector\/c): an
    # escaped character stays, anything else outside the unreserved set becomes "_"
    vendor, product = (re.sub(r"(\\[^a-z0-9])|[^a-z0-9_.\-]", lambda m: m.group(1) or "_", p.lower()) for p in parts)
    part = c.cpe_part or ("o" if c.type == "operating-system" else ("h" if c.type == "device" else "a"))
    v = (_snapshot_release(c) or c.properties.get("firmbom:upstream_version")
         or (upstream_version(c.version) if c.version else None))
    if v and product == "sqlite" and re.fullmatch(r"3\d{6}", v):
        # SQLite packages carry its numeric release (3410200 = 3.41.2.0); NVD lists 3.41.2
        major, minor, patch, build = v[0], int(v[1:3]), int(v[3:5]), int(v[5:7])
        v = f"{major}.{minor}.{patch}" + (f".{build}" if build else "")
    # CPE 2.3 formatted string: printable characters other than letters, digits, "_", "-" and "." are quoted with
    # a backslash ("1.0~rc1" -> "1.0\~rc1"); whitespace and control characters cannot be bound and become "_"
    ver = re.sub(r"[^\x21-\x7e]", "_", re.sub(r"([^A-Za-z0-9._\-\s])", r"\\\1", v)) if v else "*"
    update = "*"
    sp = _SERVICE_PACK.match(ver)
    if sp:
        # NVD keeps a service pack in the update field (qnx_neutrino_rtos:6.5.0:sp1), not in the version
        ver, update = sp.group(1), sp.group(2).lower()
    return f"cpe:2.3:{part}:{vendor}:{product}:{ver}:{update}:*:*:*:*:*:*"


_SERVICE_PACK = re.compile(r"^(\d+(?:\.\d+)+)[-_.]?(sp\d+)$", re.I)
