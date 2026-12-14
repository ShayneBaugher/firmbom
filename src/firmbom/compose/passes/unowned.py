"""Unowned code: files no sighting claimed, grouped into proprietary or unidentified components by build root, install root, plugin directory, firmware directory and application image."""

from __future__ import annotations
import json
import posixpath
import re
from functools import lru_cache
from pathlib import Path
from ...extract.identify import EXECUTABLE_FORMATS
from ...analyze.rules.index import oss_signature_names as _oss_signature_names
from ...model import (ORIGIN_OSS, ORIGIN_PROPRIETARY, ORIGIN_UNKNOWN, Candidate, Evidence, Node)
from ...core.names import (base_name as _base, norm as _norm, hint_in_name)
from ...core.versions import (SO_RELEASE as _SO_RELEASE, major_in_name_release as _major_in_name_release,
                             release_named as _release_named, filename_version, upstream_version)
from ..comp import _Comp
from ..passes.releases import (_MULTIARCH_DIR,
                              _PERL_XS_PATH)


DATA = Path(__file__).resolve().parents[2] / "data"


VENDOR_DIR = re.compile(r"^/(opt|usr/local|app|apps|usr/share/[^/]+/bin|home/[^/]+)/([^/]+)/")


LIB_EXT = re.compile(r"(\.so(\.\d+)*|\.a|\.dll|\.dylib|\.ko|\.exe)$", re.I)


PKG_STATE_DIR = re.compile(r"^/(usr/lib/opkg|var/lib/opkg|var/lib/dpkg|var/lib/rpm|usr/lib/sysimage/rpm|lib/apk|"
                           r"var/lib/apk|etc/apk|var/lib/pacman|var/db/pkg|var/cache)/")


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


_EXEC_FMTS = frozenset({"elf", "pe", "mz", "macho", "macho-fat", "coff"})


_PERL_AUTO_DIR = re.compile(r"/auto/(.+)/[^/]+\.so$")


_LANG_RUNTIME_SRCS = frozenset({"rust", "rustc", "go", "golang", "ghc", "ocaml", "swift", "dmd", "ldc"})


# ... whose own tools the toolchain's source tree builds (Ubuntu's cargo comes from the rustc source package)
_LANG_RUNTIME_TOOLS = frozenset({"cargo", "rustdoc", "rustfmt", "cargo-fmt", "clippy-driver", "cargo-clippy",
                                 "gofmt", "ghc-pkg", "haddock", "hsc2hs", "runghc", "runhaskell", "ocamlc", "ocamlopt",
                                 "ocamlrun", "swiftc", "rdmd", "ldc2", "ldmd2"})


_PLATFORM_DIRS = frozenset({"linux", "darwin", "macos", "windows", "win32", "win64", "freebsd", "netbsd", "openbsd",
                            "android", "ios", "fuchsia", "wasi", "baremetal", "solaris", "aix", "haiku"})


_COMMUNITY_HOLDER = re.compile(r"(?i)\b(?:developers|contributors|authors|community)\b|^the [\w .+-]+ project$")


_GHC_LIBRARY = re.compile(r"^libHS(?P<pkg>[A-Za-z][\w-]*?)-(?P<version>\d+(?:\.\d+)*)-[A-Za-z0-9]{16,24}(?:-[\w-]+?)?"
                          r"-ghc\d+(?:\.\d+)*\.so$")


# (packed after an argument's name or help, never after a user agent's "/": "ureq/3.5.1Unexpected bytes ...")
_BARE_RELEASE = re.compile(r"([1-9]?\d\.\d{1,3}\.\d{1,3})(?:\.dirty)?")


_RELEASE_IN_DIR = re.compile(r"\d+(?:\.\d+)*")


_LIB_NAME = re.compile(r"lib[a-z][\w+-]{1,40}")


def _build_dir_version(v: str) -> str | None:
    """Upstream release of a Debian source directory version: "2.58.0+dfsg" -> "2.58.0" (and of an unpacked
    source tarball named "<name>-<version>-src": "upx-5.0.2-src" -> "5.0.2")."""
    v = re.sub(r"[-_.](?:src|source|sources|orig|dist)$", "", re.split(r"[+~]", upstream_version(v))[0], flags=re.I)
    # a commit hash ("svxlink-8b7fdf7c...") or a name part that starts with a digit ("indi-3rdparty-2.1.3"
    # read as source "indi" at "3rdparty-2.1.3") is no release
    if re.fullmatch(r"[0-9a-f]{12,40}", v) and re.search(r"[a-f]", v) or re.match(r"\d+[a-z]{3,}", v, re.I):
        return None
    return v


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


# <lib dir>/<project>/<x.y.z>: a plugin directory named by the project's release
# directories where a language runtime loads separately released modules from: Lua's C module path, Python's
# site-packages, Perl's vendor/site trees (PHP's extension directory mostly holds PHP's own extensions)
_XORG_DRIVER = re.compile(r"/xorg/modules/(drivers|input)/([a-z0-9]+)_drv\.so$")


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


_LUA_SUBMODULE = re.compile(r"(?:^|/)lib(?:64)?/lua(?:/\d+\.\d+)?/([A-Za-z][\w-]*)/(?:[\w-]+/)*[\w-]+\.so$")


_RELEASE_DIR = re.compile(r"(?:^|/)(?:usr/)?(?:local/)?lib(?:32|64|exec)?/([A-Za-z][\w+.-]*?)/(\d+\.\d+\.\d+)$")


_LIB_PROJECT_BIN = re.compile(r"(?:^|/)lib(?:32|64|exec)?/([A-Za-z][\w+.-]*)/s?bin/[^/]+$")


_NOT_PROJECT_DIRS = frozenset({"modules", "firmware", "debug", "python", "perl", "perl5", "ruby", "node_modules"})


_SO_NAME_RELEASE = re.compile(r"^lib[A-Za-z0-9_+]+?-(\d+\.\d+(?:\.\d+){0,2})(?:[-.][\w.~+-]*)?\.so$")


# a known project's dynamic loader installed under the project's release (ld-uClibc-1.0.31.so) beside its
# libraries (libuClibc-1.0.31.so) states the same release, so it must not veto the group's release
_LOADER_RELEASE = re.compile(r"^ld-[A-Za-z0-9_+]+-(\d+\.\d+(?:\.\d+){0,2})\.so$")


_DWZ_PACKAGE = re.compile(r"/usr/lib/debug/\.dwz/[^/]+/([a-z0-9][a-z0-9+.-]+)\.debug$")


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


@lru_cache(maxsize=1)
def _known_project_names() -> frozenset[str]:
    """Normalized names and ids of the signature database's projects."""
    from ...analyze.rules.index import get_database
    return frozenset(_norm(x) for s in get_database().signatures.values() for x in (s.name, s.id))


@lru_cache(maxsize=1)
def _perl_xs_dists() -> dict[str, str]:
    """Perl XS module -> its CPAN distribution, for modules whose $VERSION is the distribution's release
    (data/perl_xs_dists.json)."""
    return {k: v for k, v in json.loads((DATA / "perl_xs_dists.json").read_text(encoding="utf-8")).items()
            if not k.startswith("_comment")}


def _perl_xs_dist_modules(nodes, label: str) -> list:
    """The files of a group whose modules the table gives to distribution ``label``, when every file of the group
    is the XS file of such a module or of a sub-module of one (Encode::CN under Encode, grouped with it by their
    one RPM build); empty otherwise. Only the listed modules' files state the distribution's release."""
    dists = _perl_xs_dists()
    listed = {mod for mod, d in dists.items() if d == label}
    direct = []
    for x in nodes:
        m = _PERL_XS_PATH.search(x.path)
        if not m:
            return []
        mod = m.group(0)[len("/auto/"):].rsplit("/", 1)[0].replace("/", "::")
        if mod in listed:
            direct.append(x)
        elif not any(mod.startswith(p + "::") for p in listed):
            return []
    return direct


@lru_cache(maxsize=1)
def _py_imports() -> dict[str, str]:
    """Python import name -> distribution name, where they differ (data/py_imports.json)."""
    return {k: v for k, v in json.loads((DATA / "py_imports.json").read_text(encoding="utf-8")).items()
            if not k.startswith("_comment")}


class UnownedCode:
    """`Composer` methods that group the code no component owns (moved unchanged)."""

    # -------------------------------------------------------------- proprietary
    def _proprietary(self) -> None:
        try:
            from ...analyze.licenses import copyright_holders, detect_licenses, is_organization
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
            self._propose_group(
                copyright_holders,
                detect_licenses,
                is_organization,
                kind,
                label,
                nodes,
                roots,
                seen_sha,
            )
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
            from ...analyze.raw_arch import identify_code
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
        from ...analyze.detectors.binary_meta import module_kind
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
            from ...analyze.rules.index import get_database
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
                # a module whose $VERSION is its distribution's release is named by the distribution
                # (List::Util is Scalar-List-Utils, Cwd is PathTools; data/perl_xs_dists.json)
                return ("file", _perl_xs_dists().get(mod, mod))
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
            from ...analyze.rules.index import get_database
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
        from ...analyze.rules.index import get_database
        sigs = [s for s in get_database().signatures.values() if _norm(s.name) == _norm(label)
                or _norm(s.id.replace("_", "-")) == _norm(label)]
        return any(hint_in_name(h, lib) for s in sigs for h in s.file_hints for lib in needed)
