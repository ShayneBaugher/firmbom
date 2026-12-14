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
                    dist_mods = _perl_xs_dist_modules(nodes, label)
                    if dist_mods:
                        # the distribution's XS modules (Filter's Filter::Util::Call, Filter::tee, ...): their one
                        # XS_VERSION, when they agree, is the distribution's release
                        vs = {self._perl_xs_version(x) for x in dist_mods}
                        if len(vs) == 1 and None not in vs:
                            version = vs.pop()
                            xs_version = (dist_mods[0].path, version)
                    elif version is None and (len({m.group(1) for x in nodes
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
            from ...analyze.detectors.build_paths import TOOLCHAIN_RUNTIME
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
            if xs_version and version == xs_version[1] and _perl_xs_dist_modules(nodes, label):
                # a listed module's file path names it and its XS_VERSION is its distribution's release
                ev.append(Evidence("perl-xs-dist", f"Perl XS module of the {label} distribution (by its auto/ path); "
                                   "its XS_VERSION, which perl checks at load, is the distribution's release",
                                   location=xs_version[0], quote=xs_version[1], confidence=0.85))
            elif xs_version and version == xs_version[1]:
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
