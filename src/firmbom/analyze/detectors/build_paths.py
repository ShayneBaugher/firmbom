"""Source packages named by build-system paths compiled into binaries.

``__FILE__`` in assertions and log calls, and debug info, keep the directory the build system unpacked a
package into, which names the package and its exact version:

* Yocto/OpenEmbedded: ``/usr/src/debug/<recipe>/<PV>-r<PR>/...`` (the debug prefix map),
  ``tmp/work/<arch>/<recipe>/<PV>-r<PR>/...`` and ``tmp/work-shared/<recipe>-<PV>-r<PR>/...``;
* Buildroot: ``output/build/<package>-<version>/...``;
* OpenWrt: ``build_dir/target-<arch>_<libc>/<package>-<version>/...``.

Framework layouts (Zephyr's kernel and west modules, ESP-IDF components in ``firmware_meta``) name a component
by where a compiled source sits in the framework's tree; see ``zephyr_layout``.

A package that matches a signature entry merges into that component (same group); others are reported
under their build name with unknown origin. Native/host tool directories are ignored.
"""

from __future__ import annotations

import mmap
import re

from ...model import ORIGIN_UNKNOWN, Candidate, Evidence
from ..rules.index import get_database
from ._util import item

MAX_FILE = 512 << 20
MIN_FILE = 512
EXEC_FORMATS = ("elf", "pe", "mz", "macho", "macho-fat", "coff")
_NAME = rb"([A-Za-z0-9][A-Za-z0-9_.+-]{0,63}?)"
_PV = rb"(\d[A-Za-z0-9_.+~]{0,80}?)"
_PVD = rb"(\d[A-Za-z0-9_.+~-]{0,80}?)"  # Buildroot/OpenWrt versions may hold dashes ("2023-02-25-498f6e26")
_PR = rb"-r\d{1,3}(?:\.\d{1,3})?/"
PATTERNS = (
    # PR was dropped from the debug prefix in Yocto 4.3+ ("/usr/src/debug/openssl/3.5.9/")
    ("yocto", b"/usr/src/debug/", re.compile(rb"/usr/src/debug/" + _NAME + rb"/" + _PV + rb"(?:-r\d{1,3}(?:\.\d{1,3})?)?/")),
    ("yocto", b"/work/", re.compile(rb"/tmp(?:-[\w-]{1,40})?/work/[\w.+-]{1,80}/" + _NAME + rb"/" + _PV + _PR)),
    ("yocto", b"/work-shared/", re.compile(rb"/work-shared/" + _NAME + rb"-" + _PV + _PR)),
    ("buildroot", b"/output/build/", re.compile(rb"/output/build/" + _NAME + rb"-" + _PVD + rb"/")),
    # (a -ffile-prefix-map flag ends the directory with "=": "target-x86_64_musl/chicken-5.2.0=chicken-5.2.0")
    ("openwrt", b"/build_dir/target-", re.compile(rb"/build_dir/target-[\w.-]{1,80}/(?:[\w.+-]{1,80}/)?" + _NAME + rb"-" + _PVD + rb"[/=]")),
    # Alpine abuild: /home/buildozer/aports/<repo>/<aport>/src/<unpacked tarball dir>/ ("spdlog-1.15.3",
    # "libubox-2024.03.29~eb9bcb64"; the aport's own name is stripped first: "rtl_433-25.02" is 25.02, "SDL3-3.2.16"
    # 3.2.16; any other directory is an extra source the aport unpacks: nginx's "array-var-nginx-module-0.06")
    ("alpine", b"/aports/", re.compile(rb"/aports/(?:main|community|testing)/([a-z0-9][\w+.-]{0,63})/src/"
                                       rb"(?:(?i:\1)[-_])?v?(\d[A-Za-z0-9_.+~-]{0,80}?)(?=/)")),
)
# distribution build directories name the distribution's source package: only a project a signature knows is
# reported from them (every other binary's own package is the unattributed group's business)
_SIG_ONLY = frozenset({"alpine"})
_OWRT_HOST = re.compile(rb"/build_dir/target-[\w.-]{1,80}/host/")
_TOOL = re.compile(r"(?:-native|-cross(?:-[\w-]+)?|-crosssdk(?:-[\w-]+)?)$|^(?:nativesdk-|host-)")
_TRIM = re.compile(r"[.+~_-]+$")
# C runtime start files and compiler support code are linked into every program: they say how a binary was
# built, not what ships in it (the runtime libraries themselves are packages of their own)
TOOLCHAIN_RUNTIME = frozenset({"libgcc", "libgcc-initial", "gcc", "gcc-runtime", "gcc-sanitizers", "glibc",
                               "glibc-initial", "musl", "uclibc-ng", "uclibc", "newlib", "libssp", "compiler-rt",
                               "binutils", "toolchain", "gcc-final", "gcc-initial"})
# build names whose component is reported under another identity
ALIASES = {"libstd-rs": ("rust-std", "rust:std", "The Rust Project", "MIT OR Apache-2.0")}


def build_paths(buf) -> set[tuple[str, str, str, str]]:
    """{(system, package, version, matched path)} in ``buf``."""
    out: set[tuple[str, str, str, str]] = set()
    for system, lit, rx in PATTERNS:
        if buf.find(lit) < 0:
            continue
        for m in rx.finditer(buf):
            name, version = m.group(1).decode(), _TRIM.sub("", m.group(2).decode())
            if system == "openwrt" and _OWRT_HOST.match(m.group(0)):
                # build_dir/target-<arch>/host/ holds host tools built for the target's toolchain, not the
                # binary's own package; Rust's std sources staged there are the std library compiled in
                if name.lower() != "rustc":
                    continue
                name, version = "libstd-rs", re.sub(r"-src$", "", version)
            if system in _SIG_ONLY:
                version = _TRIM.sub("", re.split(r"[+~]", version)[0])
                # a source tarball's directory says so ("PDAL-2.8.4-src"): the release is 2.8.4
                version = re.sub(r"[-_.](?:src|source)$", "", version, flags=re.IGNORECASE)
                if re.fullmatch(r"[0-9a-f]{7,64}", version) and not version.isdigit():
                    continue  # a commit snapshot ("apk-polkit-rs-6bc6b972..."), not a release
            if _TOOL.search(name) or not version:
                continue
            # a GitHub tag tarball unpacks to "<repo>-<tag>", and a tag named after the project doubles the name
            # (OpenWrt's "cryptodev-linux-cryptodev-linux-1.12"): the package is the repository
            half = len(name) // 2
            if len(name) % 2 and name[half] == "-" and name[:half] == name[half + 1:]:
                name = name[:half]
            out.add((system, name, version, m.group(0).decode("ascii", "replace")))
    return out


_SRC_ENDS = (b".c\x00", b".cc\x00", b".cpp\x00", b".cxx\x00", b".rs\x00", b".go\x00", b".S\x00")
# (a patch release may follow: ntp's "4.2.8p17", OpenSSH's "9.6p1")
_VENDORED_SEG = re.compile(r"^([A-Za-z][A-Za-z0-9+_.-]{0,40}?)([-_])v?(\d{1,4}(?:[._]\d{1,5}){1,3}(?:[a-z]|p\d{1,3})?)$")
# a project whose releases are whole numbers ("kmod-32"): only for projects whose signature's release_form says so
_VENDORED_BARE = re.compile(r"^([A-Za-z][A-Za-z0-9+_.-]{0,40}?)-v?(\d{1,4})$")
MAX_SRC_HITS = 20000
_CARGO_REGISTRY = re.compile(rb"/registry/src/[\w.-]+-[0-9a-f]{16}/")
_CARGO_INDEX_DIR = re.compile(r"^(?:index\.crates\.io|github\.com|[\w.-]+\.(?:com|io|org|net))-[0-9a-f]{16}$")


_PREFIX_MAPPED = re.compile(r"^([A-Za-z][A-Za-z0-9_.+-]{0,63}?)-(\d[A-Za-z0-9_.+~-]{0,80})$")
KERNEL_NAMES = frozenset({"linux", "kernel", "linux-stable", "linux-yocto"})

# Zephyr's west layout, as a compiled source path states it (NUL-terminated strings, compiled sources only). A west
# workspace holds the kernel tree "zephyr/" beside "modules/<group>/<name>/" (west.yml's default paths), under any
# top directory; Zephyr's build maps that directory to "WEST_TOPDIR" and the kernel tree to "ZEPHYR_BASE"
# (-fmacro-prefix-map), so __FILE__ strings read "WEST_TOPDIR/modules/fs/littlefs/lfs.c" or
# "ZEPHYR_BASE/kernel/sched.c", and debug info keeps the absolute "<top>/zephyr/kernel/sched.c". A workspace may
# also be named by its release ("<top>/zephyr/<X.Y.Z>/zephyr/kernel/x.c", "<top>/zephyr/<X.Y.Z>/modules/...").
# "<...>/zephyr/<kernel dir>/x.c" is the kernel; "<...>/modules/<group>/<name>/x.c" (or "modules/<name>/x.c") is
# a west module. The HAL vendor trees (modules/hal/<vendor>) are the modules hal_<vendor>; CMSIS keeps its own name.
# Include directories are not compiled, so they say nothing.
_SRC_TAIL = rb"[^\x00]{0,300}?\.(?:c|cc|cpp|S)\x00"
_ZEPHYR_TREE = rb"(?:include|kernel|arch|subsys|drivers|lib|samples|boards|soc|cmake|misc)/"
_ZEPHYR_KERNEL = re.compile(rb"(?:ZEPHYR_BASE|/zephyr(?:/(\d+\.\d+\.\d+)/zephyr)?)/" + _ZEPHYR_TREE + _SRC_TAIL)
_ZEPHYR_MODULE = re.compile(rb"(WEST_TOPDIR|/zephyr(?:/\d+\.\d+\.\d+)?|/[\w.+-]{1,64})/modules/"
                            rb"(?:(hal|fs|lib|debug|crypto|tee|net|audio)/)?([A-Za-z][\w.+-]{1,40})/" + _SRC_TAIL)
# the kernel's release as the image states it: the boot banner ("*** Booting Zephyr OS build v3.7.2 ***") or the
# shell's "kernel version" command, whose format string sits beside KERNEL_VERSION_STRING ("3.7.2")
_ZEPHYR_BANNER = re.compile(rb"Booting Zephyr OS build (?:zephyr-)?v?(\d+\.\d+\.\d+(?:-rc\d+)?)(?=[\s*\x00]|$)")
_ZEPHYR_VERSION_FMT = b"Zephyr version %s"
_ZEPHYR_VERSION_FMT_RX = re.compile(rb"(?<=\x00)Zephyr version %s(?:\r?\n)?\x00")
_ZEPHYR_VERSION_LIT = re.compile(rb"(?<=\x00)v?(\d+\.\d+\.\d+(?:-rc\d+)?)\x00")
NEAR_FMT = 64
# strings only Zephyr's kernel prints (its fatal error handler): with the version command, an image without the boot
# banner (CONFIG_BOOT_BANNER=n) and without source paths is still Zephyr
_ZEPHYR_MARKERS = (b">>> ZEPHYR FATAL ERROR", b"Booting Zephyr OS build")


def zephyr_image_version(buf) -> tuple[str, str] | None:
    """(release, quote) the image states for the Zephyr kernel, or None: the boot banner, else a version literal
    within NEAR_FMT bytes of the shell's "Zephyr version %s" format string (exactly one distinct literal)."""
    m = _ZEPHYR_BANNER.search(buf) if buf.find(b"Booting Zephyr OS build") >= 0 else None
    if m:
        return m.group(1).decode("ascii"), m.group(0)[:120].decode("ascii", "replace")
    pos = buf.find(_ZEPHYR_VERSION_FMT)
    if pos < 0:
        return None
    fm = _ZEPHYR_VERSION_FMT_RX.search(buf, max(0, pos - 1))
    if fm is None or fm.start() != pos:
        return None  # the words inside some other string, not the version command's format string
    lo = max(0, pos - NEAR_FMT)
    window = bytes(buf[lo:fm.end() + NEAR_FMT])
    found = {v.group(1).decode("ascii") for v in _ZEPHYR_VERSION_LIT.finditer(window)}
    if len(found) != 1:
        return None
    v = found.pop()
    return v.lstrip("v"), f"Zephyr version %s ... {v}"


def zephyr_layout(buf) -> set[tuple[str, str, str, str]]:
    """{(kind, name, version, matched path)}: ("zephyr-kernel", "zephyr", X.Y.Z, ...), ("zephyr-module", name, "",
    ...), and ("zephyr-version", "zephyr", X.Y.Z, ...) for an image that names no source path but carries the
    kernel's version command and another string only Zephyr prints."""
    out: set[tuple[str, str, str, str]] = set()
    if not any(buf.find(k) >= 0 for k in (b"/zephyr/", b"ZEPHYR_BASE/", b"WEST_TOPDIR/", _ZEPHYR_VERSION_FMT,
                                           b"Booting Zephyr OS build")):
        return out
    stated = zephyr_image_version(buf)
    kernel = []
    for m in _ZEPHYR_KERNEL.finditer(buf):
        kernel.append((m.group(1).decode("ascii") if m.group(1) else "", m.group(0)[:200].decode("ascii", "replace")))
    if kernel:
        # the image's own statement first; a release-named workspace directory when the image states none
        path_versions = {v for v, _q in kernel if v}
        version = stated[0] if stated else (path_versions.pop() if len(path_versions) == 1 else "")
        for _v, quote in kernel:
            out.add(("zephyr-kernel", "zephyr", version, quote))
    zephyr = bool(kernel) or stated is not None or buf.find(b"Booting Zephyr OS build") >= 0
    if buf.find(b"/modules/") >= 0:
        for m in _ZEPHYR_MODULE.finditer(buf):
            top, group, name = m.group(1), m.group(2), m.group(3).decode("ascii")
            # "<top>/modules/<name>/" is a west module only in a Zephyr image: any other project may have a
            # "modules" directory (httpd's modules/ssl/mod_ssl.c); WEST_TOPDIR and a "zephyr" top say so themselves
            if not (zephyr or top == b"WEST_TOPDIR" or top.startswith(b"/zephyr")):
                continue
            if group == b"hal" and name.lower() != "cmsis":
                name = "hal_" + name
            out.add(("zephyr-module", name, "", m.group(0)[:200].decode("ascii", "replace")))
    if not kernel and stated is not None and buf.find(_ZEPHYR_VERSION_FMT) >= 0 \
            and any(buf.find(k) >= 0 for k in _ZEPHYR_MARKERS):
        out.add(("zephyr-version", "zephyr", stated[0], stated[1]))
    return out


def _framework_candidate(idx, kind: str, name: str, version: str, rec: dict) -> Candidate:
    """A framework component named by its own source layout: the kernel, or a west module compiled into the image."""
    sig = idx.get(name.lower())
    if kind == "zephyr-version":
        ev = [Evidence("firmware:zephyr-version", "Zephyr kernel version string beside its version command, with "
                       "the kernel's own fatal-error or boot messages", rec["loc"], rec["quote"][:200], 0.8)]
    else:
        ev = [Evidence(f"framework-layout:{kind}", "framework source path compiled into the binary", rec["loc"],
                       rec["quote"][:200], 0.8)]
    props = {"firmbom:embedded": "true", "firmbom:build_system": "zephyr"}
    if sig is not None:
        return Candidate(name=sig.name, version=version or None, type=sig.type, supplier=sig.supplier,
                         origin=sig.origin, licenses=[sig.license] if sig.license else [], purl_type=sig.purl_type,
                         cpe=sig.cpe, files=sorted(rec["files"]), group_key=f"sig:{sig.id}", owns_files=False,
                         properties=props, description=sig.title, evidence=ev)
    kernel = kind in ("zephyr-kernel", "zephyr-version")
    return Candidate(name=name, version=version or None, type="framework" if kernel else "library",
                     supplier="Linux Foundation" if kernel else None, origin="open-source",
                     licenses=["Apache-2.0"] if kernel else [], purl_type="generic", files=sorted(rec["files"]),
                     group_key=f"framework:{name.lower()}", owns_files=False, properties=props, evidence=ev)


def vendored_dirs(buf, names, kernels=KERNEL_NAMES, bare=frozenset()) -> set[tuple[str, str, str, str]]:
    """Source trees unpacked as ``<project>-<version>/`` (or ``boost_1_66_0``) anywhere in a build path, for
    projects in ``names``: {("vendored", project, version, path)}; and relative paths that start at a
    ``<pkg>-<version>/`` directory (a build prefix map), for any package: {("prefix-map", ...)}. Only paths of
    compiled sources count (a header path says what was included, not what was compiled in). Projects in
    ``bare`` number their releases with one whole number ("kmod-32")."""
    out: set[tuple[str, str, str, str]] = set()
    hits = 0
    for end in _SRC_ENDS:
        pos = buf.find(end)
        while pos >= 0 and hits < MAX_SRC_HITS:
            hits += 1
            nul = buf.rfind(b"\x00", max(0, pos - 512), pos)
            whole = nul >= 0 or pos <= 512  # the string's start is known
            start = nul + 1 if nul >= 0 else max(0, pos - 512)
            raw = bytes(buf[start:pos + len(end) - 1])
            pos = buf.find(end, pos + len(end))
            try:
                text = raw.decode("ascii")
            except UnicodeDecodeError:
                continue
            segs = re.split(r"[/\\]", text)
            if whole and len(segs) > 1 and segs[0]:
                # -ffile-prefix-map=<build dir>=<pkg>-<version> (OpenWrt): the path starts at the package dir
                m = _PREFIX_MAPPED.match(segs[0])
                # (a bare short number is a module directory, not a release: guile's "ice-9/eval.go")
                if m and not _TOOL.search(m.group(1)) and m.group(1).lower() not in kernels \
                        and not re.fullmatch(r"\d{1,3}", m.group(2)):
                    out.add(("prefix-map", m.group(1), _TRIM.sub("", m.group(2)), text[:200]))
            for i, seg in enumerate(segs[:-1]):
                m = _VENDORED_SEG.match(seg)
                if m is None:
                    b = _VENDORED_BARE.match(seg) if bare else None
                    if b is not None and b.group(1).lower() in bare and "include" not in segs[:i]:
                        out.add(("vendored", b.group(1), b.group(2), text[:200]))
                    continue
                if m.group(1).lower() not in names:
                    continue
                if "include" in segs[:i]:
                    # an installed header directory ("/usr/include/glib-2.0/gobject/gobjectnotifyqueue.c" is a
                    # source file glib installs for inclusion): an API series, not an unpacked release
                    continue
                if (i > 0 and _CARGO_INDEX_DIR.match(segs[i - 1])) or text.endswith(".rs") or "cargo_home" in segs[:i]:
                    # (or a Rust source file, or Yocto's vendored crates "cargo_home/bitbake/openssl-0.10.63/":
                    # the openssl crate, not OpenSSL)
                    # a crate in Cargo's registry (".../registry/src/index.crates.io-<hash>/bzip2-0.5.0/"): the
                    # Rust crate of that name, which the crate-path detector reports, not the C project
                    # (a C tree inside the crate, "bzip2-sys-0.1.11+1.0.8/bzip2-1.0.8/", still is)
                    continue
                version = m.group(3).replace("_", ".") if m.group(2) == "_" else m.group(3)
                out.add(("vendored", m.group(1), version, text[:200]))
    return out


def _vendored_names(idx: dict) -> frozenset[str]:
    """Signature projects a vendored source directory may name: not kernels (out-of-tree modules carry the
    kernel tree's path) and not toolchains or C runtimes."""
    return frozenset(k for k, sig in idx.items()
                     if sig.type not in ("operating-system",) and getattr(sig, "category", "") != "toolchain"
                     and k not in TOOLCHAIN_RUNTIME and len(k) >= 3)


def _sig_index() -> dict[str, object]:
    idx: dict[str, object] = {}
    for sid, sig in sorted(get_database().signatures.items()):
        for key in (sig.name, sid, sid.replace("_", "-")):
            idx.setdefault(key.lower(), sig)
    # a source directory may spell a dashed name without its dashes ("dbusglib-0.100.2/" is dbus-glib), when no
    # other project has that name
    for sid, sig in sorted(get_database().signatures.items()):
        if "-" in sig.name:
            idx.setdefault(sig.name.replace("-", "").lower(), sig)
    return idx


def _bare_names(idx: dict, names: frozenset[str]) -> frozenset[str]:
    """Projects of ``names`` whose releases are one whole number (their signature's release_form says "32")."""
    return frozenset(k for k in names if getattr(idx[k], "release_form", None) is not None
                     and idx[k].release_form.fullmatch("32"))


def _named_for(sig, paths: list[str]) -> bool:
    """A file of ``paths`` is named as one of ``sig``'s: a member pattern, a file hint or the project's name."""
    from ...core.names import hint_in_name
    for p in paths:
        parts = p.split("/")
        base = parts[-1].lower()
        if any(rx.fullmatch("/".join(parts[-(rx.pattern.count("/") + 1):])) for rx in sig.members) \
                or any(hint_in_name(h, base) for h in sig.file_hints) or hint_in_name(sig.name, base):
            return True
    return False


def _lib_stem(name: str) -> str:
    """libwebsockets.so.19 -> websockets; libwebsockets -> websockets; zlib -> zlib."""
    s = name.lower().split(".so", 1)[0]
    return s[3:] if s.startswith("lib") and len(s) > 3 else s


def detect_build_paths(view, facts) -> list[Candidate]:
    found: dict[tuple[str, str], dict] = {}
    framework: dict[tuple[str, str, str], dict] = {}
    idx = _sig_index()
    vnames = _vendored_names(idx)
    bare = _bare_names(idx, vnames)
    for sha, nodes in sorted(view.unique_leaf_files().items()):
        with item(facts, nodes[0].path):
            node = nodes[0]
            size = node.size or 0
            if not MIN_FILE <= size <= MAX_FILE:
                continue
            if node.fmt not in EXEC_FORMATS and not (node.fmt in (None, "data") and node.root is None):
                continue
            try:
                with open(view.blob_path(node), "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    hits = build_paths(mm) | vendored_dirs(mm, vnames, bare=bare)
                    # a Rust program's relative C paths ("xz-5.2/src/liblzma/common/common.c") are a -sys crate's
                    # bundled sources, compiled relative to the crate: vendored, not the program's own package
                    if any(h[0] == "prefix-map" for h in hits) and _CARGO_REGISTRY.search(mm):
                        hits = {("vendored", *h[1:]) if h[0] == "prefix-map" else h for h in hits}
                    for kind, name, version, quote in zephyr_layout(mm):
                        rec = framework.setdefault((kind, name, version), {"files": set(), "quote": quote,
                                                                           "loc": node.path})
                        rec["files"].update(n.path for n in nodes)
            except (OSError, ValueError):
                continue
            hits = {h for h in hits if h[1].lower() not in TOOLCHAIN_RUNTIME}
            if node.fmt == "elf" and any(h[0] in ("prefix-map", "vendored") for h in hits):
                # a project whose shared library the binary links (ttyd needs libwebsockets.so.19): its source
                # path came in through the library's headers and inline code, not a copy built into the binary
                linked = {_lib_stem(n) for n in (facts.elf(node) or {}).get("needed") or ()}
                hits = {h for h in hits if h[0] not in ("prefix-map", "vendored") or _lib_stem(h[1]) not in linked}
            # the binary's own recipe: the only one named in it that is not a runtime linked into everything (a
            # vendored source tree is a copy inside some other project's build, never the binary's own package)
            # (counted before the distribution's unknown packages are dropped: lite-xl's program holding SDL3
            # objects built in aports' sdl3 is lite-xl's build, with SDL3 compiled in)
            own = {h[1] for h in hits if h[1].lower() not in ALIASES and h[0] != "vendored"}
            hits = {h for h in hits if h[0] not in _SIG_ONLY or h[1].lower() in idx}
            for system, name, version, quote in sorted(hits):
                rec = found.setdefault((name, version), {"own": set(), "other": set(), "systems": set(),
                                                         "quote": quote, "loc": node.path})
                mine = own == {name} and system != "vendored"
                if mine and system in _SIG_ONLY:
                    # a distribution's build directory is also the path of a static library's objects linked into
                    # another package's program (lite-xl holds SDL3's): the file is the project's own only when
                    # its name is one of the project's
                    mine = _named_for(idx[name.lower()], [n.path for n in nodes])
                rec["own" if mine else "other"].update(n.path for n in nodes)
                rec["systems"].add(system)
    out: list[Candidate] = []
    for (name, version), rec in sorted(found.items()):
        for files, owner in ((rec["own"], True), (rec["other"], False)):
            if files:
                out.append(_build_candidate(idx, name, version, rec, sorted(files), owner))
    for (kind, name, version), rec in sorted(framework.items()):
        out.append(_framework_candidate(idx, kind, name, version, rec))
    return out


def _build_candidate(idx, name: str, version: str, rec: dict, files: list[str], own: bool) -> Candidate:
    """``own``: the files were built by this recipe (``firmbom:build_recipe`` lets the composer give them to
    the installed packages of that recipe); otherwise the recipe is linked into other packages' files."""
    props = {"firmbom:build_system": ", ".join(sorted(rec["systems"]))}
    if own:
        props["firmbom:build_recipe"] = name
    else:
        props["firmbom:embedded"] = "true"
    ev = [Evidence("build-path", "build-system source directory compiled into the binary", rec["loc"],
                   rec["quote"][:200], 0.85)]
    alias = ALIASES.get(name.lower())
    if alias is not None:
        return Candidate(name=alias[0], version=version, type="library", supplier=alias[2], origin="open-source",
                         licenses=[alias[3]], purl_type="generic", files=files, group_key=alias[1],
                         owns_files=False, properties=props, evidence=ev)
    sig = idx.get(name.lower())
    if sig is not None:
        return Candidate(name=sig.name, version=version, type=sig.type, supplier=sig.supplier, origin=sig.origin,
                         licenses=[sig.license] if sig.license else [], purl_type=sig.purl_type, cpe=sig.cpe,
                         files=files, group_key=f"sig:{sig.id}", owns_files=False, properties=props,
                         description=sig.title, evidence=ev)
    return Candidate(name=name, version=version, type="library", origin=ORIGIN_UNKNOWN, purl_type="generic",
                     files=files, group_key=f"build:{name.lower()}", owns_files=False, properties=props,
                     evidence=ev)


DETECTORS = [detect_build_paths]
