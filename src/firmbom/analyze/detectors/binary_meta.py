"""Components declared by metadata embedded in executables.

- Linux kernel modules (.modinfo: license, version, author)
- Go build info (main module + every dependency module, Go toolchain)
- Rust cargo-auditable dependency lists
- ELF .note.package (systemd/FDO packaging metadata)
- PE version resources (CompanyName, ProductName, FileVersion)
- Mach-O dylib identity and version
"""

from __future__ import annotations

import re
from typing import Any

from ...model import (ORIGIN_OSS, ORIGIN_PROPRIETARY, ORIGIN_UNKNOWN, YIELDS_NAME_ONLY, YIELDS_TO_IDENTIFIED,
                      Candidate, Evidence)
from ._util import item

GPL_COMPAT = {"gpl", "gpl v2", "gpl and additional rights", "dual bsd/gpl", "dual mit/gpl", "dual mpl/gpl",
              "gplv2", "gpl-2.0", "gpl-2.0-only", "gpl-2.0+"}

_OSS_WORDS = re.compile(r"\b(GPL|LGPL|BSD|MIT|Apache|MPL|ISC|zlib|Public Domain|OpenSSL)\b", re.I)
_PROPRIETARY_WORDS = re.compile(r"proprietary|commercial|closed|all rights reserved|confidential", re.I)

# PE companies whose binaries are open source projects' Windows builds are rare in firmware;
# a PE with a CompanyName is treated as that company's (proprietary unless an OSS licence string says otherwise).


def _origin_from_license(lic: str | None) -> str:
    if not lic:
        return ORIGIN_UNKNOWN
    from ._util import _expr_origin
    v = _expr_origin(lic)
    if v == ORIGIN_OSS and re.search(r"\||\bOR\b", lic, re.I):  # dual-licensed with an OSS choice
        return v
    if _PROPRIETARY_WORDS.search(lic):
        return ORIGIN_PROPRIETARY
    if _OSS_WORDS.search(lic):
        return ORIGIN_OSS
    return ORIGIN_UNKNOWN


def _first(d: dict[str, Any], key: str) -> str | None:
    v = d.get(key)
    if isinstance(v, list):
        return v[0] if v else None
    return v


def _module_name(ef: dict, path: str) -> str:
    return _first(ef.get("modinfo") or {}, "name") or path.rsplit("/", 1)[-1].removesuffix(".ko")


def module_kind(ef: dict, path: str) -> str:
    """How a kernel module is reported: "kernel" (built from the Linux tree: modinfo says ``intree=Y`` of a
    module the kernel's Makefiles build, or, for a kernel too old to say so, that series' Makefiles build a
    module of that name; or, on such a kernel, a GPL module that names neither author nor version),
    "versioned" (an out-of-tree module stating its own release: a component of its own), or "other" (an
    out-of-tree module with nothing naming its project: grouped with the image's other unattributed code)."""
    from ...core.kernel import INTREE_FLAG_SINCE, release_key as _release_key
    mi = ef.get("modinfo") or {}
    lic_l = (_first(mi, "license") or "").strip().lower()
    release = (_first(mi, "vermagic") or "").split(" ")[0] or None
    if built_by_kernel_tree(ef, path):
        return "kernel"
    # a kernel too old to mark its own modules: a GPL module naming neither author nor version is the kernel's
    flag_era = release is not None and _release_key(release) >= INTREE_FLAG_SINCE
    if not flag_era and lic_l in GPL_COMPAT and not _first(mi, "version") and not _first(mi, "author"):
        return "kernel"
    return "versioned" if _first(mi, "version") else "other"


def built_by_kernel_tree(ef: dict, path: str) -> bool:
    """A module the Linux tree's Makefiles build under this name (or a vendor's renamed copy of one), as
    opposed to one only presumed the kernel's for lack of an author or version on an old kernel."""
    from ...core.kernel import in_kernel_tree
    mi = ef.get("modinfo") or {}
    name = _module_name(ef, path)
    lic = _first(mi, "license")
    release = (_first(mi, "vermagic") or "").split(" ")[0] or None
    flagged = (_first(mi, "intree") or "").upper() == "Y"
    # a module under a proprietary licence is no kernel module, whatever its name (a vendor's gpio.ko); nor is
    # one with no licence at all (every module of the kernel's own declares one) unless it is installed where
    # the kernel's ``modules_install`` puts its own (MikroTik's lcd.ko and nf_conntrack_ipv4.ko on 5.6 sit
    # beside lib/modules/<release>/kernel/, unlicensed; its fat.ko, licence stripped, sits under it)
    owned = _origin_from_license(lic) != ORIGIN_PROPRIETARY and (
        bool((lic or "").strip()) or _KERNEL_INSTALL_DIR.search(path) is not None)
    if owned and in_kernel_tree(name, release, flagged):
        return True
    # a vendor's renamed copy of a mainline driver, built in its kernel tree (MikroTik's bridge2.ko, vxlan2.ko and
    # fp_usbnet.ko: intree=Y, mainline's BR_VERSION "2.3", VXLAN_VERSION "0.1" and usbnet's "22-Dec-2011")
    return owned and flagged and any(in_kernel_tree(n, release, True) for n in _renamed_from(name))


_KERNEL_INSTALL_DIR = re.compile(r"(?:^|/)lib/modules/[^/]+/kernel/")


def _renamed_from(name: str) -> list[str]:
    """Mainline names a renamed module copy may come from: a number appended (bridge2 -> bridge) or a short
    vendor prefix put in front (fp_usbnet -> usbnet)."""
    out = []
    m = re.fullmatch(r"([a-z][a-z_]*[a-z])\d+", name)
    if m and len(m.group(1)) >= 3:
        out.append(m.group(1))
    m = re.fullmatch(r"([a-z]{1,3})_([a-z][a-z0-9_]{2,})", name)
    if m and m.group(1) not in _KERNEL_PREFIXES:
        out.append(m.group(2))
    return out


# the kernel's own naming prefixes, not a vendor's (xt_tls is an xtables match, not a copy of net/tls's tls.ko)
_KERNEL_PREFIXES = {"xt", "nf", "ipt", "ebt", "br", "ip", "sch", "cls", "act", "em", "nft", "snd", "hid", "usb",
                    "dvb", "rc", "drm", "fb", "mtd", "nls", "ppp", "tcp", "udp", "af", "dm", "md", "zr"}


def detect_kernel_modules(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for sha, nodes in view.unique_leaf_files().items():
        with item(facts, nodes[0].path):
            node = nodes[0]
            if node.fmt != "elf":
                continue
            ef = facts.elf(node)
            if not ef or not ef.get("is_kernel_module"):
                continue
            mi = ef.get("modinfo") or {}
            lic = _first(mi, "license")
            name = _module_name(ef, node.path)
            version = _first(mi, "version")
            if version and not _RELEASE_LIKE.fullmatch(version.strip()):
                # a modinfo "version" that is a sentence ("backported from Linux (v5.5.19...) using backports ...") is
                # a note about the build, not this module's release
                version = None
            vermagic = _first(mi, "vermagic") or ""
            kver = vermagic.split(" ")[0] if vermagic else None
            intree = (_first(mi, "intree") or "").upper() == "Y"
            files = [n.path for n in nodes]
            ev = Evidence("elf:modinfo", f"kernel module {name}: license={lic!r} intree={intree}",
                          location=node.path, quote="; ".join(f"{k}={_first(mi, k)}" for k in ("license", "version", "author", "vermagic") if _first(mi, k))[:300],
                          confidence=0.9)
            lic_l = (lic or "").strip().lower()
            kind = module_kind(ef, node.path)
            if kind == "other":
                continue  # nothing names its project: the unattributed grouping reports it
            if kind == "kernel":
                # Part of the kernel tree: attribute to the Linux kernel.
                out.append(Candidate(name="linux_kernel", version=kver, type="operating-system", supplier="kernel.org",
                                     origin=ORIGIN_OSS, licenses=["GPL-2.0-only"], purl_type="generic", cpe="linux:linux_kernel",
                                     files=files, evidence=[ev], group_key="sig:linux_kernel", owns_files=False,
                                     properties={"firmbom:kernel_module": name}))
                continue
            origin = ORIGIN_OSS if lic_l in GPL_COMPAT else _origin_from_license(lic)
            if lic_l == "proprietary":
                origin = ORIGIN_PROPRIETARY
            author = _first(mi, "author")
            project = module_project(name, mi, lambda: view.read(node, _MAX_MODULE)) if version else None
            if project is not None:
                # an out-of-tree module whose project names it (Realtek's 8812au.ko is rtl8812au): the project's own
                # name and release, one component for all of its modules
                # (Realtek appends its Bluetooth coexistence module's version: "..._COEX20190910-0d02" is not the
                # driver's release)
                release = _COEX_TAIL.sub("", version.strip().removeprefix("v"))
                out.append(Candidate(name=project[0], version=release, type="library",
                                     supplier=project[1] or _clean_author(author), origin=origin,
                                     licenses=[lic] if lic else [], purl_type="generic", files=files, evidence=[ev],
                                     group_key=f"kmod:{project[0]}", owns_files=True,
                                     description=_first(mi, "description"),
                                     properties={"firmbom:kernel_module": name,
                                                 **({"firmbom:vermagic": vermagic} if vermagic else {})}))
                continue
            out.append(Candidate(name=f"kmod-{name}" if not name.startswith("kmod") else name, version=version, type="library",
                                 supplier=_clean_author(author), origin=origin, licenses=[lic] if lic else [],
                                 purl_type="generic", files=files, evidence=[ev], group_key=f"kmod:{name}", owns_files=True,
                                 description=_first(mi, "description"),
                                 properties={"firmbom:kernel_module": name, **({"firmbom:vermagic": vermagic} if vermagic else {})}))
    # the kernel release named by /lib/modules/<release>/ is read by detectors/kernel_layout.py (with the boot files
    # and the modules' vermagic), so a module directory is not a second, competing source here
    return out


# (up to 64 characters: Realtek's "v5.12.5.2-0-g70054197b.20210708_COEX20190509-6d6f" is one release)
_RELEASE_LIKE = re.compile(r"v?\d[\w.+~:-]{0,63}|[A-Za-z]{0,6}\d[\w.+~:-]{0,63}")
_COEX_TAIL = re.compile(r"_COEX\d{8}(?:-[0-9a-f]{2,12})?$")
_MAX_MODULE = 16 << 20  # how much of a module is searched for its source tree

_MODULE_PROJECTS: list[tuple[re.Pattern, dict[str, re.Pattern], str, str | None, re.Pattern | None]] | None = None


def _module_projects() -> list[tuple[re.Pattern, dict[str, re.Pattern], str, str | None, re.Pattern | None]]:
    """data/kernel_module_projects.json: (module name, modinfo fields, project name template, supplier, source
    tree pattern)."""
    global _MODULE_PROJECTS
    if _MODULE_PROJECTS is None:
        import json
        from pathlib import Path
        p = Path(__file__).resolve().parent.parent.parent / "data" / "kernel_module_projects.json"
        rows = json.loads(p.read_text(encoding="utf-8")).get("projects") or []
        _MODULE_PROJECTS = [(re.compile(r["module"]), {k: re.compile(v) for k, v in (r.get("modinfo") or {}).items()},
                             r["name"], r.get("supplier"),
                             re.compile(r["source_tree"].encode()) if r.get("source_tree") else None) for r in rows]
    return _MODULE_PROJECTS


def module_project(name: str, modinfo: dict[str, Any], read=None) -> tuple[str, str | None] | None:
    """(project name, supplier) of an out-of-tree module that data/kernel_module_projects.json names by its
    module name and modinfo fields; None for any other module. ``read`` returns the module's bytes, for the rows
    that name the project by the source tree its build paths state."""
    for module, fields, template, supplier, tree in _module_projects():
        if not (module.fullmatch(name) and all(rx.fullmatch((_first(modinfo, k) or "").strip())
                                               for k, rx in fields.items())):
            continue
        if tree is not None:
            found = tree.search(read()) if read is not None else None
            if found is None:
                continue
            template = template.replace("{tree}", found.group(1).decode("ascii", "replace").lower())
        return template.replace("{module}", name), supplier
    return None


def _clean_author(a: str | None) -> str | None:
    if not a:
        return None
    a = re.sub(r"<[^>]*>", "", a).strip().strip(",")
    return a[:120] or None


def detect_go_rust(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for sha, nodes in view.unique_leaf_files().items():
        with item(facts, nodes[0].path):
            node = nodes[0]
            if node.fmt != "elf":
                continue
            ef = facts.elf(node)
            if not ef:
                continue
            files = [n.path for n in nodes]
            gb = ef.get("go_buildinfo")
            if isinstance(gb, dict) and gb:
                gv = gb.get("go_version")
                if gv:
                    out.append(Candidate(name="golang-stdlib", version=str(gv).removeprefix("go"), type="library",
                                         supplier="The Go Authors", origin=ORIGIN_OSS, licenses=["BSD-3-Clause"],
                                         purl_type="golang", cpe="golang:go",
                                         files=files, group_key="go:stdlib", owns_files=False,
                                         evidence=[Evidence("elf:go-buildinfo", "Go toolchain version", node.path, f"go {gv}", 0.95)],
                                         properties={"firmbom:embedded": "true",
                                                     "firmbom:purl": f"pkg:golang/stdlib@{str(gv).removeprefix('go')}"}))
                settings = gb.get("settings") if isinstance(gb.get("settings"), dict) else {}
                main = gb.get("main") or {}
                if main.get("path") and main.get("path") != "command-line-arguments":
                    c = _go_mod(main, files, node.path, owns=True, typ="application")
                    for key, prop in _GO_VCS.items():
                        if settings.get(key):
                            c.properties[prop] = str(settings[key])[:100]
                    build = [f"{k}={settings[k]}" for k in _GO_BUILD_KEYS if settings.get(k)]
                    if build:
                        c.properties["firmbom:go_build"] = ", ".join(build)[:300]
                    if c.version is None:
                        stamped = _ldflags_release(main["path"], str(settings.get("-ldflags") or ""))
                        if stamped:
                            c.version = stamped[1]
                            c.properties["firmbom:version_basis"] = "go -ldflags -X of the main module"
                            c.evidence.append(Evidence("elf:go-buildinfo", "release the build stamped into the main "
                                                       "module's version variable", node.path, stamped[0][:200], 0.85))
                    if c.version is None:
                        var = _go_string_release(gb)
                        if var:
                            c.version = var.removeprefix("v")
                            c.properties["firmbom:version_basis"] = "go string variable holding a release"
                            c.evidence.append(Evidence("elf:go-string-var", "the one release-shaped string variable in "
                                                       "the program's initialised data", node.path, var, 0.75))
                    if c.version is None:
                        srcdir = _go_source_dir_release(facts, node, str(main["path"]))
                        if srcdir:
                            c.version = srcdir[1]
                            c.properties["firmbom:version_basis"] = "build directory"
                            c.evidence.append(Evidence("build-path", "the main module's unpacked release tarball "
                                                       "directory in the build's file paths", node.path,
                                                       srcdir[0][:200], 0.7))
                    out.append(c)
                for dep in gb.get("deps") or []:
                    if isinstance(dep, dict) and dep.get("path"):
                        out.append(_go_mod(dep, files, node.path, owns=False, typ="library"))
                if "boringcrypto" in str(settings.get("GOEXPERIMENT", "")):
                    # Go's BoringCrypto links BoringSSL's FIPS module into the binary
                    out.append(Candidate(name="boringssl", type="library", supplier="Google", origin=ORIGIN_OSS,
                                         licenses=["OpenSSL"], files=files, group_key="sig:boringssl", owns_files=False,
                                         evidence=[Evidence("elf:go-buildinfo", "Go built with GOEXPERIMENT=boringcrypto",
                                                            node.path, f"GOEXPERIMENT={settings['GOEXPERIMENT']}", 0.9)],
                                         properties={"firmbom:embedded": "true", "firmbom:fips_module": "BoringCrypto"}))
            has_deps = isinstance(gb, dict) and bool(gb.get("deps"))
            secs = set(ef.get("sections") or ())
            if not has_deps and (secs & {".gopclntab", ".note.go.buildid", ".go.buildinfo"} or gb):
                # no module list (pre-1.13, GOPATH or stripped build info): module-cache source paths in the
                # pclntab file table still name module@version
                out.extend(_go_paths(facts, node, files))
            for dep in ef.get("rust_deps") or []:
                if not isinstance(dep, dict) or not dep.get("name"):
                    continue
                if dep.get("root"):
                    # the package the binary was built from: the program itself (Go's main module)
                    registry = (dep.get("source") or "").startswith(("crates.io", "registry"))
                    version = dep.get("version") or None
                    if version in _PLACEHOLDER_CRATE_VERSIONS:
                        version = _source_tree_release(facts, node, dep["name"]) or version
                    out.append(Candidate(name=dep["name"], version=version, type="application",
                                         origin=ORIGIN_OSS if registry else ORIGIN_UNKNOWN, purl_type="cargo",
                                         files=files, group_key=f"cargo-root:{dep['name']}", owns_files=True,
                                         evidence=[Evidence("elf:cargo-auditable", "root package of the Rust dependency "
                                                            "list (.dep-v0): the program's own crate", node.path,
                                                            f"{dep['name']} {dep.get('version')}", 0.95)]))
                    continue
                out.append(Candidate(name=dep["name"], version=dep.get("version"), type="library",
                                     origin=ORIGIN_OSS if (dep.get("source") or "").startswith(("crates.io", "registry")) else ORIGIN_UNKNOWN,
                                     purl_type="cargo", files=files, group_key=f"cargo:{dep['name']}", owns_files=False,
                                     evidence=[Evidence("elf:cargo-auditable", "Rust dependency list (.dep-v0)", node.path,
                                                        f"{dep['name']} {dep.get('version')}", 0.95)],
                                     properties={"firmbom:embedded": "true"}))
    return out


# a crate that is not published keeps cargo's placeholder release ("version = \"0.0.0\"" in gnome-tour's and
# wluma's Cargo.toml); the project's release is then only in the name of the source tree it was built from
_PLACEHOLDER_CRATE_VERSIONS = frozenset({"0.0.0"})


def _source_tree_release(facts, node, crate: str) -> str | None:
    """The release in the name of the program's own unpacked source tree: the directory that holds its
    vendored crates or its build tree ("/aports/community/wluma/src/wluma-4.9.0/vendor/serde_yaml/src/de.rs",
    "gnome-tour-48.1/vendor/gtk4/src/..."); None unless exactly one release is named."""
    name = "[-_]".join(re.escape(p) for p in re.split(r"[-_]", crate))  # cargo treats - and _ alike
    rx = re.compile(rf"(?:^|/)(?i:{name})-v?(\d+(?:\.\d+){{1,3}})/(?:vendor|target|build|\.cargo)/")
    rels: set[str] = set()
    for _, s in facts.strings(node)[:200000]:
        if "/" in s:
            rels.update(m.group(1) for m in rx.finditer(s))
            if len(rels) > 1:
                return None
    return rels.pop() if rels else None


# -X 'github.com/docker/cli/cli/version.Version=27.3.1' (quotes as the go command records them)
_LDFLAGS_X = re.compile(r"""-X[= ]\\?["']?([\w.~/-]+)\.(\w*[Vv]ersion\w*|VERSION)=v?(\d+\.\d+(?:\.\d+)?(?:[-+][\w.]+)?)""")


def _ldflags_release(main_path: str, ldflags: str) -> tuple[str, str] | None:
    """The release a build set with -X in a version variable of the main module's own packages; one value only
    (a dependency's version variable, or two different values, say nothing about the program)."""
    found = {}
    for m in _LDFLAGS_X.finditer(ldflags):
        pkg = m.group(1)
        if pkg == main_path or pkg.startswith(main_path + "/") or (pkg == "main"):
            if not m.group(2).lower().startswith(("go", "api", "proto", "min", "kernel")):
                found.setdefault(m.group(3), m.group(0))
    return (next(iter(found.values())), next(iter(found))) if len(found) == 1 else None


# Zend module API number -> the PHP release series that defines it
_ZEND_API_PHP = {20060613: "5.2", 20090626: "5.3", 20100525: "5.4", 20121212: "5.5", 20131226: "5.6",
                 20151012: "7.0", 20160303: "7.1", 20170718: "7.2", 20180731: "7.3", 20190902: "7.4",
                 20200930: "8.0", 20210902: "8.1", 20220829: "8.2", 20230831: "8.3", 20240924: "8.4"}


# extensions in php-src's ext/ directory (module entry names, lowercase): built and released with PHP, though some
# keep a version constant of their own. Extensions that moved out to PECL (mcrypt, imap, xmlrpc, oci8, ...) are
# not listed: bundled, they stated the PHP release, which the series check already recognises.
_PHP_BUNDLED = frozenset((
    "bcmath bz2 calendar com_dotnet ctype curl date dba dl_test dom enchant exif ffi fileinfo filter ftp gd gettext "
    "gmp hash iconv intl json ldap libxml mbstring mysqli mysqlnd odbc opcache openssl pcntl pcre pdo pdo_dblib "
    "pdo_firebird pdo_mysql pdo_oci pdo_odbc pdo_pgsql pdo_sqlite pgsql phar posix pspell random readline "
    "reflection session shmop simplexml snmp soap sockets sodium spl sqlite3 standard sysvmsg sysvsem sysvshm tidy "
    "tokenizer xml xmlreader xmlwriter xsl zend_test zip zlib").split()) | {"zend opcache"}


def detect_php_extensions(view, facts) -> list[Candidate]:
    """A PHP extension states its own name and release in its module entry. One whose release is the PHP
    series it was built for ships with PHP itself (ctype 8.2.29) and stays with PHP; any other is a separately
    released extension (PECL redis 5.3.7), named php-<module> so it is not mistaken for the server or library
    it wraps."""
    out: list[Candidate] = []
    for sha, nodes in view.unique_leaf_files().items():
        with item(facts, nodes[0].path):
            node = nodes[0]
            if node.fmt != "elf":
                continue
            pm = (facts.elf(node) or {}).get("php_module")
            if not isinstance(pm, dict) or not pm.get("name") or not pm.get("version"):
                continue
            series = _ZEND_API_PHP.get(int(pm.get("api") or 0))
            ver = str(pm["version"])
            if series and (ver == series or ver.startswith(series + ".")):
                continue
            if str(pm["name"]).lower() in _PHP_BUNDLED:
                continue  # in php-src's ext/ with a release of its own (dom "20031129", zip "1.21.1"): part of PHP
            name = "php-" + str(pm["name"]).lower().replace("_", "-")
            out.append(Candidate(name=name, version=ver.removeprefix("v"), type="library", origin=ORIGIN_OSS,
                                 purl_type="generic", files=[n.path for n in nodes], group_key=f"php-ext:{name}",
                                 owns_files=True,
                                 evidence=[Evidence("elf:zend-module", "PHP extension module entry (name, release)",
                                                    node.path, f"{pm['name']} {ver} ({pm.get('build_id')})", 0.9)],
                                 properties={"firmbom:php_module": str(pm["name"]),
                                             "firmbom:php_build_id": str(pm.get("build_id") or "")}))
    return out


def detect_gst_plugins(view, facts) -> list[Candidate]:
    """A GStreamer plugin states the source module it was built from and that module's release in its plugin
    descriptor (clutter-gst 3.0.27, farstream 0.2.9, gstreamer 1.26.3 for the core elements). The plugin
    belongs to that module: to the signature's component when the module has one (gst-plugins-good), else to a
    component of the module's name."""
    from .build_paths import _sig_index
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for sha, nodes in view.unique_leaf_files().items():
        with item(facts, nodes[0].path):
            node = nodes[0]
            if node.fmt != "elf":
                continue
            gp = (facts.elf(node) or {}).get("gst_plugin")
            if not isinstance(gp, dict) or not gp.get("version"):
                continue
            source = str(gp.get("source") or gp.get("package") or "")
            if not re.fullmatch(r"[A-Za-z][\w.+-]{0,63}", source):
                continue
            rec = found.setdefault((source, str(gp["version"])), {"files": [], "gp": gp, "loc": node.path})
            rec["files"] += [n.path for n in nodes]
    if not found:
        return []
    idx = _sig_index()
    out: list[Candidate] = []
    for (source, ver), rec in sorted(found.items()):
        gp = rec["gp"]
        ev = [Evidence("elf:gst-plugin", "GStreamer plugin descriptor (source module, release)", rec["loc"],
                       f"{gp['name']}: {source} {ver} ({gp.get('package') or ''}, {gp.get('origin') or ''})", 0.9)]
        props = {"firmbom:gst_plugin": str(gp["name"])}
        lic = str(gp.get("license") or "")
        sig = idx.get(source.lower())
        if sig is not None:
            out.append(Candidate(name=sig.name, version=ver, type=sig.type, supplier=sig.supplier, origin=sig.origin,
                                 licenses=[sig.license] if sig.license else [], purl_type=sig.purl_type, cpe=sig.cpe,
                                 files=sorted(set(rec["files"])), group_key=f"sig:{sig.id}", owns_files=True,
                                 properties=props, description=sig.title, evidence=ev))
            continue
        out.append(Candidate(name=source, version=ver, type="library", origin=_origin_from_license(lic),
                             purl_type="generic", files=sorted(set(rec["files"])), group_key=f"gst:{source.lower()}",
                             owns_files=True, evidence=ev, properties=props))
    return out


def _go_source_dir_release(facts, node, path: str) -> tuple[str, str] | None:
    """The release of a Go main module built from checkout-less sources ("(devel)"): the unpacked release
    tarball's directory, named "<module's last element>-<release>", holding the build's own .go files or its
    module cache ("/builddir/babelfish-1.2.0/_build-babelfish-xbps/pkg/mod/...", "/builddir/cni-1.2.3/pkg/
    types/types.go"). One release only; module cache entries are "name@vX", never "name-X"."""
    parts = [p for p in path.split("/") if p]
    if len(parts) > 1 and re.fullmatch(r"v\d+", parts[-1]):
        parts = parts[:-1]  # ".../foo/v2": the repository is foo
    last = parts[-1] if parts else ""
    if len(last) < 2:
        return None
    # (a forge's tarball may be named "<owner>-<repo>-<release>": "/builddir/NetAuth-pam-helper-0.1.5/")
    owner = rf"(?:{re.escape(parts[-2])}-)?" if len(parts) > 2 else ""
    rx = re.compile(r"/" + owner + re.escape(last) + r"-v?(\d+(?:\.\d+)+)/(?:[\w.+-]+/)*?"
                    r"(?:[\w+-]+\.go\b|_build|pkg/mod/)", re.I)
    found: dict[str, str] = {}
    low = last.lower()
    for _off, s in facts.strings(node):
        if low not in s.lower() or "/" not in s:
            continue
        for m in rx.finditer(s):
            found.setdefault(m.group(1), s[max(0, m.start()):m.end() + 40])
            if len(found) > 1:
                return None
    return next(((q, v) for v, q in found.items()), None)


def _go_string_release(gb: dict) -> str | None:
    """The program's release among the release-shaped string variables of a Go build: Go reference-time
    layouts ("2006.01.02") and the releases of linked modules are not it; of the rest, the single one with
    three or more parts, else the single value. Several candidates say nothing (protocol version tables)."""
    deps = {str(d.get("version") or "").removeprefix("v") for d in gb.get("deps") or [] if isinstance(d, dict)}
    gov = str(gb.get("go_version") or "").removeprefix("go")
    # ("3.11.0-5": a distribution's packaging revision appended; a pre-release "-rc.1" is kept)
    vals = [re.sub(r"(?<=\d)-r?\d{1,3}$", "", v) for v in gb.get("release_strings") or []]
    vals = [v for v in vals if "2006" not in v and v.removeprefix("v") not in deps and v.removeprefix("v") != gov]
    vals = [v for v in vals if not re.fullmatch(r"v?0+(?:\.0+)+", v)]  # an unset placeholder ("0.0.0")
    distinct = {v.removeprefix("v"): v for v in vals}
    full = [v for k, v in distinct.items() if k.split("-")[0].count(".") >= 2]
    if len(full) == 1:
        return full[0]
    return next(iter(distinct.values())) if len(distinct) == 1 else None


_GO_VCS = {"vcs.revision": "firmbom:vcs_revision", "vcs.time": "firmbom:vcs_time",
           "vcs.modified": "firmbom:vcs_modified", "vcs": "firmbom:vcs"}
_GO_BUILD_KEYS = ("GOOS", "GOARCH", "GOARM", "GOAMD64", "CGO_ENABLED", "-buildmode", "-tags", "-trimpath",
                  "GOEXPERIMENT")


# ".../pkg/mod/github.com/!azure/go-amqp@v1.0.2/conn.go": module cache paths ('!x' encodes an upper-case X)
# (with -trimpath the prefix is dropped: "github.com/gorilla/mux@v1.8.0/mux.go")
_GO_MODCACHE = re.compile(r"(?:/pkg/mod/|^)((?:[a-z0-9!-]+\.)+[a-z0-9!-]+(?:/[A-Za-z0-9!._~-]+)+?)@"
                          r"(v\d+\.\d+\.\d+[0-9A-Za-z.+-]*)/")


def _go_unescape(p: str) -> str:
    return re.sub(r"!([a-z])", lambda m: m.group(1).upper(), p)


def _go_paths(facts, node, files: list[str]) -> list[Candidate]:
    mods: dict[str, str] = {}
    for _off, s in facts.strings(node):
        if "@v" not in s:
            continue
        for m in _GO_MODCACHE.finditer(s):
            path = _go_unescape(m.group(1))
            if path.startswith("golang.org/toolchain"):
                continue
            mods.setdefault(path, m.group(2))
            if len(mods) >= 2000:
                break
    out = []
    for path in sorted(mods):
        c = _go_mod({"path": path, "version": mods[path]}, files, node.path, owns=False, typ="library")
        c.evidence = [Evidence("elf:go-modcache-path", "module cache path in the Go file table", node.path,
                               f"pkg/mod/{path}@{mods[path]}", 0.85)]
        out.append(c)
    return out


def _go_mod(m: dict[str, Any], files: list[str], loc: str, owns: bool, typ: str) -> Candidate:
    path = m["path"]
    version = m.get("version") or None
    props = {"firmbom:go_module": path}
    quote = f"{'mod' if owns else 'dep'}\t{path}\t{version or ''}"
    rep = m.get("replace") if isinstance(m.get("replace"), dict) else None
    if rep and rep.get("path"):
        # "=> replacement": the replacement's code is what was built
        props["firmbom:go_replaces"] = f"{path}@{version}" if version else path
        quote += f"\n=>\t{rep['path']}\t{rep.get('version') or ''}"
        if rep.get("version"):
            path, version = rep["path"], rep["version"]
        else:
            props["firmbom:go_replaced_by_local"] = rep["path"][:200]  # a local directory: unversioned code
            version = None
    if version == "(devel)":
        version = None  # built from a checkout; build settings carry the VCS revision
    props["firmbom:go_module"] = path  # the module whose code was built
    if not owns:
        props["firmbom:embedded"] = "true"
    # Go tooling (and OSV, govulncheck) names a module by its full path: "github.com/foo/bar/v5", not "v5";
    # make_purl splits it into the purl namespace + name
    return Candidate(name=path, version=version, type=typ,
                     origin=ORIGIN_OSS if not owns else ORIGIN_UNKNOWN, purl_type="golang", namespace=None,
                     files=files, group_key=f"go:{path}", owns_files=owns,
                     evidence=[Evidence("elf:go-buildinfo", "Go module in build info", loc, quote, 0.95)],
                     properties=props)


# package-note architecture names (Debian, RPM, Arch) -> ELF e_machine values
_NOTE_ARCH_MACHINE = {
    "amd64": 62, "x86_64": 62, "x86-64": 62, "i386": 3, "i486": 3, "i586": 3, "i686": 3, "x86": 3,
    "arm64": 183, "aarch64": 183, "armhf": 40, "armel": 40, "arm": 40, "armhfp": 40, "armv7hl": 40,
    "armv7h": 40, "armv7l": 40, "mips": 8, "mipsel": 8, "mips64": 8, "mips64el": 8,
    "powerpc": 20, "ppc": 20, "ppc64": 21, "ppc64el": 21, "ppc64le": 21, "riscv64": 243, "s390x": 22,
    "loong64": 258, "loongarch64": 258,
}


def _note_arch_mismatch(note: dict, machine: int | None) -> bool:
    """A note naming an architecture other than the binary's own came from an object the build host's toolchain
    linked in (a cross toolchain's start-up files built with package notes): it does not name this binary's
    package. An unknown or architecture-independent name ("all", "noarch") never counts as a mismatch."""
    arch = str(note.get("architecture") or "").lower()
    want = _NOTE_ARCH_MACHINE.get(arch)
    return want is not None and machine is not None and want != machine


def detect_package_notes(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for sha, nodes in view.unique_leaf_files().items():
        with item(facts, nodes[0].path):
            node = nodes[0]
            if node.fmt != "elf":
                continue
            ef = facts.elf(node)
            note = (ef or {}).get("package_note")
            if not isinstance(note, dict) or not note.get("name"):
                continue
            if _note_arch_mismatch(note, (ef or {}).get("machine")):
                continue
            typ = str(note.get("type") or "generic").lower()
            out.append(Candidate(name=str(note["name"]), version=note.get("version"), type="library",
                                 purl_type={"rpm": "rpm", "deb": "deb", "alpm": "alpm"}.get(typ, "generic"),
                                 namespace=(str(note.get("os") or "").lower() or None), files=[n.path for n in nodes],
                                 group_key=f"pkg:{typ}:{note['name']}", owns_files=True,
                                 evidence=[Evidence("elf:note.package", "ELF packaging metadata note", node.path,
                                                    str(note)[:300], 0.95)],
                                 properties={k2: str(v) for k2, v in (("firmbom:os_cpe", note.get("osCpe")),) if v}))
    return out


def detect_android_ident(view, facts) -> list[Candidate]:
    """``.note.android.ident``: the NDK release (and target API level) a native library was built with, the
    toolchain fact of prebuilt third-party .so files in APKs and vendor partitions."""
    out: list[Candidate] = []
    for sha, nodes in sorted(view.unique_leaf_files().items()):
        with item(facts, nodes[0].path):
            node = nodes[0]
            if node.fmt != "elf":
                continue
            ident = (facts.elf(node) or {}).get("android_ident")
            if not isinstance(ident, dict) or not ident.get("ndk"):
                continue
            quote = f"NDK {ident['ndk']}" + (f" (build {ident['ndk_build']})" if ident.get("ndk_build") else "") + \
                f", API level {ident.get('api')}"
            out.append(Candidate(name="android-ndk", version=ident["ndk"], type="library", supplier="Google LLC",
                                 origin=ORIGIN_OSS, purl_type="generic", files=[n.path for n in nodes],
                                 owns_files=False, group_key="toolchain:android-ndk",
                                 properties={"firmbom:category": "toolchain"},
                                 evidence=[Evidence("elf:note.android.ident", "Android NDK identification note",
                                                    node.path, quote, 0.95)]))
    return out


def detect_pe_versioninfo(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for sha, nodes in view.unique_leaf_files().items():
        with item(facts, nodes[0].path):
            node = nodes[0]
            if node.fmt not in ("pe", "mz"):
                continue
            pf = facts.pe(node) or {}
            if (pf.get("dotnet") or {}).get("name"):
                continue  # detect_dotnet names it by its assembly identity
            vi = pf.get("version_info") or {}
            product = (vi.get("ProductName") or "").strip()
            company = (vi.get("CompanyName") or "").strip()
            if not product and not company:
                continue
            name = product or (vi.get("OriginalFilename") or node.path.rsplit("/", 1)[-1])
            version = (vi.get("ProductVersion") or vi.get("FileVersion") or "").strip() or None
            legal = vi.get("LegalCopyright") or ""
            origin = _origin_from_license(legal) if legal else ORIGIN_UNKNOWN
            out.append(Candidate(name=name, version=version, type="application" if not pf.get("is_dll") else "library",
                                 supplier=company or None, origin=origin, files=[n.path for n in nodes],
                                 group_key=f"pe:{company.lower()}:{name.lower()}", owns_files=True,
                                 evidence=[Evidence("pe:versioninfo", "PE version resource", node.path,
                                                    "; ".join(f"{k}={v}" for k, v in vi.items() if v)[:300], 0.85)],
                                 properties={"firmbom:legal_copyright": legal[:200]} if legal else {}))
    return out


# Strong-name public key tokens of the platform publishers (the token is SHA-1 of the signing key).
DOTNET_TOKEN_SUPPLIER = {
    "b77a5c561934e089": "Microsoft Corporation",
    "b03f5f7f11d50a3a": "Microsoft Corporation",
    "31bf3856ad364e35": "Microsoft Corporation",
    "cc7b13ffcd2ddd51": "Microsoft Corporation",
    "7cec85d7bea7798e": "Microsoft Corporation",
    "adb9793829ddae60": "Microsoft Corporation",
    "0738eb9f132ed756": "Mono Project",
    "84e04ff9cfb79065": "Xamarin",
}
_LEADING_VERSION = re.compile(r"^v?(\d+(?:\.\d+)+(?:-[0-9A-Za-z.\-]+)?)")


def _informational_version(vi: dict[str, str]) -> str | None:
    """ProductVersion carries AssemblyInformationalVersion ("13.0.3+0a2e291c...", "4.8.4084.0 built by: ...");
    the leading version is the release, the rest is build metadata."""
    for key in ("ProductVersion", "FileVersion"):
        m = _LEADING_VERSION.match((vi.get(key) or "").strip())
        if m:
            return m.group(1)
    return None


def detect_dotnet(view, facts) -> list[Candidate]:
    """.NET assemblies by their CLR metadata identity. The assembly version is often pinned (13.0.0.0 for
    every Newtonsoft.Json 13.x), so the version reported is the informational/file version when the
    version resource has one. A fallback identity: a package list (deps.json, dpkg) that names the file wins."""
    out: list[Candidate] = []
    for sha, nodes in view.unique_leaf_files().items():
        with item(facts, nodes[0].path):
            node = nodes[0]
            if node.fmt not in ("pe", "mz"):
                continue
            pf = facts.pe(node) or {}
            dn = pf.get("dotnet") or {}
            name = dn.get("name")
            if not name:
                continue
            vi = pf.get("version_info") or {}
            culture = dn.get("culture")
            base = name[:-len(".resources")] if culture and name.endswith(".resources") else name
            version = _informational_version(vi) or dn.get("version")
            if version == "1.0.0.0" and dn.get("version") == "1.0.0.0":
                version = None  # the project template's default: an assembly nobody versioned (plupload's Moxie.dll)
            token = dn.get("public_key_token")
            company = (vi.get("CompanyName") or "").strip()
            legal = (vi.get("LegalCopyright") or "").strip()
            display = f"{name}, Version={dn.get('version')}, Culture={culture or 'neutral'}, PublicKeyToken={token or 'null'}"
            props = {"firmbom:dotnet_assembly": display, "firmbom:dotnet_runtime": str(dn.get("runtime") or ""),
                     "firmbom:only_if_unowned": "true"}
            if dn.get("version") and dn["version"] != version:
                props["firmbom:assembly_version"] = dn["version"]
            if culture:
                props["firmbom:culture"] = culture
            refs = sorted({r["name"] for r in dn.get("refs") or () if r.get("name")})
            if refs:
                props["firmbom:dotnet_references"] = ",".join(refs[:100])
            if legal:
                props["firmbom:legal_copyright"] = legal[:200]
            out.append(Candidate(
                name=base, version=version, type="library" if pf.get("is_dll") else "application",
                supplier=company or DOTNET_TOKEN_SUPPLIER.get(token or ""), origin=_origin_from_license(legal),
                purl_type="generic", files=[n.path for n in nodes], group_key=f"dotnet:{base.lower()}", owns_files=True,
                evidence=[Evidence("pe:clr-metadata", ".NET assembly identity (ECMA-335 Assembly table)", node.path,
                                   display[:300], 0.8)],
                properties={k: v for k, v in props.items() if v}))
    return out


def detect_macho(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for sha, nodes in view.unique_leaf_files().items():
        with item(facts, nodes[0].path):
            node = nodes[0]
            if node.fmt not in ("macho", "macho-fat"):
                continue
            mf = facts.macho(node) or {}
            dy = mf.get("id_dylib") or mf.get("dylib_id")
            if not isinstance(dy, dict) or not dy.get("name"):
                continue
            base = dy["name"].rsplit("/", 1)[-1]
            stem = re.sub(r"(\.\d+)*\.dylib$", "", base).removeprefix("lib")
            version = str(dy.get("current_version") or "") or None
            if version == "1.0.0" and str(dy.get("compat_version") or "1.0.0") == "1.0.0":
                version = None  # Xcode's default for a dylib nobody versioned (swift_Concurrency's 5.7.2 is a real one)
            out.append(Candidate(name=stem, version=version, type="library",
                                 files=[n.path for n in nodes], group_key=f"macho:{stem}", owns_files=False,
                                 evidence=[Evidence("macho:id_dylib", "Mach-O LC_ID_DYLIB", node.path, dy["name"], 0.5)]))
    return out


QNX_CPE = "blackberry:qnx_neutrino_rtos"
_QNX_RELEASE = re.compile(r"^\d+\.\d+(?:\.\d+)?(?:\s*SP\d+)?$", re.I)
# A service pack as QNX's build labels write it: "650SP1-166" (VERSION or TAGID), "QNX6.5.0-SP1" (a product's VERSION)
_QNX_SP = re.compile(r"(?<![\d.])(\d)\.?(\d)\.?(\d)-?SP(\d+)\b", re.I)
# QNX product lines inside the platform, told apart by the build system's TAGID ("PSP_<line>_br<branch>...") or
# by the release label the line stamps into VERSION ("Media 1.0.72", "Screen-service-<target>--QNX6.5.0-SP1").
# (TAGID pattern, VERSION pattern, component, description); a VERSION group 1 is the line's own release.
_QNX_LINES = (
    (re.compile(r"^PSP_networking", re.I), None, "qnx-io-pkt", "QNX io-pkt networking stack and utilities"),
    (re.compile(r"^PSP_qdb", re.I), None, "qnx-qdb", "QNX QDB database server and client libraries"),
    (re.compile(r"^PSP_[\w-]*audio", re.I), None, "qnx-io-audio", "QNX io-audio sound architecture"),
    (None, re.compile(r"^Media\s+(\d+(?:\.\d+)+)$", re.I), "qnx-multimedia", "QNX multimedia framework"),
    (None, re.compile(r"^Screen\b", re.I), "qnx-screen", "QNX Screen graphics subsystem"),
)


# Screen's per-board driver directory: /usr/lib/graphics/<board>/
_QNX_BOARD_GRAPHICS = re.compile(r"/usr/lib/graphics/([A-Za-z0-9][\w.+-]{1,40})/[^/]+$")


def _qnx_line(qi: dict[str, str]) -> tuple[str, str, str | None] | None:
    """(component, description, own release) of the QNX product line a TAGID binary belongs to; None for the core."""
    tag, ver = qi.get("TAGID") or "", (qi.get("VERSION") or "").strip()
    for tag_re, ver_re, name, desc in _QNX_LINES:
        if tag_re is not None and tag_re.search(tag):
            return name, desc, None
        m = ver_re.search(ver) if ver_re is not None else None
        if m:
            return name, desc, m.group(1) if m.groups() else None
    return None


def _qnx_platform_release(versions: dict[str, int], labels: list[str]) -> str | None:
    """The platform release: the most common plain release among the core's VERSIONs, with the service pack
    every SP label of that release agrees on ("6.5.0" + "650SP1-166" -> "6.5.0SP1")."""
    ranked = sorted(versions.items(), key=lambda kv: (-kv[1], kv[0]))
    releases = [v for v, _ in ranked if _QNX_RELEASE.match(v)]
    if not releases:
        return None
    rel = releases[0]
    if "sp" in rel.lower():
        return rel
    digits = re.sub(r"\D", "", rel)
    sps = {m.group(4) for s in labels for m in _QNX_SP.finditer(s) if "".join(m.group(1, 2, 3)) == digits}
    return f"{rel}SP{sps.pop()}" if len(sps) == 1 else rel


def detect_qnx_info(view, facts) -> list[Candidate]:
    """QNX ``QNX_info`` sections. Binaries built by QNX's own build system carry a TAGID; together they
    are the QNX Neutrino platform (one OS component, version = most common VERSION), apart from QNX's product
    lines (io-pkt, QDB, io-audio, multimedia, Screen), which are components of their own. The build system also
    builds third-party ports (libcurl, OpenSSL): the platform group yields those files to the project a signature
    names. Binaries without a TAGID were built elsewhere (the integrator, a supplier) and are listed under their
    own NAME."""
    platform_files: list[str] = []
    versions: dict[str, int] = {}
    labels: list[str] = []
    platform_ev: list[Evidence] = []
    lines: dict[str, dict[str, Any]] = {}
    out: list[Candidate] = []
    for sha, nodes in view.unique_leaf_files().items():
        with item(facts, nodes[0].path):
            node = nodes[0]
            if node.fmt != "elf":
                continue
            qi = (facts.elf(node) or {}).get("qnx_info")
            if not isinstance(qi, dict) or not qi.get("NAME"):
                continue
            quote = "; ".join(f"{k}={v}" for k, v in qi.items())[:300]
            if qi.get("TAGID"):
                labels.extend(x for x in (qi.get("VERSION"), qi.get("TAGID")) if x)
                line = _qnx_line(qi)
                if line is not None:
                    name, desc, rel = line
                    board = next((m.group(1) for m in (_QNX_BOARD_GRAPHICS.search(n.path) for n in nodes) if m), None)
                    if name == "qnx-screen" and board:
                        # a board's graphics driver set, installed where graphics.conf loads it (display drivers, the
                        # GPU vendor's libraries): shipped per board, apart from the Screen subsystem itself
                        name, desc = f"qnx-graphics-{board.lower()}", f"QNX Screen board graphics drivers for {board}"
                    g = lines.setdefault(name, {"desc": desc, "files": [], "releases": {}, "ev": []})
                    g["files"].extend(n.path for n in nodes)
                    if rel:
                        g["releases"][rel] = g["releases"].get(rel, 0) + 1
                    if len(g["ev"]) < 10:
                        g["ev"].append(Evidence("elf:QNX_info", f"QNX build-system metadata (TAGID), {desc}", node.path,
                                                quote, 0.9))
                    continue
                platform_files.extend(n.path for n in nodes)
                if qi.get("VERSION"):
                    versions[qi["VERSION"]] = versions.get(qi["VERSION"], 0) + 1
                if len(platform_ev) < 20:
                    platform_ev.append(Evidence("elf:QNX_info", "QNX build-system metadata (TAGID)", node.path, quote, 0.9))
                continue
            name = re.sub(r"\.so(\.\d+)*$", "", qi["NAME"].strip()) or node.path.rsplit("/", 1)[-1]
            props = {f"firmbom:qnx_{k.lower()}": v for k, v in qi.items() if k in ("DATE", "HOST", "USER", "STATE") and v}
            # the NAME is only the file's own name: a project a signature identifies in the file as its own (an SDK's
            # library, a vendor's daemon stating its product release) names it better
            props[YIELDS_TO_IDENTIFIED] = YIELDS_NAME_ONLY
            out.append(Candidate(name=name, version=(qi.get("VERSION") or "").strip().rstrip(".-_") or None,
                                 type="library" if ".so" in qi["NAME"] else "application",
                                 description=qi.get("DESCRIPTION") or None, files=[n.path for n in nodes],
                                 group_key=f"qnxinfo:{name}", owns_files=True, properties=props,
                                 evidence=[Evidence("elf:QNX_info", "QNX usage/info metadata (not a QNX build: no TAGID)",
                                                    node.path, quote, 0.7)]))
    # The platform release is the most common plain release number ("6.5.0", "6.5.0SP1", "7.1"); sub-product
    # versions ("Media 1.0.72", "650SP1-3960") stay in the property.
    release = _qnx_platform_release(versions, labels)
    if platform_files or lines:
        ranked = sorted(versions.items(), key=lambda kv: (-kv[1], kv[0]))
        props = {"firmbom:category": "rtos", YIELDS_TO_IDENTIFIED: "true"}
        if len(ranked) > 1:
            props["firmbom:qnx_component_versions"] = ", ".join(f"{v} ({n})" for v, n in ranked[:20])
        out.append(Candidate(name="qnx-neutrino", version=release, type="operating-system",
                             supplier="BlackBerry QNX", origin=ORIGIN_PROPRIETARY, cpe=QNX_CPE,
                             licenses=["LicenseRef-QNX-commercial"], files=platform_files,
                             group_key="os:qnx-neutrino", owns_files=True, evidence=platform_ev, properties=props))
    for name, g in sorted(lines.items()):
        own = sorted(g["releases"].items(), key=lambda kv: (-kv[1], kv[0]))
        version = own[0][0] if own else release
        props = {YIELDS_TO_IDENTIFIED: "true", "firmbom:version_basis": "product-line release (QNX_info VERSION)"
                 if own else "QNX platform release"}
        out.append(Candidate(name=name, version=version, type="framework", supplier="BlackBerry QNX",
                             origin=ORIGIN_PROPRIETARY, licenses=["LicenseRef-QNX-commercial"], files=g["files"],
                             description=g["desc"], group_key=f"qnx-line:{name}", owns_files=True,
                             evidence=g["ev"], properties=props))
    return out


# A QNX startup program names itself "startup-<board>"; its BSP source tree is .../hardware/startup/boards/<soc>/<board>/
_QNX_STARTUP_PROG = re.compile(r"^startup-[a-z0-9][a-z0-9._+-]{1,60}$")
_QNX_BSP_PATH = re.compile(r"/hardware/startup/boards/([\w.+-]{1,40})/([\w.+-]{1,60})/")
_QNX_STARTUP_MIN = 4096


def detect_qnx_images(view, facts) -> list[Candidate]:
    """What QNX boot images carry outside their files: the partition boot loader in a QNX6 filesystem's boot area
    ("QNX v1.2b Boot Loader") and the startup program (the board support code) at the front of a bootable IFS,
    named by itself ("startup-<board>") or by its BSP source path."""
    out: list[Candidate] = []
    by_id = {n.id: n for n in view.tree.nodes}
    for n in view.tree.nodes:
        with item(facts, n.path):
            fi = (n.meta or {}).get("format_info") or {}
            if n.fmt == "qnx6" and isinstance(fi, dict) and fi.get("boot_loader_version"):
                out.append(Candidate(
                    name="qnx-boot-loader", version=str(fi["boot_loader_version"]), type="firmware",
                    supplier="BlackBerry QNX", origin=ORIGIN_PROPRIETARY, licenses=["LicenseRef-QNX-commercial"],
                    description="QNX partition boot loader (boot area of a QNX6 filesystem)", group_key="qnx:boot-loader",
                    evidence=[Evidence("container:qnx6", "boot loader text in the boot area before the QNX6 superblock",
                                       n.path, str(fi.get("boot_loader")), 0.9)]))
                continue
            if n.kind != "file" or not n.path.endswith("/startup.bin"):
                continue
            parent = by_id.get(n.parent) if n.parent is not None else None
            pfi = ((parent.meta or {}).get("format_info") or {}) if parent is not None else {}
            if parent is None or parent.fmt != "qnx-ifs" or not (isinstance(pfi, dict) and pfi.get("startup")):
                continue
            strs = [s for _o, s in facts.strings(n)]
            prog = next((s for s in strs if _QNX_STARTUP_PROG.match(s)), None)
            bsp_src, bsp = next(((s, m) for s in strs for m in [_QNX_BSP_PATH.search(s)] if m), (None, None))
            if not (prog or bsp) and (n.size or 0) < _QNX_STARTUP_MIN:
                continue  # a stub ahead of a nested image (a few hundred bytes): no board code to name
            props: dict[str, str] = {}
            quote = prog
            if bsp:
                props["firmbom:bsp_soc"], props["firmbom:bsp_board"] = bsp.group(1), bsp.group(2)
                quote = quote or bsp.group(0)
            name = prog or (f"startup-{bsp.group(2)}" if bsp else "qnx-startup")
            ev = [Evidence("container:qnx-ifs", "startup code at the front of a bootable QNX IFS", n.path,
                           quote, 0.85 if (prog or bsp) else 0.6)]
            if bsp_src and bsp_src != quote:
                ev.append(Evidence("container:qnx-ifs", "the board support package's source path in the startup code",
                                   n.path, bsp_src[:300], 0.85))
            out.append(Candidate(
                name=name, version=None, type="firmware", origin=ORIGIN_PROPRIETARY,
                description="QNX startup program (board support package) of a bootable IFS", files=[n.path],
                group_key=f"qnx-startup:{name}", owns_files=True, properties=props, evidence=ev))
    return out


DETECTORS = [detect_kernel_modules, detect_go_rust, detect_php_extensions, detect_gst_plugins, detect_package_notes, detect_android_ident, detect_pe_versioninfo, detect_dotnet,
             detect_macho, detect_qnx_info, detect_qnx_images]
