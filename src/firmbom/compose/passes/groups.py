"""The unowned-code passes' group proposals: one group of unowned files (a project, a package, a directory or a
single file) becomes a component, with what its files say about its release, supplier and licences. Moved from
``unowned.py`` unchanged; ``Composer`` inherits them."""

from __future__ import annotations

import re

from ...core.names import base_name as _base
from ...core.names import norm as _norm
from ...core.versions import SO_RELEASE as _SO_RELEASE
from ...core.versions import filename_version, upstream_version
from ...core.versions import major_in_name_release as _major_in_name_release
from ...core.versions import release_named as _release_named
from ...model import ORIGIN_OSS, ORIGIN_PROPRIETARY, ORIGIN_UNKNOWN, Candidate, Evidence
from .unowned import (
    _ALPINE_BUILD_DIR,
    _ARCH_BUILD_DIR,
    _BARE_RELEASE,
    _COMMUNITY_HOLDER,
    _DEB_BUILD_DIRS,
    _FW_VERSION,
    _GHC_LIBRARY,
    _LANG_RUNTIME_SRCS,
    _LANG_RUNTIME_TOOLS,
    _LIB_NAME,
    _LIBRETRO_CORE,
    _LOADER_RELEASE,
    _MESON_SOURCE_DIR,
    _OWRT_BUILD_DIR,
    _PERL_AUTO_DIR,
    _RPM_DEBUG_DIR,
    _SO_NAME_RELEASE,
    _XBPS_BUILD_DIR,
    _XORG_DRIVER,
    LIB_EXT,
    _build_dir_version,
    _deb_stem,
    _known_project_names,
    _perl_xs_dist_modules,
    _stem,
    firmware_vendor,
)


class GroupProposals:
    """The group-proposal methods of the unowned-code passes (``UnownedCode._proprietary`` calls them)."""

    def _add_group_component(
            self,
            ev,
            gk_label,
            holders,
            kind,
            label,
            labels,
            name,
            nodes,
            origin,
            oss_lic,
            props,
            psig,
            supplier,
            typ,
            version,
    ):
        """The group's release when its files stated none (its type's own sources: firmware, application and library names, the project's signature), then its component."""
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

    def _group_identity(
            self,
            build_src,
            fw_versions,
            gk_label,
            guessed,
            holders,
            is_organization,
            kind,
            label,
            lic_found,
            nodes,
            release_dir,
            roots,
            signers,
            version,
            xs_version,
    ):
        """The group's supplier, licences, name, type, evidence and properties, from what its files and directory say."""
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
        return ev, name, origin, oss_lic, props, psig, supplier, typ, version

    def _group_release(
            self,
            bare_ctx,
            bare_rels,
            build_srcs,
            guessed,
            hdr_srcs,
            kind,
            label,
            labels,
            meson_srcs,
            nodes,
            src_files,
            tool_rels,
            version,
            xs_version,
    ):
        """The group's release from what its member programs, modules, build paths and Haskell library names state, when its own strings gave none or a guess."""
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
        return build_src, guessed, version

    def _read_group_files(
            self,
            bare_ctx,
            bare_rels,
            build_srcs,
            copyright_holders,
            detect_licenses,
            fw_versions,
            guessed,
            hdr_srcs,
            holders,
            kind,
            label,
            labels,
            lic_found,
            meson_srcs,
            nodes,
            seen_sha,
            signers,
            src_files,
            tool_labels,
            tool_rels,
            version,
            xs_version,
    ):
        """What the group's files say (up to 50 of them): releases beside its labels, licences, copyright holders, signers, build paths and member programs' releases."""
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
        return guessed, version, xs_version

    def _propose_group(
            self,
            copyright_holders,
            detect_licenses,
            is_organization,
            kind,
            label,
            nodes,
            roots,
            seen_sha,
    ) -> None:
        """One group of unowned files (a project, a package, a directory or a single file): the component it is, with its release, supplier, licences and evidence."""
        gk_label = label
        if kind == "soname":
            label = label.split("#", 1)[0]  # one series of a library shipped in several (libjwt.so.2 beside .so.14)
        if kind in ("distro-package", "file", "soname") and self._join_stated_project(
                label, nodes, package=kind == "distro-package"):
            return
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
        guessed, version, xs_version = self._read_group_files(
            bare_ctx,
            bare_rels,
            build_srcs,
            copyright_holders,
            detect_licenses,
            fw_versions,
            guessed,
            hdr_srcs,
            holders,
            kind,
            label,
            labels,
            lic_found,
            meson_srcs,
            nodes,
            seen_sha,
            signers,
            src_files,
            tool_labels,
            tool_rels,
            version,
            xs_version,
        )
        build_src, guessed, version = self._group_release(
            bare_ctx,
            bare_rels,
            build_srcs,
            guessed,
            hdr_srcs,
            kind,
            label,
            labels,
            meson_srcs,
            nodes,
            src_files,
            tool_rels,
            version,
            xs_version,
        )
        ev, name, origin, oss_lic, props, psig, supplier, typ, version = self._group_identity(
            build_src,
            fw_versions,
            gk_label,
            guessed,
            holders,
            is_organization,
            kind,
            label,
            lic_found,
            nodes,
            release_dir,
            roots,
            signers,
            version,
            xs_version,
        )
        self._add_group_component(
            ev,
            gk_label,
            holders,
            kind,
            label,
            labels,
            name,
            nodes,
            origin,
            oss_lic,
            props,
            psig,
            supplier,
            typ,
            version,
        )
