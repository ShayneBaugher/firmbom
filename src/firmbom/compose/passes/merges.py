"""Merges and yielding: folding twin, renamed and split components together, sightings yielding to exact identities, and fingerprint sightings with their releases."""

from __future__ import annotations
import re
from typing import Any, Iterable
from ...model import (ORIGIN_UNKNOWN, YIELDS_TO_IDENTIFIED,
                     Candidate, Evidence)
from ...core.names import (base_name as _base, norm as _norm, hint_in_name)
from ...core.versions import (SO_RELEASE as _SO_RELEASE, major_in_name_release as _major_in_name_release,
                             release_named as _release_named, upstream_version, versions_agree)
from ..comp import _Comp
from ..passes.unowned import (_SO_SUFFIX, _stem)
from ..passes.notices import (_RECIPE_PREFIX, _add_prop, names_match)
from ..passes.placement import (FINGERPRINT_PROPS, LANG_PURLS, PARTIAL_FINGERPRINT,
                               WEAK_FINGERPRINT, _LITERAL_BASES, _MEMBER_RELEASE_SO, _SHARED_LIB_NAME, _SO_FULL_RELEASE, _evidence_file, _fingerprint_only,
                               _identified_by_more, _is_exact, _older,
                               _other_series, _same_upstream,
                               _yara_marker, _yara_marker_only, file_relates)
from ..passes.placement import PlacementPasses


class MergePasses:
    """`Composer` methods that merge components and let weaker sightings yield (moved unchanged)."""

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
        from ..inputs import get_database
        db = get_database()
        named: dict[str, list[_Comp]] = {}
        for c in self.comps.values():
            named.setdefault(_norm(c.name), []).append(c)
        by_id: dict[str, list] = {}
        by_name: dict[str, list] = {}  # (indexed once: normalising every signature's name per component is quadratic)
        for s in db.signatures.values():
            by_id.setdefault(s.id, []).append(s)
            by_name.setdefault(_norm(s.name), []).append(s)
        for comp in list(self.comps.values()):
            if comp.version or comp.type == "cryptographic-asset" or not comp.files or \
                    any(o.version for o in named.get(_norm(comp.name), ()) if o is not comp):
                continue
            sid = comp.properties.get("firmbom:signature")
            sigs = list({s.id: s for s in by_id.get(sid, []) + by_name.get(_norm(comp.name), [])}.values())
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
        from ..inputs import get_database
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
        from ..inputs import get_database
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
        from ..inputs import get_database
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
            # (a versionless rule match of the project in the same file that took the fingerprint's literal release
            # is placed first and its basis "release stated in the same file" stands: the literal is still the
            # fingerprint's, so a static c-ares stating "1.19.1" beside its rule match keeps the file)
            basis = g.properties.get("firmbom:version_basis", "")
            stated = basis.startswith("fingerprint-and-version-string") or (
                g.properties.get("firmbom:fingerprint_literal_near") == "true"
                and basis.startswith(_LITERAL_BASES + ("release stated in the same file",)))
            weak = weak and not stated
            # a partial resemblance (libksba's ASN.1 code read as a fifth of libtasn1) or a sibling family's strings
            # only: no claim on a file a package record names exactly. A static copy covers most of its project.
            try:
                partial = float(g.properties.get("firmbom:fingerprint_score", "1")) < PARTIAL_FINGERPRINT
            except ValueError:
                partial = False
            ambiguous = not stated and (partial or g.properties.get("firmbom:fingerprint_shared") == "true")
            # files another kind of sighting also names (a signature's sighting merged into this component) stay
            # (a rule match that states no release is no firmer a claim than the fingerprint itself)
            solid = {_evidence_file(e) for e in g.evidence
                     if not e.method.startswith("binary:fingerprint:") and not _yara_marker(e)}
            give_up: set[str] = set()
            files = sorted(g.files | {_evidence_file(e) for e in g.evidence})
            for f in files:
                if f in solid:
                    continue
                named = file_relates(Candidate(name=g.name), f)
                if not named and not weak and not stated and 1 < len(files) <= 200:
                    # the sighting's coverage is its best file's; this file alone may be a weak resemblance
                    # (the iptables program beside the libxtables library)
                    from ..inputs import fingerprints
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
            if g.version or not g.files or not (_fingerprint_only(g) or _yara_marker_only(g)) \
                    or g.key not in self.comps:
                continue
            labels = [g.name]
            for f in sorted(g.files)[:20]:
                n = self.nodes_by_path.get(f)
                so = (self.facts.elf(n) or {}).get("soname") if n is not None and n.fmt == "elf" else None
                base = f.rsplit("/", 1)[-1]
                # a library's file name is the project's (libssh2.so.1.0.1); a program's is its own: bash holding a
                # static readline states "Bash version 5.2.15", which is no release of readline
                lib = so or _SHARED_LIB_NAME.search(base)
                # unless the library is named for another identified project that holds it: libksba.so carries
                # libtasn1-derived ASN.1 code, and "This is Libksba 1.6.3" is libksba's release, not libtasn1's
                if lib and any(h is not g and not _fingerprint_only(h) and h.type != "cryptographic-asset"
                               and (f in h.files or any(_evidence_file(e) == f for e in h.evidence))
                               and file_relates(Candidate(name=h.name), f) for h in self.comps.values()):
                    continue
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
                    if v is None and _yara_marker_only(g):
                        # a program printing its release through its own format ("picocom v%s", "1.4" apart)
                        v = self._own_format_release(n, [lab])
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
        from ..inputs import get_database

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
        from ..inputs import fingerprints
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
        from ..inputs import RELEASE_FORMAT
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
        from ..inputs import get_database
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
                    if versions_agree(upstream_version(cl[0].version), upstream_version(c.version)) and \
                            not cl[0].stated_apart_from(c.version, c.support.get(c.version, {})):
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
        return PlacementPasses._is_member_file(sig, path) or any(rx.fullmatch(base) for rx in sig.hint_files) or \
            any(h and _base(_SO_SUFFIX.sub("", base)) == _base(h) for h in sig.file_hints)

    def _check_version_floors(self) -> None:
        """A version below the release the component's own symbol versions require cannot be its release. A
        package database's version, or a release the component's own evidence states, stays (the conflict is
        recorded); a release taken from elsewhere (gcc 11.4.0 from other files' compiler banners, given to a
        libgcc_s.so.1 that defines GCC_12.0.0) is dropped for the one other stated release that satisfies the
        floor, or for none."""
        from ..inputs import vkey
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
