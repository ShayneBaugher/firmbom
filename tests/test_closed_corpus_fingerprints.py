"""Feature-fingerprint sightings beside other identifications, found on the closed-source vendor corpus
(bench/closed-source): a fingerprint claims what nothing else names, and states no release of its own."""

from __future__ import annotations

from types import SimpleNamespace

from firmbom.compose.compose import Composer
from firmbom.model import ORIGIN_OSS, Candidate, Evidence


class _Facts:
    def __init__(self, strings: dict[str, list[str]]):
        self._strings = strings

    def strings(self, node):
        return [(i, s) for i, s in enumerate(self._strings.get(node.path, []))]

    def elf(self, node):
        return {}


def _node(path: str):
    return SimpleNamespace(path=path, size=4096, fmt="elf", sha256=path, rel=path)


def _composer(paths: list[str], strings: dict[str, list[str]] | None = None) -> Composer:
    view = SimpleNamespace(nodes=[_node(p) for p in paths])
    return Composer(view, _Facts(strings or {}))  # type: ignore[arg-type]


def _fp(name: str, files: list[str], score: str = "0.800") -> Candidate:
    return Candidate(
        name=name, version=None, type="library", origin=ORIGIN_OSS, purl_type="generic", files=files,
        group_key=f"sig:{name}",
        evidence=[Evidence(f"binary:fingerprint:{name}", "features", f, "x", 0.8) for f in files[:1]],
        properties={"firmbom:fingerprint": "true", "firmbom:fingerprint_score": score,
                    "firmbom:version_basis": "fingerprint-single-candidate"})


def _sig(name: str, version: str | None, files: list[str]) -> Candidate:
    return Candidate(
        name=name, version=version, type="library", origin=ORIGIN_OSS, purl_type="generic", files=files,
        group_key=f"sig:{name}", evidence=[Evidence(f"signature:{name}", "strings", files[0], "x", 0.8)])


def test_fingerprint_gives_up_the_file_a_same_project_identification_names():
    """ASUS sbin/ookla: mbed TLS 2.16.0 from its version string, and the fingerprint of mbed TLS in the same
    file: one component, with its release."""
    comp = _composer(["sbin/ookla"])
    comp._new(_sig("mbedtls", "2.16.0", ["sbin/ookla"]), owner=True)
    comp._new(_fp("mbedtls", ["sbin/ookla"]), owner=True)
    comp._yield_fingerprints()
    assert [(c.name, c.version) for c in comp.comps.values()] == [("mbedtls", "2.16.0")]


def test_fingerprint_of_a_projects_later_name_gives_up_the_file_its_old_name_states():
    """ASUS bin/booster: "PolarSSL 1.2.3" stated, and the same code read as a sixth of mbed TLS (the name PolarSSL
    took in 2015): one component, PolarSSL at its release. Another project's fingerprint there stays."""
    comp = _composer(["bin/booster"])
    comp._new(_sig("polarssl", "1.2.3", ["bin/booster"]), owner=True)
    comp._new(_fp("mbedtls", ["bin/booster"], score="0.154"), owner=True)
    comp._new(_fp("protobuf-c", ["bin/booster"], score="0.600"), owner=True)
    comp._yield_fingerprints()
    assert sorted((c.name, c.version) for c in comp.comps.values()) == [("polarssl", "1.2.3"), ("protobuf-c", None)]


def test_weak_fingerprint_does_not_add_a_project_to_a_file_another_component_owns():
    """ASUS sbin/lighttpd: 54 shared HTTP strings (coverage 0.076) are not libmicrohttpd inside lighttpd."""
    comp = _composer(["sbin/lighttpd"])
    k = comp._new(_sig("lighttpd", "1.4.39", ["sbin/lighttpd"]), owner=True).key
    comp.file_owner["sbin/lighttpd"] = k
    comp._new(_fp("libmicrohttpd", ["sbin/lighttpd"], score="0.076"), owner=True)
    comp._yield_fingerprints()
    assert [c.name for c in comp.comps.values()] == ["lighttpd"]


def test_weak_fingerprint_with_a_release_on_the_projects_own_line_stays():
    """Corpus C xz-5.4.6 static program: 15 features of its own (coverage 0.066 of the pack's xz builds) and the
    literal "5.4.6" on xz's 5.4 line: two readings, not a weak resemblance, whether the literal is a release the
    features allow or one on a line next to theirs."""
    for basis in ("fingerprint-and-version-string", "fingerprint-project-and-version-string",
                  "fingerprint-project-line-and-version-string"):
        comp = _composer(["prog"])
        g = _fp("xz", ["prog"], score="0.066")
        g.version = "5.4.6"
        g.properties["firmbom:version_basis"] = basis
        g.properties["firmbom:fingerprint_literal_near"] = "true"
        comp._new(g, owner=True)
        comp._yield_fingerprints()
        assert [(c.name, c.version) for c in comp.comps.values()] == [("xz", "5.4.6")], basis
    # with no release read, the weak resemblance still gives the program up
    comp = _composer(["prog"])
    comp._new(_fp("xz", ["prog"], score="0.066"), owner=True)
    comp._yield_fingerprints()
    assert not comp.comps


def test_weak_fingerprint_whose_literal_a_versionless_rule_match_took_stays():
    """Corpus C c-ares-1.19.1 static program: coverage 0.078, "1.19.1" beside the features, and a YARA rule match of
    c-ares stating no release. The rule's sighting takes the fingerprint's release in the same file and is placed
    first, so the component's basis reads "release stated in the same file"; the literal is still the
    fingerprint's own second reading. Without the literal the weak resemblance still gives the program up."""
    from firmbom.analyze.rules.index import YARA_DETAIL

    def sighting(literal: bool):
        g = _fp("c-ares", ["prog"], score="0.078")
        g.evidence.append(Evidence("signature:c_ares", YARA_DETAIL, "prog#0x8d01a",
                                   "ares_destroy.c", 0.5))
        g.version = "1.19.1"
        g.properties["firmbom:version_basis"] = "release stated in the same file"
        if literal:
            g.properties["firmbom:fingerprint_literal_near"] = "true"
        return g

    comp = _composer(["prog"])
    comp._new(sighting(True), owner=True)
    comp._yield_fingerprints()
    assert [(c.name, c.version) for c in comp.comps.values()] == [("c-ares", "1.19.1")]
    comp = _composer(["prog"])
    comp._new(sighting(False), owner=True)
    comp._yield_fingerprints()
    assert not comp.comps


def test_a_literal_agrees_with_the_features_only_on_a_line_next_to_theirs():
    from firmbom.analyze.detectors import fingerprints as fpm
    rel = lambda *vs: SimpleNamespace(releases=[SimpleNamespace(version=v) for v in vs])  # noqa: E731
    xz = rel("5.2.5", "5.2.10", "5.4.1", "5.6.2")
    # corpus C's static xz 5.2.10: a pack release, its features allow 5.2.5 only
    assert fpm._literal_near(xz, "5.2.10", ["5.2.5"], "fingerprint-project-and-version-string")
    assert fpm._literal_near(xz, "5.2.5", ["5.2.5"], "fingerprint-and-version-string")
    ssh2 = rel("1.2.8", "1.4.3", "1.8.0", "1.9.0", "1.10.0")
    # zlib's "1.2.8" in sshd beside libssh2 features allowing 1.10.0: the 1.4 to 1.9 lines lie between
    assert not fpm._literal_near(ssh2, "1.2.8", ["1.10.0"], "fingerprint-project-and-version-string")


def test_weak_fingerprint_with_a_distant_release_number_is_given_up():
    """EdgeRouter X: OpenSSH's sshd resembles libssh2 (coverage 0.09, the SSH protocol's names) and carries zlib's
    ZLIB_VERSION "1.2.8", which is also a libssh2 release far from what the features allow: no second reading."""
    comp = _composer(["usr/sbin/sshd"])
    g = _fp("libssh2", ["usr/sbin/sshd"], score="0.088")
    g.version = "1.2.8"
    g.properties["firmbom:version_basis"] = "fingerprint-project-and-version-string"
    comp._new(g, owner=True)
    comp._yield_fingerprints()
    assert not comp.comps


def test_strong_fingerprint_of_another_project_in_an_owned_file_stays():
    """A static copy found by its features (readline in bash) is a second component of the same file."""
    comp = _composer(["bin/bash"])
    k = comp._new(_sig("bash", "5.1", ["bin/bash"]), owner=True).key
    comp.file_owner["bin/bash"] = k
    comp._new(_fp("readline", ["bin/bash"], score="0.864"), owner=True)
    comp._yield_fingerprints()
    assert sorted(c.name for c in comp.comps.values()) == ["bash", "readline"]


def test_fingerprint_does_not_keep_a_file_another_identification_never_named():
    """The fingerprint of libmnl in ipset's static copy beside libmnl 1.0.3 stated there: it keeps the library
    file only, so the library is not the static copy's release."""
    comp = _composer(["bin/ipset", "lib/libmnl.so.0.2.0"])
    comp._new(_sig("libmnl", "1.0.3", ["bin/ipset"]), owner=True)
    comp._new(_fp("libmnl", ["bin/ipset", "lib/libmnl.so.0.2.0"]), owner=True)
    comp._yield_fingerprints()
    got = {(c.version, tuple(sorted(c.files))) for c in comp.comps.values()}
    assert got == {("1.0.3", ("bin/ipset",)), (None, ("lib/libmnl.so.0.2.0",))}


def _code(name: str, files: list[str]) -> Candidate:
    return Candidate(
        name=name, version=None, type="library", origin=ORIGIN_OSS, purl_type="generic", files=files,
        group_key=f"sig:{name}",
        evidence=[Evidence(f"binary:code:{name}", "functions", f, "XXH32_digest", 0.8) for f in files[:1]],
        properties={"firmbom:code_match": "true", "firmbom:version_basis": "code-match-several-releases"})


def test_code_match_does_not_claim_another_projects_library():
    """ASUS liblz4.so.1.8.3 (lz4 by its file name): zstd's code-level match on the xxHash functions both projects
    carry is not zstd inside lz4's library."""
    path = "usr/lib/liblz4.so.1.8.3"
    comp = _composer([path])
    k = comp._new(_sig("lz4", "1.8.3", [path]), owner=True).key
    comp.file_owner[path] = k
    comp._new(_code("zstd", [path]), owner=True)
    comp._yield_code_matches()
    assert [c.name for c in comp.comps.values()] == ["lz4"]


def test_code_match_in_a_program_or_its_own_library_stays():
    """A static copy inside a program, and a match in the project's own library, are left alone."""
    comp = _composer(["usr/bin/acme"])
    k = comp._new(_sig("acme", "2.0", ["usr/bin/acme"]), owner=True).key
    comp.file_owner["usr/bin/acme"] = k
    comp._new(_code("zstd", ["usr/bin/acme"]), owner=True)
    comp._yield_code_matches()
    assert sorted(c.name for c in comp.comps.values()) == ["acme", "zstd"]

    lib = "usr/lib/libzstd.so.1.4.4"
    comp = _composer([lib])
    k = comp._new(_sig("zstd", "1.4.4", [lib]), owner=True).key
    comp.file_owner[lib] = k
    comp._new(_code("zstd", [lib]), owner=True)
    comp._yield_code_matches()
    # both sightings remain (the library is named for zstd); later steps join them
    assert sorted((c.name, c.version or "") for c in comp.comps.values()) == [("zstd", ""), ("zstd", "1.4.4")]


def test_fingerprint_takes_the_release_the_project_states_in_its_own_strings():
    """Netgear's Bitdefender libssh2.so.1.0.1: "SSH-2.0-libssh2_1.6.0" is the release; the fingerprint pack
    (one distribution's releases) cannot say it."""
    path = "opt/bit/lib/libssh2.so.1.0.1"
    comp = _composer([path], {path: ["SSH-2.0-libssh2_1.6.0", "libssh2_channel_set_blocking"]})
    comp._new(_fp("libssh2", [path]), owner=True)
    comp._read_fingerprint_releases()
    (c,) = comp.comps.values()
    assert (c.name, c.version) == ("libssh2", "1.6.0")
    assert c.properties["firmbom:version_basis"] == "version-string"
    assert c.key == ("sig:libssh2", "1.6.0")


def test_a_programs_own_name_is_no_label_of_the_project_it_holds():
    """Debian 12: readline's features in /usr/bin/bash, which states "@(#)Bash version 5.2.15(1) release GNU":
    5.2.15 is bash's release, not readline's."""
    path = "usr/bin/bash"
    comp = _composer([path], {path: ["@(#)Bash version 5.2.15(1) release GNU", "rl_tab_insert"]})
    comp._new(_fp("readline", [path]), owner=True)
    comp._read_fingerprint_releases()
    (c,) = comp.comps.values()
    assert c.version is None


def test_a_library_named_for_another_identified_project_is_no_label_of_the_project_it_holds():
    """Debian/Ubuntu/Alpine libksba.so: libtasn1's ASN.1 features match libksba's parser, and "This is Libksba
    1.6.3" is libksba's release (it was reported as libtasn1 1.6.3)."""
    path = "usr/lib/x86_64-linux-gnu/libksba.so.8.14.3"
    comp = _composer([path], {path: ["This is Libksba 1.6.3 - An X.509 and CMS Library", "enumerated_def"]})
    k = comp._new(_sig("libksba", "1.6.3", [path]), owner=True).key
    comp.file_owner[path] = k
    comp._new(_fp("libtasn1", [path]), owner=True)
    comp._read_fingerprint_releases()
    assert sorted((c.name, c.version) for c in comp.comps.values()) == [("libksba", "1.6.3"), ("libtasn1", None)]


def test_fingerprint_without_a_stated_release_stays_versionless():
    path = "lib/libfoo.so.1"
    comp = _composer([path], {path: ["nothing about a release here"]})
    comp._new(_fp("libfoo", [path]), owner=True)
    comp._read_fingerprint_releases()
    (c,) = comp.comps.values()
    assert c.version is None


def test_weak_fingerprint_on_a_program_nothing_owns_gives_it_up():
    """Netgear sbin/ip6tables: 18 shared strings (coverage 0.08) of libxtables are the iptables program's, and the
    program is left to join iptables; it is no component of its own."""
    comp = _composer(["usr/sbin/ip6tables"])
    comp._new(_fp("libxtables", ["usr/sbin/ip6tables"], score="0.080"), owner=True)
    comp._yield_fingerprints()
    assert not comp.comps


def test_library_named_for_the_sighted_project_belongs_to_the_package_that_owns_it():
    """ER-X: lib/libxtables.so.10.0.0 is a file of Debian's iptables package (a strong fingerprint of libxtables
    names the library, which is the package's file)."""
    comp = _composer(["lib/libxtables.so.10.0.0"])
    pkg = comp._new(Candidate(name="iptables", version="1.4.21", type="library", origin=ORIGIN_OSS, purl_type="deb",
                              files=["lib/libxtables.so.10.0.0"], group_key="pkg:iptables"), owner=True)
    comp.file_owner["lib/libxtables.so.10.0.0"] = pkg.key
    comp._new(_fp("libxtables", ["lib/libxtables.so.10.0.0"], score="0.795"), owner=True)
    comp._yield_fingerprints()
    assert [c.name for c in comp.comps.values()] == ["iptables"]

def test_fingerprint_takes_the_release_in_its_library_file_names_when_the_features_allow_it():
    """Netgear's Bitdefender libmbedtls.so.2.13.0 / libmbedcrypto.so.2.13.0: the file names state 2.13.0, one of the
    releases the features allow (2.13.0, 2.14.1)."""
    a, b = "opt/bit/lib/libmbedtls.so.2.13.0", "opt/bit/lib/libmbedcrypto.so.2.13.0"
    comp = _composer([a, b], {a: ["nothing"], b: ["nothing"]})
    g = _fp("mbedtls", [a, b])
    g.properties["firmbom:possible_versions"] = "2.13.0,2.14.1"
    comp._new(g, owner=True)
    comp._read_fingerprint_releases()
    (c,) = comp.comps.values()
    assert (c.version, c.properties["firmbom:version_basis"]) == ("2.13.0", "library file name")
    # a release the features rule out is not taken from a file name
    comp2 = _composer([a], {a: ["nothing"]})
    g2 = _fp("mbedtls", [a])
    g2.properties["firmbom:possible_versions"] = "2.14.1"
    comp2._new(g2, owner=True)
    comp2._read_fingerprint_releases()
    assert next(iter(comp2.comps.values())).version is None

def test_fingerprint_of_a_part_of_an_identified_project_is_that_project():
    """DIR-859: libxtables is built from the iptables source (one CPE product); its fingerprint in the
    ip6tables-multi program that iptables is identified in is iptables."""
    comp = _composer(["usr/sbin/iptables-multi"])
    ipt = _sig("iptables", "1.4.7", ["usr/sbin/iptables-multi"])
    ipt.cpe = "cpe:2.3:a:netfilter:iptables:1.4.7:*:*:*:*:*:*:*"
    comp._new(ipt, owner=True)
    g = _fp("libxtables", ["usr/sbin/iptables-multi"], score="0.480")
    g.cpe = "cpe:2.3:a:netfilter:iptables:*:*:*:*:*:*:*:*"
    comp._new(g, owner=True)
    comp._yield_fingerprints()
    assert [c.name for c in comp.comps.values()] == ["iptables"]


def test_fingerprint_keeps_a_file_another_kind_of_sighting_also_names():
    """A sighting of curl by its markers and the weak fingerprint of curl in one file are one component with the
    file: the markers are not a weak resemblance."""
    comp = _composer(["bin/booster"])
    g = _fp("curl", ["bin/booster"], score="0.060")
    g.evidence.append(Evidence("signature:curl", "markers", "bin/booster", "CURLOPT_", 0.5))
    comp._new(g, owner=True)
    comp._yield_fingerprints()
    assert [(c.name, sorted(c.files)) for c in comp.comps.values()] == [("curl", ["bin/booster"])]


def test_weak_fingerprint_with_a_stated_release_stays():
    """zlib 1.2.8 in ASUS's tdts.ko: a few features, but the module states 1.2.8 and the features allow it."""
    comp = _composer(["usr/bwdpi/tdts.ko"])
    g = _fp("zlib", ["usr/bwdpi/tdts.ko"], score="0.090")
    g.version = "1.2.8"
    g.properties["firmbom:version_basis"] = "fingerprint-and-version-string"
    comp._new(g, owner=True)
    comp._yield_fingerprints()
    assert [(c.name, c.version) for c in comp.comps.values()] == [("zlib", "1.2.8")]

def test_a_copy_without_a_stated_release_keeps_none():
    """ASUS's dcd states protobuf-c 1.0.2; the unrelated booster agent's static copy states no release and is a
    sighting of its own, not a second file of dcd's release."""
    from firmbom.analyze.detectors.fingerprints import _one_per_project
    dcd = _fp("protobuf-c", ["fw/usr/sbin/dcd"])
    dcd.version = "1.0.2"
    booster = _fp("protobuf-c", ["fw/bin/booster"])
    other = _fp("protobuf-c", ["fw/bin/other"])
    got = {(c.version, tuple(c.files)) for c in _one_per_project([(dcd, 0.6), (booster, 0.5), (other, 0.4)])}
    assert got == {("1.0.2", ("fw/usr/sbin/dcd",)), (None, ("fw/bin/booster", "fw/bin/other"))}


def _pkg(name: str, version: str, files: list[str]) -> Candidate:
    return Candidate(
        name=name, version=version, type="library", origin=ORIGIN_OSS, purl_type="deb", files=files,
        group_key=f"pkg:{name}", evidence=[Evidence("package-db:dpkg", "status", files[0], name, 1.0)])


def test_partial_fingerprint_yields_a_file_a_package_record_names():
    """Ubiquiti ER-X: libksba.so.8.11.6 is Debian's libksba8 1.3.5-2. Its ASN.1 code covers a fifth of libtasn1's
    features (0.212): no libtasn1 in libksba."""
    path = "usr/lib/mipsel-linux-gnu/libksba.so.8.11.6"
    comp = _composer([path])
    k = comp._new(_pkg("libksba8", "1.3.5-2", [path]), owner=True).key
    comp.file_owner[path] = k
    comp._new(_fp("libtasn1", [path], score="0.212"), owner=True)
    comp._yield_fingerprints()
    assert [c.name for c in comp.comps.values()] == ["libksba8"]


def test_static_copy_in_a_packaged_program_stays():
    """A fingerprint covering most of its project (readline in Debian's bash) is a static copy, package or not."""
    comp = _composer(["bin/bash"])
    k = comp._new(_pkg("bash", "5.1-2", ["bin/bash"]), owner=True).key
    comp.file_owner["bin/bash"] = k
    comp._new(_fp("readline", ["bin/bash"], score="0.864"), owner=True)
    comp._yield_fingerprints()
    assert sorted(c.name for c in comp.comps.values()) == ["bash", "readline"]


def test_header_instantiation_yields_the_files_a_release_of_the_project_names():
    """Netgear R7000: Boost's templates in ookla and the ReadyCLOUD programs, beside Boost 1.69.0 (ookla's
    re_detail_106900) and 1.56.0 / 1.54.0 read in the others: no versionless boost is left."""
    files = ["usr/sbin/ookla", "opt/rcagent/rcagentd", "opt/rcagent/rclibrary.so"]
    comp = _composer(files)
    inst = _sig("boost", None, files)
    inst.properties["firmbom:identity_basis"] = "header-instantiation"
    inst.evidence = [Evidence("signature:boost", "templates", f, "x", 0.7) for f in files]
    comp._new(inst, owner=False)
    comp._new(_sig("boost", "1.69.0", ["usr/sbin/ookla"]), owner=False)
    comp._new(_sig("boost", "1.56.0", ["opt/rcagent/rcagentd"]), owner=False)
    comp._yield_instantiations()
    left = sorted((c.version or "-", tuple(sorted(c.files))) for c in comp.comps.values())
    assert left == [("-", ("opt/rcagent/rclibrary.so",)), ("1.56.0", ("opt/rcagent/rcagentd",)),
                    ("1.69.0", ("usr/sbin/ookla",))]


def test_esp_idf_own_components_nest_in_the_framework():
    """ESP-AT on the ESP32-C3: ESP-IDF's own component directories (hal, esp_wifi) are parts of esp-idf 5.0.6,
    nested in it; lwip, which IDF vendors, keeps its own identity and place beside it."""
    image = "factory_MINI-1.bin"
    comp = _composer([image])
    app = comp._new(Candidate(name="esp-at", version="3.3.0.0", type="application", origin=ORIGIN_OSS,
                              purl_type="generic", files=[image], group_key="esp-app:esp-at"), owner=True)
    idf = comp._new(Candidate(name="esp-idf", version="5.0.6", type="framework", origin=ORIGIN_OSS,
                              purl_type="generic", files=[image], group_key="sig:esp_idf"), owner=False)
    parts = [comp._new(Candidate(name=n, version=None, type="library", origin=ORIGIN_OSS, purl_type="generic",
                                 files=[image], group_key=f"idf-component:{n}"), owner=False) for n in ("hal", "esp_wifi")]
    lwip = comp._new(_sig("lwip", None, [image]), owner=False)
    for c in [idf, lwip, *parts]:
        c.embedded_in = {app.key}
    comp._nest_framework_parts()
    for p in parts:
        assert p.embedded_in == {idf.key} and p.properties["firmbom:part_of"] == "esp-idf"
    assert lwip.embedded_in == {app.key} and "firmbom:part_of" not in lwip.properties
    assert idf.embedded_in == {app.key}
