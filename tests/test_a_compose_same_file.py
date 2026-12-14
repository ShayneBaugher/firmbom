"""One copy of a project sighted twice in one file is one component: cJSON named by its number formats (no
release) and by cJSON_Version's sprintf arguments (1.7.18) in one static program; bzip2's fingerprint beside its
"1.0.5, 10-Dec-2007" (corpus C duplicates). The images are invented and built at run time."""

from __future__ import annotations

from test_a_compose_support import by_name, elf, scan_image

# mov r8d, 18 ; xor eax, eax ; mov ecx, 7 ; mov edx, 1 ; lea rsi, [rip+x] ; call sprintf
CJSON_VERSION = b"\x41\xb8\x12\0\0\0\x31\xc0\xb9\x07\0\0\0\xba\x01\0\0\0\x48\x8d\x35\0\0\0\0\xe8\0\0\0\0"


def test_cjson_markers_and_its_release_in_one_program_are_one_component(tmp_path):
    prog = elf(b"\x90" * 64 + CJSON_VERSION + b"\x90" * 64 + b"\0%1.15g\0%1.17g\0%i.%i.%i\0null\0true\0false\0")
    comps = scan_image(tmp_path, {"/usr/bin/app": prog})
    cj = by_name(comps, "cjson")
    assert [c.version for c in cj] == ["1.7.18"], [(c.version, sorted(c.files)) for c in cj]


def test_the_release_stated_in_the_file_beats_the_fingerprints_guess():
    # the program states libjpeg-turbo 3.0.4; its features read as 3.1.3 (a static build of another
    # configuration): one component, 3.0.4, with the fingerprint's guess kept as a property
    from firmbom.analyze.view import ScanView
    from firmbom.compose.compose import Composer
    from firmbom.extract.engine import Tree
    from firmbom.model import Candidate
    fp = Candidate(name="libjpeg-turbo", files=["/usr/bin/app"], group_key="sig:libjpeg_turbo",
                   properties={"firmbom:possible_versions": "3.1.3"})
    sig = Candidate(name="libjpeg-turbo", version="3.0.4", files=["/usr/bin/app"], group_key="sig:libjpeg_turbo")
    comps = Composer(ScanView(Tree(None)), facts=None).run([fp, sig])
    assert [(c.name, c.version) for c in comps] == [("libjpeg-turbo", "3.0.4")]
    assert comps[0].properties["firmbom:version_basis"] == "release stated in the same file"


def test_a_fingerprinted_member_library_joins_its_identified_project():
    # libxtables named by its Debian binary package, iptables 1.8.10 identified from xtables-nft-multi
    from firmbom.analyze.view import ScanView
    from firmbom.compose.compose import Composer
    from firmbom.extract.engine import Tree
    from firmbom.model import Candidate
    fp = Candidate(name="libxtables", files=["/usr/lib/libxtables.so.12.7.0"], group_key="fp:libxtables",
                   properties={"firmbom:possible_versions": "1.8.9,1.8.10"})
    ipt = Candidate(name="iptables", version="1.8.10", files=["/sbin/xtables-nft-multi"], group_key="sig:iptables")
    comps = Composer(ScanView(Tree(None)), facts=None).run([fp, ipt])
    assert [(c.name, c.version, sorted(c.files)) for c in comps] == [
        ("iptables", "1.8.10", ["/sbin/xtables-nft-multi", "/usr/lib/libxtables.so.12.7.0"])]
    # a library no member list names keeps the fingerprint's own name
    other = Candidate(name="libpopt", files=["/usr/lib/libpopt.so.0.0.2"], group_key="fp:libpopt")
    comps = Composer(ScanView(Tree(None)), facts=None).run([other])
    assert [(c.name, c.version) for c in comps] == [("libpopt", None)]


def test_a_literal_another_project_states_in_the_file_is_not_the_fingerprints_release():
    # libnftables.so.1.1.0 fingerprints weakly as libnftnl and holds nftables' "1.1.1"
    from firmbom.analyze.view import ScanView
    from firmbom.compose.compose import Composer
    from firmbom.extract.engine import Tree
    from firmbom.model import Candidate
    lib = "/usr/lib/libnftables.so.1.1.0"
    fp = Candidate(name="libnftnl", version="1.1.1", files=[lib], group_key="sig:libnftnl",
                   properties={"firmbom:version_basis": "fingerprint-project-and-version-string"})
    nft = Candidate(name="nftables", version="1.1.1", files=[lib], group_key="sig:nftables")
    comps = Composer(ScanView(Tree(None)), facts=None).run([fp, nft])
    # the file is nftables': the weak libnftnl sighting there is withdrawn
    assert [(c.name, c.version) for c in comps] == [("nftables", "1.1.1")]
    # Debian 13's libnghttp3.so fingerprints as nghttp2 and holds nghttp3's "1.8.0"; libnghttp2 is installed
    # too: the file stays nghttp3's and does not join nghttp2 1.64.0
    n3 = "/usr/lib/x86_64-linux-gnu/libnghttp3.so.9.2.6"
    n2 = "/usr/lib/x86_64-linux-gnu/libnghttp2.so.14.28.3"
    basis = {"firmbom:version_basis": "fingerprint-and-version-string"}
    cands = [Candidate(name="nghttp2", version="1.8.0", files=[n3], group_key="sig:nghttp2", properties=dict(basis)),
             Candidate(name="nghttp3", version="1.8.0", files=[n3], group_key="sig:nghttp3"),
             Candidate(name="nghttp2", version="1.64.0", files=[n2], group_key="sig:nghttp2")]
    comps = Composer(ScanView(Tree(None)), facts=None).run(cands)
    owner = {f: (c.name, c.version) for c in comps for f in c.files}
    assert owner == {n3: ("nghttp3", "1.8.0"), n2: ("nghttp2", "1.64.0")}


def test_another_projects_more_precise_release_is_not_the_literal():
    # Asus RT-AC68U usr/sbin/dcd: protobuf-c's "1.0.2" beside OpenSSL's "1.0.2a"
    from firmbom.compose.compose import Composer
    from firmbom.model import Candidate
    dcd = "/usr/sbin/dcd"
    pb = Candidate(name="protobuf-c", version="1.0.2", files=[dcd], group_key="sig:protobuf_c",
                   properties={"firmbom:version_basis": "fingerprint-and-version-string"})
    ossl = Candidate(name="openssl", version="1.0.2a", files=[dcd], group_key="sig:openssl")
    assert Composer._drop_other_projects_literals([pb, ossl]) == []
    assert pb.version == "1.0.2" and pb.files == [dcd]


def test_a_static_copy_keeps_its_file_when_its_literal_is_another_projects():
    # Asus RT-AC68U bin/booster: protobuf-c's features (0.53, 24 of its own) read PolarSSL's "1.2.3" as its release
    from firmbom.compose.compose import Composer
    from firmbom.model import Candidate
    booster = "/bin/booster"
    props = {"firmbom:version_basis": "fingerprint-project-line-and-version-string",
             "firmbom:fingerprint_score": "0.533", "firmbom:fingerprint_matched": "24",
             "firmbom:fingerprint_unique": "24"}
    pb = Candidate(name="protobuf-c", version="1.2.3", files=[booster], group_key="sig:protobuf_c",
                   properties=dict(props))
    ssl = Candidate(name="polarssl", version="1.2.3", files=[booster], group_key="sig:polarssl")
    assert Composer._drop_other_projects_literals([pb, ssl]) == []
    assert pb.version is None and pb.files == [booster]
    assert "polarssl" in pb.properties["firmbom:literal_of_other_project"]
    # a resemblance through shared code (few features of its own) still gives the file to the other project
    weak = Candidate(name="protobuf-c", version="1.2.3", files=[booster], group_key="sig:protobuf_c",
                     properties=dict(props, **{"firmbom:fingerprint_unique": "3"}))
    assert Composer._drop_other_projects_literals([weak, ssl]) == [weak]


def test_the_files_own_package_or_project_does_not_take_the_literal_away():
    from firmbom.analyze.view import ScanView
    from firmbom.compose.compose import Composer
    from firmbom.extract.engine import Tree
    from firmbom.model import Candidate
    basis = {"firmbom:version_basis": "fingerprint-project-and-version-string"}
    # Debian's package entry for the file states the same release: it confirms the literal
    lib = "/usr/lib/x86_64-linux-gnu/libnghttp3.so.9.2.6"
    fp = Candidate(name="nghttp3", version="1.8.0", files=[lib], group_key="fp:nghttp3", properties=dict(basis))
    deb = Candidate(name="libnghttp3-9", version="1.8.0-1", files=[lib], group_key="name:libnghttp3-9")
    comps = Composer(ScanView(Tree(None)), facts=None).run([fp, deb])
    assert {(c.name, c.version) for c in comps} >= {("nghttp3", "1.8.0")}
    # a library of the identified project itself (libxtables is iptables')
    xt = "/usr/lib/libxtables.so.12.7.0"
    fp = Candidate(name="libxtables", version="1.8.11", files=[xt], group_key="fp:libxtables", properties=dict(basis))
    ipt = Candidate(name="iptables", version="1.8.11", files=[xt, "/sbin/xtables-nft-multi"], group_key="sig:iptables")
    comps = Composer(ScanView(Tree(None)), facts=None).run([fp, ipt])
    assert [(c.name, c.version) for c in comps] == [("iptables", "1.8.11")]


def test_openwrt_dated_snapshot_notations_agree():
    from firmbom.compose.compose import versions_agree
    assert versions_agree("2024-10-16-38eccbb1", "2024.10.16~38eccbb1-r1")
    assert not versions_agree("2024-10-16-38eccbb1", "2024.10.17~38eccbb1-r1")


def test_openssl_script_names_are_marked():
    from firmbom.analyze.rules.index import get_database
    assert "c_rehash" in get_database().signatures["openssl"].scripts


def test_two_releases_in_one_program_stay_unmerged(tmp_path):
    # a release the file's code states and another stated by a second copy elsewhere: the unversioned sighting of
    # the other program takes no release
    prog = elf(b"\x90" * 64 + CJSON_VERSION + b"\x90" * 64 + b"\0%1.15g\0%1.17g\0%i.%i.%i\0")
    other = elf(b"\0%1.15g\0%1.17g\0")
    comps = scan_image(tmp_path, {"/usr/bin/app": prog, "/usr/bin/tool": other})
    cj = by_name(comps, "cjson")
    by_file = {f.rsplit("/", 1)[-1]: c.version for c in cj for f in c.files}
    assert by_file["app"] == "1.7.18"
    assert by_file["tool"] is None
