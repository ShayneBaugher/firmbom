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


def _jpeg_pair(excluded: str) -> list:
    from firmbom.model import Candidate
    fp = Candidate(name="libjpeg-turbo", files=["/usr/bin/app"], group_key="sig:libjpeg_turbo",
                   properties={"firmbom:possible_versions": "3.1.3", "firmbom:excluded_versions": excluded})
    sig = Candidate(name="libjpeg-turbo", version="3.0.4", files=["/usr/bin/app"], group_key="sig:libjpeg_turbo")
    return [fp, sig]


def test_a_release_the_fingerprint_pack_never_saw_is_not_ruled_out():
    # the pack holds only 3.1.3 (and 2.1.5 which the features exclude); the program states 3.0.4: one component
    from firmbom.analyze.view import ScanView
    from firmbom.compose.compose import Composer
    from firmbom.extract.engine import Tree
    comps = Composer(ScanView(Tree(None)), facts=None).run(_jpeg_pair("2.1.5"))
    assert [(c.name, c.version) for c in comps] == [("libjpeg-turbo", "3.0.4")]
    assert comps[0].properties["firmbom:version_basis"] == "release stated in the same file"
    assert not any("firmbom:excluded_versions" in c.properties for c in comps)
    # a release the features do rule out is not taken from the same file (the transient property is dropped)
    comps = Composer(ScanView(Tree(None)), facts=None).run(_jpeg_pair("2.1.5,3.0.4"))
    assert not any(c.properties.get("firmbom:version_basis") == "release stated in the same file" for c in comps)
    assert not any("firmbom:excluded_versions" in c.properties for c in comps)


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
