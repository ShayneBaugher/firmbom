"""W4: a generic sighting of a project gives up the files an exact identity of the same project names, and the
evidence located in them; its fingerprint statistics are recounted from what remains. Names are invented (Acme)."""

from __future__ import annotations

import types

from firmbom.analyze.detectors import fingerprints
from firmbom.compose.compose import Composer, _Comp
from firmbom.model import ORIGIN_OSS, ORIGIN_UNKNOWN, Candidate, Evidence

LIB = "rootfs/usr/lib/libacme.so.1.0.1"
TOOL = "rootfs/usr/bin/acme-tool"
OTHER = "rootfs/usr/bin/acme-other"


def _composer() -> Composer:
    return Composer(types.SimpleNamespace(nodes=[]), None)


def _exact(files: set[str], version: str = "1.2.3-1") -> _Comp:
    """A package whose files a known-file hash identifies: the Debian package libacme1 of source acme-lib."""
    comp = _Comp(key=("name:libacme1", version), name="libacme1", version=version, type="library",
                 origin=ORIGIN_OSS, purl_type="deb", files=set(files), owner=True,
                 properties={"firmbom:identity_basis": "known-file hash", "firmbom:source_package": "acme-lib"})
    comp.evidence = [Evidence("known-file", "file content recorded for this package", f, "", 0.95)
                     for f in sorted(files)]
    return comp


def _fp(name: str, loc: str, quote: str, conf: float = 0.8) -> Evidence:
    return Evidence(f"binary:fingerprint:{name}", "feature sighting", loc, quote, conf)


def _generic(version: str | None = None) -> _Comp:
    comp = _Comp(key=("sig:acme-lib", version or ""), name="acme-lib", version=version, type="library",
                 origin=ORIGIN_OSS, purl_type="generic", files={TOOL, LIB}, group_key="sig:acme-lib")
    comp.evidence = [_fp("acme-lib", LIB, "acme_open_session"), _fp("acme-lib", LIB, "acme_close_session"),
                     _fp("acme-lib", TOOL, "acme tool usage"), _fp("acme-lib", OTHER, "acme other usage")]
    comp.properties = {"firmbom:fingerprint": "true", "firmbom:fingerprint_score": "0.833",
                       "firmbom:fingerprint_margin": "0.811", "firmbom:fingerprint_matched": "809",
                       "firmbom:possible_versions": "1.1.0,1.2.3",
                       "firmbom:version_basis": "fingerprint-one-minor-line"}
    return comp


def _cand(evidence: list[Evidence], props: dict[str, str], version: str | None = None) -> Candidate:
    return Candidate(name="acme-lib", version=version, type="library", origin=ORIGIN_OSS, purl_type="generic",
                     files=[TOOL, OTHER], evidence=evidence, properties=props, group_key="sig:acme-lib")


def _must_not_run(*_args):
    raise AssertionError("the recount must not run here")


def test_generic_gives_up_the_exact_file_and_its_evidence(monkeypatch):
    seen = {}

    def fake(view, facts, paths, name):
        seen["paths"], seen["name"] = sorted(paths), name
        return [_cand([_fp("acme-lib", TOOL, "acme tool usage", 0.45)],
                      {"firmbom:fingerprint": "true", "firmbom:fingerprint_score": "0.120",
                       "firmbom:fingerprint_margin": "0.050", "firmbom:fingerprint_matched": "40",
                       "firmbom:possible_versions": "1.1.0", "firmbom:version_basis": "fingerprint-single-candidate"})]

    monkeypatch.setattr(fingerprints, "reidentify", fake)
    c = _composer()
    exact, gen = _exact({LIB}), _generic()
    c.comps = {exact.key: exact, gen.key: gen}
    c._yield_to_exact()
    assert gen.key in c.comps
    assert gen.files == {TOOL}
    assert all(e.location != LIB for e in gen.evidence), [e.location for e in gen.evidence]
    assert seen == {"paths": sorted([TOOL, OTHER]), "name": "acme-lib"}
    # the statistics are the remaining evidence's, not the removed file's
    assert gen.properties["firmbom:fingerprint_score"] == "0.120"
    assert gen.properties["firmbom:possible_versions"] == "1.1.0"
    assert gen.version is None  # no version statement of its own was ever part of this sighting


def test_generic_with_nothing_left_is_removed(monkeypatch):
    monkeypatch.setattr(fingerprints, "reidentify", _must_not_run)
    c = _composer()
    exact = _exact({LIB, TOOL, OTHER})
    gen = _generic()
    gen.files = {LIB}
    gen.evidence = [_fp("acme-lib", LIB, "acme_open_session")]
    host = _Comp(key=("sig:acme-host", ""), name="acme-host", version=None, type="application",
                 origin=ORIGIN_UNKNOWN, files={"rootfs/usr/bin/host"}, embedded_in={gen.key})
    c.comps = {exact.key: exact, gen.key: gen, host.key: host}
    c._yield_to_exact()
    assert gen.key not in c.comps and exact.key in c.comps
    assert host.embedded_in == set()


def test_unrelated_project_keeps_the_file(monkeypatch):
    monkeypatch.setattr(fingerprints, "reidentify", _must_not_run)
    c = _composer()
    exact = _exact({LIB})
    zeta = _generic()
    zeta.name, zeta.key = "zeta-codec", ("sig:zeta-codec", "")
    c.comps = {exact.key: exact, zeta.key: zeta}
    c._yield_to_exact()
    assert zeta.files == {TOOL, LIB}


def test_version_from_removed_evidence_disappears(monkeypatch):
    """A release stated by a version literal in the exact file is that file's: once it is taken away, the
    generic sighting has no version."""
    monkeypatch.setattr(fingerprints, "reidentify", lambda *a: [])
    c = _composer()
    exact = _exact({LIB})
    gen = _generic(version="2.7.0")
    gen.files = {LIB, TOOL}
    gen.evidence = [_fp("acme-lib", LIB, "2.7.0", 0.9), _fp("acme-lib", TOOL, "acme tool usage")]
    gen.properties["firmbom:version_basis"] = "fingerprint-and-version-string"
    c.comps = {exact.key: exact, gen.key: gen}
    c._yield_to_exact()
    assert gen.version is None and gen.files == {TOOL}
    assert "firmbom:version_basis" not in gen.properties


def test_version_stated_by_a_remaining_file_stays(monkeypatch):
    """The release rests on a file that keeps its evidence: the recount finds it there again."""
    monkeypatch.setattr(fingerprints, "reidentify",
                        lambda *a: [_cand([_fp("acme-lib", TOOL, "2.7.0", 0.9)],
                                          {"firmbom:version_basis": "fingerprint-and-version-string"}, "2.7.0")])
    c = _composer()
    exact = _exact({LIB})
    gen = _generic(version="2.7.0")
    gen.files = {TOOL, LIB}
    gen.evidence = [_fp("acme-lib", TOOL, "2.7.0", 0.9), _fp("acme-lib", LIB, "acme_open_session")]
    gen.properties["firmbom:version_basis"] = "fingerprint-and-version-string"
    c.comps = {exact.key: exact, gen.key: gen}
    c._yield_to_exact()
    assert gen.version == "2.7.0" and gen.files == {TOOL}


def _krb5(files, version, evidence):
    key = ("sig:krb5", version or "")
    comp = _Comp(key=key, name="krb5", version=version, type="library", origin=ORIGIN_OSS, purl_type="generic",
                 files=set(files), group_key="sig:krb5")
    comp.evidence = evidence
    return comp


def test_fingerprint_sighting_of_the_projects_own_library_folds_into_its_component():
    # krb5 from its soname, and a versionless fingerprint sighting of krb5 in another of krb5's own libraries:
    # one build, so one component (left apart, krb5's other libraries joined neither)
    lib = "rootfs/usr/lib/x86_64-linux-gnu/libkrb5.so.3.3"
    gss = "rootfs/usr/lib/x86_64-linux-gnu/libgssapi_krb5.so.2.2"
    prog = "rootfs/usr/bin/acme-static"
    c = _composer()
    named = _krb5({lib}, "1.20.1", [Evidence("elf:soname-version", "soname", lib, "", 0.7)])
    sighting = _krb5({gss}, None, [_fp("krb5", gss, "krb5_gss_init")])
    c.comps = {named.key: named, sighting.key: sighting}
    c.file_owner = {gss: sighting.key}
    c._fold_fingerprint_members()
    assert list(c.comps) == [named.key] and named.files == {lib, gss}
    assert c.file_owner[gss] == named.key
    # a copy compiled into another program is not one of krb5's files: it can be another release, so it stays
    c = _composer()
    named = _krb5({lib}, "1.20.1", [Evidence("elf:soname-version", "soname", lib, "", 0.7)])
    static = _krb5({prog}, None, [_fp("krb5", prog, "krb5_gss_init")])
    c.comps = {named.key: named, static.key: static}
    c._fold_fingerprint_members()
    assert set(c.comps) == {named.key, static.key}


def test_fingerprint_sighting_gives_its_projects_own_library_and_keeps_the_rest(monkeypatch):
    # libtirpc named in libtirpc.so and in glibc's libc.so.6 (Sun RPC code): the library joins libtirpc's
    # component, the libc sighting stays and is recounted from what it keeps
    own = "rootfs/usr/lib/x86_64-linux-gnu/libtirpc.so.3.0.0"
    libc = "rootfs/usr/lib/x86_64-linux-gnu/libc.so.6"
    monkeypatch.setattr(fingerprints, "reidentify", lambda view, facts, paths, name: [])
    c = _composer()
    named = _Comp(key=("sig:libtirpc", "1.3.3"), name="libtirpc", version="1.3.3", type="library",
                  origin=ORIGIN_OSS, purl_type="generic", files=set(), group_key="sig:libtirpc")
    named.evidence = [Evidence("package-doc:debian-changelog", "changelog", "rootfs/usr/share/doc/x", "", 0.7)]
    sighting = _Comp(key=("sig:libtirpc", ""), name="libtirpc", version=None, type="library", origin=ORIGIN_OSS,
                     purl_type="generic", files={own, libc}, group_key="sig:libtirpc")
    sighting.evidence = [_fp("libtirpc", own, "clnt_create"), _fp("libtirpc", libc, "svc_register")]
    c.comps = {named.key: named, sighting.key: sighting}
    c.file_owner = {own: sighting.key, libc: sighting.key}
    c._fold_fingerprint_members()
    assert named.files == {own} and c.file_owner[own] == named.key
    assert sighting.key in c.comps and sighting.files == {libc}
