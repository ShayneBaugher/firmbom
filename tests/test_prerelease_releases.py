"""A pre-release and the final release of one version are two releases: each file's own banner states its own.
Asus RT-AC68U holds Chart.js 1.0.1 (www/js/Chart.js) and 1.0.1-beta.4 (www/chart.js): two components, not one
whose evidence quotes both. The images are invented."""

from __future__ import annotations

import pytest

from firmbom.analyze.view import ScanView
from firmbom.compose.compose import Composer
from firmbom.compose.comp import separate_releases
from firmbom.core.versions import pre_release_apart, versions_agree
from firmbom.extract.engine import Tree
from firmbom.model import Candidate, Evidence


def _asset(path: str, version: str, quote: str) -> Candidate:
    return Candidate(name="chart.js", version=version, type="library", files=[path], group_key="npm-asset:chart.js",
                     owns_files=False, purl_type="npm",
                     evidence=[Evidence("web-asset:banner", "licence banner preserved in a bundled web asset",
                                        path + "#0x0", quote, 0.7)],
                     properties={"firmbom:embedded": "true", "firmbom:category": "web"})


@pytest.mark.parametrize("order", [0, 1])
def test_a_pre_release_and_its_final_release_stay_two_components(order):
    final = _asset("/www/js/Chart.js", "1.0.1", "Version: 1.0.1")
    beta = _asset("/www/chart.js", "1.0.1-beta.4", "Version: 1.0.1-beta.4")
    comps = Composer(ScanView(Tree(None)), facts=None).run([final, beta] if order else [beta, final])
    got = sorted((c.version, tuple(sorted(c.files)), tuple(e.quote for e in c.evidence)) for c in comps)
    assert got == [("1.0.1", ("/www/js/Chart.js",), ("Version: 1.0.1",)),
                   ("1.0.1-beta.4", ("/www/chart.js",), ("Version: 1.0.1-beta.4",))], got


def test_the_same_pre_release_in_two_files_is_one_component():
    a = _asset("/www/a/chart.js", "1.0.1-beta.4", "Version: 1.0.1-beta.4")
    b = _asset("/www/b/chart.js", "1.0.1-beta.4", "Version: 1.0.1-beta.4")
    comps = Composer(ScanView(Tree(None)), facts=None).run([a, b])
    assert [(c.version, sorted(c.files)) for c in comps] == [("1.0.1-beta.4", ["/www/a/chart.js", "/www/b/chart.js"])]


def test_pre_release_apart_names_only_a_final_release_and_its_own_pre_release():
    for final, pre in (("1.0.1", "1.0.1-beta.4"), ("1.0.1", "1.0.1-rc1"), ("2.0", "2.0beta12"), ("1.1", "1.1pre18"),
                       ("1.0.1", "1.0.1~alpha"), ("3.0.0", "3.0.0.rc.1"), ("5.9.4", "5.9.4.pre2")):
        assert pre_release_apart(final, pre) and pre_release_apart(pre, final), (final, pre)
    for a, b in (("9.8", "9.8p1"), ("5.15.0", "5.15.0-1ubuntu2"), ("1.0.1-beta", "1.0.1-beta.4"),
                 ("1.0.1-beta.4", "1.0.1-beta.4"), ("1.2", "1.2-developer"), ("1.0.1", "1.0.1-1"), ("1.0.1", "1.0.2-rc1")):
        assert not pre_release_apart(a, b), (a, b)
    assert versions_agree("1.0.1", "1.0.1-beta.4")  # (the looser question stays as it was)


def test_a_pre_release_a_name_only_echoes_folds_into_the_banners_release():
    """The same single copy: a banner's "1.0.1-beta.4" beside a file name or build directory that drops the tag."""
    for order in (0, 1):
        banner = _asset("/www/chart.js", "1.0.1-beta.4", "Version: 1.0.1-beta.4")
        named = _asset("/www/chart.js", "1.0.1", "chart-1.0.1.min.js")
        named.evidence = [Evidence("web-asset:file-name", "file name of a bundled web asset", named.files[0], "x", 0.6)]
        comps = Composer(ScanView(Tree(None)), facts=None).run([banner, named] if order else [named, banner])
        assert len(comps) == 1 and comps[0].files == {"/www/chart.js"}, [(c.version, sorted(c.files)) for c in comps]


def test_separate_releases_needs_both_sightings_to_state_their_own_release():
    assert separate_releases("1.0.1", ["web-asset:banner"], "1.0.1-beta.4", ["web-asset:banner"])
    assert separate_releases("5.9.4", ["signature:net_snmp"], "5.9.4.pre2", ["x", "signature:net_snmp"])
    assert not separate_releases("5.9.4", ["build-path"], "5.9.4.pre2", ["signature:net_snmp"])
    assert not separate_releases("2.1.5-1", ["package-db:opkg"], "2.1.5-beta", ["signature:libevent"])
    assert not separate_releases("1.0.1", ["web-asset:file-name"], "1.0.1-rc1", ["web-asset:banner"])
    assert not separate_releases("1.0.1", ["web-asset:banner"], "1.0.1", ["web-asset:banner"])
    assert not separate_releases(None, ["web-asset:banner"], "1.0.1-rc1", ["web-asset:banner"])
