"""A whole-string version literal names the release of a fingerprint-identified project (fingerprints
``_version_from_literals``): the survivors of the release feature sets often exclude the true release (the pack holds
one distribution's builds), so a literal that is a release of the project, or a patch release on one of its
release lines, is the version; several qualifying literals abstain."""

from __future__ import annotations

from firmbom.analyze.detectors import fingerprints as fp


def _proj(versions: list[str]) -> fp._Project:
    return fp._Project(name="acme", cpe="acme:acme", license="MIT", supplier="Acme", core=frozenset(),
                       core_weight=0.0, max_weight=1.0,
                       raw_releases=[{"version": v, "dist": [], "miss": []} for v in versions])


RELS = ["1.18.0", "1.19.1", "1.20.1", "1.23.0", "1.26.0"]


def _ver(survivors, literals):
    return fp._version_from_literals(_proj(RELS), survivors, {v: v for v in literals})


def test_a_survivor_literal_keeps_priority():
    assert _ver(["1.23.0"], ["1.23.0"]) == ("1.23.0", "fingerprint-and-version-string")


def test_a_pack_release_literal_outside_the_survivors_is_the_version():
    # c-ares 1.22.0 style: survivors {1.23.0}, the literal names a pack release the features did not keep
    assert _ver(["1.23.0"], ["1.20.1"]) == ("1.20.1", "fingerprint-project-and-version-string")


def test_a_literal_that_is_no_release_of_the_project_is_ignored_by_the_release_step():
    assert _ver(["1.23.0"], ["9.9.9"]) == (None, "")
    assert _ver(["1.23.0"], ["3.1"]) == (None, "")


def test_several_release_literals_abstain():
    assert _ver(["1.23.0"], ["1.18.0", "1.20.1"]) == (None, "")
    assert _ver(["1.18.0", "1.20.1"], ["1.18.0", "1.20.1"]) == (None, "")


def test_a_patch_release_on_a_known_line_is_the_version():
    # xz 5.2.12 style: the pack has the 5.2 line (here 1.20), not that patch release
    assert _ver(["1.23.0"], ["1.20.4"]) == ("1.20.4", "fingerprint-project-line-and-version-string")


def test_a_line_literal_far_from_the_survivors_is_another_projects_number():
    # zlib's ZLIB_VERSION "1.2.13" in libssh2, whose features allow only 1.10.0: the 1.4 to 1.9 lines lie between
    rels = ["1.2", "1.2.8", "1.4.0", "1.5.0", "1.7.0", "1.8.0", "1.9.0", "1.10.0", "1.11.0"]
    assert fp._version_from_literals(_proj(rels), ["1.10.0"], {"1.2.13": "1.2.13"}) == (None, "")
    assert _ver(["1.23.0"], ["1.19.4"]) == (None, "")  # the 1.20 line lies between
    # ... but a release the pack knows is taken however far from the survivors (nghttp2 1.58.0 built at -O0)
    assert _ver(["1.23.0"], ["1.18.0"]) == ("1.18.0", "fingerprint-project-and-version-string")


def test_the_line_step_needs_three_parts_a_known_line_and_no_newer_than_the_pack():
    assert _ver(["1.23.0"], ["1.19"]) == (None, "")          # two parts: too loose
    assert _ver(["1.23.0"], ["1.21.3"]) == (None, "")        # the pack has no 1.21 line
    assert _ver(["1.23.0"], ["1.26.7"]) == (None, "")        # past the newest release the pack knows
    assert _ver(["1.23.0"], ["1.20.5", "1.23.4"]) == (None, "")  # two line literals: abstain


def test_a_release_literal_wins_over_a_line_literal():
    assert _ver(["1.23.0"], ["1.20.1", "1.19.4"]) == ("1.20.1", "fingerprint-project-and-version-string")


def test_no_literals_no_version():
    assert fp._version_from_literals(_proj(RELS), ["1.23.0"], None) == (None, "")
