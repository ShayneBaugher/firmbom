"""A git-snapshot package version keeps its identity; the CPE takes the release the files state."""

from __future__ import annotations

from firmbom.compose.compose import _Comp, make_cpe


def _comp(version, conflicts):
    c = _Comp(key=("k", "hostapd-common"), name="hostapd-common", version=version, type="application",
              origin="open-source", cpe="w1.fi:hostapd")
    c.conflicts.update(conflicts)
    return c


def test_snapshot_package_takes_the_stated_release():
    assert make_cpe(_comp("2022-01-16-cff80b4f-3", {"2.10"})) == "cpe:2.3:a:w1.fi:hostapd:2.10:*:*:*:*:*:*:*"


def test_two_stated_releases_leave_the_snapshot():
    assert ":2022-01-16-cff80b4f:" in make_cpe(_comp("2022-01-16-cff80b4f-3", {"2.9", "2.10"}))


def test_a_numbered_package_version_is_never_overridden():
    assert ":2.9:" in make_cpe(_comp("2.9-1", {"2.10"}))
