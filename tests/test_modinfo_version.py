"""A modinfo "version" that is a sentence is no release."""

from firmbom.analyze.detectors.binary_meta import _RELEASE_LIKE


def test_release_like():
    for ok in ("1.2.3", "v2.0", "5.5.19-1", "C693", "20220209", "1.0.0+git1"):
        assert _RELEASE_LIKE.fullmatch(ok), ok
    for bad in ("backported from Linux (v5.5.19-0-g937381741d02) using backports v5.5.19-1-0-g41514d1d",
                "built by the vendor", ""):
        assert not _RELEASE_LIKE.fullmatch(bad), bad
