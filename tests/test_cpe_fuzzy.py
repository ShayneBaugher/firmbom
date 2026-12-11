"""CPE assignment by name: a numbered sibling project must not be given the base project's CPE."""

from __future__ import annotations

from firmbom.compose.compose import _cpe_by_name


class _C:
    def __init__(self, name):
        self.name, self.version, self.files, self.properties = name, "1.0", [], {}
        self.purl_type, self.owner, self.cpe = "generic", None, None


def _cpe(name):
    return _cpe_by_name(_C(name))


def test_distinct_projects_are_not_mapped_to_a_similar_name():
    for n in ("wget2", "bzip3", "lz", "open2300"):
        assert _cpe(n) is None, n
    # tinyxml2 is its own NVD product (tinyxml2_project:tinyxml2), not tinyxml's
    assert _cpe("tinyxml2") == "tinyxml2_project:tinyxml2"
    assert _cpe("tinyxml") != _cpe("tinyxml2")


def test_major_number_names_still_resolve():
    assert _cpe("sqlite3") == "sqlite:sqlite"
    assert _cpe("python3") == "python:python"
    assert _cpe("libpng16") == "libpng:libpng"
