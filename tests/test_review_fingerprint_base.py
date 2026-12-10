"""The fingerprint pack builder subtracts the features of base libraries (glibc, musl, libsystemd, libdbus) from
every project: strings a C library or libsystemd carries (errno names, D-Bus error names) name no project, and
they made false components (avahi, libuv). The base library's own pack project (libdbus is dbus) keeps them."""

from __future__ import annotations

import importlib.util
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "build_fingerprints", Path(__file__).resolve().parent.parent / "tools" / "build_fingerprints.py")
bf = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(bf)


def test_base_library_features_are_dropped_from_other_projects_only():
    rows = {
        "acmezip": [{"version": "1.0", "feats": {1, 2, 3, 10}}, {"version": "1.1", "feats": {1, 2, 3, 11, 20}}],
        "dbus": [{"version": "1.14", "feats": {20, 21, 30}}],
    }
    base = {"glibc": (None, {10, 11, 99}), "libdbus": ("dbus", {20, 21})}
    dropped = bf.subtract_base(rows, base)
    assert [r["feats"] for r in rows["acmezip"]] == [{1, 2, 3}, {1, 2, 3}]
    assert rows["dbus"][0]["feats"] == {20, 21, 30}  # its own base library: kept
    assert dropped == {"acmezip": 3, "dbus": 0}


def test_every_base_library_is_declared_with_its_own_project_and_a_release_limit():
    names = {p["name"] for p in bf.PROJECTS}
    for b in bf.BASE_LIBRARIES:
        assert b["name"] not in names  # a base library is not a pack project
        assert b["of"] is None or b["of"] in names
        assert b["max_releases"] >= 1
    assert {"glibc", "musl", "libsystemd", "libdbus"} <= {b["name"] for b in bf.BASE_LIBRARIES}
