"""Tests for the shared measurement helpers: miss causes (M2), phantom components (M3), calibration bands (M4).

Hand-made cases with invented names only (Acme, Gizmo, Widgetlib); no rule is written for a real binary.
"""

from __future__ import annotations

import pytest

from bench.scorers import _measure as ms
from bench.scorers.A import name_matches


def pkg(name: str, source: str | None = None, upstream: str = "1.0") -> dict:
    return {"name": name, "source": source or name, "upstream": upstream, "version": upstream + "-1"}


def owner(name, version, borrowed=False, name_ok=True, version_ok=False) -> ms.Owner:
    return ms.Owner(name=name, version=version, borrowed=borrowed, name_ok=name_ok, version_ok=version_ok)


# ---- M2: exactly one cause per miss -----------------------------------------------------------------------

MISS_CASES = {
    "truth_only": (False, [], False),
    "file_not_attributed": (True, [], True),
    "undetermined_no_trace": (True, [], False),
    "wrong_owner": (True, [owner("other", "2.0", name_ok=False)], False),
    "found_no_version": (True, [owner("acme", None, name_ok=True)], False),
    "version_borrowed": (True, [owner("acme", "2.0", borrowed=True, name_ok=True)], True),
    "version_wrong": (True, [owner("acme", "2.0", name_ok=True)], True),
    "undetermined_identity_ok": (True, [owner("acme", "1.0", name_ok=True, version_ok=True)], True),
}


@pytest.mark.parametrize("case", sorted(MISS_CASES))
def test_every_miss_gets_exactly_one_listed_cause(case):
    known, owners, named = MISS_CASES[case]
    cause = ms.package_cause(known, owners, named)
    assert isinstance(cause, str)
    assert cause in ms.CAUSES


EXPECTED = {
    "truth_only": "truth_only",
    "file_not_attributed": "file_not_attributed",
    "undetermined_no_trace": "undetermined",
    "wrong_owner": "wrong_owner",
    "found_no_version": "found_no_version",
    "version_borrowed": "version_borrowed",
    "version_wrong": "version_wrong",
    "undetermined_identity_ok": "undetermined",
}


def test_expected_causes():
    for case, (known, owners, named) in MISS_CASES.items():
        assert ms.package_cause(known, owners, named) == EXPECTED[case], case


def test_mixed_unversioned_and_wrong_prefers_unversioned():
    # A ranks unversioned above wrong_version: the best owner decides the class, so the cause follows it
    owners = [owner("acme", "2.0", name_ok=True), owner("acme", None, name_ok=True)]
    assert ms.package_cause(True, owners, True) == "found_no_version"


def test_cause_table_counts_every_miss_once():
    causes = [ms.package_cause(*MISS_CASES[c]) for c in MISS_CASES] + ["version_wrong", "truth_only"]
    table = ms.cause_table(causes)
    assert table["misses"] == len(causes)
    assert sum(table["counts"].values()) == len(causes)
    assert set(table["counts"]) == set(ms.CAUSES)
    assert table["counts"]["version_wrong"] == 2
    assert abs(sum(table["shares"].values()) - 1.0) < 1e-3


def test_unknown_cause_is_refused():
    with pytest.raises(ValueError):
        ms.cause_table(["made_up"])


def test_empty_cause_table_has_zero_shares():
    table = ms.cause_table([])
    assert table["misses"] == 0
    assert all(v == 0.0 for v in table["shares"].values())


# ---- M3: phantom components -------------------------------------------------------------------------------

def _acme_files():
    # two installed packages of the image, gizmo-client and gizmo-server, own the binaries below
    file_pkgs = {
        "/usr/bin/gizmo-keyscan": {"gizmo-client"},
        "/usr/sbin/gizmod": {"gizmo-server"},
        "/usr/lib/libwidget.so.1": {"widgetlib-1"},
    }
    return file_pkgs


def _match(pn, cn):
    return name_matches(PKGS[pn], cn)


PKGS = {"gizmo-client": pkg("gizmo-client", "gizmo"), "gizmo-server": pkg("gizmo-server", "gizmo"),
        "widgetlib-1": pkg("widgetlib-1", "widgetlib")}


def test_borrowed_library_claimed_from_other_packages_is_a_phantom():
    # the Acme analogue of the libssh2-in-openssh case: "widgetlib" claimed for gizmo binaries only
    verdict, det = ms.phantom_verdict("widgetlib", ["/usr/bin/gizmo-keyscan", "/usr/sbin/gizmod"],
                                      _acme_files(), _match)
    assert verdict == "phantom"
    assert det["packages"] == ["gizmo-client", "gizmo-server"]


def test_component_whose_own_package_owns_a_file_is_not_a_phantom():
    verdict, _ = ms.phantom_verdict("widgetlib", ["/usr/bin/gizmo-keyscan", "/usr/lib/libwidget.so.1"],
                                    _acme_files(), _match)
    assert verdict == "project"


def test_file_owned_by_no_installed_package_is_unexplained():
    verdict, det = ms.phantom_verdict("widgetlib", ["/usr/bin/gizmo-keyscan", "/opt/unknown"], _acme_files(), _match)
    assert verdict == "unexplained"
    assert det["file"] == "/opt/unknown"


def test_component_without_files_cannot_be_judged():
    assert ms.phantom_verdict("widgetlib", [], _acme_files(), _match)[0] == "no_files"


def test_majority_variant_counts_mostly_foreign_components():
    # two foreign files of three is a majority
    assert ms.majority_foreign("widgetlib", ["/usr/bin/gizmo-keyscan", "/usr/sbin/gizmod",
                                             "/usr/lib/libwidget.so.1"], _acme_files(), _match)
    # one foreign of two is not more than half
    assert not ms.majority_foreign("widgetlib", ["/usr/lib/libwidget.so.1", "/usr/bin/gizmo-keyscan"],
                                   _acme_files(), _match)


def test_phantom_metric_per_100_binaries():
    assert ms.phantom_metric(3, 200) == 1.5
    assert ms.phantom_metric(0, 0) is None


# ---- M5: usr-merged truth repair ---------------------------------------------------------------------------

def test_usr_merge_maps_legacy_dirs_only():
    assert ms.usr_merge("/bin/acmed") == "/usr/bin/acmed"
    assert ms.usr_merge("/sbin/acmectl") == "/usr/sbin/acmectl"
    assert ms.usr_merge("/usr/bin/acmed") == "/usr/bin/acmed"
    assert ms.usr_merge("/binary/acmed") == "/binary/acmed"


def test_repair_adds_elf_for_package_listed_under_bin(tmp_path):
    import tarfile
    src = tmp_path / "rootfs-nodb.tar"
    elf_bytes = b"\x7fELF" + b"\x00" * 60
    with tarfile.open(src, "w") as tf:
        import io
        for name, data in (("usr/bin/acmed", elf_bytes), ("usr/share/doc/acme/readme", b"text")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    truth = {"packages": [
        {"name": "acme-daemon", "source": "acme", "files": ["/bin/acmed", "/usr/share/doc/acme/readme"],
         "elf_files": []},
        {"name": "acme-doc", "source": "acme", "files": ["/usr/share/doc/acme/readme"], "elf_files": []},
    ]}
    repaired, changed = ms.repair_truth(truth, src)
    by = {p["name"]: p for p in repaired["packages"]}
    assert by["acme-daemon"]["elf_files"] == ["/usr/bin/acmed"]
    assert by["acme-daemon"]["files"] == ["/usr/bin/acmed", "/usr/share/doc/acme/readme"]
    assert by["acme-doc"]["elf_files"] == []
    assert [c["name"] for c in changed] == ["acme-daemon"]
    # the input is not modified
    assert truth["packages"][0]["elf_files"] == []


def test_repair_keeps_paths_of_an_image_that_is_not_usr_merged(tmp_path):
    """An image storing real files under /bin (Alpine) keeps them there: nothing is mapped to /usr/bin, and the
    directories it does not store anything under (/sbin here) are still mapped."""
    import io
    import tarfile
    src = tmp_path / "rootfs-nodb.tar"
    elf_bytes = b"\x7fELF" + b"\x00" * 60
    with tarfile.open(src, "w") as tf:
        for name, data in (("bin/acmebox", elf_bytes), ("usr/sbin/acmectl", elf_bytes)):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    truth = {"packages": [
        {"name": "acmebox", "source": "acmebox", "files": ["/bin/acmebox"], "elf_files": ["/bin/acmebox"]},
        {"name": "acme-shell", "source": "acme", "files": ["/bin/acmebox"], "elf_files": []},
        {"name": "acme-ctl", "source": "acme", "files": ["/sbin/acmectl"], "elf_files": []},
    ]}
    repaired, changed = ms.repair_truth(truth, src)
    by = {p["name"]: p for p in repaired["packages"]}
    assert by["acmebox"]["elf_files"] == ["/bin/acmebox"] and by["acmebox"]["files"] == ["/bin/acmebox"]
    assert by["acme-shell"]["elf_files"] == ["/bin/acmebox"]
    assert by["acme-ctl"]["elf_files"] == ["/usr/sbin/acmectl"]
    assert sorted(c["name"] for c in changed) == ["acme-ctl", "acme-shell"]


# ---- M4: confidence bands ---------------------------------------------------------------------------------

@pytest.mark.parametrize("conf,band", [(0.0, 0), (0.05, 0), (0.1, 1), (0.499, 4), (0.5, 5), (0.9, 9), (1.0, 9)])
def test_band_edges(conf, band):
    assert ms.band_of(conf) == band


def test_label_record_rejects_unknown_label():
    with pytest.raises(ValueError):
        ms.label_record("x", "acme", "1.0", 0.5, "maybe")
    assert ms.label_record("x", "acme", "1.0", 0.5, "right")["label"] == "right"

# ---- Ubuntu OSV record ids (corpus F truth) -------------------------------------------------------------------

def test_ubuntu_records_are_named_by_their_cve():
    from bench.corpora.F import _cve_of
    assert _cve_of({"id": "UBUNTU-CVE-2022-48174", "aliases": None}) == "CVE-2022-48174"
    assert _cve_of({"id": "CVE-2023-1", "aliases": []}) == "CVE-2023-1"
    assert _cve_of({"id": "LSN-0065-1", "aliases": None}) is None

# ---- M3 variant: the file list each component reports in scan.json --------------------------------------------

def test_scan_files_drops_the_archive_prefix():
    assert ms.scan_files(["rootfs-nodb.tar/usr/bin/gizmo-keyscan"]) == ["/usr/bin/gizmo-keyscan"]
    assert ms.scan_files(["/usr/sbin/gizmod"]) == ["/usr/sbin/gizmod"]


def _acme_truth():
    return {"packages": [
        {"name": "gizmo-client", "source": "gizmo", "upstream": "1.0", "version": "1.0-1",
         "files": ["/usr/bin/gizmo-keyscan"]},
        {"name": "gizmo-server", "source": "gizmo", "upstream": "1.0", "version": "1.0-1",
         "files": ["/usr/sbin/gizmod"]},
        {"name": "widgetlib-1", "source": "widgetlib", "upstream": "2.0", "version": "2.0-1",
         "files": ["/usr/lib/libwidget.so.1"]},
    ]}


def test_scanfiles_variant_counts_a_component_whose_listed_files_are_all_foreign():
    # the Acme analogue of libssh2-in-openssh: "widgetlib" lists only gizmo binaries
    from bench.scorers.A import _phantoms_scanfiles
    idx = {"pkg:generic/widgetlib": {"name": "widgetlib", "version": None, "type": "library",
                                     "files": ["rootfs-nodb.tar/usr/bin/gizmo-keyscan",
                                               "rootfs-nodb.tar/usr/sbin/gizmod"]}}
    found = _phantoms_scanfiles(_acme_truth(), idx)
    assert [p["name"] for p in found] == ["widgetlib"]
    assert found[0]["packages"] == ["gizmo-client", "gizmo-server"]


def test_scanfiles_variant_does_not_count_a_component_with_one_own_file():
    # the same component also listing its own library file is not a phantom under the all-files rule
    from bench.scorers.A import _phantoms_scanfiles
    idx = {"pkg:generic/widgetlib": {"name": "widgetlib", "version": None, "type": "library",
                                     "files": ["rootfs-nodb.tar/usr/bin/gizmo-keyscan",
                                               "rootfs-nodb.tar/usr/lib/libwidget.so.1"]}}
    assert _phantoms_scanfiles(_acme_truth(), idx) == []
