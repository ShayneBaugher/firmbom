"""firmbom compare: lenient and strict (one-to-one) scoring."""

from __future__ import annotations

import json
from pathlib import Path

from firmbom.sbomtools.compare import compare


def _cdx(path: Path, comps: list[dict]) -> Path:
    path.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps}))
    return path


def _c(name, version, purl=None, cpe=None):
    d = {"type": "library", "name": name, "version": version}
    if purl:
        d["purl"] = purl
    if cpe:
        d["cpe"] = cpe
    return d


def test_exact_prefix_and_wrong_versions(tmp_path: Path):
    truth = _cdx(tmp_path / "t.json", [_c("zlib", "1.2.13"), _c("openssl", "1.1.1"), _c("curl", "7.88.1"),
                                       _c("busybox", "1.36.1")])
    ours = _cdx(tmp_path / "o.json", [_c("zlib", "1.2.13"), _c("openssl", "1.1.1w"), _c("curl", "8.0.0"),
                                      _c("dropbear", "2022.83")])
    r = compare(truth, ours)
    assert r["truth_components"] == 4 and r["our_components"] == 4
    assert r["matched_strict"] == 3
    assert r["recall_strict"] == 0.75
    assert r["precision"] == 0.75
    assert r["version_exact_of_matched"] == round(1 / 3, 3)  # only zlib is exact
    assert r["version_prefix_of_matched"] == round(2 / 3, 3)  # openssl 1.1.1 vs 1.1.1w agrees as a prefix
    assert r["wrong_version_count"] == 1 and "curl" in r["wrong_version_pairs"][0]
    assert r["missed"] == ["busybox 1.36.1"]


def test_duplicates_do_not_inflate_precision(tmp_path: Path):
    truth = _cdx(tmp_path / "t.json", [_c("zlib", "1.2.13")])
    ours = _cdx(tmp_path / "o.json", [_c("zlib", "1.2.13"), _c("zlib", "1.2.11"), _c("zlib", "1.2.8")])
    r = compare(truth, ours)
    assert r["recall_strict"] == 1.0
    assert r["precision"] == round(1 / 3, 3)
    assert r["unclaimed_with_version"] == 2


def test_one_of_ours_answers_one_reference_row(tmp_path: Path):
    truth = _cdx(tmp_path / "t.json", [_c("libfoo", "1.0"), _c("libfoo-dev", "1.0")])
    ours = _cdx(tmp_path / "o.json", [_c("libfoo", "1.0")])
    r = compare(truth, ours)
    assert r["matched_strict"] == 1


def test_subpackages_sharing_a_cpe_pair_by_their_own_names(tmp_path: Path):
    # OpenWrt's dropbear and dropbearconvert carry the same CPE: each reference row takes the one of its own name,
    # in whichever order the rows come, instead of neither being scored for want of a single candidate
    cpe = "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2022.82:*:*:*:*:*:*:*"
    rows = [_c("dropbearconvert", "2022.82", cpe=cpe), _c("dropbear", "2022.82", cpe=cpe)]
    for order in (rows, rows[::-1]):
        truth = _cdx(tmp_path / "t.json", order)
        ours = _cdx(tmp_path / "o.json", [_c("dropbear", "2022.82", cpe=cpe),
                                          _c("dropbearconvert", "2022.82", cpe=cpe)])
        r = compare(truth, ours)
        assert r["matched_strict"] == 2 and r["missed"] == []
        assert r["version_exact_of_matched"] == 1.0


def test_a_shared_name_key_prefers_the_matching_release(tmp_path: Path):
    # openssh's packages share its CPE; with no package of the row's own name, the one of its release answers it
    cpe = "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
    truth = _cdx(tmp_path / "t.json", [_c("openssh", "9.9p2", cpe=cpe)])
    ours = _cdx(tmp_path / "o.json", [_c("openssh-keygen", "9.8p1", cpe=cpe), _c("openssh-client", "9.9p2", cpe=cpe)])
    r = compare(truth, ours)
    assert r["matched_strict"] == 1 and r["wrong_version_count"] == 0


def test_partitions_split_names_stably_and_disjointly(tmp_path: Path):
    from firmbom.sbomtools.compare import in_heldout
    names = [f"pkg{chr(97 + i)}{chr(97 + j)}x" for i in range(26) for j in range(10)]
    truth = _cdx(tmp_path / "t.json", [_c(n, "1.0") for n in names])
    ours = _cdx(tmp_path / "o.json", [_c(n, "1.0") for n in names])
    tune, held = compare(truth, ours, "tune"), compare(truth, ours, "heldout")
    assert tune["truth_components"] + held["truth_components"] == len(names)
    assert tune["truth_components"] == sum(not in_heldout(n) for n in names)
    assert 0.1 < held["truth_components"] / len(names) < 0.3
    assert tune["recall_strict"] == held["recall_strict"] == 1.0
    assert in_heldout("zlib") == in_heldout("libzlib")  # by base name: lib prefix does not move a name


def test_cli_gate_exit_status(tmp_path: Path):
    from firmbom.cli import main
    truth = _cdx(tmp_path / "t.json", [_c("zlib", "1.2.13"), _c("curl", "7.88.1")])
    ours = _cdx(tmp_path / "o.json", [_c("zlib", "1.2.13"), _c("curl", "8.0.0")])
    assert main(["compare", str(truth), str(ours), "--min-recall", "0.9"]) == 0
    assert main(["compare", str(truth), str(ours), "--min-version-exact", "0.9"]) == 3
    assert main(["compare", str(truth), str(ours), "--min-precision", "1.0", "--json"]) == 0


def test_cpe_and_purl_correctness(tmp_path: Path):
    truth = _cdx(tmp_path / "t.json", [
        _c("openssl", "3.0.2", purl="pkg:deb/ubuntu/openssl@3.0.2", cpe="cpe:2.3:a:openssl:openssl:3.0.2:*:*:*:*:*:*:*"),
        _c("wget", "1.21", purl="pkg:deb/ubuntu/wget@1.21", cpe="cpe:2.3:a:gnu:wget:1.21:*:*:*:*:*:*:*")])
    ours = _cdx(tmp_path / "o.json", [
        _c("openssl", "3.0.2", purl="pkg:deb/ubuntu/openssl@3.0.2", cpe="cpe:2.3:a:openssl:openssl:3.0.2:*:*:*:*:*:*:*"),
        _c("wget", "1.21", purl="pkg:deb/ubuntu/wget@1.21", cpe="cpe:2.3:a:wget_project:wget:1.21:*:*:*:*:*:*:*")])
    r = compare(truth, ours)
    assert r["cpe_comparable"] == 2 and r["cpe_correct_of_comparable"] == 0.5
    assert r["purl_comparable"] == 2 and r["purl_correct_of_comparable"] == 1.0
