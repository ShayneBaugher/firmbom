"""Unit tests for the corpus C matcher (bench/scorers/_c_match.py). Hand-made cases, no firmbom."""

from __future__ import annotations

import pytest

from bench.scorers._c_match import (aggregate, canon_name, cpe_product, exact_version, is_runtime, minor_version,
                                    purl_product, score_item, version_of)


def _truth(lib="bzip2", ver="1.0.8", arch="x86_64", opt="O2"):
    return {"library": lib, "version": ver, "arch": arch, "opt": opt}


def test_alias_names_map_to_canonical():
    assert canon_name("libbz2") == "bzip2"
    assert canon_name("BZip2") == "bzip2"
    assert canon_name("liblzma") == "xz"
    assert canon_name("libsqlite3") == "sqlite"
    assert canon_name("mbedcrypto") == "mbedtls"
    assert canon_name("libjpeg-turbo") == "libjpeg-turbo"
    assert canon_name("libjpeg") == "libjpeg-turbo"


def test_soname_suffixes_are_stripped_before_lookup():
    assert canon_name("libexpat.so.1") == "expat"
    assert canon_name("libpcre2-8-0") == "pcre2"


def test_unknown_names_keep_their_spelling():
    assert canon_name("libfoo") == "libfoo"
    assert canon_name("") == ""
    assert canon_name(None) == ""


def test_purl_and_cpe_products():
    assert purl_product("pkg:generic/bzip2@1.0.8") == "bzip2"
    assert purl_product("pkg:deb/debian/libbz2-1.0@1.0.8?arch=amd64") == "libbz2-1.0"
    assert purl_product("not-a-purl") == ""
    assert cpe_product("cpe:2.3:a:bzip:bzip2:1.0.8:*:*:*:*:*:*:*") == "bzip2"
    assert cpe_product("") == ""


def test_runtime_pieces_are_neutral():
    assert is_runtime({"name": "glibc", "version": "2.41"})
    assert is_runtime({"name": "libgcc_s.so.1"})
    assert is_runtime({"name": "libc.so.6"})
    assert not is_runtime({"name": "bzip2", "version": "1.0.8"})


@pytest.mark.parametrize("raw,expected", [
    ("1.0.8", "1.0.8"),
    ("R_2_6_4", "2.6.4"),
    ("3.46.0", "3.46.0"),
    ("1.10.0-dirty", "1.10.0"),
    ("version 2.14.1 (build 7)", "2.14.1"),
    ("", ""),
    (None, ""),
])
def test_version_extraction(raw, expected):
    assert version_of(raw) == expected


def test_exact_version_ignores_trailing_zero_and_prefix():
    assert exact_version("3.42", "3.42.0")
    assert exact_version("R_2_6_4", "2.6.4")
    assert not exact_version("1.0.6", "1.0.8")
    assert not exact_version("", "1.0.8")


def test_minor_version_means_major_minor_equal():
    assert minor_version("1.0.6", "1.0.8")
    assert not minor_version("1.1.0", "1.0.8")
    assert not minor_version("1", "1.0.8")


def test_item_found_exact_and_no_false():
    comps = [{"name": "bzip2", "version": "1.0.8"}, {"name": "glibc", "version": "2.41"}]
    r = score_item(_truth(), comps)
    assert r["found"] and r["exact"] and r["minor"]
    assert r["false"] == []


def test_item_minor_only_when_version_differs_in_patch():
    r = score_item(_truth(), [{"name": "libbz2", "version": "1.0.6"}])
    assert r["found"] and not r["exact"] and r["minor"]


def test_item_wrong_library_is_false_and_not_found():
    r = score_item(_truth("expat", "2.6.4"), [{"name": "sqlite", "version": "3.46.0"}])
    assert not r["found"]
    assert [f["name"] for f in r["false"]] == ["sqlite"]


def test_version_error_of_the_right_library_is_not_false():
    r = score_item(_truth("xz", "5.4.6"), [{"name": "xz", "version": "5.2.12"}, {"name": "liblzma", "version": "5.2.12"}])
    assert r["found"] and not r["exact"] and not r["minor"]
    assert r["false"] == []


def test_identity_through_purl_or_cpe_when_name_is_generic():
    comps = [{"name": "arch-dependency", "version": "3.46.0", "purl": "pkg:generic/sqlite@3.46.0"}]
    r = score_item(_truth("sqlite", "3.46.0"), comps)
    assert r["found"] and r["exact"]
    comps = [{"name": "x", "version": "2.6.4", "cpe": "cpe:2.3:a:libexpat_project:libexpat:2.6.4:*:*:*:*:*:*:*"}]
    r = score_item(_truth("expat", "2.6.4"), comps)
    assert r["found"] and r["exact"]


def test_scanned_executable_itself_is_neutral():
    # firmbom reports the unattributed test program as a component named prog (no version): neither credit nor penalty
    comps = [{"name": "prog", "version": None, "purl": "pkg:generic/prog"}, {"name": "bzip2", "version": "1.0.8"}]
    r = score_item(_truth(), comps)
    assert r["found"] and r["exact"] and r["false"] == []


def test_sub_components_of_the_same_library_are_not_false():
    comps = [{"name": "mbedtls", "version": "3.6.2"}, {"name": "mbedx509", "version": "3.6.2"},
             {"name": "mbedcrypto", "version": "3.6.2"}]
    r = score_item(_truth("mbedtls", "3.6.2"), comps)
    assert r["exact"] and r["false"] == []


def test_aggregate_rates_and_false_per_100():
    truths = {"a": _truth(), "b": _truth("expat", "2.6.4", "armv7", "Os"), "c": _truth("xz", "5.4.6", "mipsel", "O0")}
    per = {
        "a": score_item(truths["a"], [{"name": "bzip2", "version": "1.0.8"}]),
        "b": score_item(truths["b"], [{"name": "expat", "version": "2.5.0"}, {"name": "zlib", "version": "1.3"}]),
        "c": score_item(truths["c"], []),
    }
    agg = aggregate(per, truths)
    assert agg["items"] == 3
    assert agg["found_recall"] == pytest.approx(2 / 3, abs=1e-5)
    assert agg["exact_version"] == pytest.approx(1 / 3, abs=1e-5)
    # a (1.0.8 exact) is minor; b (2.5.0 vs 2.6.4) is not; c is not found
    assert agg["minor_version"] == pytest.approx(1 / 3, abs=1e-5)
    assert agg["false_components_per_100"] == pytest.approx(100 * 1 / 3, abs=1e-3)
    assert agg["breakdown"]["per_arch"]["armv7"]["found"] == 1.0
    assert agg["breakdown"]["per_library"]["xz"]["found"] == 0.0


def test_aggregate_empty():
    assert aggregate({}, {}) == {"items": 0}


def test_cryptographic_assets_are_neutral_and_counted_apart():
    comps = [{"name": "bzip2", "version": "1.0.8"}, {"name": "AES", "type": "cryptographic-asset"},
             {"name": "SHA-256", "type": "cryptographic-asset"}]
    r = score_item(_truth(), comps)
    assert r["found"] and r["exact"] and r["false"] == []
    assert len(r["crypto"]) == 2
    agg = aggregate({"a": r}, {"a": _truth()})
    assert agg["crypto_assets_per_100"] == 200.0
    assert agg["false_components_per_100"] == 0.0


def test_unversioned_duplicate_of_a_versioned_library_is_counted():
    from bench.scorers._c_match import unversioned_duplicates
    comps = [{"name": "zlib", "version": "1.3.1"}, {"name": "libz", "version": ""},
             {"name": "expat", "version": None}, {"name": "lz4", "version": "1.9.4"}]
    assert unversioned_duplicates(comps) == [{"name": "libz", "version": ""}]
    # two unversioned copies and no versioned one: no duplicate (counted as found/false elsewhere)
    assert unversioned_duplicates([{"name": "zlib"}, {"name": "libz"}]) == []
    r = score_item(_truth("zlib", "1.3.1"), comps)
    assert len(r["duplicates"]) == 1
    agg = aggregate({"a": r, "b": score_item(_truth("zlib", "1.3.1"), comps[:1])},
                    {"a": _truth("zlib", "1.3.1"), "b": _truth("zlib", "1.3.1")})
    assert agg["duplicate_components_per_100"] == 50.0
