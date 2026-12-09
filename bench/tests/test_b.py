"""Unit tests for corpus B matching rules (bench/scorers/_b_match.py) and the OpenWrt status parser."""

import pytest

from bench.scorers._b_match import (MISNAMED, MISSING, OK, UNVERSIONED, WRONG_VERSION, classify, name_keys,
                                    names_match, norm_name, upstream_version, versions_match)


@pytest.mark.parametrize("raw,expected", [
    ("1.2.5-r4", "1.2.5"),
    ("1.36.1-2", "1.36.1"),
    ("2023.03.15~9b5b683f-r1", "2023.03.15"),
    ("2024.10.16~38eccbb1-r1", "2024.10.16"),
    ("2.4.1+git20200101", "2.4.1"),
    ("1.0.3-git-20210101-abcdef1", "1.0.3"),
    ("1:9.2-1", "9.2"),
    ("3.1.0_git1a2b3c4d", "3.1.0"),
    ("2024-01-02-abcdef12", "2024-01-02"),
    ("1.2-g1a2b3c4", "1.2"),
    ("8.2.2", "8.2.2"),
    ("", ""),
    ("2.80-16.3", "2.80"),
    ("5.5.3-stable-1", "5.5.3"),
    ("2.4.8.git-2020-10-03-3", "2.4.8"),
    ("5.9-8fab0c9e-3", "5.9"),
])
def test_upstream_version(raw, expected):
    assert upstream_version(raw) == expected


def test_abi_suffix_is_dropped_only_when_it_is_the_soname_version():
    from bench.scorers._b_match import abi_stripped
    assert abi_stripped("libjson-script20230523", ["/lib/libjson_script.so.20230523"]) == "libjson-script"
    assert abi_stripped("libuuid1", ["/usr/lib/libuuid.so.1.3.0"]) == "libuuid"
    assert abi_stripped("libpcre2-8", ["/usr/lib/libpcre2-8.so.0.11.2"]) is None
    assert abi_stripped("dnsmasq", ["/usr/sbin/dnsmasq"]) is None
    names, _ = truth_identity("libuuid1", "2.39-2", "util-linux", "util-linux", False, "", ["/usr/lib/libuuid.so.1"])
    assert names == ["libuuid1", "libuuid", "util-linux"]


def test_same_upstream_version_across_release_suffixes():
    assert versions_match("1.36.1", "1.36.1-r3")
    assert versions_match("2023.03.15", "2023.03.15~9b5b683f-r1")
    assert not versions_match("1.36.1", "1.36.2-r1")
    # an unknown version never matches
    assert not versions_match("", "1.0")
    assert not versions_match(None, None)


def test_norm_name_and_lib_prefix():
    assert norm_name("Libc_Foo.Bar") == "libc-foo-bar"
    assert name_keys("libcurl") == {"libcurl", "curl"}
    assert names_match("curl", "libcurl")
    assert names_match("libcurl", "curl")
    assert names_match("json_c", "json-c")
    assert names_match("musl", "musl")
    assert not names_match("musl", "glibc")
    # ``lib`` alone is not stripped to nothing
    assert name_keys("lib") == {"lib"}
    assert not names_match("", "busybox")


def test_classify_ok_when_any_owner_matches_name_and_version():
    owners = [("curl", "8.5.0"), ("other", "1.0")]
    assert classify(["libcurl", "curl"], "8.5.0-r1", owners) == OK


def test_classify_prefers_better_outcome_across_owners():
    owners = [("busybox", "1.30.0"), ("busybox", "")]
    assert classify(["busybox"], "1.36.1", owners) == UNVERSIONED
    owners = [("busybox", "1.30.0"), ("busybox", "1.36.1")]
    assert classify(["busybox"], "1.36.1", owners) == OK


def test_classify_wrong_version_and_misnamed_and_missing():
    assert classify(["dropbear"], "2022.83", [("dropbear", "2020.81")]) == WRONG_VERSION
    assert classify(["dropbear"], "2022.83", [("openssh", "9.6")]) == MISNAMED
    assert classify(["dropbear"], "2022.83", []) == MISSING


def test_classify_unversioned_name_match():
    assert classify(["musl"], "1.2.5", [("libc", "")]) == MISNAMED
    # OpenWrt libc is musl: the feed source basename gives the second name
    assert classify(["libc", "musl"], "1.2.5", [("libc", "")]) == UNVERSIONED
    assert classify(["libc", "musl"], "1.2.5-r4", [("musl", "1.2.5")]) == OK

from bench.scorers._b_match import KERNEL_NAMES, kernel_version_of, truth_identity


def test_kernel_version_of_kmod_version():
    assert kernel_version_of("6.6.144-r1") == "6.6.144"
    assert kernel_version_of("4.14.171-1") == "4.14.171"
    assert kernel_version_of("") == ""


def test_in_tree_kmod_identity_is_the_kernel():
    names, ver = truth_identity("kmod-nft-core", "6.6.144-r1", "", "", True, "6.6.144")
    assert names == KERNEL_NAMES and ver == "6.6.144"
    # a firmbom linux component at the same version is ok, a different kernel version is wrong_version
    assert classify(names, ver, [("linux", "6.6.144")]) == OK
    assert classify(names, ver, [("kernel", "5.15.0")]) == WRONG_VERSION
    assert classify(names, ver, [("linux_kernel", "")]) == UNVERSIONED
    assert classify(names, ver, [("nftables", "1.0.0")]) == MISNAMED


def test_out_of_tree_kmod_uses_source_package_name():
    names, ver = truth_identity("kmod-wireguard", "1.0.20210606-r1", "wireguard", "", False, "6.6.144")
    assert names == ["kmod-wireguard", "wireguard"] and ver == "1.0.20210606-r1"
    assert classify(names, ver, [("wireguard", "1.0.20210606")]) == OK
    assert classify(names, ver, [("linux", "6.6.144")]) == MISNAMED


def test_binary_identity_uses_makefile_source_and_upstream_name():
    names, ver = truth_identity("libc", "1.2.5-r4", "musl", "musl", False, "")
    assert names == ["libc", "musl"] and ver == "1.2.5-r4"
    assert classify(names, ver, [("musl", "1.2.5")]) == OK
    names, _ = truth_identity("libuuid1", "2.40.2-r1", "util-linux", "", False, "")
    assert classify(names, "2.40.2-r1", [("util-linux", "2.40.2")]) == OK
    # a missing source gives the binary name only, and a duplicate name is not repeated
    assert truth_identity("busybox", "1.36.1-r3", "", "busybox", False, "") == (["busybox"], "1.36.1-r3")
