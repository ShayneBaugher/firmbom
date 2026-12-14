"""Releases a program or library states apart from its name, read only where they are anchored: opkg's commit and
commit date beside "opkg version %s", dropbear's release string right before its "Dropbear ... v%s" banner, iw's
"5.9-8fab0c9e" build string, util-linux's release in its own libraries, and four-part releases (libjpeg-turbo
2.1.5.1) read whole. The strings are invented in the shape the real files hold."""

from __future__ import annotations

from firmbom.analyze.rules.index import get_database


def _scan(strings: list[str], sig: str) -> list[str | None]:
    return [h.version for h in get_database().scan(list(enumerate(strings))) if h.sig == sig]


def _hinted(strings: list[str], base: str, sig: str) -> list[str | None]:
    return [h.version for h in get_database().scan_hinted(list(enumerate(strings)), base) if h.sig == sig]


def test_opkg_snapshot_named_by_commit_date_and_abbreviated_commit():
    s = ["Ad:f:ino:p:l:t:vV::", "1bf042dd06751b693a8544d2317e5b969d666b69 (2021-06-13)", "opkg version %s",
         "Confusion: getopt_long returned %d"]
    assert _scan(s, "openwrt_opkg") == ["2021-06-13-1bf042dd"]


def test_opkg_commit_not_beside_the_version_format_gives_nothing():
    s = ["1bf042dd06751b693a8544d2317e5b969d666b69 (2021-06-13)", "Usage: opkg [options]", "opkg version %s"]
    assert not [v for v in _scan(s, "openwrt_opkg") if v]
    # an abbreviated hash or a hash without its date is not the statement either
    assert not [v for v in _scan(["1bf042dd (2021-06-13)", "opkg version %s"], "openwrt_opkg") if v]


def test_dropbear_release_string_right_before_its_banner():
    # (other standalone numbers in the file: the release is not the file's only one)
    s = ["1.0", "2.0", "p@-", "2024.86", "Dropbear SSH client v%s https://matt.ucc.asn.au/dropbear/dropbear.html",
         "Usage: %s [options] [user@]host[/port] [command]"]
    assert _scan(s, "dropbear") == ["2024.86"]
    # a release-shaped string two strings away is not the banner's
    far = ["1.0", "2.0", "2024.86", "-p <remoteport>",
           "Dropbear SSH client v%s https://matt.ucc.asn.au/dropbear/dropbear.html"]
    assert not [v for v in _scan(far, "dropbear") if v]


def test_iw_build_string_with_source_hash():
    s = ["he-ltf-6", "0.8", "1.6", "3.2", "failed to allocate netlink message", "160MHz", "5.9-8fab0c9e"]
    assert _hinted(s, "iw", "iw") == ["5.9"]
    assert not _hinted(s, "iwinfo", "iw")


def test_util_linux_release_in_its_own_library():
    s = ["%s: devno 0x%04llx, type %s", "2.36.1", "16-Nov-2020", "aix", "1.0", "1.1", "1.2", "%u.%u.%u", "3.6", "3.5"]
    assert _hinted(s, "libblkid.so.1.1.0", "util_linux") == ["2.36.1"]
    # libblkid's own library version (util-linux 2.37 and later keep "1.1.0" there) is no util-linux release
    s2 = ["%s: devno 0x%04llx, type %s", "1.1.0", "01-Jun-2021", "aix"]
    assert not _hinted(s2, "libblkid.so.1.1.0", "util_linux")
    # the same number in some other library is not util-linux's
    assert not _hinted(s, "libfoo.so.1", "util_linux")
    # the libraries write a release without a patch number as x.y.0 ("2.39.0" for util-linux 2.39, the release
    # its programs state as "util-linux 2.39"): one release, not two
    assert _hinted(["ver_string", "2.39.0", "scols_parse_version_string"], "libsmartcols.so.1.1.0",
                   "util_linux") == ["2.39"]
    assert _scan(["../libsmartcols/src/version.c", "ver_string", "2.39.0"], "util_linux") == ["2.39"]


def test_four_part_releases_are_read_whole():
    assert _scan(["libjpeg-turbo version 2.1.5.1 (build 20261208)"], "libjpeg_turbo") == ["2.1.5.1"]
    assert _scan(["libjpeg-turbo version 3.0.4 (build 20240924)"], "libjpeg_turbo") == ["3.0.4"]
    assert _scan(["SQLite version 3.6.23.1"], "sqlite") == ["3.6.23.1"]
    assert _scan(["uClibc 0.9.33.2"], "uclibc") == ["0.9.33.2"]
    assert _scan(["Asterisk 1.8.32.3 built by root"], "asterisk") == ["1.8.32.3"]
