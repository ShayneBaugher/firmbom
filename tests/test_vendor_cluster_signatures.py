"""Signatures for the files vendor firmware leaves unidentified across vendors (AVM, TP-Link, MikroTik; corpus E).

Each program is named by its own usage and error texts (markers, never function names); each library by the
symbols it defines (exports). A file that merely mentions another program's name is not that program."""

from __future__ import annotations

import pytest

from firmbom.analyze.rules import index as S

from test_closed_corpus_signatures import _found

QCA_WIFI_TOOLS = [
    ("usr/sbin/wifitool", b"usage: wifitool athX cmd args\x00usage: wifitool athX acsreport\x00"),
    ("usr/sbin/wlanconfig", b"usage: wlanconfig athX create wlandev wifiX\x00usage: wlanconfig athX destroy\x00"),
    ("usr/sbin/apstats", b"apstats v0.1: Display Access Point Statistics.\x00-i wifiX or --ifname=wifiX\x00"),
    ("usr/sbin/pktlogdump", b":::: PKTLOG START ::::\x00:::: PKTLOG END ::::\x00"),
]


@pytest.mark.parametrize("path,blob", QCA_WIFI_TOOLS, ids=[p[0] for p in QCA_WIFI_TOOLS])
def test_qca_wifi_tools_alone_name_no_driver(tmp_path, path, blob):
    """The Wi-Fi tools ship with both QCA driver stacks (LSDK's qca-lsdk-wlan and QSDK's qca-wifi; Linksys MX4200 is
    QSDK), so their texts alone name neither; the tools join whichever driver the image's other evidence names
    (``members``)."""
    assert not {n for n, _ in _found(tmp_path, blob, "fw/" + path)} & {"qca-lsdk-wlan", "qca-wifi"}


PROGRAMS = [
    # (component, path, strings of the program's own)
    ("qca-ssdk", "usr/sbin/ssdk_sh", b" Welcome to SSDK Shell version: %s, at %s.\x00 SSDK Init OK!\x00"),
    ("netifd", "sbin/netifd", b"Failed to load network config\x00/lib/netifd\x00Path to resolv.conf\x00"),
    ("opkg", "bin/opkg", b"list-changed-conffiles\x00compare-versions <v1> <op> <v2>\x00"),
    ("swconfig", "sbin/swconfig",
     b"Failed to load config file: \x00Failed to apply configuration for switch '%s'\x00"),
    ("hotplug2", "sbin/hotplug2", b"--set-coldplug-cmd\x00--set-modprobe-cmd\x00--set-rules-file\x00"),
    ("uqmi", "sbin/uqmi", b"Set device name to NAME (required)\x00Get service versions\x00"),
    ("comgt", "usr/bin/comgt", b"comgt doesn't speak spanish\x00Type 'comgt help' for more information\x00"),
    ("udpxy", "usr/sbin/udpxy", b"UDPXY_SOCKBUF_LEN\x00UDPXY_ALLOW_PAUSES\x00UDPXY_PAUSE_MSEC\x00"),
    ("wireless-tools", "usr/sbin/iwconfig",
     b"%-8.16s  Driver has no Wireless Extension version information.\x00"
     b"%-8.16s  Wireless Extension version too old.\x00"),
]


@pytest.mark.parametrize("name,path,blob", PROGRAMS, ids=[p[1] for p in PROGRAMS])
def test_program_is_named_by_its_own_texts(tmp_path, name, path, blob):
    assert name in {n for n, _ in _found(tmp_path, blob, "fw/" + path)}


@pytest.mark.parametrize("name,path,blob", PROGRAMS, ids=[p[1] for p in PROGRAMS])
def test_one_text_alone_names_nothing(tmp_path, name, path, blob):
    """A script or a consumer that quotes one line of a program's usage is not the program."""
    one = blob.split(b"\x00")[0] + b"\x00"
    assert name not in {n for n, _ in _found(tmp_path, one, "fw/" + path)}


def test_versions_stated_beside_the_name(tmp_path):
    assert ("bpalogin", "2.0.2") in _found(tmp_path, b"BPALogin v2.0.2 - portable BigPond Broadband login client\x00")
    assert ("comgt", "0.32") in _found(tmp_path, b"comgt version %s Copyright Paul Hardwick (c) %s\x000.32\x002005,2006\x00")
    assert ("luasocket", "2.0.2") in _found(tmp_path, b"_VERSION\x00LuaSocket 2.0.2\x00")


LIBRARIES = [
    ("libdaemon", ["daemon_fork", "daemon_retval_init", "daemon_retval_send", "daemon_close_all",
                   "daemon_signal_init"]),
    ("fastcgi", ["FCGX_Init", "FCGX_Accept", "FCGX_Finish", "FCGX_GetParam", "FCGX_PutStr"]),
    ("iwinfo", ["iwinfo_hardware_id_from_mtd", "iwinfo_parse_rsn", "iwinfo_ifmac", "iwinfo_dbm2mw", "iwinfo_mw2dbm"]),
    ("cyassl", ["CyaSSL_Init", "CyaSSL_CTX_new", "CyaSSL_new", "CyaSSL_read", "CyaSSL_write"]),
    ("osip2", ["osip_message_parse", "osip_message_init", "osip_message_free", "osip_via_parse", "osip_from_parse",
               "osip_to_parse"]),
    ("neon", ["ne_session_create", "ne_request_create", "ne_request_dispatch", "ne_set_server_auth", "ne_get_status"]),
]


@pytest.mark.parametrize("name,symbols", LIBRARIES, ids=[x[0] for x in LIBRARIES])
def test_library_is_named_by_the_symbols_it_defines(name, symbols):
    db = S.get_database()
    assert name in {db.signatures[h.sig].name for h in db.match_exports(symbols)}
    # a program that calls two of them names no library
    assert name not in {db.signatures[h.sig].name for h in db.match_exports(symbols[:2])}


def test_no_function_name_among_the_new_markers():
    """Markers are texts a program prints; API names belong to exports (programs that import a library carry them)."""
    import re
    new = {"swconfig", "hotplug2", "uqmi", "comgt", "udpxy", "openwrt_netifd", "openwrt_opkg",
           "qca_lsdk_wlan", "qca_ssdk", "wireless_tools"}
    fn = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*_[A-Za-z0-9_]+$")
    for sid in new:
        sig = S.get_database().signatures[sid]
        words = [m for m in sig.markers if fn.match(m) and not m.isupper() and not m.startswith("UDPXY_")]
        assert not words, (sid, words)

