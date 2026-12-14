"""Signature behaviours found on the closed-source vendor corpus (bench/closed-source)."""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors import signature_scan as SS

from test_signatures import FakeFacts, FakeView, _node

_ELF = b"\x7fELF" + b"\x00" * 64
_ZLIB = b"incorrect header check\x00invalid distance too far back\x00invalid block type\x00invalid stored block lengths\x00"


def _found(tmp_path: Path, blob: bytes, path: str = "fw/bin/x") -> set[tuple[str, str | None]]:
    p = tmp_path / "blob.bin"
    p.write_bytes(_ELF + b"\x00" + blob + b"\x00" * 64)
    view = FakeView([_node(1, path, "sha-x")], {"sha-x": p})
    return {(c.name, c.version) for c in SS.detect_signatures(view, FakeFacts(view))}


def test_shaped_format_takes_a_snapshot_release(tmp_path):
    # iproute2 prints "ip utility, iproute2-ss%s" with its snapshot date stored as a separate string
    assert ("iproute2", "171113") in _found(tmp_path, b"ip utility, iproute2-ss%s\x00Usage: ip [ OPTIONS ]\x00171113\x00")
    # a release of another shape is not taken for it
    assert ("iproute2", "4.14.1") not in _found(tmp_path, b"ip utility, iproute2-ss%s\x004.14.1\x00")


def test_superseded_library_folds_into_its_project(tmp_path):
    with_ffmpeg = _found(tmp_path, b"FFmpeg version 4.2.2\x00Lavc58.54.100\x00Lavf58.29.100\x00")
    assert ("ffmpeg", "4.2.2") in with_ffmpeg
    assert not {n for n, _ in with_ffmpeg} & {"libavcodec", "libavformat"}


def test_openwrt_wpad_is_hostapd(tmp_path):
    # OpenWrt's wpad (hostapd source package): one binary of hostapd and wpa_supplicant, the release stored bare
    blob = b"hostapd v%s\x00   -v   show hostapd version\x00wpa_supplicant v2.11-devel\x002.11-devel\x00"
    got = _found(tmp_path, blob, "rootfs/usr/sbin/wpad")
    assert ("hostapd", "2.11-devel") in got and not {n for n, _ in got} & {"wpa_supplicant"}
    # a standalone wpa_supplicant stays wpa_supplicant
    assert ("wpa_supplicant", "2.11") in _found(tmp_path, b"wpa_supplicant v2.11\x00", "rootfs/usr/sbin/wpa_supplicant")


def test_kernel_tree_library_inside_the_kernel_is_the_kernel(tmp_path):
    # the kernel's own zlib (lib/zlib_inflate) is no separate component of a kernel image
    assert {n for n, _ in _found(tmp_path, b"Linux version 4.14.54 (b@h) (gcc 7) #1 SMP\x00" + _ZLIB)} == {"linux_kernel"}
    assert ("zlib", None) in _found(tmp_path, _ZLIB)


def test_single_soname_number_that_is_the_release():
    """Wireless Tools builds libiw.so.$(WT_VERSION): libiw.so.29 is release 29 (data/so_release.json)."""
    from firmbom.compose.compose import _soname_is_release
    assert _soname_is_release("libiw.so.29") == "29"
    assert _soname_is_release("libz.so.1") is None  # an ABI number, not a release
    assert _soname_is_release("libiw.so.29.1") is None


def test_a_name_in_a_list_of_projects_is_not_that_project():
    """strongSwan's curl plugin lists libcurl's TLS backends by name; "BoringSSL" there is no BoringSSL."""
    from firmbom.analyze.rules import index as S
    listed = [(0, "OpenSSL"), (8, "LibreSSL"), (17, "openssl-threading"), (35, "GnuTLS"), (42, "NSS"),
              (46, "BoringSSL"), (56, "no usable CURL protocols found, curl disabled")]
    assert not any(h.sig == "boringssl" for h in S.scan_strings(listed))
    # BoringSSL's own OpenSSL_version() returns the bare name
    assert any(h.sig == "boringssl" for h in S.scan_strings([(0, "compiler: n/a"), (14, "BoringSSL"), (24, "built on: n/a")]))


def test_hinted_release_beside_the_format_that_prints_it():
    """sdparm compiles in sg3_utils sources stamped "1.37 20071005"; its own release follows "version: %s"."""
    from firmbom.analyze.rules import index as S
    strings = [(0, "sg_lib: %s"), (12, "1.37 20071005"), (30, "Available transport protocols:"),
               (64, "version: %s"), (76, "1.02 20071008"), (90, "1.40 20070803")]
    assert [(h.sig, h.version) for h in S.get_database().scan_hinted(strings, "sdparm")] == [("sdparm", "1.02")]


def test_wireless_tools_library_named_by_its_release():
    """libiw.so.29 defines the iw_* API and Wireless Tools numbers it by release 29; iptables' hint skips a
    vendor extension's "1.0.0" beside the real "1.4.17"."""
    from firmbom.analyze.rules import index as S
    db = S.get_database()
    assert any(h.sig == "wireless_tools" for h in db.match_exports(
        ["iw_get_kernel_we_version", "iw_sockets_open", "iw_get_range_info", "iw_enum_devices"]))
    got = db.scan_hinted([(0, "%s: line %u failed"), (20, "1.4.17"), (90, "--urls"), (99, "1.0.0")], "xtables-multi")
    assert [(h.sig, h.version) for h in got] == [("iptables", "1.4.17")]


def test_plain_boot_loader_banner_counts_beside_its_console_messages():
    """Ralink's U-Boot 1.1.3 states only "U-Boot 1.1.3"; its own boot messages say it is the boot loader."""
    from firmbom.analyze.rules import index as S
    uboot = [(0, "U-Boot 1.1.3"), (16, "## Booting image at %08lx ..."), (48, "   Verifying Checksum ... "),
             (80, "Bad Magic Number"), (100, "## Transferring control to Linux (at address %08lx) ...")]
    assert ("u_boot", "1.1.3") in {(h.sig, h.version) for h in S.scan_strings(uboot)}
    # a tool that writes U-Boot images mentions the banner without the boot loader's messages
    assert not any(h.sig == "u_boot" for h in S.scan_strings([(0, "U-Boot 1.1.3"), (16, "mkimage")]))


def test_mikrotik_third_party_code_without_banners(tmp_path):
    """RouterOS ships relan's exfat-utils, a static libcrypto, Nayuki's qrcodegen and out-of-tree netfilter
    modules; none prints a product banner."""
    from firmbom.analyze.rules import index as S
    db = S.get_database()
    assert ("exfat-utils", "1.4.0") in _found(
        tmp_path, b"1.4.0\x00mkexfatfs %s\x00Copyright (C) 2011-2023  Andrew Nayenko\x00", "fw/bin/mkexfatfs")
    crypto = [(0, "%s(%d): OpenSSL internal error, assertion failed: %s"), (60, "OPENSSL_cleanse"),
              (80, "You need to read the OpenSSL FAQ, http://www.openssl.org/support/faq.html")]
    assert ("openssl", None) in {(h.sig, h.version) for h in S.scan_strings(crypto)}
    assert any(h.sig == "qrcodegen" for h in db.match_exports(
        ["qrcodegen_getSize", "qrcodegen_encodeBinary", "qrcodegen_makeBytes"]))
    modules = {
        "xt_tls": [(0, "description=Xtables: TLS (SNI) matching"), (50, "author=Nils Andreas Svee <nils@stokkdalen.no>")],
        "imq": [(0, "imq_reinject skb->destructor:%pS"), (40, "per_cpu_imq_depth")],
        "l7_filter": [(0, "layer7: could not get pattern"), (40, "layer7 match failed, regexp too complex (%s)")],
        "patch_o_matic_ng": [(0, "author=Aaron Hopkins <tools@die.net>"), (40, "name=ipt_TARPIT")],
    }
    for sid, strings in modules.items():
        assert sid in {h.sig for h in S.scan_strings(strings)}, sid
    # one TARPIT string alone names nothing
    assert not any(h.sig == "patch_o_matic_ng" for h in S.scan_strings([(0, "name=ipt_TARPIT")]))


def _sigs(strings: list[str]) -> set[tuple[str, str | None]]:
    from firmbom.analyze.rules import index as S
    return {(h.sig, h.version) for h in S.scan_strings([(i * 100, t) for i, t in enumerate(strings)])}


def test_shared_strings_name_no_other_project():
    """Precision cases from the vendor corpus: strings another project shares are not that project."""
    from firmbom.analyze.rules import index as S
    db = S.get_database()
    # RouterOS's upgrade path lists its own releases; "7.1.6" before "7.2.4" is no Valkey (whose releases
    # follow its frozen Redis compatibility number 7.2.4)
    assert not {s for s, _ in _sigs(["6.49.7", "7.1.6", "7.2.4", "/schedule"])} & {"valkey"}
    assert ("valkey", "8.0.1") in _sigs(["8.0.1", "7.2.4"])
    # e2fsprogs' libcom_err keeps Heimdal's compatibility API (com_right_r, initialize_error_table_r)
    assert not any(h.sig == "heimdal" for h in db.match_exports(
        ["com_err", "error_message", "com_right", "com_right_r", "initialize_error_table_r", "free_error_table"]))
    # systemd reads /etc/udev/udev.conf itself: its shared library is not udev
    assert not {s for s, _ in _sigs(["/etc/udev/udev.conf", "udev_log", "udev_rules", "udev_root"])} & {"udev"}
    assert ("udev", None) in _sigs(["Usage: udevtrigger OPTIONS", "/.udev/failed"])


def test_releases_and_suites_from_the_edgerouter():
    assert ("rng_tools", "5") in _sigs(["Jeff Garzik <jgarzik@pobox.com>", "rngd 5", "Copyright 2001-2004 Jeff Garzik"])
    assert ("mdns_repeater", "1.10") in _sigs(["mDNS repeater (version 1.10)", "Copyright (C) 2011 Darell Tan"])
    assert ("zebos", None) in _sigs(["Internal ZebOS Error: Ignored command parameter.", "/var/run/ZebOS.conf"])


def test_ti_zigbee_coordinator_stack_and_kernel():
    """The CC2652P Z-Stack coordinator states neither project by name: TI-RTOS7's assert paths and task name,
    and the Zigbee 3.0 trust-centre key inside a SimpleLink SDK build."""
    path = ("hardware exception id = %d, pc = 0x%08x (/Users/x/simplelink_cc13xx_cc26xx_sdk_7_41_00_17/kernel/tirtos7/"
            "packages/ti/sysbios/family/arm/m3/Hwi.c)")
    found = {s for s, _ in _sigs([path, "ti.sysbios.knl.Task.IdleTask", "ZigBeeAlliance09"])}
    assert {"ti_rtos7", "ti_zstack"} <= found
    # the key alone is any Zigbee stack's
    assert "ti_zstack" not in {s for s, _ in _sigs(["ZigBeeAlliance09", "Assert failed: "])}


def test_poptop_and_accel_pptp_are_told_apart():
    """accel-pptp forked Poptop's pptpd; each prints its own banner format."""
    assert ("pptpd", "1.3.4") in _sigs(["pptpd v%s", "1.3.4", "Usage: pptpd [options], where options are:"])
    assert not {s for s, _ in _sigs(["accel-pptpd v%s", "0.8.5"])} & {"pptpd"}


def test_release_of_three_characters_beside_its_format(tmp_path):
    """Netgear's IPv6-relay prints "PPPoE Version %s" with the stored release "3.5" (too short for the strings
    scan): the format's lone release in the raw file is it."""
    blob = (b"PPPoE Version %s, Copyright (C) 2001 Roaring Penguin Software Inc.\x003.5\x00"
            b"PPPoE comes with ABSOLUTELY NO WARRANTY.\x00")
    assert ("rp-pppoe", "3.5") in _found(tmp_path, blob, "fw/usr/sbin/IPv6-relay")


def test_statically_linked_libraries_found_by_the_blind_audit(tmp_path):
    """DCS-932L links an early libxml into sbin/ucp and MatrixSSL into bin/alphapd: neither says its name
    with a release, but each exports its own API; a vendor XML library with its own API is not libxml2."""
    def found(name, exports):
        p = tmp_path / name
        p.write_bytes(_ELF + bytes(64))
        view = FakeView([_node(1, f"fw/sbin/{name}", f"sha-{name}")], {f"sha-{name}": p})
        facts = FakeFacts(view, {f"sha-{name}": {"defined_symbols": exports, "needed": ["libc.so.0"]}})
        return {c.name for c in SS.detect_signatures(view, facts)}
    assert "libxml2" in found("ucp", ["xmlParseDocument", "xmlParseElement", "xmlParseStartTag", "xmlParseEndTag",
                                      "xmlNewDocNode", "xmlFreeDoc", "xmlSAXParseMemory", "UCPSearchClose"])
    assert "matrixssl" in found("alphapd", ["matrixSslOpenWithConfig", "matrixSslNewServerSession",
                                            "matrixSslLoadRsaKeys", "matrixSslReceivedData", "websSSLAccept"])
    assert not found("libxml.so", ["xml_parseFile", "xml_parseString", "xml_newNode", "xml_delNode", "xml_getAttr"])


def test_layer7_match_of_the_netfilter_patch(tmp_path):
    """The xt_layer7 match built into the DIR-859 kernel prints other messages than the older ipt_layer7."""
    blob = (b"<4>layer7: num_packets can't be > 99.\x00<4>layer7: num_packets can't be < 1.\x00"
            b"<3>layer7: failed to linearize packet, bailing.\x00")
    assert ("l7-filter", None) in _found(tmp_path, blob, "fw/vmlinux")


def test_a_program_that_writes_a_daemons_config_is_not_the_daemon(tmp_path):
    """ASUS's rc writes lld2d.conf and Netgear's httpd writes bftpd.conf: the config keys they carry are no copy of
    the daemon. The daemons are found by their own messages."""
    rc = b"/tmp/lld2d.conf\x00lld2d_hostname\x00cp /usr/sbin/lltd/icon%s.ico /tmp/icon.ico\x00"
    assert "lld2d" not in {n for n, _ in _found(tmp_path, rc, "fw/sbin/rc")}
    lld2d = (b"link-layer topology discovery daemon\x00packetio_recv_handler: runt frame (%d bytes < %d); ignoring\x00"
             b"osl_interface_open: binding to interface %s (index %d): %s\x00")
    assert "lld2d" in {n for n, _ in _found(tmp_path, lld2d, "fw/usr/sbin/lld2d")}
    httpd = b"HELLO_STRING\x00MOTD_GLOBAL\x00XFER_BUFSIZE\x00ALLOWCOMMAND_DELE\x00/etc/bftpd.conf\x00bftpd\x00"
    assert "bftpd" not in {n for n, _ in _found(tmp_path, httpd, "fw/usr/sbin/httpd")}
    bftpd = b"221 See you later...\x00202 Logfile transmission stopped.\x00230 Administrative login successful.\x00"
    assert "bftpd" in {n for n, _ in _found(tmp_path, bftpd, "fw/usr/sbin/bftpd")}


def test_boost_release_from_the_regex_detail_namespace():
    """Boost.Regex names its detail namespace after BOOST_VERSION: boost::re_detail_106900 is Boost 1.69.0
    (Ookla's speedtest client in ASUS and Netgear firmware)."""
    from firmbom.analyze.rules import index as S
    hits = S.scan_strings([(0, "N5boost16re_detail_10690013perl_matcherIPKcSaINS_9sub_matchIS3_EEEE")])
    assert ("boost", "1.69.0") in {(h.sig, h.version) for h in hits}


def test_dsp_library_built_from_the_old_speex_tree_is_speex(tmp_path):
    """Before 1.2rc2 Speex built libspeexdsp itself: its resampler exports there are Speex's (DCS-932L)."""
    p = tmp_path / "dsp.so"
    p.write_bytes(_ELF + b"\0/home/andy/RT288x_SDK/source/lib/speex-1.2rc1/libspeex\0" + bytes(64))
    view = FakeView([_node(1, "fw/lib/libspeexdsp.so.1.5.0", "sha-s")], {"sha-s": p})
    exports = ["speex_resampler_init", "speex_resampler_destroy", "speex_echo_state_init", "speex_preprocess_state_init",
               "speex_resampler_process_float"]
    facts = FakeFacts(view, {"sha-s": {"defined_symbols": exports, "needed": []}})
    assert {(c.name, c.version) for c in SS.detect_signatures(view, facts)} == {("Speex", "1.2rc1")}
