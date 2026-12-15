"""Tests for signature detection, license and copyright extraction."""

from __future__ import annotations

import json
import random
import re
import string
import time
from pathlib import Path

import pytest

from firmbom.analyze.rules import index as S
from firmbom.analyze.detectors import signature_scan as SS
from firmbom.analyze.licenses import copyright_holders, detect_licenses
from firmbom.model import Node

# (text, expected signature id, expected version or None)
POSITIVE = [
    ("OpenSSL 1.1.1k  25 Mar 2021", "openssl", "1.1.1k"),
    ("OpenSSL 1.0.2u", "openssl", "1.0.2u"),
    ("OpenSSL/1.1.1f", "openssl", "1.1.1f"),
    ("LibreSSL 3.1.5", "libressl", "3.1.5"),
    ("BoringSSL", "boringssl", None),
    ("wolfSSL 4.7.0", "wolfssl", "4.7.0"),
    ("wolfSSL version 5.0.0-stable", "wolfssl", "5.0.0-stable"),
    ("mbed TLS 2.16.6", "mbedtls", "2.16.6"),
    ("Mbed TLS 2.7.12", "mbedtls", "2.7.12"),
    ("mbedtls-2.16.6", "mbedtls", "2.16.6"),
    ("Mbed OS 5.15.0", "mbedos", "5.15.0"),
    ("GnuTLS 3.6.13", "gnutls", "3.6.13"),
    ("Nettle 3.5.1", "nettle", "3.5.1"),
    ("libgcrypt 1.8.5", "libgcrypt", "1.8.5"),
    ("MatrixSSL 3.9.5", "matrixssl", "3.9.5"),
    ("BearSSL 0.6", "bearssl", "0.6"),
    ("CyaSSL 3.13.0", "cyassl", "3.13.0"),
    ("libsodium 1.0.18", "libsodium", "1.0.18"),
    ("Crypto++ 8.2.0", "cryptopp", "8.2.0"),
    ("LibTomCrypt v1.18.2", "libtomcrypt", "1.18.2"),
    ("deflate 1.2.11 Copyright 1995-2017 Jean-loup Gailly and Mark Adler ", "zlib", "1.2.11"),
    ("inflate 1.2.8 Copyright 1995-2013 Mark Adler", "zlib", "1.2.8"),
    ("bzip2, a block-sorting file compressor. Version 1.0.6, 6-Sept-2010.", "bzip2", "1.0.6"),
    ("XZ Utils 5.2.4", "xz", "5.2.4"),
    ("liblzma 5.2.5", "xz", "5.2.5"),
    ("lz4 command line interface 64-bit v1.9.2", "lz4", "1.9.2"),
    ("Zstandard v1.4.4", "zstd", "1.4.4"),
    ("zstd v1.5.0", "zstd", "1.5.0"),
    ("libarchive 3.4.2", "libarchive", "3.4.2"),
    ("libpng version 1.6.37", "libpng", "1.6.37"),
    ("libjpeg-turbo version 2.0.5", "libjpeg_turbo", "2.0.5"),
    ("libjpeg v9b", "libjpeg", "9b"),
    ("giflib-5.2.1", "giflib", "5.2.1"),
    ("LIBTIFF, Version 4.0.9", "libtiff", "4.0.9"),
    ("FreeType 2.10.1", "freetype", "2.10.1"),
    ("HarfBuzz 2.6.4", "harfbuzz", "2.6.4"),
    ("fontconfig version 2.13.1", "fontconfig", "2.13.1"),
    ("Lavc58.54.100", "libavcodec", "58.54.100"),  # library version, not the FFmpeg release
    ("ffmpeg version 4.4.2-0ubuntu0.22.04.1 Copyright (c) 2000-2021", "ffmpeg", "4.4.2"),
    ("ffmpeg version n6.1.1 Copyright (c) 2000-2023", "ffmpeg", "6.1.1"),
    ("alsa-lib 1.2.2", "alsa_lib", "1.2.2"),
    ("PulseAudio 13.0", "pulseaudio", "13.0"),
    ("libusb-1.0.23", "libusb", "1.0.23"),
    ("expat_2.2.9", "expat", "2.2.9"),
    ("libxml2 2.9.10", "libxml2", "2.9.10"),
    ("json-c version 0.13.1", "json_c", "0.13.1"),
    ("cJSON Version 1.7.14", "cjson", "1.7.14"),
    ("jansson 2.13.1", "jansson", "2.13.1"),
    ("SQLite version 3.31.1", "sqlite", "3.31.1"),
    ("2020-01-27 19:55:54 3bfa9cc97da10598521b342961df8f5f68c7388fa117345eeb516eaa837b4ea", "sqlite", "3.31.1"),
    ("PCRE 8.39 2016-06-14", "pcre", "8.39"),
    ("PCRE2 10.34 2019-11-21", "pcre2", "10.34"),
    ("protobuf 3.12.4", "protobuf", "3.12.4"),
    ("grpc/1.30.0", "grpc", "1.30.0"),
    ("flatbuffers 1.12.0", "flatbuffers", "1.12.0"),
    ("boost_1_72_0", "boost", "1.72.0"),
    ("POCO C++ Libraries 1.9.4", "poco", "1.9.4"),
    ("GLib 2.56.3", "glib", "2.56.3"),
    ("Qt 5.15.2 (arm-little_endian-ilp32-eabi-hardfloat shared (dynamic) release build; by GCC 9.3.0)", "qt", "5.15.2"),
    ("Using Qt version 6.8.3 in /usr/lib", "qt", "6.8.3"),
    ("libffi-3.3", "libffi", "3.3"),
    ("GNU MP Version 6.1.2", "gmp", "6.1.2"),
    ("MPFR 4.0.2", "mpfr", "4.0.2"),
    ("libcap-2.25", "libcap", "2.25"),
    ("GStreamer 1.16.2", "gstreamer", "1.16.2"),
    ("jq-1.6", "jq", "1.6"),
    ("libevent-2.1.11-stable", "libevent", "2.1.11"),
    ("libuv 1.40.0", "libuv", "1.40.0"),
    ("mosquitto version 1.6.9", "mosquitto", "1.6.9"),
    ("Paho MQTT C Client Library version 1.3.1", "paho_mqtt", "1.3.1"),
    ("lighttpd/1.4.55", "lighttpd", "1.4.55"),
    ("nginx/1.18.0", "nginx", "1.18.0"),
    ("Server: Apache/2.4.41 (Ubuntu)", "apache_httpd", "2.4.41"),
    ("Boa/0.94.14rc21", "boa", "0.94.14rc21"),
    ("GoAhead WebServer/2.5.0", "goahead", "2.5.0"),
    ("GoAhead WebServer", "goahead", None),
    ("mini_httpd/1.19 19dec2003", "mini_httpd", "1.19"),
    ("thttpd/2.25b 29dec2003", "thttpd", "2.25b"),
    ("uhttpd/1.2", "uhttpd", "1.2"),
    ("Mongoose v6.18", "mongoose", "6.18"),
    ("hostapd v2.9", "hostapd", "2.9"),
    ("wpa_supplicant v2.9", "wpa_supplicant", "2.9"),
    ("iptables v1.8.4 (legacy)", "iptables", "1.8.4"),
    ("nftables v0.9.0 (Ghost Cheetah)", "nftables", "0.9.0"),
    ("iproute2-ss190306", "iproute2", "190306"),
    ("conntrack v1.4.5", "conntrack", "1.4.5"),
    ("ebtables v2.0.10", "ebtables", "2.0.10"),
    ("BlueZ 5.50", "bluez", "5.50"),
    ("iperf version 3.7 (cJSON 1.7.13)", "iperf", "3.7"),
    ("iperf version 2.1.9 (14 March 2023) pthreads", "iperf2", "2.1.9"),
    ("Redis server v=5.0.7 sha=00000000:0", "redis", "5.0.7"),
    ("memcached 1.6.9", "memcached", "1.6.9"),
    ("libnl-3.5.0", "libnl", "3.5.0"),
    ("nghttp2/1.41.0", "nghttp2", "1.41.0"),
    ("libssh2/1.9.0", "libssh2", "1.9.0"),
    ("Sudo version 1.8.31", "sudo", "1.8.31"),
    ("CUPS v2.3.3", "cups", "2.3.3"),
    ("ncurses 6.1.20190112", "ncurses", "6.1.20190112"),
    ("GNU Readline library, version 8.0", "readline", "8.0"),
    ("pppd 2.4.7", "pppd", "2.4.7"),
    ("ethtool 5.4", "ethtool", "5.4"),
    ("mdadm - v4.1 - 2018-10-01", "mdadm", "4.1"),
    ("smartctl 7.1 2019-12-30", "smartmontools", "7.1"),
    ("procps-ng 3.3.15", "procps_ng", "3.3.15"),
    ("mtd-utils 2.1.0", "mtd_utils", "2.1.0"),
    ("tcpdump version 4.9.3", "tcpdump", "4.9.3"),
    ("libpcap version 1.9.1", "libpcap", "1.9.1"),
    ("Samba 4.11.6", "samba", "4.11.6"),
    ("avahi-daemon 0.7", "avahi", "0.7"),
    ("dbus-daemon 1.12.16", "dbus", "1.12.16"),
    ("systemd 245 (245.4-4ubuntu3)", "systemd", "245"),
    ("util-linux 2.34", "util_linux", "2.34"),
    ("e2fsck 1.45.5 (07-Jan-2020)", "e2fsprogs", "1.45.5"),
    ("dropbear_2019.78", "dropbear", "2019.78"),
    ("SSH-2.0-dropbear_2019.78", "dropbear", "2019.78"),
    ("SSH-2.0-OpenSSH_8.2p1", "openssh", "8.2p1"),
    ("dnsmasq-2.80", "dnsmasq", "2.80"),
    ("dnsmasq-2.73", "dnsmasq", "2.73"),
    ("dnsmasq version 2.85", "dnsmasq", "2.85"),
    ("libcurl/7.64.0", "curl", "7.64.0"),
    ("curl 7.68.0 (x86_64-pc-linux-gnu)", "curl", "7.68.0"),
    ("GNU Wget 1.20.3", "wget", "1.20.3"),
    ("BusyBox v1.28.4 (2019-01-28 11:38:57 UTC)", "busybox", "1.28.4"),
    ("BusyBox v1.33.1", "busybox", "1.33.1"),
    ("toybox 0.8.4", "toybox", "0.8.4"),
    ("Linux version 4.9.152 (builder@buildhost) (gcc version 7.3.0 (OpenWrt GCC 7.3.0 r7676-cddd7b4c77)) "
     "#0 SMP Wed Jan 30 12:21:02 2019", "linux_kernel", "4.9.152"),
    ("U-Boot 2018.03 (Jan 30 2019 - 12:21:02 +0000)", "u_boot", "2018.03"),
    ("barebox-2019.12.0", "barebox", "2019.12.0"),
    ("GRUB 2.04~rc1", "grub", "2.04~rc1"),
    ("coreboot-4.11", "coreboot", "4.11"),
    ("edk2-stable202002", "edk2", "202002"),
    ("EDK II", "edk2", None),
    ("BL31: v2.4", "arm_trusted_firmware", "2.4"),
    ("OP-TEE version: 3.8.0", "optee", "3.8.0"),
    ("GNU C Library (Ubuntu GLIBC 2.31-0ubuntu9.2) stable release version 2.31.", "glibc", "2.31"),
    ("uClibc-ng 1.0.31", "uclibc", "1.0.31"),
    ("musl libc 1.2.1", "musl", "1.2.1"),
    ("newlib-3.3.0", "newlib", "3.3.0"),
    ("GCC: (GNU) 9.3.0", "gcc", "9.3.0"),
    ("GCC: (GNU Arm Embedded Toolchain 9-2019-q4-major) 9.2.1 20191025", "gcc_arm_embedded", "9.2.1"),
    ("clang version 10.0.0", "llvm_clang", "10.0.0"),
    ("Python 3.8.10", "python", "3.8.10"),
    ("Lua 5.3.5", "lua", "5.3.5"),
    ("This is perl 5, version 30, subversion 0 (v5.30.0) built for x86_64-linux", "perl", "5.30.0"),
    ("PHP 7.4.3 (cli)", "php", "7.4.3"),
    ("node/v12.18.3", "nodejs", "12.18.3"),
    ("Duktape 2.5.0", "duktape", "2.5.0"),
    ("QuickJS version 2020-11-08", "quickjs", "2020-11-08"),
    ("MicroPython v1.12 on 2019-12-20", "micropython", "1.12"),
    ('openjdk version "1.8.0_252"', "openjdk", "1.8.0_252"),
    ("FreeRTOS Kernel V10.4.3", "freertos", "10.4.3"),
    ("FreeRTOS V10.2.1", "freertos", "10.2.1"),
    ("SafeRTOS V8.2.3", "safertos", "8.2.3"),
    ("Zephyr OS build v2.7.0", "zephyr", "2.7.0"),
    ("ThreadX Version G6.1", "threadx", "6.1"),
    ("NetX Version G6.1", "netx", "6.1"),
    ("VxWorks 6.9", "vxworks", "6.9"),
    ("VxWorks7", "vxworks", "7"),
    ("INTEGRITY 6.0.2", "integrity", "6.0.2"),
    ("PikeOS 4.2", "pikeos", "4.2"),
    ("NuttX-7.28", "nuttx", "7.28"),
    ("RIOT 2020.04", "riot", "2020.04"),
    ("Contiki-NG 4.5", "contiki", "4.5"),
    ("ChibiOS/RT 20.3.4", "chibios", "20.3.4"),
    ("RT-Thread v4.0.3", "rtthread", "4.0.3"),
    ("TizenRT v1.1", "tizenrt", "1.1"),
    ("Apache Mynewt v1.7.0", "mynewt", "1.7.0"),
    ("LiteOS V1.0.0", "liteos", "1.0.0"),
    ("QNX Neutrino 6.5.0", "qnx", "6.5.0"),
    ("QNX 7.1", "qnx", "7.1"),
    ("QNX Neutrino", "qnx", None),
    ("MICROSAR Classic 4.2.1", "microsar", "4.2.1"),
    ("MICROSAR", "microsar", None),
    ("AUTOSAR 4.3.1", "autosar_std", "4.3.1"),
    ("EB tresos AutoCore 4.1.2", "eb_tresos", "4.1.2"),
    ("RTA-OS 5.2.1", "rta_os", "5.2.1"),
    ("KPIT AUTOSAR 1.2.3", "kpit_autosar", "1.2.3"),
    ("Volcano AUTOSAR 4.1", "volcano_autosar", "4.1"),
    ("VSTAR 3.5", "vstar", "3.5"),
    ("Vector FBL 2.3.1", "vector_fbl", "2.3.1"),
    ("HIS flash loader 1.2", "his_loader", "1.2"),
    ("uC/OS-II V2.92", "ucosii", "2.92"),
    ("uC/OS-III V3.08.01", "ucosiii", "3.08.01"),
    ("embOS V5.14.0", "embos", "5.14.0"),
    ("STM32Cube_FW_F4_V1.25.0", "stm32cube", "1.25.0"),
    ("MCUXpresso SDK 2.8.0", "mcuxpresso", "2.8.0"),
    ("S32 SDK 3.0.0", "s32_sdk", "3.0.0"),
    ("iLLD 1.2.3", "illd", "1.2.3"),
    ("AURIX TC3xx v1.2.3", "aurix", "1.2.3"),
    ("simplelink_cc13x2_sdk_4_20_00_07", "simplelink", "4.20.00.07"),
    ("TI-RTOS 2.20.00.06", "ti_rtos", "2.20.00.06"),
    ("MPLAB Harmony 3.0", "microchip_harmony", "3.0"),
    ("nRF5_SDK_15.3.0_59ac345", "nrf5_sdk", "15.3.0"),
    ("S132 6.1.0", "nordic_softdevice", "6.1.0"),
    ("ESP-IDF v4.4.2", "esp_idf", "4.4.2"),
    ("Gecko SDK v3.1.0", "gecko_sdk", "3.1.0"),
    ("CMSIS Version 5.7.0", "cmsis", "5.7.0"),
    ("RTX5 Version 5.5.4", "cmsis_rtx", "5.5.4"),
    ("lwIP/2.1.2", "lwip", "2.1.2"),
    ("uIP-1.0", "uip", "1.0"),
    ("FNET 4.6.0", "fnet", "4.6.0"),
    ("picoTCP-1.7.0", "picotcp", "1.7.0"),
    ("CycloneTCP 2.0.0", "cyclonetcp", "2.0.0"),
    ("FatFs R0.14b", "fatfs", "0.14b"),
    ("FatFs - Generic FAT File System Module", "fatfs", None),
    ("littlefs v2.1.4", "littlefs", "2.1.4"),
    ("SPIFFS v0.4.1", "spiffs", "0.4.1"),
    ("TinyUSB 0.10.1", "tinyusb", "0.10.1"),
    ("emWin V6.32", "emwin", "6.32"),
    ("emUSB V3.9.0", "emusb", "3.9.0"),
    ("emNet V3.0.1", "emnet", "3.0.1"),
    ("RL-TCPnet V7.2", "keil_rl", "7.2"),
    ("IAR ANSI C/C++ Compiler V8.40.1.212", "iar", "8.40.1.212"),
    ("Component: ARM Compiler 6.14 Tool", "armcc", "6.14"),
    ("Green Hills Software C/C++ Compiler 2017.1", "greenhills", "2017.1"),
    ("Wind River Compiler 5.9.4", "diab", "5.9.4"),
    ("TASKING VX-toolset for TriCore v6.2r1", "tasking", "6.2r1"),
    ("HighTec C/C++ Compiler 4.9.3", "hightec", "4.9.3"),
]

# strings that must not produce any hit
NEGATIVE = [
    "/lib/ld-musl-armhf.so.1",
    "musl",
    "Version 1.2.3",
    "1.2.3",
    "v2.0",
    "openssl.cnf",
    "/etc/ssl/openssl.cnf",
    "OpenSSL",
    "busybox",
    "BusyBox applet not found",
    "dnsmasq.conf",
    "dnsmasq",
    "libcurl.so.4",
    "curl: (6) Could not resolve host",
    "http://www.example.com/1.2.3/index.html",
    "2020-01-27 19:55:54",
    "Copyright 2019 Acme Corp.",
    "Python 3.8",
    "Python",
    "Lua 5.3",
    "Lua",
    "node.js",
    "GNU C Library",
    "SafeRTOS",
    "FreeRTOS",
    "Linux version",
    "Linux kernel",
    "uC/OS-II",
    "lwIP",
    "zlib",
    "deflate 1.2.11",
    "RTX",
    "VxWorks",
    "Samba",
    "SQLite version",
    "2.4.7",
    "Build 1.0.0 release",
    "pppd: not found",
    "ncurses",
    "Mbed OS",
    "mbed",
    "Version G6.1",
    "CMSIS",
    "ESP-IDF",
    "TinyUSB",
    "AUTOSAR",
    "MPLAB",
    "chronyd starting",
    "lighttpd",
    "nginx: [emerg] bind() failed",
    "Apache",
    "Boa",
    "dropbear",
    "Qt",
    "GLib",
    "fontconfig",
    "libpng",
    "libjpeg",
    "PHP Warning:  Undefined variable",
    "uClibc",
    "GCC: (",
    "GCC: (GNU)",
    "Version 2.0 released",
    "Copyright (c) 2019 Acme",
    "SSH-2.0-OpenSSH",
    "OpenSSH_",
    "hostapd: started",
    "iptables -A INPUT",
    "ntpd: synchronized",
    "freetype",
    "toybox",
    "Redis",
    "memcached: out of memory",
    "chrony",
    "PCRE",
    "e2fsck: no such file",
    "lz4",
    "Zstandard",
]


def _hits(text: str) -> set[tuple[str, str | None]]:
    return {(h.sig, h.version) for h in S.scan_strings([(0, text)])}


def test_weak_hits_of_a_dynamically_linked_library_are_linkage():
    from firmbom.analyze.detectors.signature_scan import _linked_not_embedded
    db = S.get_database()
    ssl, boring = db.signatures["openssl"], db.signatures["boringssl"]
    needed = ["libcrypto.so.3", "libssl.so.3", "libc.so.6"]
    markers = S.Hit("openssl", None, 0, "markers: OPENSSL_, OpenSSL, SSL_CTX_new")
    name_only = S.Hit("boringssl", None, 0, "BoringSSL")
    versioned = S.Hit("openssl", "3.0.13", 0, "OpenSSL 3.0.13 30 Jan 2024")
    assert _linked_not_embedded(ssl, markers, needed, "node")
    assert _linked_not_embedded(boring, name_only, needed, "node")
    # the header version macro of the library it was compiled against (libssh: "OpenSSL 3.0.13")
    assert _linked_not_embedded(ssl, versioned, needed, "libssh.so.4")
    assert not _linked_not_embedded(ssl, versioned, ["libc.so.6"], "node")  # not linked: a copy
    assert not _linked_not_embedded(ssl, markers, ["libc.so.6"], "node")  # not linked: embedded
    assert not _linked_not_embedded(ssl, markers, needed, "libssl.so.3")  # the library itself
    assert not _linked_not_embedded(ssl, versioned, needed, "libssl.so.3")
    # a copyright banner comes from the component's own sources (node's bundled zlib next to libz)
    zlib = db.signatures["zlib"]
    banner = S.Hit("zlib", "1.3.0.1", 0, "deflate 1.3.0.1 Copyright 1995-2024 Jean-loup Gailly and Mark Adler")
    assert not _linked_not_embedded(zlib, banner, ["libz.so.1", "libc.so.6"], "node")


def test_name_inside_a_longer_identifier_is_another_project():
    assert ("curl", "0.19.0") not in _hits("git/1.0 (git2-curl 0.19.0)")
    assert ("curl", "8.5.0") in _hits("libcurl/8.5.0 OpenSSL/3.0.13")
    assert ("curl", "8.5.0") in _hits("(curl 8.5.0)")
    assert ("curl", "8.5.0") in _hits("xcurl 8.5.0")  # a stray byte glued on by string carving
    assert ("curl", "7.24.0") in _hits("CLIENT libcurl 7.24.0")  # a protocol banner naming the library


def test_python_binding_banners_are_not_the_library():
    assert not any(s == "openssl" for s, _ in _hits("pyOpenSSL 17.1.0"))
    assert not any(s == "cairo" for s, _ in _hits("pycairo/1.26.0"))
    assert ("openssl", "3.0.13") in _hits("OpenSSL 3.0.13 30 Jan 2024")
    assert ("cairo", "1.18.0") in _hits("built with cairo/1.18.0")
    # a later non-binding match in the same string still counts
    assert ("openssl", "3.0.13") in _hits("pyOpenSSL 24.0.0 (OpenSSL 3.0.13 30 Jan 2024)")


def test_stray_byte_before_a_banner_keeps_the_hit():
    # raw firmware is not NUL-separated: a printable byte often precedes the real string
    assert ("u_boot", "2022.01") in _hits("xU-Boot 2022.01 (Oct 22 2026 - 16:49:17 +0000)")
    assert ("u_boot", "2022.01") in _hits("1U-Boot 2022.01")


def test_no_two_signatures_name_one_product():
    norm = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())  # noqa: E731
    seen: dict[str, str] = {}
    for sig in S.get_database().signatures.values():
        for key in {norm(sig.id), norm(sig.name)}:
            assert seen.setdefault(key, sig.id) == sig.id, (key, seen[key], sig.id)


def test_fork_hits_suppress_the_parent_project(tmp_path):
    db = S.get_database()
    assert "boringssl" in db.variants["openssl"] and not db.problems
    blob = (b"\x7fELF" + b"\x00" * 64 + b"\x00OpenSSL 1.1.1 (compatible; BoringSSL)\x00BoringSSL\x00"
            + b"OPENSSL_init_ssl\x00SSL_CTX_new\x00" + b"\x00" * 64)
    nodes = [_node(1, "fw/system/lib64/libssl.so", "sha-b")]
    view = FakeView(nodes, {"sha-b": _write(tmp_path, "b.bin", blob)})
    names = {c.name for c in SS.detect_signatures(view, FakeFacts(view))}
    assert "boringssl" in names and "openssl" not in names


def test_spdx_license_identifiers_are_data():
    assert not _hits("bzip2-1.0.6")
    assert S.is_license_id("Python-2.0") and not S.is_license_id("bzip2 1.0.8")


def test_micropython_platform_string_and_littlefs_vfs():
    hits = {(h.sig, h.version) for h in S.scan_strings([
        (0, "MicroPython-1.29.0-arm-HAL1.16.0-with-newlib4.6.0"), (100, "littlefs"), (200, "VfsLfs2")])}
    assert ("stm32cube", "1.16.0") in hits
    assert ("newlib", "4.6.0") in hits
    assert ("littlefs", None) in hits
    # an ESP32 build names its IDF instead: no STM32Cube
    assert not any(s == "stm32cube" for s, _ in _hits("MicroPython-1.22.0-xtensa-IDFv5.0.4-with-newlib4.3.0"))


def test_mongoose_os_esp8266_image_strings():
    # strings of a Shelly (Mongoose OS on ESP8266) firmware image
    strings = ["20230913-112003/2.20.0-54-g139759ae", "Mongoose OS %s (%s)", "MongooseOS/%s",
               "/mongoose-os/src/mgos_sys_config.c", "3.0.6-dev(865fa65)", "SDK ver: %s compiled @ %s %s",
               "phy_version: %d.%d, %s, %s, %s, NONOS", "eagle_lwip_if.c", "mbedtls", "2.16.12-cesanta1",
               "rBoot v1.2.1-cesanta1 - richardaburton@gmail.com", "mgos_vfs_fs_spiffs", "SPIFFS"]
    hits = {(h.sig, h.version) for h in S.scan_strings(list(enumerate(strings)))}
    assert ("mongoose_os", "2.20.0-54-g139759ae") in hits
    assert ("esp8266_nonos_sdk", "3.0.6-dev") in hits
    assert ("mbedtls", "2.16.12-cesanta1") in hits or ("mbedtls", "2.16.12") in hits
    assert ("rboot", "1.2.1") in hits
    assert any(s == "spiffs" for s, _ in hits)
    # (Wyze Cam v3) alsa-lib linked statically into a stripped program, and AltoBeam's Wi-Fi module
    assert ("alsa_lib", None) in {(h.sig, h.version) for h in S.scan_strings(list(enumerate(
        ["ALSA lib %s:%i:(%s) ", "Unknown PCM %s", "%s/alsa.conf"])))}
    assert ("atbm603x", None) in {(h.sig, h.version) for h in S.scan_strings(list(enumerate(
        ["author=wifi_software <wifi_software@altobeam.com>", "description=Softmac altobeam apollo wifi common code"])))}
    assert not any(s == "alsa_lib" for s, _ in _hits("Unknown PCM %s"))
    # the SDK release string alone, without the SDK's own markers, names nothing
    assert not any(s == "esp8266_nonos_sdk" for s, _ in _hits("3.0.6-dev(865fa65)"))


def test_versionless_radvd_and_newer_ssdk_shell():
    # TP-Link usr/sbin/radvd builds print no "radvd N.N" banner; AX3000's ssdk_sh has the newer shell banner
    radvd = ["Pekka Savola <pekkas@netcore.fi>", "version %s started", "/var/run/radvd.pid"]
    assert ("radvd", None) in {(h.sig, h.version) for h in S.scan_strings(list(enumerate(radvd)))}
    # MikroTik's unrelated nova radvd
    assert not any(h.sig == "radvd" for h in S.scan_strings(list(enumerate(
        ["/nova/store/radvd/prefix", "/var/run/radvd.pid"]))))
    ssdk = ["Welcome to %s Shell version: %s, at %s.", "show ssdk configuration", "1.SSDK CONFIGURATION:"]
    assert ("qca_ssdk", None) in {(h.sig, h.version) for h in S.scan_strings(list(enumerate(ssdk)))}


def _sig_hits(strings: list[str]) -> list[tuple[str, str | None]]:
    return [(h.sig, h.version) for h in S.scan_strings(list(enumerate(strings)))]


def test_mcu_sdks_without_a_release_are_named_by_several_own_strings():
    # strings of a statically linked WICED/ThreadX gateway image and of an EFR32 Zigbee bulb image: no SDK states
    # its release, so each is named by several distinct strings of its own (each one a piece of evidence)
    gateway = ["NetX IP", "WICEDsock", "Wiced Config", "wiced_ssdp/1.0", "WICED-Acc-WAC",
               "libraries/mfi/apple_homekit_adk/HAP/../../apple_homekit_adk/HAP/HAPAccessoryServer.c",
               "libraries/mfi/apple_homekit_adk/PAL/../../apple_homekit_adk/PAL/HAPPlatformClock.c",
               "ezspSetManufacturerCode(): sendCommand() failed with status 0x%x",
               "ezspZllSetDataToken(): sendCommand() failed with status 0x%x",
               "Copyright (c) 1996-2020 Express Logic Inc. * NetX Duo Cortex-M3/GNU Version G5.12.5.2 SN: 4712-108-0515 *"]
    hits = _sig_hits(gateway)
    assert ("netx_duo", "5.12.5.2") in hits and not any(s == "netx" for s, _ in hits)
    assert hits.count(("wiced_sdk", None)) == 4
    assert hits.count(("apple_homekit_adk", None)) == 2
    assert hits.count(("emberznet", None)) == 2
    bulb = [" zigbee-stack.c", "sim-eeprom2-internal.c", " lower-mac-efr32.c", "af-main-soc.c", "EMBER_NETWORK_UP",
            "EMBER_JOINED_NETWORK_NO_PARENT", "?C:\\cygwin64\\home\\u\\iar\\emlib\\src\\em_crypto.c",
            "C:\\cygwin64\\home\\u\\iar\\emlib\\src\\em_cmu.c"]
    hits = _sig_hits(bulb)
    assert hits.count(("emberznet", None)) == 5
    assert hits.count(("emlib", None)) == 2
    # a source file merely named like one, or a lone status name, names nothing
    assert not _sig_hits(["my-zigbee-stack.c", "EMBER_NETWORK_UP", "HAP/hap_main.c", "WICED is a Wi-Fi platform"])


def test_drayos_rtos_drivers_and_libraries(tmp_path):
    strings = ["@(#)DSL CPE API V4.16.6.5", "../dsl_cpe_control-4.16.6.5/dsl_cpe_debug_dray.c",
               "@(#)Lantiq (VRX) DSL CPE MEI driver, version 1.4.8.5", "@(#)TAPI, Version 4.10.7.5",
               "@(#)Lantiq VMMC device driver, version 1.15.1.6", "6LTQ ETH SWITCH API, Version %s.", "2.0.1",
               "xway-gsw2xapi", "6Lantiq DEU driver version %s ", "2.0.0", "3Device tree settings are not compatible",
               "cipher_provider_version", "cipher_version", "3.4.0", "PRAGMA cipher command is deprecated",
               "/home/u/drayos/wireless/drivers/rtl8192cd_20150511-3.3/v2862.O/../OUTSRC/phydm_RaInfo.c",
               "LibTomCrypt: Too short padding", "LibTomCrypt: Invalid signature EB structure",
               "../mpz/iset_ui.c", "../mpn/divrem.c", "osip_nist_execute", "osip_message_parse",
               "hostapd_config_read_eap_user", "radius_server_read_clients", "../net/lantiq_ppa/ppa_api/ppa_api_core.c"]
    hits = set(_sig_hits(strings))
    for want in [("drv_dsl_cpe_api", "4.16.6.5"), ("dsl_cpe_control", "4.16.6.5"), ("drv_mei_cpe", "1.4.8.5"),
                 ("drv_tapi", "4.10.7.5"), ("drv_vmmc", "1.15.1.6"), ("ltq_ethsw_api", "2.0.1"), ("ltq_deu", "2.0.0"),
                 ("sqlcipher", "3.4.0"), ("rtl8192cd", "3.3"), ("gmp", None), ("osip2", None),
                 ("hostapd", None), ("lantiq_ppa", None)]:
        assert want in hits, want
    # LibTomCrypt's padding messages live on in hostap's internal TLS (src/tls/pkcs1.c, in every wpa_supplicant
    # built with CONFIG_TLS=internal): they name hostap code, not libtomcrypt
    assert not any(sig == "libtomcrypt" for sig, _ in hits)
    # the qca-wifi 10.x build path names the driver and its release; the LSDK driver's markers it keeps are its own
    blob = (b"\x00(Atheros/multi-bss)\x00Atheros 2315 WiSoC\x00Atheros 5312 WiSoC\x00usage: wlanconfig athX destroy\x00"
            b"/home/u/drayos/wireless/drivers/qca11ac_10.4-2.4.3.1008.673/v2862.O/../qca-wifi/offload/wlan/"
            b"lmac_offload_if/ol_if_ath.c\x00" + b"\x00" * 64)
    view = FakeView([_node(1, "fw/rtos.bin", "sha-q")], {"sha-q": _write(tmp_path, "q.bin", blob)})
    found = {(c.name, c.version) for c in SS.detect_signatures(view, FakeFacts(view))}
    assert ("qca-wifi", "10.4-2.4.3.1008.673") in found and not any(n == "qca-lsdk-wlan" for n, _ in found)


def test_libksba_release_banner_and_gettext_hint_names():
    # libksba.so's only bare release literal is "001.6.3" (its check-version blurb); the banner names it
    banner = ["This is Libksba 1.6.3 - An X.509 and CMS library", "BUG: ksba_asn_delete_structure called"]
    assert ("libksba", "1.6.3") in {(h.sig, h.version) for h in S.scan_strings(list(enumerate(banner)))}
    # git's own git-sh-i18n--envsubst is not GNU gettext's envsubst (a stray "0.7" literal was read as gettext 0.7)
    sig = S.get_database().signatures["gettext"]
    from firmbom.core.names import hint_in_name
    assert S._hint_applies(sig, "envsubst", hint_in_name)
    assert S._hint_applies(sig, "libgettextlib-0.21.so", hint_in_name)
    assert not S._hint_applies(sig, "git-sh-i18n--envsubst", hint_in_name)


# --- (a) data pack -----------------------------------------------------------


def test_data_pack_is_well_formed():
    data = S.read_entries()
    assert isinstance(data, list)
    assert len(data) >= 180
    ids = [e["id"] for e in data]
    assert len(ids) == len(set(ids)), "ids must be unique"
    for e in data:
        for key in ("id", "name", "license", "origin"):
            assert e.get(key), f"{e.get('id')}: missing {key}"
        assert e["origin"] in ("open-source", "proprietary"), e["id"]
        if e["origin"] == "proprietary":
            assert e["license"].startswith("LicenseRef-"), e["id"]
        # patterns, or (for components without a banner) markers / exported symbols / release formats / the
        # project's file names (members) / an opaque blob's vendor naming scheme (name_patterns)
        assert (e.get("patterns") or e.get("near_patterns") or e.get("markers") or e.get("exports")
                or e.get("export_pattern") or e.get("package_strings") or e.get("version_formats")
                or (e.get("hint_patterns") and e.get("file_hints")) or e.get("members")
                or e.get("name_patterns")), e["id"]
        for pat in e.get("version_formats") or []:
            # a printf format, or a long literal identity string that sits beside the release (a GStreamer
            # plugin descriptor's package name): never a short or wildcard one, which any file could hold
            assert "%" in pat or (len(pat) >= 24 and not re.search(r"[.*+?]\B|\\[wds]", pat)), e["id"]
        for pat in e.get("patterns") or []:
            re.compile(pat)  # must compile
        for anchor in e.get("anchors", []):
            assert anchor, e["id"]
        if e.get("exports"):
            assert 2 <= e.get("exports_min", 3) <= len(set(e["exports"])), e["id"]


def test_data_pack_self_samples():
    """Every entry's own samples: positives hit with the expected version, negatives give no version."""
    data = S.read_entries()
    failures = []
    for e in data:
        samples = e.get("samples")
        if not samples:
            continue
        one = S.Database([{k: v for k, v in e.items() if k != "samples"}])
        for text, want in samples.get("positive", []):
            got = [h.version for h in one.scan(list(enumerate(text.split("\n")))) if h.sig == e["id"]]
            if not got or got[0] != want:
                failures.append(f"{e['id']}: {text!r} -> {got} (want {want!r})")
        for text in samples.get("negative", []):
            if any(h.version for h in one.scan(list(enumerate(text.split("\n")))) if h.sig == e["id"]):
                failures.append(f"{e['id']}: negative {text!r} hit")
        for names, want in samples.get("symbols", []):  # want: version, null (versionless hit) or "none"
            got = [h.version for h in one.match_exports(names) if h.sig == e["id"]]
            if (want == "none" and got) or (want != "none" and (not got or got[0] != want)):
                failures.append(f"{e['id']}: symbols {names[:3]} -> {got} (want {want!r})")
    assert not failures, failures


def test_database_loads_without_problems():
    db = S.load_database(None)
    assert len(db) >= 180
    assert db.problems == []


def test_invalid_regex_is_recorded_not_raised():
    db = S.Database([
        {"id": "bad", "name": "bad", "license": "MIT", "origin": "open-source",
         "patterns": ["(", "ok (?P<version>\\d+)"]},
        {"id": "dead", "name": "dead", "license": "MIT", "origin": "open-source", "patterns": ["("]},
        {"id": "bad", "name": "dup", "license": "MIT", "origin": "open-source", "patterns": ["x"]},
    ])
    assert set(db.signatures) == {"bad"}
    assert any(p.get("pattern") == "(" for p in db.problems)
    assert any(p.get("id") == "dead" for p in db.problems)
    assert any(p.get("error") == "duplicate id" for p in db.problems)


def test_a_pre_release_marker_after_the_release_stays_in_the_version():
    """'acmed v2.11-devel' is a snapshot before 2.11, not 2.11: the marker is kept. Words that merely start
    like one ('2.11d', '2.11-device') and plain releases are left alone."""
    db = S.Database([{"id": "acmed", "name": "acmed", "license": "MIT", "origin": "open-source",
                      "patterns": ["acmed v(?P<version>\\d+\\.\\d+(?:\\.\\d+)?)"], "anchors": ["acmed"]}])

    def ver(text: str):
        return [h.version for h in db.scan([(0, text)]) if h.sig == "acmed"]

    assert ver("acmed v2.11-devel") == ["2.11-devel"]
    assert ver("acmed v3.12.0rc1 (main)") == ["3.12.0rc1"]
    assert ver("acmed v1.4~beta2") == ["1.4~beta2"]
    assert ver("acmed v2.11-device") == ["2.11"]
    assert ver("acmed v2.11d") == ["2.11"]
    assert ver("acmed v2.11, built") == ["2.11"]


# --- (b) positive samples ----------------------------------------------------


@pytest.mark.parametrize("text,sig,version", POSITIVE, ids=[p[1] + ":" + p[0][:30] for p in POSITIVE])
def test_positive_samples(text, sig, version):
    assert len(POSITIVE) >= 80
    assert (sig, version) in _hits(text), f"{text!r} should give {sig} {version}"


# --- (c) negative samples ----------------------------------------------------


@pytest.mark.parametrize("text", NEGATIVE)
def test_negative_samples(text):
    assert len(NEGATIVE) >= 40
    assert _hits(text) == set(), f"{text!r} must not match anything"


# --- (d) detector end to end -------------------------------------------------


class FakeView:
    """Just enough of ScanView for the signature detector."""

    def __init__(self, nodes: list[Node], blobs: dict[str, Path]):
        self._nodes = nodes
        self._blobs = blobs

    def files(self):
        for n in self._nodes:
            if n.kind == "file" and n.sha256:
                yield n

    def leaf_files(self):
        for n in self.files():
            if not n.extracted:
                yield n

    def unique_leaf_files(self):
        out: dict[str, list[Node]] = {}
        for n in self.leaf_files():
            out.setdefault(n.sha256, []).append(n)
        return out

    def blob_path(self, node: Node) -> Path:
        return self._blobs[node.sha256]


class FakeFacts:
    """ASCII string extraction over the blob file, honouring offset and length."""

    def __init__(self, view: FakeView, elf: dict[str, dict] | None = None):
        self.view = view
        self._elf = elf or {}

    def strings(self, node: Node, offset: int = 0, length: int | None = None, min_len: int = 4):
        data = self.view.blob_path(node).read_bytes()
        end = len(data) if length is None else min(len(data), offset + length)
        region = data[offset:end]
        return [(offset + m.start(), m.group().decode("ascii"))
                for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, region)]

    def elf(self, node: Node):
        return self._elf.get(node.sha256)


def _node(i, path, sha, fmt="elf", size=8192, extracted=False, meta=None):
    return Node(id=i, path=path, kind="file", parent=None, size=size, sha256=sha, fmt=fmt,
                extracted=extracted, meta=meta or {})


def _write(tmp_path: Path, name: str, data: bytes) -> Path:
    p = tmp_path / name
    p.write_bytes(data)
    return p


def _cands(cands, name):
    return [c for c in cands if c.name == name]


def test_detector_signature_candidates(tmp_path):
    blob = (b"\x7fELF" + b"\x00" * 64 + b"\x00OpenSSL 1.1.1k  25 Mar 2021\x00"
            + b"lighttpd/1.4.55\x00" + b"\x00" * 64)
    nodes = [
        _node(1, "fw.bin/usr/lib/libssl.so.1.1", "sha-a"),
        _node(2, "fw.bin/usr/lib/copy.bin", "sha-a"),
    ]
    view = FakeView(nodes, {"sha-a": _write(tmp_path, "a.bin", blob)})
    cands = SS.detect_signatures(view, FakeFacts(view))

    ossl = _cands(cands, "openssl")
    assert len(ossl) == 1
    c = ossl[0]
    assert c.version == "1.1.1k"
    assert c.group_key == "sig:openssl"
    assert c.files == ["fw.bin/usr/lib/copy.bin", "fw.bin/usr/lib/libssl.so.1.1"]
    assert c.licenses == ["Apache-2.0"]
    assert c.cpe == "openssl:openssl"
    assert c.owns_files is False
    assert c.evidence[0].method == "signature:openssl"
    assert c.evidence[0].quote == "OpenSSL 1.1.1k"
    assert c.evidence[0].location.startswith("fw.bin/usr/lib/libssl.so.1.1#0x")
    assert c.evidence[0].confidence == pytest.approx(0.9)  # version + libssl file hint

    lighty = _cands(cands, "lighttpd")
    assert len(lighty) == 1 and lighty[0].version == "1.4.55"
    assert lighty[0].evidence[0].confidence == pytest.approx(0.8)
    assert "firmbom:version_ambiguous" not in lighty[0].properties


def test_detector_ambiguous_versions_flagged(tmp_path):
    blob = b"\x00dnsmasq-2.73\x00dnsmasq-2.80\x00" + b"\x00" * 16
    nodes = [_node(1, "fw.bin/usr/sbin/dnsmasq", "sha-d")]
    view = FakeView(nodes, {"sha-d": _write(tmp_path, "d.bin", blob)})
    dns = _cands(SS.detect_signatures(view, FakeFacts(view)), "dnsmasq")
    assert sorted(c.version for c in dns) == ["2.73", "2.80"]
    assert all(c.properties.get("firmbom:version_ambiguous") == "true" for c in dns)


def test_detector_scans_gap_regions_of_containers(tmp_path):
    gap = {"offset": 256, "length": 128}
    blob = (b"\x00" * 256 + b"dnsmasq-2.80\x00" + b"\x00" * (128 - len(b"dnsmasq-2.80\x00"))
            + b"busybox v1.28.4 (2019-01-28)\x00")
    nodes = [_node(1, "fw.bin/squashfs@0x40", "sha-c", fmt="squashfs", extracted=True,
                   meta={"gaps": [gap]})]
    view = FakeView(nodes, {"sha-c": _write(tmp_path, "c.bin", blob)})
    cands = SS.detect_signatures(view, FakeFacts(view))
    dns = _cands(cands, "dnsmasq")
    assert len(dns) == 1 and dns[0].version == "2.80"
    assert dns[0].evidence[0].location == "fw.bin/squashfs@0x40#0x100"
    assert _cands(cands, "busybox") == []  # outside the gap


def test_detector_soname_fallback_and_matched_blob_skip(tmp_path):
    blob_e = b"\x7fELF" + b"\x00" * 32 + b"\x00foo 2.3.4 release build\x00" + b"\x00" * 32
    blob_f = b"\x7fELF" + b"\x00" * 32 + b"\x00bar-1.0.0\x00OpenSSL 1.0.2u\x00" + b"\x00" * 32
    nodes = [
        _node(1, "fw.bin/usr/lib/libfoo.so.1", "sha-e"),
        _node(2, "fw.bin/usr/lib/libbar.so.2", "sha-f"),
    ]
    view = FakeView(nodes, {"sha-e": _write(tmp_path, "e.bin", blob_e),
                            "sha-f": _write(tmp_path, "f.bin", blob_f)})
    elf = {"sha-e": {"soname": "libfoo.so.1"}, "sha-f": {"soname": "libbar.so.2"}}
    cands = SS.detect_signatures(view, FakeFacts(view, elf))

    foo = _cands(cands, "foo")
    assert len(foo) == 1
    assert foo[0].version == "2.3.4"
    assert foo[0].group_key == "soname:foo"
    assert foo[0].origin == "unknown"
    assert foo[0].evidence[0].confidence == pytest.approx(0.4)
    assert foo[0].files == ["fw.bin/usr/lib/libfoo.so.1"]
    # libbar matched a signature (openssl), so the soname fallback must not add a bar candidate
    assert _cands(cands, "bar") == []
    assert _cands(cands, "openssl")[0].version == "1.0.2u"


def test_detector_survives_missing_facts(tmp_path):
    blob = b"\x00nothing to see here\x00"
    nodes = [_node(1, "fw.bin/etc/motd", "sha-z", fmt="elf")]
    view = FakeView(nodes, {"sha-z": _write(tmp_path, "z.bin", blob)})

    class NoElf(FakeFacts):
        def elf(self, node):
            return None

    assert SS.detect_signatures(view, NoElf(view)) == []


def test_dlopened_library_markers_are_linkage(tmp_path):
    names = b"\x00Esys_Initialize\x00Esys_CreatePrimary\x00Esys_FlushContext\x00Esys_Finalize\x00"
    dl = names + b"libtss2-esys.so.0\x00"
    nodes = [_node(1, "fw/usr/bin/udevadm", "sha-dl"), _node(2, "fw/usr/bin/static-tool", "sha-st")]
    view = FakeView(nodes, {"sha-dl": _write(tmp_path, "dl.bin", b"\x7fELF" + dl + b"\x00" * 64),
                            "sha-st": _write(tmp_path, "st.bin", b"\x7fELF" + names + b"\x00" * 64)})
    elf = {"sha-dl": {"needed": ["libc.so.6"]}, "sha-st": {"needed": ["libc.so.6"]}}
    cands = SS.detect_signatures(view, FakeFacts(view, elf))
    assert [c.files for c in _cands(cands, "tpm2-tss")] == [["fw/usr/bin/static-tool"]]


def test_scripts_are_not_scanned(tmp_path):
    blob = b"#!/bin/sh\n# needs tmux 1.6\n" + b"x" * 8192
    nodes = [_node(1, "fw/usr/bin/byobu-ctrl-a", "sha-sh", fmt="script")]
    view = FakeView(nodes, {"sha-sh": _write(tmp_path, "sh.bin", blob)})
    assert SS.detect_signatures(view, FakeFacts(view)) == []


# --- (e) licenses and copyright ---------------------------------------------


def test_spdx_tags_and_key_phrases():
    assert detect_licenses("/* SPDX-License-Identifier: GPL-2.0-or-later */") == ["GPL-2.0-or-later"]
    assert detect_licenses("SPDX-License-Identifier: MIT OR Apache-2.0") == ["MIT OR Apache-2.0"]
    mit = "Permission is hereby granted, free of charge, to any person obtaining a copy"
    assert detect_licenses(mit) == ["MIT"]
    assert detect_licenses("Apache License, Version 2.0, January 2004") == ["Apache-2.0"]
    gpl2 = "GNU GENERAL PUBLIC LICENSE Version 2, June 1991"
    assert detect_licenses(gpl2) == ["GPL-2.0-only"]
    gpl2_later = gpl2 + " ... either version 2 of the License, or (at your option) any later version."
    assert detect_licenses(gpl2_later) == ["GPL-2.0-or-later"]
    assert detect_licenses("GNU LESSER GENERAL PUBLIC LICENSE Version 2.1") == ["LGPL-2.1-only"]
    assert detect_licenses("GNU GENERAL PUBLIC LICENSE Version 3") == ["GPL-3.0-only"]
    assert detect_licenses("Mozilla Public License, v. 2.0") == ["MPL-2.0"]
    assert detect_licenses("Permission to use, copy, modify, and/or distribute this software for any "
                           "purpose with or without fee is hereby granted") == ["ISC"]
    assert detect_licenses("This is free and unencumbered software released into the public domain.") == [
        "Unlicense"]
    assert detect_licenses("") == []


def test_bsd_clause_selection():
    base = ("Redistribution and use in source and binary forms, with or without modification, "
            "are permitted provided that the following conditions are met.")
    assert detect_licenses(base) == ["BSD-2-Clause"]
    three = base + (" Neither the name of the copyright holder nor the names of its contributors"
                    " may be used to endorse or promote products derived from this software")
    assert detect_licenses(three) == ["BSD-3-Clause"]
    four = three + (". All advertising materials mentioning features or use of this software\n must display"
                    " the following acknowledgement")
    assert detect_licenses(four) == ["BSD-4-Clause"]


def test_more_license_texts():
    gpl2_full = ("GNU GENERAL PUBLIC LICENSE\n Version 2, June 1991\n ... END OF TERMS AND CONDITIONS\n"
                 " How to Apply These Terms to Your New Programs ... (at your option) any later version.")
    assert detect_licenses(gpl2_full) == ["GPL-2.0-only"]  # the appendix template is not a licensor choice
    gcc = "GNU GENERAL PUBLIC LICENSE Version 3 ... or (at your option) any later version. GCC RUNTIME LIBRARY EXCEPTION"
    assert detect_licenses(gcc) == ["GPL-3.0-or-later WITH GCC-exception-3.1"]
    assert detect_licenses("GNU LIBRARY GENERAL PUBLIC LICENSE\n  Version 2, June 1991") == ["LGPL-2.0-only"]
    assert detect_licenses("Permission to use, copy, modify, and/or distribute this software for any\n"
                           "purpose with or without fee is hereby granted.\n\nTHE SOFTWARE") == ["0BSD"]
    assert detect_licenses("Permission to use, copy, modify, and/or distribute this software for any "
                           "purpose with or without fee is hereby granted, provided that") == ["ISC"]
    assert detect_licenses("The FreeType Project LICENSE\n----") == ["FTL"]
    assert detect_licenses("  The OpenLDAP Public License\n  Version 2.8, 17 August 2003") == ["OLDAP-2.8"]
    assert detect_licenses("UNICODE, INC. LICENSE AGREEMENT - DATA FILES AND SOFTWARE") == ["Unicode-DFS-2016"]
    assert detect_licenses('This program, "bzip2", the associated library "libbzip2", and all') == ["bzip2-1.0.6"]


def test_copyright_holders():
    lines = [
        "Copyright (c) 2019 Acme Corp. All rights reserved.",
        "(C) 2020 Foo Inc",
        "© Bar GmbH",
        "Copyright 2001-2005, 2010 Jane Doe",
        "copyright notice is included in all copies",
        "Copyright (c) 2019 Acme Corp.",
        (0x100, "Copyright 2015 Wind River Systems, Inc."),
    ]
    assert copyright_holders(lines) == ["Acme Corp", "Foo Inc", "Bar GmbH", "Jane Doe",
                                        "Wind River Systems, Inc"]


def test_copyright_holders_cap():
    lines = [f"Copyright {2000 + i} Acme Number{i} Ltd." for i in range(40)]
    assert len(copyright_holders(lines)) == 20


# --- speed ------------------------------------------------------------------


def test_scan_one_million_strings_under_five_seconds():
    rng = random.Random(1)
    alphabet = string.ascii_letters + string.digits + " /-_.:()"
    texts = ["".join(rng.choices(alphabet, k=rng.randint(4, 40))) for _ in range(1_000_000)]
    strings = [(i * 32, t) for i, t in enumerate(texts)]
    S.scan_strings(strings[:1000])  # warm the cached database
    # CPU time, not wall time: on a loaded machine the wall clock measures the other jobs, not this scan
    t0 = time.process_time()
    S.scan_strings(strings)
    elapsed = time.process_time() - t0
    assert elapsed < 5.0, f"scan took {elapsed:.2f}s of CPU time"


# --- exported-symbol fingerprints ---------------------------------------------


def _export_db():
    from firmbom.analyze.rules.index import Database
    return Database([{"id": "tinylib", "name": "tinylib", "license": "MIT", "origin": "open-source",
                      "patterns": ["tinylib (?P<version>\\d+\\.\\d+)"], "anchors": ["tinylib"],
                      "requires_version": True, "exports": ["tiny_add", "tiny_mul", "tiny_banner", "tiny_div"],
                      "exports_min": 3}])


def test_elf_defined_symbols_from_fixture():
    from firmbom.analyze.elf import elf_facts
    d = elf_facts(Path(__file__).parent / "fixtures" / "binfmt" / "libtiny.so.1")
    assert d["defined_symbols"] == ["tiny_add", "tiny_banner", "tiny_counter", "tiny_mul"]


def test_match_exports_threshold():
    db = _export_db()
    assert [h.sig for h in db.match_exports(["tiny_add", "tiny_mul", "tiny_banner"])] == ["tinylib"]
    assert db.match_exports(["tiny_add", "tiny_mul", "other"]) == []


def test_detector_exports_hit(tmp_path, monkeypatch):
    monkeypatch.setattr(SS, "get_database", _export_db)
    nodes = [_node(1, "fw.bin/usr/lib/libtiny.so.1", "sha-t")]
    view = FakeView(nodes, {"sha-t": _write(tmp_path, "t.bin", b"\x7fELF" + b"\x00" * 200)})
    facts = FakeFacts(view, {"sha-t": {"defined_symbols": ["tiny_add", "tiny_banner", "tiny_mul"]}})
    c = _cands(SS.detect_signatures(view, facts), "tinylib")
    assert len(c) == 1 and c[0].version is None
    assert c[0].evidence[0].quote.startswith("exports: ")
    assert c[0].evidence[0].confidence == pytest.approx(0.7)
    # importers do not count: the same names as undefined imports give no hit
    facts = FakeFacts(view, {"sha-t": {"imported_sample": ["tiny_add", "tiny_banner", "tiny_mul"]}})
    assert not _cands(SS.detect_signatures(view, facts), "tinylib")


def test_export_version_from_symbol_suffix():
    db = S.load_database(None)
    hits = db.match_exports(["u_init_58", "ucol_open_58", "ubrk_open_58", "uloc_getDefault_58", "other"])
    assert ("icu", "58") in {(h.sig, h.version) for h in hits}
    old = db.match_exports(["u_init_4_8", "ucol_open_4_8", "ubrk_open_4_8", "ucnv_open_4_8"])
    assert ("icu", "4.8") in {(h.sig, h.version) for h in old}
    assert not [h for h in db.match_exports(["u_init_58", "ucol_open_58"]) if h.sig == "icu"]
    plain = db.match_exports(["u_init", "ucol_open", "ubrk_open", "ucnv_open"])
    assert ("icu", None) in {(h.sig, h.version) for h in plain}


def test_export_pattern_cpp_namespace():
    db = S.Database([{"id": "log4cxx", "name": "log4cxx", "license": "Apache-2.0", "origin": "open-source",
                      "export_pattern": "_ZN(?:K)?7log4cxx\\w+", "exports_min": 3},
                     {"id": "icu2", "name": "icu", "license": "MIT", "origin": "open-source",
                      "export_pattern": "u_\\w+_(?P<version>\\d{2})", "exports_min": 2}])
    syms = ["_ZN7log4cxx6Logger9getLoggerERKSs", "_ZNK7log4cxx6Logger7isDebugEv", "_ZN7log4cxx5LevelC1Ev",
            "_ZN8log4cxxx1aEv", "u_init_58", "u_open_58"]
    got = {(h.sig, h.version) for h in db.match_exports(syms)}
    assert got == {("log4cxx", None), ("icu2", "58")}
    assert not db.match_exports(syms[:2])


def test_hint_patterns_only_in_the_components_own_files():
    from firmbom.analyze.rules.index import Database
    db = Database([{"id": "acmez", "name": "acmez", "license": "MIT", "origin": "open-source",
                    "patterns": ["acmez version (?P<version>\\d+\\.\\d+)"], "anchors": ["acmez"],
                    "file_hints": ["acmez"], "hint_patterns": ["^acmez-(?P<version>\\d+\\.\\d+\\.\\d+)$"]}])
    strings = [(0, "acmez-1.2.3"), (20, "unrelated")]
    assert db.scan(strings) == []
    assert [(h.sig, h.version) for h in db.scan_hinted(strings, "acmez")] == [("acmez", "1.2.3")]
    assert db.scan_hinted(strings, "acme-viewer") == []


def test_bzip2_package_string_in_its_own_program():
    from firmbom.analyze.rules.index import get_database
    db = get_database()
    assert [(h.sig, h.version) for h in db.scan_hinted([(0, "bzip2-1.0.5")], "bzip2")] == [("bzip2", "1.0.5")]
    assert db.scan_hinted([(0, "bzip2-1.0.5")], "libappstream.so.4") == []

def test_release_named_in_compatibility_prose_is_not_the_programs_own():
    from firmbom.analyze.rules.index import Database
    db = Database([{"id": "acmevpn", "name": "acmevpn", "license": "MIT", "origin": "open-source",
                    "patterns": ["AcmeVPN (?:version )?(?P<version>\\d+\\.\\d+(?:\\.\\d+)?)"], "anchors": ["AcmeVPN"]}])
    v = lambda text: [h.version for h in db.scan([(0, text)])]  # noqa: E731
    assert v("Upgrade to a client that supports this feature (AcmeVPN 2.6.0+).") == []
    assert v("peers running AcmeVPN 2.6.0 or higher") == []
    assert v("the 'x' keyword is not supported any more since AcmeVPN version 2.5.") == []
    assert v("requires AcmeVPN 2.4.x") == []
    assert v("AcmeVPN 2.6.14 x86_64-pc-linux-gnu [SSL (OpenSSL)]") == ["2.6.14"]
    assert v("AcmeVPN 2.6.14+dfsg-1") == ["2.6.14"]  # a packaging suffix, not "or later"
    # the program's own banner in the same string as a reference still counts
    assert v("AcmeVPN 2.6.14: talks to peers since AcmeVPN 2.4") == ["2.6.14"]


def test_translation_catalog_header_is_not_a_shipped_release(tmp_path):
    import struct

    from firmbom.extract.identify import leaf_format
    from firmbom.scan import scan
    from test_build_paths import _tar
    body = b"\0" * 64 + b"Project-Id-Version: OpenVPN 2.5.0\nContent-Type: text/plain; charset=UTF-8\n\0" + b"\0" * 5000
    mo_le = struct.pack("<IIIIIII", 0x950412DE, 0, 1, 28, 36, 0, 0) + body
    mo_be = struct.pack(">IIIIIII", 0x950412DE, 0, 1, 28, 36, 0, 0) + body
    assert leaf_format(mo_le) == leaf_format(mo_be) == "gettext"
    assert leaf_format(b"\x1c\x04\x1e\xf1\x14\0\0\0" + body) == "magic-db"  # libmagic's magic.mgc
    assert leaf_format(b"\x1c\x04\x1e\xf1\xff\xff\xff\xff" + body) != "magic-db"
    img = tmp_path / "img.tar"
    _tar(img, {"/usr/share/locale/de/LC_MESSAGES/openvpn.mo": mo_le,
               "/usr/share/locale/ja/LC_MESSAGES/openvpn.mo": mo_be,
               "/opt/acme/blob.bin": b"\x01\x02\x03\x04" + body})  # not a catalog: still scanned
    comps = scan(img, tmp_path / "w", isolate=False).components
    found = {(c.name, c.version, f.rsplit("/", 1)[-1]) for c in comps if c.name == "openvpn" for f in c.files}
    assert found == {("openvpn", "2.5.0", "blob.bin")}, found


def test_bare_hinted_release_must_be_the_only_one():
    from firmbom.analyze.rules.index import Database
    db = Database([{"id": "acmed", "name": "acmed", "license": "MIT", "origin": "open-source",
                    "patterns": ["acmed v(?P<version>\\d+\\.\\d+)"], "anchors": ["acmed"],
                    "file_hints": ["acmed"], "hint_patterns": ["^(?P<version>\\d\\.\\d{1,2})$"]}])
    assert [(h.sig, h.version) for h in db.scan_hinted([(0, "2.11"), (9, "x")], "acmed")] == [("acmed", "2.11")]
    assert db.scan_hinted([(0, "2.11"), (9, "1.0")], "acmed") == []  # two releases: neither


def test_packed_release_number_and_shipped_hint_patterns():
    from firmbom.analyze.rules.index import get_database
    db = get_database()
    v = lambda strings, name: [(h.sig, h.version) for h in db.scan_hinted(strings, name)]  # noqa: E731
    assert v([(0, "21503")], "libxml2.so.16.1.3") == [("libxml2", "2.15.3")]
    assert v([(0, "10.47 2025-10-21")], "libpcre2-8.so.0.15.0") == [("pcre2", "10.47")]
    assert v([(0, "0.18")], "libjson-c.so.5.4.0") == [("json_c", "0.18")]
    assert v([(0, "2.11")], "hostapd") == [("hostapd", "2.11")]
    assert v([(0, "1.1.4")], "nft") == [("nftables", "1.1.4")]
    assert v([(0, "1.1.4")], "libnftnl.so.11") == []
    assert v([(0, "%s version 4.99.5")], "tcpdump") == [("tcpdump", "4.99.5")]

def test_version_etc_package_string_and_lone_release():
    """GNU programs keep "GNU coreutils" and "9.4" as separate, distant strings (gnulib version_etc)."""
    from firmbom.analyze.rules.index import get_database
    db = get_database()
    filler = [(i * 10, f"message number {i}") for i in range(60)]
    prog = [(1, "%s (%s) %s"), (2, "GNU coreutils")] + filler + [(9000, "9.4")]
    hits = [h for h in db.scan(prog) if h.sig == "coreutils"]
    assert hits and {h.version for h in hits} == {"9.4"}, hits
    # two release-shaped strings: identified, but no version
    two = prog + [(9100, "4.0")]
    assert {h.version for h in db.scan(two) if h.sig == "coreutils"} == {None}
    # a program that only mentions the package (no version_etc format) is not it
    mention = [(2, "GNU tar")] + filler + [(9000, "1.35")]
    assert not [h for h in db.scan(mention) if h.sig == "tar"]

def test_package_string_with_own_version_format():
    """psmisc prints "killall (PSmisc) %s" with "23.7" as a separate string."""
    from firmbom.analyze.rules.index import get_database
    db = get_database()
    prog = [(1, "psmisc"), (5, "killall (PSmisc) %s")] + [(10 + i, f"help line {i}") for i in range(40)] + [(900, "23.7")]
    assert {h.version for h in db.scan(prog) if h.sig == "psmisc"} == {"23.7"}
    assert not [h for h in db.scan([(1, "psmisc"), (900, "23.7")]) if h.sig == "psmisc"]
    assert {h.version for h in db.scan([(1, "kbd 2.6.4")]) if h.sig == "kbd"} == {"2.6.4"}

def test_real_name_breaks_a_tie_between_release_shaped_strings():
    from firmbom.analyze.rules.index import get_database, realname_encodes
    assert realname_encodes("libgtk-3.so.0.2409.32", "3.24.41") and not realname_encodes("libgtk-3.so.0.2409.32", "3.0.0")
    assert realname_encodes("libglib-2.0.so.0.8000.0", "2.80.0") and realname_encodes("libcairo.so.2.11800.0", "1.18.0")
    assert not realname_encodes("libcairo.so.2.11800.0", "1.6.43") and not realname_encodes("libfoo.so.1.2.3", "1.2.3")
    db = get_database()
    two = [(1, "3.0.0"), (2, "3.24.41")]
    assert {h.version for h in db.scan_hinted(two, "libgtk-3.so.0.2409.32") if h.sig == "gtk"} == {"3.24.41"}
    assert not [h for h in db.scan_hinted(two, "libgtk-3.so.0") if h.sig == "gtk"]

def test_release_series_in_the_file_name_breaks_a_tie():
    from firmbom.analyze.rules.index import get_database, realname_encodes
    assert realname_encodes("python3.12", "3.12.3") and not realname_encodes("python3.12", "3.2.0")
    assert realname_encodes("libpython3.12.so.1.0", "3.12.3") and not realname_encodes("libfoo.so.3.12", "3.12.3")
    db = get_database()
    toks = [(1, "3.2.0"), (2, "3.12.3"), (3, "15.0.0")]
    assert {h.version for h in db.scan_hinted(toks, "python3.12") if h.sig == "python"} == {"3.12.3"}

def test_cpe_keeps_nvd_escaped_characters():
    """NVD's CPE products with punctuation are backslash-escaped (apache:xerces-c\\+\\+): kept, not mangled."""
    from types import SimpleNamespace
    from firmbom.compose.compose import make_cpe
    c = SimpleNamespace(cpe="apache:xerces-c\\+\\+", cpe_part=None, type="library", version="3.2.4", properties={})
    assert make_cpe(c) == "cpe:2.3:a:apache:xerces-c\\+\\+:3.2.4:*:*:*:*:*:*:*"
    c = SimpleNamespace(cpe="mariadb:connector\\/c", cpe_part=None, type="library", version="3.1.18", properties={})
    assert make_cpe(c) == "cpe:2.3:a:mariadb:connector\\/c:3.1.18:*:*:*:*:*:*:*"
    c = SimpleNamespace(cpe="acme:widget kit", cpe_part=None, type="library", version="1.0", properties={})
    assert make_cpe(c) == "cpe:2.3:a:acme:widget_kit:1.0:*:*:*:*:*:*:*"

def test_release_beside_its_format_among_several():
    """Several standalone releases: the one stored beside the string that prints it (a plugin descriptor's
    "1.20.5" next to its package string), when the others lie well away (a linked library's "1.6.39")."""
    from firmbom.analyze.rules.index import lone_release_bytes
    head = b"\x00" * 64 + b"1.20.5\x00Acme plugin library\x00Acme Good Plug-ins source release\x00"
    data = head + b"\x00" * 400 + b"1.6.39\x00" + b"\x00" * 64
    near = data.find(b"Acme Good")
    assert lone_release_bytes(data) is None
    assert lone_release_bytes(data, near) == "1.20.5"
    close = head + b"\x00" * 40 + b"1.6.39\x00"  # both beside it: undecided
    assert lone_release_bytes(close, close.find(b"Acme Good")) is None

def test_build_report_key_names_a_dependency_not_a_copy():
    """kea's build report ";;;;   CRYPTO_VERSION:  OpenSSL 3.0.16 11 Feb 2025" names the OpenSSL it was built
    against; the bare banner is a copy."""
    db = S.get_database()
    assert not [h for h in db.scan([(0, ";;;;   CRYPTO_VERSION:  OpenSSL 3.0.16 11 Feb 2025")]) if h.sig == "openssl"]
    assert [h.version for h in db.scan([(0, "OpenSSL 3.0.16 11 Feb 2025")]) if h.sig == "openssl"] == ["3.0.16"]

def test_embedded_magic_database_is_not_a_copy_of_what_it_describes():
    """A compiled libmagic database inside a program (PHP's fileinfo) holds file-type descriptions ("GRUB
    version 0.94"); outside it the same banner counts. A stray magic number in code (no plausible header)
    bounds nothing."""
    import struct as st
    from firmbom.analyze.detectors.signature_scan import magic_db_span
    entries = 3
    db = b"\x1c\x04\x1e\xf1" + st.pack("<III", 16, 2, 0) + bytes(376 - 16)
    db += (b"\x00GRUB version 0.94\x00").ljust(376 * entries - 376, b"\x00")
    data = b"\x7fELF" + bytes(60) + b"\x1c\x04\x1e\xf1\xff\xff\xff\xff" + bytes(64) + db + b"tail"
    span = magic_db_span(data)
    assert span is not None and span[0] == data.index(db) and span[1] == data.index(db) + 376 * entries
    assert span[0] < data.index(b"GRUB version") < span[1]
    assert magic_db_span(b"\x00" * 64 + b"\x1c\x04\x1e\xf1" + b"\xff" * 12) is None
def test_later_product_token_doctest_and_library_row_are_references():
    """A user agent "Acme_HTTP/4.2.3 PHP/8.2.29 libcurl/8.7.1" names the program first and what it runs with
    after; a docstring's example session prints somebody else's "OpenSSL/0.9.8x"; a module information row
    "Library version" | "Kerberos 5 release 1.21.3" is the library it was compiled against."""
    db = S.get_database()
    def sigs(items):
        return {(h.sig, h.version) for h in db.scan(items)}
    assert not {s for s, _ in sigs([(0, "Acme_HTTP/4.2.3 PHP/8.2.29 libcurl/8.7.1")])} & {"php", "curl"}
    assert ("curl", "8.7.1") in sigs([(0, "libcurl/8.7.1")])
    doc = ["    >>> acme.version_info()", "    (3, '7.33.0', 467200, 'amd64-portbld', 33436, 'OpenSSL/0.9.8x',"]
    items = [(0x100, doc[0]), (0x100 + len(doc[0]) + 1, doc[1])]
    assert not [s for s, _ in sigs(items) if s == "openssl"]
    far = [(0x100, doc[0]), (0x400, doc[1])]  # not the same text
    assert ("openssl", "0.9.8x") in sigs(far)
    row = [(0x10, "Extension version"), (0x22, "Kerberos 5 release 1.21.3"), (0x3c, "Library version")]
    assert not [s for s, _ in sigs(row) if s == "krb5"]
    assert ("krb5", "1.21.3") in sigs([(0x22, "Kerberos 5 release 1.21.3")])


def test_language_extension_module_is_no_file_of_its_library_by_name():
    from firmbom.analyze.detectors.signature_scan import _LANGUAGE_MODULE as L
    for p in ("usr/lib/php8/krb5.so", "usr/lib/php/20220829/curl.so", "usr/lib/python3.11/site-packages/acme/_x.abi3.so",
              "usr/lib/pycurl.cpython-311-x86_64-linux-musl.so", "usr/lib/lua/5.1/zlib.so",
              "usr/lib/perl5/auto/Acme/Acme.so"):
        assert L.search("/" + p), p
    for p in ("usr/lib/libkrb5.so.3", "usr/lib/libcurl.so.4", "usr/bin/php8-cli", "usr/lib/php8/x/y/z.txt"):
        assert not L.search("/" + p), p
def test_release_fused_to_a_pointer_beside_the_format_beats_a_far_one():
    """A plugin descriptor's "\x18\xf5@1.20.5\0" (pointer 0x40f518 glued on) sits beside "Acme Good Plug-ins
    source release"; the file's only NUL-delimited release is a codec header's "1.1.12" kilobytes away."""
    head = b"\x00Speex   \x001.1.12\x00No comments\x00" + b"\x01" * 3000
    tail = b"agg\x00\x00\x00\x18\xf5@1.20.5\x00Acme muxing plugin\x00Acme Good Plug-ins source release\x00acme\x00"
    data = head + tail
    near = data.find(b"Acme Good")
    from firmbom.analyze.rules.index import lone_release_bytes
    assert lone_release_bytes(data, near) == "1.20.5"
    assert lone_release_bytes(data) == "1.1.12"  # no format to be near: unchanged
    long_prefix = head + tail.replace(b"\x18\xf5@", b"\x18name")  # a word, not a pointer's top byte
    assert lone_release_bytes(long_prefix, long_prefix.find(b"Acme Good")) == "1.1.12"
def test_release_fused_to_a_pointer_when_no_string_holds_a_release():
    """dtmf's descriptor: no NUL-delimited release anywhere, only " \xccD1.20.5\0" beside the format."""
    from firmbom.analyze.rules.index import lone_release_bytes
    data = b"\x01" * 64 + b" \xccD\x00 \xccD1.20.5\x00Acme plugins\x00Acme Good Plug-ins source release\x00"
    assert lone_release_bytes(data, data.find(b"Acme Good")) == "1.20.5"


def test_gstreamer_module_name_without_source_release_is_a_format():
    db = S.get_database()
    items = [(0x10, "1.20.5"), (0x17, "HTTP Live Streaming (HLS)"), (0x31, "Unknown package origin"),
             (0x48, "GStreamer Bad Plug-ins")]
    assert any(h.sig == "gst_plugins_bad" for h in db.scan(items))
def test_perl_banner_avahi_and_uwsgi_releases():
    db = S.get_database()
    assert [h.version for h in db.scan([(0, "\nThis is perl 5, version 28, subversion 1 (%-p) built for %s")])
            if h.sig == "perl"] == ["5.28.1"]
    assert ("avahi", "0.8") in {(h.sig, h.version) for h in db.scan_hinted([(0, "%s 0.8\n")], "avahi-autoipd")}
    assert ("uwsgi", "2.0.25.1") in {(h.sig, h.version) for h in db.scan_hinted([(0, "2.0.25.1")], "uwsgi")}
    assert not [h for h in db.scan_hinted([(0, "2.0.25.1")], "acmed") if h.sig == "uwsgi"]
def test_owfs_release_line():
    db = S.get_database()
    assert ("owfs", "3.2p4") in {(h.sig, h.version) for h in db.scan_hinted([(0, "%s version:"), (12, "\t3.2p4")], "owserver")}
    assert not [h for h in db.scan_hinted([(0, "\t3.2p4")], "acmed") if h.sig == "owfs"]
def test_release_cut_by_a_printf_conversion_is_no_release():
    db = S.get_database()
    assert not [h for h in db.scan([(0, "Default Name    libsndfile-1.0.2%-*.*s")]) if h.sig == "libsndfile"]
    assert [h.version for h in db.scan([(0, "libsndfile-1.0.29")]) if h.sig == "libsndfile"] == ["1.0.29"]


def test_npupnp_is_its_own_fork_of_libupnp():
    db = S.get_database()
    hits = db.scan_hinted([(0, "Portable SDK for UPnP devices/5.0.3")], "libnpupnp.so.5.0.3")
    assert any(h.sig == "npupnp" for h in hits)
    assert "npupnp" in db.variants.get("libupnp", ())


def test_driver_named_after_a_library_it_links_is_its_consumer():
    from firmbom.analyze.detectors.signature_scan import _linked_not_embedded
    db = S.get_database()
    sig = db.signatures["sqlite"]
    h = S.Hit("sqlite", None, 0, "markers: SQLite format 3, sqlite_master")
    assert _linked_not_embedded(sig, h, ["libsqlite3.so.0", "libdbi.so.1"], "libdbdsqlite3.so")
    assert not _linked_not_embedded(sig, h, ["libc.so"], "libsqlite3.so.0.8.6")
    assert not _linked_not_embedded(sig, h, ["libsqlite3.so.0"], "sqlite3")  # the shell is sqlite's own
def test_feed7_release_strings():
    db = S.get_database()
    def got(items, name=None):
        hs = db.scan(items) if name is None else db.scan_hinted(items, name)
        return {(h.sig, h.version) for h in hs}
    assert ("pcre", "8.45") in got([(0, "8.45 2021-06-15")], "libpcre.so.1.2.13")
    assert ("mpg123", "1.31.1") in got([(0, "--user-agent=mpg123/1.31.1")])
    assert ("knot_dns", "3.3.5") in got([(0, "Knot DNS 3.3.5")])
    assert ("openvswitch", "2.17.9") in got([(0, "%s %s\nOpen vSwitch Library 2.17.9\n")])
    assert ("openvswitch", "2.17.9") in got([(0, "%s (Open vSwitch) 2.17.9\n")])
    assert ("flashrom", "1.2.1") in got([(0, "v1.2.1")], "flashrom")
    assert not [s for s, _ in got([(0, "v1.2.1")], "acmed") if s == "flashrom"]


def test_member_program_linking_its_project_library_keeps_its_banner():
    from firmbom.analyze.detectors.signature_scan import _named_member
    db = S.get_database()
    assert _named_member(db.signatures["knot_dns"], "usr/bin/keymgr")
    assert not _named_member(db.signatures["knot_dns"], "usr/bin/acme-dns")
    assert not _named_member(db.signatures["libzip"], "usr/lib/python3.11/site-packages/zipcmp")
def test_redis_info_format_takes_the_release_beside_it():
    from firmbom.analyze.rules.index import lone_release_bytes
    data = (b"\x01" * 64 + b"\x006.2.6\x00\x00\x00\x00# Server\r\nredis_version:%s\r\nredis_git_sha1:%s\r\n\x00"
            + b"\x01" * 3000 + b"\x002.1.0\x00")
    assert lone_release_bytes(data, data.find(b"# Server")) == "6.2.6"
    db = S.get_database()
    assert any(rx.fullmatch("# Server\r\nredis_version:%s\r\nredis_git_sha1:%s\r\n")
               for rx in db.signatures["redis"].version_formats)
def test_feed8_hinted_releases():
    db = S.get_database()
    def got(s, name):
        return {(h.sig, h.version) for h in db.scan_hinted([(0, s)], name)}
    assert ("clamav", "1.3.0") in got("1.3.0", "freshclam")
    assert ("ldns", "1.8.3") in got("1.8.3", "libldns.so.3.5.0")
    assert ("tcl", "8.6.11") in got("8.6.11", "libtcl8.6.so")
    assert ("zstd", "1.5.2") in got("v1.5.2", "zstd")
    assert ("libidn", "1.41") in got("1.41", "idn")
    assert not [s for s, _ in got("1.3.0", "acmed") if s == "clamav"]
def test_split_product_token_is_read_as_one_string():
    hits = {(h.sig, h.version) for h in S.scan_strings([(0, "User-Agent"), (11, "cpp-httplib/"), (24, "0.15.3")])}
    assert ("cpp_httplib", "0.15.3") in hits
    far = {(h.sig, h.version) for h in S.scan_strings([(0, "cpp-httplib/"), (400, "0.15.3")])}
    assert ("cpp_httplib", "0.15.3") not in far
def test_jupp_banner_composes_its_release():
    hits = {(h.sig, h.version) for h in S.scan_strings([(0, "\\i[ Joe's Own Editor v3.1jupp40 | %s | %s ]")])}
    assert ("jupp", "3.1.40") in hits
def test_member_patterns_have_a_fixed_directory_depth():
    """members match the last N path parts, N counted from the pattern's slashes: an optional directory
    ("posix/(?:sys/)?x.so") would count one part too many for the shorter paths."""
    import json as _json
    import re as _re
    from pathlib import Path as _P
    pack = S.read_entries()
    bad = [(e["id"], m) for e in pack for m in e.get("members") or ()
           if _re.search(r"\([^()]*/[^()]*\)[?*]|\[[^\]]*/[^\]]*\]", m)]
    assert not bad, bad
def test_feed11_hinted_releases():
    db = S.get_database()
    def got(s, name):
        return {(h.sig, h.version) for h in db.scan_hinted([(0, s)], name)}
    assert ("atop", "2.7.1") in got("2.7.1", "atop")
    assert ("gptfdisk", "1.0.10") in got("1.0.10", "sgdisk")
    assert ("linux_quota", "4.09") in got("4.09", "repquota")
    assert ("iodine", "0.7.0") in got("version: 0.7.0 from 2014-06-16\n", "iodined")
    assert ("p910nd", "0.97") in got("Version 0.97", "p910nd")
    assert ("basicstation", "2.0.6") in got("Station: 2.0.6 ", "station")
    assert not got("2.7.1", "acme-top")
    assert not [s for s, _ in got("3.0.0", "atop") if s == "atop"]  # another release series
def test_pulseaudio_module_path_is_its_own_library():
    hits = {(h.sig, h.version) for h in S.scan_strings([(0, "/usr/lib/pulseaudio:/usr/lib/pulse-14.2/modules")])}
    assert ("pulseaudio", "14.2") in hits
    from firmbom.analyze.detectors.signature_scan import _named_member
    assert _named_member(S.get_database().signatures["pulseaudio"], "usr/lib/pulseaudio/libprotocol-cli.so")
def test_gnu_sed_release_beside_its_v_command_default():
    """sed stores the "v" command's default "4.0" beside PACKAGE_VERSION: only the latter is the release."""
    db = S.get_database()
    got = {(h.sig, h.version) for h in db.scan_hinted([(0, "4.0"), (4, "4.9")], "sed")}
    assert got == {("sed", "4.9")}
def test_feed13_lone_releases_in_their_own_files():
    db = S.get_database()
    def got(s, name):
        return {(h.sig, h.version) for h in db.scan_hinted([(0, s)], name)}
    assert ("hidapi", "0.12.0") in got("0.12.0", "libhidapi-hidraw.so.0.12.0")
    assert ("libmraa", "2.2.0") in got("v2.2.0", "libmraa.so.2.2.0")
    assert ("libev", "4.33") in got("?4.33", "libev.so.4.0.0")
    assert ("unixodbc", "2.3.9") in got("2.3.9", "libodbc.so.2.0.0")
    assert ("catatonit", "0.1.7") in got("0.1.7+dev", "catatonit")
    assert ("fakeidentd", "2.6") in got("2.6 (2012-05-31)", "fakeidentd")
    assert ("ratched", "1.0.0") in got("   version 1.0.0-1 built on unknown UTC", "ratched")
    assert not got("2.3.9", "libacme.so.2")
    assert not [s for s, _ in got("3.0.0", "libodbc.so.2") if s == "unixodbc"]


def test_klist_states_the_kerberos_release():
    db = S.get_database()
    got = {(h.sig, h.version) for h in db.scan_hinted([(0, "1.21.3"), (8, "Kerberos 5")], "klist")}
    assert ("krb5", "1.21.3") in got


def test_feed17_releases():
    db = S.get_database()
    hits = {(h.sig, h.version) for h in S.scan_strings([(0, "0000111122223333444455556666777788889999::::;;;;<<<<====>>>>0.40.0")])}
    assert ("pixman", "0.40.0") in hits
    def got(s, name):
        return {(h.sig, h.version) for h in db.scan_hinted([(0, s)], name)}
    assert ("rsyslog", "8.2110.0") in got("8.2110.0", "fmhash.so")
    assert ("auc", "0.3.2") in got("0.3.2-1", "auc")
    assert ("ap51_flash", "2022.0") in got("2022.0", "ap51-flash")


def test_feed18_banners_of_libraries_identified_by_exports():
    def hits(s):
        return {(h.sig, h.version) for h in S.scan_strings([(0, s)])}
    assert ("libvorbis", "1.3.7") in hits("Xiph.Org libVorbis 1.3.7")
    assert ("libvorbis", "20200704") not in hits("Xiph.Org libVorbis I 20200704 (Reducing Environment)")
    assert ("libtheora", "1.1") in hits("Xiph.Org libtheora 1.1 20090822 (Thusnelda)")
    assert ("gpgme", "1.18.0") in hits("This is GPGME 1.18.0-unknown - The GnuPG Made Easy library")
    def got(s, name):
        return {(h.sig, h.version) for h in S.get_database().scan_hinted([(0, s)], name)}
    assert ("libgpg_error", "1.47") in got("1.47-unknown", "libgpg-error.so.0.34.0")
    assert ("c_ares", "1.27.0") in got("ABCDEFabcdef01231.27.0", "libcares.so.2.12.0")


def test_feed19_openocd_banner():
    def hits(s):
        return {(h.sig, h.version) for h in S.scan_strings([(0, s)])}
    assert ("openocd", "0.12.0") in hits("Open On-Chip Debugger 0.12.0-v0.12.0-2-AcmeOS")
    assert ("openocd", "0.11.0") in hits("Open On-Chip Debugger 0.11.0+dev-00434-g1234abc")
    assert not {s for s, _ in hits("Open On-Chip Debugger")} & {"openocd"}


def test_feed20_multi_program_projects():
    def hits(s):
        return {(h.sig, h.version) for h in S.scan_strings([(0, s)])}
    assert ("alsa_utils", "1.2.9") in hits("amixer version 1.2.9")
    assert ("alsa_utils", "1.2.9") in hits(" AlsaMixer v1.2.9 ")
    assert ("alsa_utils", "1.2.9") in hits("%s: version 1.2.9 by Jaroslav Kysela <perex@perex.cz>")
    assert ("alsa_utils", "1.2.9") in hits("alsactl 1.2.9 daemon started")
    assert not {s for s, _ in hits("acmetool version 1.2.9")} & {"alsa_utils"}
    def got(s, name):
        return {(h.sig, h.version) for h in S.get_database().scan_hinted([(0, s)], name)}
    assert ("linuxptp", "3.1.1") in got("3.1.1", "ptp4l")
    assert ("ovn", "22.03.5") in got("22.03.5", "ovn-northd")
    assert ("xfsprogs", "6.2.0") in got("6.2.0", "mkfs.xfs")
    assert ("aircrack_ng", "1.7.0") in got("1.7.0", "airdecap-ng")
    assert ("audit", "2.8.5") in got("2.8.5", "auditd")
    assert not got("6.2.0", "acme_db")


def test_feed21_multi_program_projects():
    def hits(s):
        return {(h.sig, h.version) for h in S.scan_strings([(0, s)])}
    assert ("freeradius", "3.0.26") in hits("FreeRADIUS Version 3.0.26, for host x86_64-acme-linux-gnu, built on X")
    assert ("freeradius", "3.0.26") in hits("radclient version 3.0.26, built on Nov  4 2025 at 14:13:50")
    assert not {s for s, _ in hits("acmetool version 3.0.26, built on Nov  4 2025")} & {"freeradius"}
    def got(s, name):
        return {(h.sig, h.version) for h in S.get_database().scan_hinted([(0, s)], name)}
    assert ("netatalk", "4.0.7") in got("4.0.7", "afppasswd")
    assert ("ntfs_3g", "2022.5.17") in got("2022.5.17", "ntfscat")
    assert ("libimobiledevice", "1.3.0") in got("1.3.0", "idevice_id")
    assert ("libusbmuxd", "2.0.2") in got("2.0.2", "iproxy")
    assert ("open_vm_tools", "12.2.0") in got("version=12.2.0.41219", "vmware-checkvm")
    assert ("open_vm_tools", "12.2.0") in got("12.2.0.41219", "vmtoolsd")


def test_feed22_releases_and_pam_members():
    db = S.get_database()
    def got(s, name):
        return {(h.sig, h.version) for h in db.scan_hinted([(0, s)], name)}
    assert ("samba", "4.18.8") in got("SAMBA_4.18.8_SAMBA4", "libdcerpc-binding.so.0.0.1")
    assert ("samba", "4.18.8") in got("talloc_named_const@SAMBA_4.18.8_SAMBA4", "smbd")
    assert ("subversion", "1.14.1") in got("@(#)1.14.1 (r1886195)", "libsvn_client-1.so.0.0.0")
    assert ("sysstat", "12.4.5") in got("12.4.5", "iostat")
    def hits(s):
        return {(h.sig, h.version) for h in S.scan_strings([(0, s)])}
    assert ("libqmi", "1.32.4") in hits("qmicli 1.32.4")
    assert ("rng_tools", "6.15") in hits("rngd 6.15")
    assert ("sumo", "1.12.0") in hits("Eclipse SUMO duarouter Version 1.12.0")
    assert ("triggerhappy", "0.5.0") in hits("Triggerhappy event daemon 0.5.0")
    pam = db.signatures["linux_pam"]
    def member(f):
        return any(rx.fullmatch(f) for rx in pam.members)
    assert member("pam_unix.so") and member("pam_succeed_if.so")
    assert not member("pam_yubico.so") and not member("pam_oath.so")

def test_a_release_beside_a_dependency_check_is_no_lone_release():
    from firmbom.analyze.rules.index import lone_release_bytes
    data = b"\x00cryptkey.c\x001.2.0\x00cryptkey.c:%5d: Libacme version mismatch: needs Acme >= %s\x00"
    assert lone_release_bytes(data) is None
    data2 = b"\x00acme needs at least %s\x00\x00\x003.4.5\x00other\x00"
    assert lone_release_bytes(data2) is None
    assert lone_release_bytes(b"\x00usage\x002.0.1\x00done\x00") == "2.0.1"

def test_unanchored_prefilter_matches_the_per_string_trial():
    """The per-pattern passes that pick strings for anchorless entries find exactly what trying every string does."""
    rng = random.Random(7)
    alphabet = string.ascii_letters + string.digits + " /-_.:()"
    texts = ["".join(rng.choices(alphabet, k=rng.randint(4, 40))) for _ in range(3000)]
    texts += ["2024-01-30 16:01:20 e876e51a0ed5c5b3126f52e532044363a014bc594cfefa87ffb5b82257cc467a",
              "Netpbm 11.2.3", "xNetpbm 11.2.3", "Netpbm 11.2.3 extra", "SQLite version 3.45.1", "Netpbm 10.0.1\n"]
    rng.shuffle(texts)
    strings = [(i * 64, t) for i, t in enumerate(texts)]
    db = S.load_database()
    assert db._unanchored_la is not None
    fast = sorted((h.sig, h.version, h.offset) for h in db.scan(strings))
    db._unanchored_la = None
    slow = sorted((h.sig, h.version, h.offset) for h in db.scan(strings))
    assert fast == slow and any(h[0] == "netpbm" for h in fast) and any(h[0] == "sqlite" for h in fast)

def test_releases_stored_beside_a_neighbouring_string():
    """Libraries whose release is a bare string next to a fixed one: libsmartcols's version.c path and
    "ver_string", OpenZFS's "zfs-2.3.9-1" before "zfs-kmod-%s", MCPP's "MCPP V." and libotr's fragment
    format; glslang's "<profile> glslang Khronos. 16.6.0"."""
    db = S.get_database()

    def ver(sid, strings):
        return {h.version for h in db.scan(list(enumerate(strings))) if h.sig == sid}

    assert ver("util_linux", ["libsmartcols/src/version.c", "ver_string", "2.41.4", "noextrem "]) == {"2.41.4"}
    assert ver("openzfs", ["no properties specified", "zfs-2.3.9-1", "zfs-kmod-%s\n", "userland"]) == {"2.3.9"}
    assert ver("mcpp", ["-2          Enable digraphs.\n", "MCPP V.", "2.7.2", "2008/11"]) == {"2.7.2"}
    assert ver("libotr", ["?OTR|%*x|%*x,%hu,%hu,%n%*[^,],%n", "?OTR|%08x|%08x,%05hu,%05hu,%s,", "4.1.1", "?OTR"]) == {"4.1.1"}
    assert ver("glslang", ["version not supported", "4.60 glslang Khronos. 16.6.0", "\nLinked "]) == {"16.6.0"}
    # a release that is not beside the fixed string is not taken
    assert not ver("mcpp", ["MCPP V.", "2008/11", "2.7.2"]) - {None}
    assert not ver("openzfs", ["zfs-kmod-%s\n", "zfs-2.3.9-1"]) - {None}


def test_releases_beside_library_identity_strings():
    """libebml's and libmatroska's EbmlCodeVersion before "Unknown" and a class name, Coin's "SIM Coin X",
    cheese's metadata "cheese 44.1", mGBA's release before its name, libcpuid's before "version=%s"."""
    db = S.get_database()

    def ver(sid, strings):
        return {h.version for h in db.scan(list(enumerate(strings))) if h.sig == sid}

    assert ver("libebml", ["Not enough space", "1.4.7", "Unknown", "EBMLVoid"]) == {"1.4.7"}
    assert ver("libmatroska", ["TagBinary", "1.7.2", "Unknown", "N11libmatroska10DataBufferE"]) == {"1.7.2"}
    assert ver("coin3d", ["set_", "SIM Coin 4.0.10", "(coin_atexit_f *)cleanup_func"]) == {"4.0.10"}
    assert ver("cheese", ["device-model", "datetime", "cheese 44.1", "application-name"]) == {"44.1"}
    assert ver("mgba", ["Could not read PNG", "1.6.48", "0.10.5", "mGBA", "mgba"]) == {"0.10.5"}
    assert ver("libcpuid", ["stdout", "0.8.1", "version=%s", "arm_midr=%016lx"]) == {"0.8.1"}
    # libpng's "1.6.48" beside mGBA's name is not mGBA's
    assert not ver("mgba", ["1.6.48", "Could not read PNG", "mGBA", "mgba"]) - {None}


def test_releases_beside_program_identity_strings():
    """OpenSCAD's AMF producer metadata, Waybar's "Waybar v" + release, toybox's release before its first
    command table entry."""
    db = S.get_database()

    def ver(sid, strings):
        return {h.version for h in db.scan(list(enumerate(strings))) if h.sig == sid}

    assert ver("openscad", ["src/export_amf.cc", '<amf unit="millimeter">', "2021.01", "</metadata>"]) == {"2021.01"}
    assert ver("waybar", ["Error in command line: {}", "Waybar v", "0.16.0", "fr.arouillard.waybar"]) == {"0.16.0"}
    assert ver("toybox", ["sbin/", "--long", "0.8.15", "acpi", "abctV"]) == {"0.8.15"}
    assert not ver("toybox", ["--long", "acpi", "abctV", "0.8.15"]) - {None}


def test_releases_beside_their_version_messages():
    """libgtop's release before "server version is not %s", OpenSP's before "OpenSP", OpenJade's before
    "openjade" and "%1 version %2"."""
    db = S.get_database()

    def ver(sid, strings):
        return {h.version for h in db.scan(list(enumerate(strings))) if h.sig == sid}

    assert ver("libgtop", ["libgtop-server", "execl (%s)", "2.41.3", "server version is not %s", "close"]) == {"2.41.3"}
    assert ver("opensp", ["version", "help", "1.5.2", "OpenSP", "invalid option %1"]) == {"1.5.2"}
    assert ver("openjade", ["href", "OSFILE", "1.3.2", "openjade", "%1 version %2"]) == {"1.3.2"}
    assert not ver("openjade", ["1.3.2", "OSFILE", "openjade", "%1 version %2"]) - {None}


def test_release_before_its_version_format_or_after_an_error():
    """masscan's release stored before "Masscan version %s ( %s )"; GLPK's after "Invalid GLPK environment"."""
    db = S.get_database()

    def ver(sid, strings):
        return {h.version for h in db.scan(list(enumerate(strings))) if h.sig == sid}

    assert ver("masscan", ["https://github.com/robertdavidgraham/masscan", "1.3.2",
                           "Masscan version %s ( %s )\n", "13:54:52"]) == {"1.3.2"}
    assert ver("glpk", ["GLPK initialization failed\n", "Invalid GLPK environment\n", "5.0", "_Thread_local"]) == {"5.0"}


def test_lone_release_printed_by_a_program_version_format():
    """passwdqc's "pwqcheck version %s", mle's "mle version %s", mhddfs's "mhddfs version: %s" print the file's
    one standalone release; grpcio's "gRPC C-core " user agent follows " 1.67.1" and " Python"."""
    db = S.get_database()

    def ver(sid, strings):
        return {h.version for h in db.scan(list(enumerate(strings))) if h.sig == sid}

    assert ver("passwdqc", ["--help", "--version", "2.1.0", "pwqcheck version %s\n", "--multi"]) == {"2.1.0"}
    assert ver("mle", ["C-/", "1.8.1", "mle version %s\n\n", "    -h           Show help\n"]) == {"1.8.1"}
    assert ver("mhddfs", ["mhdd_listxattr: path = %s\n", "0.1.39", "mhddfs version: %s\n"]) == {"0.1.39"}
    assert ver("grpc", ["DumpAllClientConfigs", " 1.67.1", " Python", "gRPC C-core "]) == {"1.67.1"}


def test_openzfs_release_beside_module_mismatch_warning():
    """The zfs CLI stores "zfs-2.3.9-1" right before its kernel-module mismatch warning."""
    db = S.get_database()
    hits = db.scan(list(enumerate(["failed to set xattr for %s: %s\n", "zfs-2.3.9-1",
                                   "Warning: The zfs module version (%s) and userspace\nversion (", "x"])))
    assert {h.version for h in hits if h.sig == "openzfs"} == {"2.3.9"}


def test_releases_beside_program_banners_and_build_strings():
    """testdisk, cmus, innoextract, GNU Go, Jam, thermald, TiMidity++, moe, dictd, Bloaty, SpatiaLite, SVT-AV1,
    gavl, APSW and net-snmp store their release beside a fixed banner, format or neighbouring string."""
    db = S.get_database()

    def ver(sid, strings):
        return {h.version for h in db.scan(list(enumerate(strings))) if h.sig == sid}

    assert ver("testdisk", ["--version", "February 2024", "7.2", "Version: %s\n", "Compiler: %s\n"]) == {"7.2"}
    assert ver("cmus", ["Usage: %s [OPTION]...", "cmus v2.12.0", "Copyright 2004-2006 Acme Hacker"]) == {"2.12.0"}
    assert ver("innoextract", ["\x1b[1;31m", "\x1b[1;34m", "1.9", "expected closing parenthesis", "x"]) == {"1.9"}
    assert ver("gnugo", ["%4.4i-%2.2i-%2.2i", "GNU Go:3.8", "%c%c:%s"]) == {"3.8"}
    assert ver("jam", ["UNIX=true", "JAMVERSION=2.5.2", "JAMBASEDATE = 2004.10.07 ;"]) == {"2.5.2"}
    # Boost.Jam inside b2 states a JAMVERSION of its own, with no Jambase date after it
    assert ver("jam", ["UNIX=true", "OSPLAT=X86_64", "JAMVERSION=4.10", "memory exhausted"]) == set()
    assert ver("thermald", ["UTF-8", "2.5.13\n", "/var/run/thermald", "x"]) == {"2.5.13"}
    assert ver("timidity", ["freq-table", "pure-intonation", "2.15.0", "Output.mid", "RIFF"]) == {"2.15.0"}
    assert ver("moe", ["Wrapped", "Not found", "%s: %s%s%s", "1.16", "GNU %s %s", "2026"]) == {"1.16"}
    assert ver("dictd", ["sort", "dictfmt.c", "1.13.3", "dictfmt-%s\n", "sort"]) == {"1.13.3"}
    assert ver("bloaty", ["--version", "Bloaty McBloatface 1.1", "Unknown option: $0"]) == {"1.1"}
    assert ver("libspatialite", ["ff.", "x86_64-unknown-linux-gnu", "5.0.1", "ALTER", "AUTOINCREMENT"]) == {"5.0.1"}
    assert ver("svt_av1", ["Invalid bitrate value: %s\n", "v4.3.1", "GCC 14.2.1 20250405\t",
                           "SVT [build]  :\t%s %zu bit\n"]) == {"4.3.1"}
    assert ver("gavl", ["?i%", "gavl-1.4.0 (c) 2002-2008 Acme Hacker", "Internal error."]) == {"1.4.0"}
    assert ver("apsw", ["Unknown config option %d", "+- \n\t0123456789", "3.51.0.0", "Undocumented op %d"]) == {"3.51.0.0"}
    assert ver("net_snmp", ["SHA-512", "SHA512", "5.9.5.2", "container.c", "lhs && rhs"]) == {"5.9.5.2"}
    # SQLite's own keyword list carries no target triple and release before it
    assert ver("libspatialite", ["ABORT", "ACTION", "3.45.1", "ALTER", "AUTOINCREMENT"]) == set()


def test_releases_beside_option_and_message_strings():
    """Desktop and media programs (ht, UxPlay, sov, gdmap, qv4l2, timg, Cute Chess, gpu-screen-recorder, ksnip,
    wmnd, pamixer, rmilter) and opencv_version, touchegg, muon, minipro store their release between fixed
    option names or messages."""
    db = S.get_database()

    def ver(sid, strings):
        return {h.version for h in db.scan(list(enumerate(strings))) if h.sig == sid}

    assert ver("ht_editor", ["unhandled exception: %s", "unhandled exception: unknown", "ht 2.1.0", "%s:%y"]) == {"2.1.0"}
    assert ver("uxplay", [" udp", "--help", "1.73.6", "Options:", "-h        Displays this help"]) == {"1.73.6"}
    assert ver("sov", ["Sway Overview v0.94 by Acme Hacker ( acme.example )\nIf you "]) == {"0.94"}
    assert ver("gdmap", ["gtk-open", "Graphical Disk Map 0.8.1", "Main window"]) == {"0.8.1"}
    assert ver("v4l_utils", [" Average A-V: %1 ms", " Error: Unsupported format.", "1.22.1", "Present",
                         "V4L2 Test Bench"]) == {"1.22.1"}
    assert ver("timg", ["timg 1.6.3+  <https://timg.sh/>\nCopyright (c) 2016..2024 Acme"]) == {"1.6.3"}
    assert ver("cutechess", ["--version", "--engines", "1.5.1", "Using Qt version ", "Running on "]) == {"1.5.1"}
    assert ver("gpu_screen_recorder", ["__GLX_VENDOR_LIBRARY_NAME", "__VK_LAYER_NV_optimus", "5.12.5",
                                       "default_output|Default output", "x"]) == {"5.12.5"}
    assert ver("ksnip", ["CaptureModes", "ksnip.ksnip.org", "1.10.1", "org.ksnip.ksnip.desktop", "x"]) == {"1.10.1"}
    assert ver("wmnd", ["bt2_action", "bt3_action", "0.4.18", "builtin display modes: ", "%s, "]) == {"0.4.18"}
    assert ver("pamixer", ["print the default sink", "get-default-sink", "1.6", "Connection error\n"]) == {"1.6"}
    assert ver("rmilter", ["%s:%s:<>", "reload_thread: starting...", "1.10.0", "reload_thread: malloc, %s"]) == {"1.10.0"}
    assert ver("opencv", ["help", "verbose", "4.12.0", "opencl", "OpenCL is disabled"]) == {"4.12.0"}
    assert ver("touchegg", ["client mode", "Touch", "v2.0.17", "Option\t\tMeaning", "stod"]) == {"2.0.17"}
    assert ver("muon", ["env.NINJA", "env.PKG_CONFIG", "0.6.0", "pkg-config", "gcc"]) == {"0.6.0"}
    assert ver("minipro", ["Out of memory!\n", "Unknown", "0.7.4", "%s*L%05u ", "\n*C%04X"]) == {"0.7.4"}


def test_library_releases_beside_their_neighbouring_strings():
    """Libraries and programs whose release sits between fixed strings (gnote, PDAL, libmirage, jbig2enc,
    highlight, MLT, FIFE, llfuse, shiboken6, NeoChat, CoreCtrl, GoldenDict, apvlv, EmulationStation, mpc-qt,
    baresip) or inside a banner or file name (collada-dom, Glade, DjView, sg3_utils)."""
    db = S.get_database()

    def ver(sid, strings):
        return {h.version for h in db.scan(list(enumerate(strings))) if h.sig == sid}

    assert ver("gnote", ["Error updating lock: %s", "update_lock_file", "48.1", "Exception in method "]) == {"48.1"}
    assert ver("pdal", ["Zsmooth Filter", "1.3.2", "2.10.2", "Release", "DIM"]) == {"2.10.2"}
    assert ver("libmirage", ["../mirage/utils.c", "%02hhx", "3.3.2", "MirageWriter", "x"]) == {"3.3.2"}
    assert ver("jbig2enc", ["t$`", "0.32", "jbig2ctx not given", "jbig2ctx not given\n"]) == {"0.32"}
    assert ver("collada_dom", ["GCC: (GNU) 14.2.1", "libcollada-dom2.5-dp.so.2.5.0", ".shstrtab"]) == {"2.5.0"}
    assert ver("glade", ["(%s of %s)", " Generated with glade 3.40.0 ", "interface-requires"]) == {"3.40.0"}
    # a UI file another program embeds names the Glade that wrote it, not a shipped Glade
    assert ver("glade", ['<?xml version="1.0"?>\n<!-- Generated with glade 3.38.2 -->\n<interface>']) == set()
    assert ver("djview", ["nsdejavu+djview4 (x11)", "DjView-4.12", "read(delay_pipe[0], &ch, 1)"]) == {"4.12"}
    assert ver("highlight", [" Plug-in theme injections: ", "4.5", "http://www.andre-simon.de/", "\t ^"]) == {"4.5"}
    assert ver("mlt", ["LIBMLT_VERSION_REVISION", "LIBMLT_VERSION_INT", "7.40.0", "LIBMLT_VERSION"]) == {"7.40.0"}
    assert ver("fifengine", ["getVersion", "surrogateescape", "0.4.2", "getVersionShort", "getHash"]) == {"0.4.2"}
    assert ver("llfuse", ["__builtins__", "does not match", "1.5.2", "__orig_bases__", "init llfuse"]) == {"1.5.2"}
    assert ver("shiboken6", ["General options:\n", "\nSource generator options:\n\n", "6.11.2",
                             "No C++ classes found!"]) == {"6.11.2"}
    assert ver("neochat", ["PollEndEvent", "26.08.1", "Maintainer", "Acme Hacker"]) == {"26.08.1"}
    assert ver("corectrl", [":/images/GlobalIcon", "_global_", "1.5.3", "\n==== ", " ====\n"]) == {"1.5.3"}
    assert ver("corectrl", ["QT_STYLE_OVERRIDE", "createApplication", "1.5.3", "org.corectrl.CoreCtrl"]) == {"1.5.3"}
    assert ver("goldendict", ["1checkForNewRelease()", "2timeout()", "1.5.1", "New Release Available"]) == {"1.5.1"}
    assert ver("apvlv", ["Can't stat the PDF file: %s.", "main_menubar", "0.5.0", "GNU"]) == {"0.5.0"}
    assert ver("emulationstation", ["ForceDisableFilters", "--help", "2.9.4rp", ", built ", "May 17 2021"]) == {"2.9.4"}
    assert ver("mpc_qt", ["MpvWidgetInterface", "void", "26.07", "Jul 11 2026", "16:15:43"]) == {"26.07"}
    assert ver("baresip", ["loaded module %s\n", "Quit\n", "4.11.0", "quit", "Quit"]) == {"4.11.0"}
    assert ver("sg3_utils", ["unknown errno: ", "libsgutils2-1.45.so.2.0.0", ".shstrtab"]) == {"1.45"}


def test_releases_beside_strings_of_arch_bench_programs():
    """Programs left unversioned on the Arch bench store their release beside a fixed string: phodav, clisp,
    cowpatty, dvisvgm, EtherApe, ft2-clone, Gambas, hping, i3lock, intel-lpmd, japa, Kst, libpst, macchanger,
    Merkaartor, numactl, ocrad, OSTree, plantri, rofi, sdparm; simdutf prints it from a version format; and
    near rules for hydra, fig2dev, AqBanking and gThumb."""
    db = S.get_database()

    def ver(sid, strings):
        return {h.version for h in db.scan(list(enumerate(strings))) if h.sig == sid}

    assert ver("phodav", ["G_MESSAGES_DEBUG", "phodav 3.2-dirty", "%s's public share"]) == {"3.2"}
    assert ver("clisp", ["base", "/usr/lib/clisp-2.49.95+", "/usr/share/locale"]) == {"2.49.95"}
    assert ver("cowpatty", [" %02x", "Pairwise key expansion", "4.8", "f:r:s:d:c2nhvV", "x"]) == {"4.8"}
    assert ver("dvisvgm", ["invalid bounding box format '", "kpathsea version 6.4.2", "3.6.1",
                           " (x86_64-pc-linux-gnu)", "clipper"]) == {"3.6.1"}
    assert ver("etherape", ["link_id", "about1", "0.9.22", "help:etherape", "nodes_check"]) == {"0.9.22"}
    assert ver("simdutf", ["--output", "--version", "9.3.3", "fastbase64 version %s\n", "vector"]) == {"9.3.3"}
    assert ver("ft2_clone", ["SDL_MOUSE_FOCUS_CLICKTHROUGH", "30 November 2026", "2.30", "v%s (%s)", "x"]) == {"2.30"}
    assert ver("gambas3", ["help", "\nGambas interpreter version ", "3.22.2", "Options:\n", "license"]) == {"3.22.2"}
    assert ver("hping", ["\n--- %s hping statistic ---\n", "3.0.0-alpha-1", "hping version %s (%s)\n"]) == {"3.0.0-alpha"}
    assert ver("i3lock", ["[i3lock-debug] x\n", "version 2.16 ", " © 2010 Michael Stapelberg", "DPMS"]) == {"2.16"}
    assert ver("intel_lpmd", ["UTF-8", "0.1.0\n", "/var/run/intel_lpmd", "x"]) == {"0.1.0"}
    assert ver("japa", ["->X", "->Y", "0.9.4", "\nJapa-%s\n\n", "Options:\n"]) == {"0.9.4"}
    assert ver("kst", ["<li>\\1</li>", "^(.*)", "3.2.0", "<qt><h2>Kst %1", "</h2>"]) == {"3.2.0"}
    assert ver("libpst", ["Entering function\n", "lspst.c", "0.6.76", "lspst / LibPST v%s\n", "x"]) == {"0.6.76"}
    assert ver("macchanger", ["%02x%s", "%s%s%s (%s)\n", "1.7.0", "VasAbrephlm:", "/dev/random"]) == {"1.7.0"}
    assert ver("merkaartor", ["m.empty()", "0.20.0-dirty", "0.20.0", "%1 v%2%3", "creator"]) == {"0.20.0"}
    assert ver("numactl", ["real", "unexpected node %d\n", "2.0.19", "available: %d nodes (", ",%d"]) == {"2.0.19"}
    assert ver("ocrad", ["Invalid cut rectangle in", "0.29", "GNU %s %s\n", "2024"]) == {"0.29"}
    assert ver("ostree", ["libostree", " Version: '%s'\n", "v2026.6", " Git: %s\n", " Features:\n"]) == {"2026.6"}
    assert ver("plantri", ["--help", "5.8 - March 4, 2026", "Plantri version %s\n", "%s "]) == {"5.8"}
    assert ver("rofi", ["%*s}", "2.1.2", "Failed to parse theme:", "Parser"]) == {"2.1.2"}
    assert ver("sdparm", ["read/write", "Available vendors:", "1.12 20210421 [svn: r347]", "version: %s\n"]) == {"1.12"}
    assert ver("thc_hydra", ["[DEBUG] memcmp: %d\n", "hydra_restore_write()", "v9.7", "Error: malloc"]) == {"9.7"}
    assert ver("fig2dev", ["#FIG 2.2", "#FIG 3.2", "3.2.9", "#FIG 1.4", "encoding: UTF-8\n"]) == {"3.2.9"}
    assert ver("aqbanking", ["  <none>\n", "Versions:\n", "6.9.2", " AqBanking-CLI: %s\n", " Gwen"]) == {"6.9.2"}
    assert ver("gthumb", ["Update Thumbnail", "win.update-thumbnail", "Thumbnails 4.0.3\n", "x"]) == {"4.0.3"}


def test_releases_beside_strings_of_arch_bench_libraries():
    """VTE, amsynth, KActivities, link-grammar, Yoshimi, NAXSI, NetworkManager-sstp, pgvector, python-ldap and
    Tachyon store their release beside a fixed string, banner or source path; near rules for Valkey, VDE,
    virt-what, bemenu, SoQt, gtk-vnc and spandsp."""
    db = S.get_database()

    def ver(sid, strings):
        return {h.version for h in db.scan(list(enumerate(strings))) if h.sig == sid}

    assert ver("vte", ["Error parsing arguments: {}", "VTE_CJK_WIDTH", "0.84.2", "VTE Application {} {}"]) == {"0.84.2"}
    assert ver("amsynth", ["Open Scala (.scl) alternate tuning file", "amsynth 2.0.0", "Analog Modelling SYNTHesizer",
                              "Copyright "]) == {"2.0.0"}
    assert ver("kactivities", ["KActivities service version: ", "KActivities library version: ", "5.116.0",
                               "kf.activities"]) == {"5.116.0"}
    # KF6 renamed it Plasma Activities, with its own release line
    assert ver("kactivities", ["KActivities library version: ", "6.8.4", "kf.activities"]) == set()
    assert ver("link_grammar", ["LEFT-WALL", "RIGHT-WALL", "link-grammar-5.13.2", "ERR_COST"]) == {"5.13.2"}
    assert ver("yoshimi", ["yoshimi", "zynaddsubfx", "2.3.6.6", "newBank", "First Instrument"]) == {"2.3.6.6"}
    assert ver("naxsi", ["Naxsi-Config : x", "../naxsi-1.7/naxsi_src/naxsi_skeleton.c", "whitelist"]) == {"1.7"}
    assert ver("nm_sstp", ["nm-sstp[%ld] %-7s nm-sstp-service (version 1.3.2) starting..."]) == {"1.3.2"}
    assert ver("pgvector", ["relaxed_order", "strict_order", "0.8.7", "different bit lengths %u and %u"]) == {"0.8.7"}
    assert ver("python_ldap", ["Python style", "python-ldap project", "3.4.8", "GCC: (GNU) 16.2.1"]) == {"3.4.8"}
    assert ver("tachyon", ["END_SCENE", "COORDS", "0.99.5", "Missing model file name!", "x"]) == {"0.99.5"}
    assert ver("valkey", ["rdb-version-check", "repl-diskless-load", "9.2.1", "d1a55172", " (git:%s"]) == {"9.2.1"}
    assert ver("vde2", ["%s: mgmt listen: %s", "mgmt accept %s", "2.3.3", "too many mgmt connections"]) == {"2.3.3"}
    assert ver("virt_what", ["Microsoft Hv", "CPUID is on hyperv", "1.27", "CPUID is hypervisor: %s",
                               "AuthenticAMD"]) == {"1.27"}
    assert ver("bemenu", ["could not get next buffer", "window->viewport_surface", "0.6.23-nogit", "destroy",
                          "get_viewport"]) == {"0.6.23"}
    assert ver("soqt", ["Qt RenderArea", "SoQtWidgetName", "1.6.4", "12SoGuiSlider2"]) == {"1.6.4"}
    assert ver("gtk_vnc", ["clientkey%zu.pem", "clientcert%zu.pem", "1.6.0", "!to->caller", "!to->exited"]) == {"1.6.0"}
    assert ver("spandsp", ["0,1,1.0", "%s%.*s", "3.1.1", "+GCAP:+FCLASS", "+GCI:"]) == {"3.1.1"}


def test_releases_beside_strings_of_void_bench_programs():
    """IMSProg, OSCAR, SciTE, YACReader, ahoviewer, Armagetron, Giada, Planify, jellyfin-desktop, kwebapp, pdftag,
    Rclone Browser, SMTube, transmission-remote-gtk, XShogi, the YubiKey personalization GUI, hexter, fcitx5-rime,
    LiteIDE and LTris store their release beside a fixed string, as the scanner's items show it (no newline
    inside an item, nothing under four characters); near rules for libcpuid, libratbag and rdma-core."""
    db = S.get_database()

    def ver(sid, strings):
        return {h.version for h in db.scan(list(enumerate(strings))) if h.sig == sid}

    assert ver("imsprog", [":/res/img/ch341_black150.png", ":/res/img/ch341v1_7.png", "V1.9.2", "11CharCommand"]) \
        == {"1.9.2"}
    assert ver("oscar", ["prerelease", "buildmetadata", "1.7.1", "Jul 11 2026 15:26:42", "(last night)"]) == {"1.7.1"}
    assert ver("scite", ["utf-8", "   Scintilla:", "5.6.9", "   Lexilla:", "5.5.5"]) == {"5.6.9"}
    assert ver("yacreader", ["opacity", "Arial", "9.15.0", "comicid:%1", "hash:%1"]) == {"9.15.0"}
    assert ver("ahoviewer", ["ThumbnailBar::VAdjust", "Thumbnail", "1.6.5", "g_mkdir_with_parents"]) == {"1.6.5"}
    assert ver("armagetronad", ["$network_login_done", "*.*.*.*:*", "0.2.9.1.1", "Unnamed Server"]) == {"0.2.9.1.1"}
    assert ver("giada", ["FviE", "PFviE", "0.17.0", "Quit Giada: are you sure?", "Warning"]) == {"0.17.0"}
    assert ver("planify", ["development", "default", "4.5.12", "Alain", "res != NULL"]) == {"4.5.12"}
    assert ver("jellyfin_desktop", ["/index.html", "Listening to socket:", "2.0.0", "2026-11-16"]) == {"2.0.0"}
    assert ver("kwebapp", ["#ifndef %s", "#define %s", "0.6.14", "enum\tkwbp_role {", "enum\t%s {"]) == {"0.6.14"}
    assert ver("pdftag", ["Quit", "document-properties", "2.0.0", "Adri", " Arrufat"]) == {"2.0.0"}
    assert ver("rclone_browser", ["<h3>GUI for rclone, v1.8.0</h3><p>Copyright &copy; 2019</p><"]) == {"1.8.0"}
    assert ver("smtube", ["DesktopInfo::isInsideScreen: virtual geometry:", "21.10.0", "XDG_CONFIG_HOME",
                          "/.config/smtube"]) == {"21.10.0"}
    assert ver("transmission_remote_gtk", ["profile-name", "1.7.1", "(C) 2011-2013 Alan Fitton"]) == {"1.7.1"}
    assert ver("xshogi", ["fromVert", "2.0/2.1", "1.4.2", "rblack time:", "rwhite time:"]) == {"1.4.2"}
    assert ver("ykpers_gui", ["color: rgb(5, 67, 168);", ":/res/images/right.png", "3.1.25", "libVersionLbl"]) \
        == {"3.1.25"}
    assert ver("hexter", ["DSSI:PROJECT_DIRECTORY", "hexter", "hexter DX7 emulation (v1.1.1)", "Output"]) == {"1.1.1"}
    assert ver("fcitx5_rime", ["Rime data directory: ", "Rime", "5.1.14", "rime.fcitx-rime", "Rime Deploy"]) \
        == {"5.1.14"}
    assert ver("liteide", ["LiteApi.IPluginFactory.X37", "plugin/Terminal", "X37.4", "visualfc"]) == {"37.4"}
    assert ver("ltris", ["motion.wav", "http://lgames.sf.net", "1.3.2", "Menu", "Graphics"]) == {"1.3.2"}
    assert ver("libcpuid", ["cpu_clock_measure=%dMHz", "stdout", "0.8.1", "version=%s", "arm_midr=%016lx"]) \
        == {"0.8.1"}
    assert ver("libratbag", ["v != 0", "--version", "0.18", "--quiet", "--verbose"]) == {"0.18"}
    assert ver("rdma_core", ["%d,0x%lx,0x%lx,%d,%d", "%d,0x%lx,0x%lx", "65.0", "%d,0x%lx,%u,%s,%d", "icmp_dw0"]) \
        == {"65.0"}
    # an unrelated program's lgames link beside its own release is not LTris
    assert ver("ltris", ["http://lgames.sf.net", "1.2.3", "Initializing SDL"]) == set()


def test_releases_beside_strings_of_arch_bench_programs_batch_three():
    """Asymptote, boinctui, Budgie, Converseen, Errands, GNOME Software, Hana, KMidimon, Quassel, Sieve Editor,
    pvoc's stretch, vokoscreenNG, libIDL, Geonkick and master_me store their release beside fixed strings (the
    scanner's items); near rules for pixz, libexttextcat, cyberJack and Shairport Sync."""
    db = S.get_database()

    def ver(sid, strings):
        return {h.version for h in db.scan(list(enumerate(strings))) if h.sig == sid}

    assert ver("asymptote", ["Gray", "CMYK", "3.16", "\\kern ", "\\special{", "\\ASYraw{"]) == {"3.16"}
    assert ver("boinctui", ["workunit", "app_name", "2.7.2", "version", "2.6.0", "column_view_mask"]) == {"2.7.2"}
    assert ver("budgie_desktop", ["10.10.2 (git-4ef101b1cdde814317d3ded1d22361b6faa239ea)",
                                  "BUDGIE_DIALOG_TYPE_UPDATE_RESTART"]) == {"10.10.2"}
    assert ver("converseen", ["No image checked!", "0.15.2.9", "Ui::MainWindow"]) == {"0.15.2.9"}
    assert ver("errands", ["Sidebar: Deleting list %s", "not ", "47d7f1df", "51.2.8", "UTF-8"]) == {"51.2.8"}
    assert ver("gnome_software", ["Money", "Nudity", "Social", "51.1+", "51.1", "custom", "plain"]) == {"51.1"}
    assert ver("hana", ["QRunnable", "1.0.0", "Video thumbnails generator"]) == {"1.0.0"}
    assert ver("kmidimon", ["About", "PlayerState", "1.4.1", "Oct 20 2026", "21:52:32"]) == {"1.4.1"}
    assert ver("quassel", ["quasselclient", "Quassel Project", "0.14.0", "1641052531", "v%1 (dist-%2)"]) == {"0.14.0"}
    assert ver("pim_sieve_editor", ["org.kde.sieveeditor", "sieveeditor", "kde.org", "6.8.3 (26.08.3)",
                                    "Maintainer"]) == {"26.08.3"}
    assert ver("pvoc", ["error opening '%s'", "stretch 0.1.12", "<stdin>", "<stdout>", "a:f:t:o:c:r:b:lqvh"]) \
        == {"0.1.12"}
    assert ver("vokoscreen_ng", ["PgUp", "PgDown", "4.11.1", ":/pictures/screencast/monitor.png"]) == {"4.11.1"}
    assert ver("libidl", ["IDL_NS (ns).current != NULL", "0.8.14", "%s:%d: Error: %s"]) == {"0.8.14"}
    assert ver("geonkick", ["21RkContainerWidgetItem", "15RkContainerItem", "3.9.0", "geonkick"]) == {"3.9.0"}
    assert ver("master_me", ["Supported by the Prototype Fund / German Federal Ministry of Education", "v1.3.1",
                             "N11MasterMeDGL20QuantumThemeCallbackE"]) == {"1.3.1"}
    assert ver("pixz", ["G L)", "1.0.7", "Unknown msg type %d"]) == {"1.0.7"}
    assert ver("libexttextcat", ["t}E1", "3.4.9", "UNKNOWN", "SHORT", "Failed to open fingerprint file '%s'"]) \
        == {"3.4.9"}
    assert ver("pcsc_cyberjack", ["[vars]", "%s=%s", "3.99.5", "PackageVersion"]) == {"3.99.5"}
    assert ver("shairport_sync", ["366.0", "15.0", "5.0.4", "general.name", "general.mdns_backend"]) == {"5.0.4"}
    # "PlayerState" beside a number without KMidimon's build date after it is no release
    assert ver("kmidimon", ["PlayerState", "1.4.1", "Paused"]) == set()


def test_near_patterns_need_only_items_the_scanner_reports():
    """The scanner's string items never hold a newline and are at least four characters long: a near pattern
    whose line between two items is empty, or a fixed literal shorter than four characters, can never match a
    real binary (only a unit test that hands it such an item)."""
    import json
    import re
    from importlib.resources import files
    shards = sorted((p for p in files("firmbom.data").joinpath("signatures").iterdir() if p.name.endswith(".json")),
                    key=lambda p: p.name)
    data = [e for p in shards for e in json.loads(p.read_text(encoding="utf-8"))]
    sigs = data["signatures"] if isinstance(data, dict) else data
    meta = re.compile(r"(?<!\\)[\[\](){}?*+|.^$]|\\[dDwWsSbB]")
    bad = []
    for sg in sigs:
        for p in sg.get("near_patterns") or []:
            segs = re.split(r"\\n", p)
            for k, seg in enumerate(segs):
                inner = 0 < k < len(segs) - 1
                s = seg[1:] if seg.startswith("^") else seg
                if s.endswith("$") and not s.endswith("\\$"):
                    s = s[:-1]
                if inner and s == "":
                    bad.append((sg["id"], "empty item", p))
                    continue
                whole = inner or (k == 0 and seg.startswith("^")) or (k == len(segs) - 1 and seg.endswith("$"))
                if len(segs) > 1 and whole and not meta.search(s):
                    lit = re.sub(r"\\(.)", r"\1", s)
                    if len(lit) < 4:
                        bad.append((sg["id"], repr(lit), p))
    assert not bad, bad


def test_lshw_release_keeps_its_letter_prefix():
    """lshw's releases are "B.02.20": the letter is part of the release, not a prefix to drop."""
    db = S.get_database()
    got = [(h.sig, h.version) for h in db.scan_hinted([(0, "lshw"), (8, "B.02.20")], "lshw")]
    assert ("lshw", "B.02.20") in got, got

def test_rust_programs_releases_fused_to_fixed_text():
    """Rust lays its string constants end to end with no terminator: the release sits inside one long item,
    fused to the program's fixed text (rk-expose's "Expose Linux rootkits0.3.3")."""
    db = S.get_database()

    def ver(sid, strings):
        return {h.version for h in db.scan(list(enumerate(strings))) if h.sig == sid}

    assert ver("rk_expose", ["rk-exposeOutput results as JSON (experimental)Expose Linux rootkits0.3.3pslsps"]) \
        == {"0.3.3"}
    assert ver("proximity_sort", ["Sort inputs by proximity to the given path1.3.1capacity overflow"]) == {"1.3.1"}
    assert ver("vortix", ["empty internal nodevortix0.4.3IO: Initializing VPN backend.."]) == {"0.4.3"}
    assert ver("rucola", ["Acme Hacker <acme@example.org>0.10.0Terminal-based markdown note manager"]) == {"0.10.0"}
    assert ver("share_preview", ["https://apps.gnome.org/SharePreview/1.0.0application-id"]) == {"1.0.0"}
    assert ver("switcheroo", ["gitlab.adhami3310.Converterswitcheroo::application2.6.0/usr/share/switcheroo"]) \
        == {"2.6.0"}
    assert ver("video_trimmer", ["VideoTrimmerorg.gnome.gitlab.YaLTeR.VideoTrimmer26.03.1/usr/share/locale"]) \
        == {"26.03.1"}
    assert ver("xcolor", ["0.5.1Samuel Laur"]) == {"0.5.1"}
    assert ver("svgcleaner", ["0.9.5in-filesrc/cli.rsfalseVALUENUM"]) == {"0.9.5"}
    assert ver("taplo", ["Enable logging spanslog-spans0.10.0configcache_path"]) == {"0.10.0"}
    assert ver("numa", [" re-enabling UDP/usr/local/var/numa/var/lib/numa0.25.2blocklistsnuma::"]) == {"0.25.2"}
    assert ver("acme_redirect", ["ACME_EMAILacme-email0.8.2TryFromIntErrorcompletions"]) == {"0.8.2"}
    assert ver("bustle", ["win.save-dotorg.freedesktop.Bustle0.14.0/usr/share/bustleMethod Call"]) == {"0.14.0"}
    assert ver("dump1090_rs", ["QUIETdon't display hex output of messages0.8.1wcampbell0x2aADS-B Demodulator"]) \
        == {"0.8.1"}
    assert ver("pngquant", ["pngquant, 3.0.3 (Rust), by Kornel Lesinski, Greg Roelofs."]) == {"3.0.3"}
    assert ver("starship", ["Starship Contributors", "1.27.0", "tag:v1.27.0", "commit_hash:f8e4e2155"]) == {"1.27.0"}
    assert ver("linuxwave", ["0,2,3,5,7,8,10,12", "0.3.0", "-s, --scale       <SCALE>   Sets the musical scale"]) \
        == {"0.3.0"}


def test_more_rust_programs_releases_fused_to_fixed_text():
    db = S.get_database()

    def ver(sid, strings):
        return {h.version for h in db.scan(list(enumerate(strings))) if h.sig == sid}

    assert ver("wireman", ["server negotiated protocol version 2026-07-28 or newer0.4.0"]) == {"0.4.0"}
    assert ver("gnome_2048", ["SIZEZero", "Game2048code50.2", ":for<u128mut boolKindQuit/"]) == {"50.2"}
    assert ver("wluma", ["Did not receive initial value in time4.11.1wluma"]) == {"4.11.1"}
    assert ver("cargo_bundle_licenses", ["cargo bundle-licensesSeth Stadickcargo:5.0.0cargo-bundle-licenses"]) \
        == {"5.0.0"}