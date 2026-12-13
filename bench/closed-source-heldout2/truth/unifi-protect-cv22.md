# Ground truth: unifi-protect-cv22

- Product: Ubiquiti UniFi Protect camera firmware UVC.CV22 v5.6.25 (Ambarella CV22, ARM64, Linux 5.4.215, glibc 2.31)
- Layout: 45dc-cv22-5.6.25-....bin = 64 ASCII hex chars + body XOR-obfuscated with the 16-byte key 1a0713191a071319d7d5d7da1a071319 (repeating from file offset 0x40). De-XORed: 'UBNTUVC.CV22.v5.6.25.67.e213b15.261116.1052' header, EXEC tar at 0x184 (bin/fwupdate.real, hooks/*.sh), then Ambarella partitions with 'PART'/'GART' headers: bst 0x16f98c, bld 0x1709cc (Amboot), spl 0x1d7e32, pri 0x23f298 (raw ARM64 kernel Image, Linux 5.4.215, embedded IKCONFIG gzip), lnx 0x9df2d8 (gzip at 0x9df310, 0x710db21 bytes -> ext4 rootfs, 59782 x 4 KiB blocks), dtb 0x7aece39 (FDT 'Ambarella CV22 Board'), 'END.' trailer. The rootfs gzip stream fails its CRC (it decodes to 199 bytes more than ISIZE, with small shifts at several points), so the ext4 was rebuilt with a tolerant reader: 244 of 245 binaries have intact ELF headers; usr/www asset dirs and /var lie past the decoded end and are missing. Paths below are relative to the ext4 root (sbin -> bin, usr/lib -> ../lib), except the tar members and the partitions (#PARTxxx).

Summary: 71 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### unifi-protect-camera-firmware @ 5.6.25  (vendor, program, confidence high)
- Files: `bin/ubnt_streamer`, `bin/ubnt_avclient`, `bin/ubnt_ispserver`, `bin/ubnt_ctlserver`, `bin/ubnt_networkd`, `bin/ubnt_smart_detect`, `bin/ubntbox`, `bin/ubnt_osd`, `lib/libubnt.so`, `lib/libubnt_ipc.so`, `lib/libubnt_utils.so`, `lib/version` (+1 more)
- Version basis: lib/version 'UVC.CV22.v5.6.25.67.e213b15.261116.1052' and the de-XORed image header 'UBNTUVC.CV22.v5.6.25.67.e213b15.261116.1052'; Ubiquiti binaries ubnt_*, libubnt*.so, fwupdate.real (EXEC tar)

### linux @ 5.4.215  (third-party, image, confidence high)
- Files: `45dc-cv22-5.6.25-d193f031-995d-5a4c-87d8-3a57e1523f86.bin#PARTpri`, `lib/modules/5.4.215`
- Version basis: 'Linux version 5.4.215 (jenkins@slc-build-cyrus) (gcc version 10.2.1 20200907 [ revision ce3001ff1d734e0763a1a5e434272bf89df1fe06] (GCC)) #0 SMP PREEMPT Mon Nov 16 10:47:53 2026' in the pri partition (raw Image); IKCONFIG 'Linux/arm64 5.4.215 Kernel Configuration'; modules dir lib/modules/5.4.215

### glibc @ 2.31  (third-party, shared-lib, confidence high)
- Files: `lib/libc-2.31.so`, `lib/ld-2.31.so`, `lib/libpthread-2.31.so`, `lib/libm-2.31.so`, `lib/libdl-2.31.so`, `lib/librt-2.31.so`, `lib/libresolv-2.31.so`
- Version basis: 'GNU C Library (GNU libc) stable release version 2.31.' in lib/libc-2.31.so; library file names lib*-2.31.so

### gcc @ 10.2.1  (third-party, shared-lib, confidence medium)
- Files: `lib/libstdc++.so.6.0.28`, `lib/libgcc_s.so.1`, `lib/libgomp.so.1.0.0`, `lib/libatomic.so.1.2.0`, `lib/libssp.so.0.0.0`
- Version basis: 'GCC: (GNU) 10.2.1 20200907 [ revision ce3001ff1d734e0763a1a5e434272bf89df1fe06]' in the runtime libraries; libstdc++.so.6.0.28 is the gcc 10 runtime

### busybox @ 1.37.0  (third-party, program, confidence high)
- Files: `bin/busybox`
- Version basis: 'BusyBox v1.37.0 (2026-11-16 10:47:53 UTC)' and 'udhcp 1.37.0' in bin/busybox

### openssl @ 3.0.9  (third-party, shared-lib, confidence high)
- Files: `lib/libcrypto.so.3`, `lib/libssl.so.3`, `bin/openssl`
- Version basis: 'OpenSSL 3.0.9 30 May 2023' in lib/libcrypto.so.3 and bin/openssl

### curl @ 7.88.1  (third-party, shared-lib, confidence high)
- Files: `lib/libcurl.so.4.8.0`, `bin/curl`
- Version basis: 'libcurl/7.88.1' in lib/libcurl.so.4.8.0; 'curl 7.88.1 (' in bin/curl

### zlib @ 1.2.12  (third-party, shared-lib, confidence high)
- Files: `lib/libz.so.1.2.12`, `bin/fwupdate.real`
- Version basis: ' deflate 1.2.12 Copyright 1995-2022 Jean-loup Gailly and Mark Adler ' in lib/libz.so.1.2.12; ' inflate 1.2.12 Copyright 1995-2022 Mark Adler ' also statically in bin/fwupdate.real (EXEC tar)

### dropbear @ 2020.81  (third-party, program, confidence high)
- Files: `bin/dropbear`
- Version basis: 'SSH-2.0-dropbear' and '2020.81' in bin/dropbear

### dnsmasq @ 2.82  (third-party, program, confidence medium)
- Files: `bin/dnsmasq`
- Version basis: '2.82' next to the dnsmasq option help text in bin/dnsmasq

### lighttpd @ 1.4.49  (third-party, program, confidence high)
- Files: `bin/lighttpd`, `lib/lighttpd/mod_access.so`, `lib/lighttpd/mod_cgi.so`, `lib/lighttpd/mod_openssl.so`, `lib/lighttpd/mod_proxy.so`
- Version basis: 'lighttpd/1.4.49' in bin/lighttpd

### lua @ 5.3.5  (third-party, shared-lib, confidence high)
- Files: `lib/liblua-5.3.so.0.0.0`, `bin/lua5.3`
- Version basis: 'Lua 5.3.5  Copyright (C) 1994-2018 Lua.org, PUC-Rio' in lib/liblua-5.3.so.0.0.0 and bin/lua5.3

### lua @ 5.1.5  (third-party, shared-lib, confidence high)
- Files: `lib/liblua.so.5.1.5`
- Version basis: 'Lua 5.1.5' in lib/liblua.so.5.1.5 (second Lua runtime)

### libevent @ 2.1.11  (third-party, shared-lib, confidence high)
- Files: `lib/libevent-2.1.so.7.0.0`, `lib/libevent_core-2.1.so.7.0.0`, `lib/libevent_extra-2.1.so.7.0.0`, `lib/libevent_openssl-2.1.so.7.0.0`, `bin/fwupdate.real`
- Version basis: '2.1.11-stable' in lib/libevent-2.1.so.7.0.0 and statically in bin/fwupdate.real
- Also stated as: 2.1.11-stable

### expat @ 2.2.9  (third-party, shared-lib, confidence high)
- Files: `lib/libexpat.so.1.6.11`
- Version basis: 'expat_2.2.9' in lib/libexpat.so.1.6.11

### ncurses @ 6.1  (third-party, shared-lib, confidence high)
- Files: `lib/libncursesw.so.6.1`, `lib/libpanelw.so.6.1`, `lib/libmenuw.so.6.1`, `lib/libformw.so.6.1`
- Version basis: 'ncurses 6.1.20180127' in lib/libncursesw.so.6.1
- Also stated as: 6.1.20180127

### libpcap @ 1.8.1  (third-party, shared-lib, confidence high)
- Files: `lib/libpcap.so.1`
- Version basis: 'libpcap version 1.8.1' in lib/libpcap.so.1

### tcpdump @ 4.9.2  (third-party, program, confidence medium)
- Files: `bin/tcpdump`
- Version basis: '4.9.2' in bin/tcpdump (version string printed by tcpdump --version)

### libpng @ 1.6.34  (third-party, shared-lib, confidence high)
- Files: `lib/libpng16.so.16.34.0`
- Version basis: 'libpng version 1.6.34 - September 29, 2017' in lib/libpng16.so.16.34.0

### opus @ 1.3.1  (third-party, shared-lib, confidence high)
- Files: `lib/libopus.so.0.8.0`
- Version basis: 'libopus 1.3.1-fixed' in lib/libopus.so.0.8.0
- Also stated as: 1.3.1-fixed

### libvorbis @ 1.3.5  (third-party, shared-lib, confidence high)
- Files: `lib/libvorbis.so.0.4.8`, `lib/libvorbisenc.so.2.0.11`, `lib/libvorbisfile.so.3.3.7`
- Version basis: 'Xiph.Org libVorbis 1.3.5' in lib/libvorbis.so.0.4.8

### libogg @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libogg.so.0.8.2`
- Version basis: SONAME libogg.so.0 (file .so.0.8.2); release not stated

### speexdsp @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libspeexdsp.so.1.5.1`
- Version basis: lib/libspeexdsp.so.1.5.1; release not stated

### sox @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libsox.so.3.0.0`, `bin/sox`
- Version basis: lib/libsox.so.3.0.0 and bin/sox (SoX effect usage strings, e.g. 'Sample rate must be 44.1k, 48k, 88.2k, or 96k'); release not stated

### util-linux @ 2.35.1  (third-party, shared-lib, confidence high)
- Files: `bin/uuidgen`, `lib/libblkid.so.1.1.0`, `lib/libuuid.so.1.3.0`, `lib/libmount.so.1.1.0`, `lib/libsmartcols.so.1.1.0`
- Version basis: 'util-linux 2.35.1' in bin/uuidgen; libblkid symbol versions up to BLKID_2.30

### e2fsprogs @ 1.44.1  (third-party, shared-lib, confidence high)
- Files: `lib/libext2fs.so.2.4`, `lib/libe2p.so.2.3`, `lib/libcom_err.so.0.0`, `lib/libss.so.2.0`, `bin/e2fsck`, `bin/mke2fs`
- Version basis: 'EXT2FS Library version 1.44.1' in lib/libext2fs.so.2.4 (bin/e2fsck and bin/mke2fs are UPX-packed)

### eudev @ 3.2.7  (third-party, program, confidence high)
- Files: `bin/udevd`, `bin/udevadm`, `lib/libudev.so.1.6.3`
- Version basis: '<30>udevd[%u]: starting eudev-3.2.7' and 'udev-3.2.7' in bin/udevd

### ethtool @ 4.19  (third-party, program, confidence high)
- Files: `bin/ethtool`
- Version basis: 'ethtool version 4.19' in bin/ethtool

### mtd-utils @ 2.0.2  (third-party, program, confidence medium)
- Files: `bin/mtdinfo`, `bin/ubiattach`, `bin/ubiformat`, `bin/ubiupdatevol`, `bin/flash_erase`, `bin/nanddump`, `bin/nandwrite`, `bin/nandtest`
- Version basis: '%s (mtd-utils) %s' with '2.0.2' in bin/mtdinfo

### wireguard-linux-compat @ 1.0.20220627  (third-party, kernel-module, confidence high)
- Files: `lib/modules/5.4.215/wireguard.ko`
- Version basis: modinfo 'version=1.0.20220627', 'wireguard: WireGuard 1.0.20220627 loaded.' and build path '.../linux-ambarella/wireguard-linux-compat-1.0.20220627/src/peer.c' in wireguard.ko

### wireguard-tools @ 1.0.20210424  (third-party, program, confidence medium)
- Files: `bin/wg`
- Version basis: '1.0.20210424' in bin/wg

### iperf @ 2.0.12  (third-party, program, confidence high)
- Files: `bin/iperf`
- Version basis: 'iperf version 2.0.12 (25 June 2018) pthreads' in bin/iperf

### iperf3 @ 3.5  (third-party, program, confidence high)
- Files: `bin/iperf3`
- Version basis: 'iperf 3.5' in bin/iperf3

### jq @ 1.7.1  (third-party, program, confidence medium)
- Files: `bin/jq`
- Version basis: '1.7.1' in bin/jq (also 'decNumber 3.68' and the linaro-aarch64-2020.09-gcc10.2 build flags)

### htop @ 3.0.5  (third-party, program, confidence high)
- Files: `bin/htop`
- Version basis: 'htop 3.0.5 - (C) 2004-2019 Hisham Muhammad' in bin/htop

### logrotate @ 3.16.0  (third-party, program, confidence high)
- Files: `bin/logrotate`
- Version basis: 'logrotate 3.16.0 - Copyright (C) 1995-2001 Red Hat, Inc.' in bin/logrotate

### lrzsz @ 0.12.20  (third-party, program, confidence medium)
- Files: `bin/lrz`, `bin/lsz`
- Version basis: '0.12.20' in bin/lrz

### picocom @ 3.1  (third-party, program, confidence medium)
- Files: `bin/picocom`
- Version basis: 'picocom v%s' with '3.1' in bin/picocom

### dosfstools @ 3.0.27  (third-party, program, confidence high)
- Files: `bin/fsck.fat`
- Version basis: 'fsck.fat 3.0.27 (2014-11-12)' in bin/fsck.fat

### alsa-utils @ 1.2.6  (third-party, program, confidence high)
- Files: `bin/alsactl`, `bin/amixer`, `bin/aplay`, `bin/arecord`
- Version basis: 'alsactl version 1.2.6' in bin/alsactl

### alsa-lib @ 1.2.6.1  (third-party, shared-lib, confidence medium)
- Files: `lib/libasound.so.2.0.0`, `lib/libatopology.so.2.0.0`
- Version basis: '1.2.6.1' in lib/libasound.so.2.0.0

### dbus @ 1.10.4  (third-party, shared-lib, confidence high)
- Files: `lib/libdbus-1.so.3.14.5`, `bin/dbus-daemon`, `bin/dbus-launch.real`, `bin/dbus-uuidgen`, `lib/dbus-1/dbus-daemon-launch-helper`
- Version basis: 'libdbus 1.10.4' in lib/libdbus-1.so.3.14.5; '1.10.4' in bin/dbus-daemon

### glib @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libglib-2.0.so.0.5800.1`, `lib/libgio-2.0.so.0.5800.1`, `lib/libgobject-2.0.so.0.5800.1`, `lib/libgmodule-2.0.so.0.5800.1`, `lib/libgthread-2.0.so.0.5800.1`
- Version basis: library file names lib*-2.0.so.0.5800.1 (the GLib 2.58.1 libtool numbering); no release string

### opencv @ 4.1.1  (third-party, shared-lib, confidence high)
- Files: `lib/libopencv_core.so.4.1.1`, `lib/libopencv_imgproc.so.4.1.1`, `lib/libopencv_imgcodecs.so.4.1.1`, `lib/libopencv_video.so.4.1.1`, `lib/libopencv_videoio.so.4.1.1`
- Version basis: 'General configuration for OpenCV 4.1.1' in lib/libopencv_core.so.4.1.1

### libwebsockets @ 3.1.0  (third-party, shared-lib, confidence medium)
- Files: `lib/libwebsockets.so.14`
- Version basis: '3.1.0 v5.6.25' (library version plus Ubiquiti build tag) in lib/libwebsockets.so.14

### json-c @ 0.12.1  (third-party, shared-lib, confidence medium)
- Files: `lib/libjson-c.so.2.0.2`
- Version basis: '0.12.1' in lib/libjson-c.so.2.0.2

### libidn2 @ 2.3.4  (third-party, shared-lib, confidence medium)
- Files: `lib/libidn2.so.0.3.8`
- Version basis: '2.3.4' in lib/libidn2.so.0.3.8

### readline @ 7.0  (third-party, shared-lib, confidence medium)
- Files: `lib/libreadline.so.7.0`, `lib/libhistory.so.7.0`
- Version basis: '7.0' in lib/libreadline.so.7.0 (rl_library_version) and the file name

### bzip2 @ 1.0.6  (third-party, shared-lib, confidence high)
- Files: `lib/libbz2.so.1.0.6`
- Version basis: '1.0.6, 6-Sept-2010' in lib/libbz2.so.1.0.6

### pcre @ 8.41  (third-party, shared-lib, confidence high)
- Files: `lib/libpcre.so.1.2.9`, `lib/libpcreposix.so.0.0.5`
- Version basis: '8.41 2017-07-05' in lib/libpcre.so.1.2.9

### protobuf-c @ 1.2.1  (third-party, shared-lib, confidence medium)
- Files: `lib/libprotobuf-c.so.1.0.0`
- Version basis: '1.2.1' in lib/libprotobuf-c.so.1.0.0

### libcap @ 2.25  (third-party, shared-lib, confidence medium)
- Files: `lib/libcap.so.2.25`
- Version basis: library file name lib/libcap.so.2.25 (libcap names the file after its release); no version string

### libjpeg @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libjpeg.so.9.1.0`
- Version basis: IJG libjpeg 9 (lib/libjpeg.so.9.1.0, symbol version LIBJPEG_9.0); release letter not stated

### freetype @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libfreetype.so.6.13.0`
- Version basis: lib/libfreetype.so.6.13.0 (FT_Init_FreeType); release not stated

### jansson @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libjansson.so.4.10.0`
- Version basis: SONAME libjansson.so.4 (file .so.4.10.0); release not stated

### libffi @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libffi.so.6.0.4`
- Version basis: SONAME libffi.so.6 (file .so.6.0.4); release not stated

### popt @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libpopt.so.0.0.0`
- Version basis: lib/libpopt.so.0.0.0; release not stated

### attr @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libattr.so.1.1.2448`
- Version basis: lib/libattr.so.1.1.2448 (symbol versions ATTR_1.0..ATTR_1.3); release not stated as a string

### zbar @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libzbar.so.0.2.0`
- Version basis: lib/libzbar.so.0.2.0 (barcode reader, links libjpeg 9); release not stated

### libantlr3c @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libantlr3c.so`
- Version basis: lib/libantlr3c.so (ANTLR3 C runtime); release not stated

### libiconv @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libcharset.so.1.0.0`
- Version basis: lib/libcharset.so.1.0.0 (GNU libiconv libcharset); release not stated

### libubox @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libubox.so`, `lib/libblobmsg_json.so`, `bin/kmodloader`
- Version basis: OpenWrt libubox (lib/libubox.so, libblobmsg_json.so) and ubox kmodloader; no release string

### ubus @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libubus.so`, `bin/ubus`, `bin/ubusd`
- Version basis: OpenWrt ubus (lib/libubus.so, bin/ubus, bin/ubusd); no release string

### uci @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libuci.so`
- Version basis: OpenWrt lib/libuci.so; no release string

### iwinfo @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libiwinfo.so.20210430`
- Version basis: OpenWrt lib/libiwinfo.so.20210430 (date-versioned file name, not a release)

### libnl-tiny @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libnl-tiny.so`
- Version basis: OpenWrt lib/libnl-tiny.so; no release string

### iw @ not stated in image  (third-party, program, confidence medium)
- Files: `bin/iw`
- Version basis: bin/iw (nl80211 tool; 'HotSpot 2.0 Indication', '802.11u Interworking' tables); release not stated

### wireless-tools @ not stated in image  (third-party, program, confidence medium)
- Files: `bin/iwconfig`
- Version basis: bin/iwconfig ('Driver has no Wireless Extension version information', 'Recommend Wireless Extension v%d or later'); release not stated

### ntpclient @ not stated in image  (third-party, program, confidence medium)
- Files: `bin/ntpclient`
- Version basis: bin/ntpclient ('Total elapsed: %9.2f', 'Server stall:', 'Skew:'); release not stated

### cryptodev-linux @ not stated in image  (third-party, kernel-module, confidence medium)
- Files: `lib/modules/5.4.215/cryptodev.ko`
- Version basis: lib/modules/5.4.215/cryptodev.ko; no modinfo version

### upx @ 3.96  (third-party, static-embedded, confidence medium)
- Files: `bin/e2fsck`, `bin/mke2fs`, `bin/evostreamms`
- Version basis: '$Id: UPX 3.96 Copyright (C) 1996-2020 the UPX Team. All Rights Reserved. $' (UPX decompression stub) in bin/e2fsck, bin/mke2fs and bin/evostreamms

### lz4 @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `45dc-cv22-5.6.25-d193f031-995d-5a4c-87d8-3a57e1523f86.bin#PARTbld`, `45dc-cv22-5.6.25-d193f031-995d-5a4c-87d8-3a57e1523f86.bin#PARTspl`
- Version basis: build path '.../vendor-sdk/cv2x-sdk-fw/ambarella/amboot/src/bld/lz4tools/liblz4.c', 'LZ4F_getFrameInfo error: %s' and '... expected frame specification (<=v1.6.1)' in the Amboot bld/spl partitions; release not stated

Notes:
- Not listed as third-party (proprietary): Ambarella CV2x SDK parts (Amboot bootloader 'Amboot(R) Ambarella(R) Copyright (C) 2004-2024' in bld/spl, iav.ko, cavalry.ko, dsp.ko, libamp/libcavalry_*/libimg_*), the EvoStream media server bin/evostreamms (UPX-packed), and the AAC codec libraries libaac*.so.svnNNNN.
- The rootfs gzip CRC fails (see Layout). Files were rebuilt with scripts/unifi-protect-cv22/ext4salvage.py; a file that spans one of the decoding error points may have a few wrong bytes. Banner strings quoted above were all read from the rebuilt files. Missing because their blocks lie past the decoded end: usr/www/{assets,components,controllers,css,...} and /var.
- The download is XOR-obfuscated, so a scanner that does not de-XOR it sees no file system at all.
