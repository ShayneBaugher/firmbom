# Ground truth: fritzbox-7590

- Product: AVM FRITZ!Box 7590 FRITZ!OS 08.51 (build 137954; Lantiq/Intel GRX5 MIPS32 BE, Linux 4.9.337, musl)
- Layout: FRITZ.Box_7590-08.51.image = plain tar: var/content, var/info.txt, var/install, var/version, var/signature, var/tmp/kernel.image (AVM EVA image, two LZMA records: SMP kernel at 0x28/0x30 and second kernel at 0x3de2ac/0x3de2b4, both Linux 4.9.337), var/tmp/filesystem.image (squashfs 4.0 xz, 14796 inodes, no nested squashfs). Paths below are relative to the filesystem.image root, except var/tmp/kernel.image (tar member).

Summary: 56 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### fritzos @ 08.51  (vendor, program, confidence high)
- Files: `usr/bin/ctlmgr`, `bin/voipd`, `bin/configd`, `sbin/multid`, `sbin/dsld`, `usr/bin/telefon`, `bin/vpnd`, `usr/bin/aha`, `sbin/avmnexusd`, `lib/libar7cfg.so`, `lib/libavmcsock.so`, `lib/libboxlib.so` (+3 more)
- Version basis: var/version and var/info.txt in the tar 'Version=08.51', 'Build=137954', 'FIRMWAREVERSION=154.08.51,,137954,'; etc/init.d/rc.conf 'export CONFIG_VERSION="08.51"'; AVM binaries ctlmgr, voipd, multid, dsld, libavm*/libar7cfg

### linux @ 4.9.337  (third-party, image, confidence high)
- Files: `var/tmp/kernel.image`, `lib/modules/4.9.337`
- Version basis: 'Linux version 4.9.337 (kbuild-team@core.avm.de) (gcc version 8.4.0 (Buildroot -g5e55c37b) ) #1 SMP 2026-10-22' in the LZMA-decompressed kernel.image (both records); modules dir lib/modules/4.9.337, vermagic=4.9.337 SMP mod_unload modversions MIPS32_R2 32BIT

### busybox @ 1.37.0  (third-party, program, confidence high)
- Files: `bin/busybox`
- Version basis: 'BusyBox v1.37.0 ()' in bin/busybox

### musl @ 1.2.2  (third-party, shared-lib, confidence medium)
- Files: `lib/libc.so`
- Version basis: 'musl libc (mips-sf)' and 'Version %s' with the string '1.2.2' in lib/libc.so (ld-musl-mips-sf.so.1 -> libc.so)

### gcc @ 8.4.0  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libstdc++.so.6.0.25`, `lib/libgcc_s.so.1`, `lib/libatomic.so.1.2.0`
- Version basis: 'GCC: (Buildroot -g5e55c37b) 8.4.0' comment in the ELF files; libstdc++.so.6.0.25 is the gcc 8 runtime

### openssl @ 3.5.9  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libcrypto.so.3`, `usr/lib/libssl.so.3`
- Version basis: 'OpenSSL 3.5.9 29 Sep 2026' in usr/lib/libcrypto.so.3 (also 'OpenSSL 3.5.9 29 Sep 2026 (thread-safe).' quoted in lib/libneon.so.27.9.0)

### zlib @ 1.3.2  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libz.so.1.3.2`
- Version basis: ' deflate 1.3.2 Copyright 1995-2026 Jean-loup Gailly and Mark Adler ' and ' inflate 1.3.2 Copyright 1995-2026 Mark Adler ' in usr/lib/libz.so.1.3.2

### util-linux @ 2.40.4  (third-party, program, confidence high)
- Files: `bin/dmesg`, `sbin/blkid`, `sbin/blkdiscard`, `sbin/nologin`, `usr/bin/renice`, `lib/libblkid.so.1.1.0`, `lib/libuuid.so.1.3.0`
- Version basis: 'util-linux 2.40.4' in bin/dmesg, sbin/blkid, sbin/blkdiscard, sbin/nologin, usr/bin/renice; '2.40.4' in lib/libblkid.so.1.1.0

### e2fsprogs @ 1.46.5  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libext2fs.so.2.4`, `usr/lib/libe2p.so.2.3`, `usr/lib/libcom_err.so.2.1`, `sbin/e2fsck`, `bin/chattr`
- Version basis: ' EXT2FS Library version 1.46.5' in usr/lib/libext2fs.so.2.4

### hostapd @ 2.7-devel  (third-party, program, confidence high)
- Files: `sbin/hostapd`
- Version basis: 'hostapd v2.7-devel' and 'Copyright (c) 2002-2017, Jouni Malinen' in sbin/hostapd
- Also stated as: 2.7

### wpa_supplicant @ 2.7-devel  (third-party, program, confidence high)
- Files: `sbin/wpa_supplicant`, `lib/libwpa_client.so`
- Version basis: 'wpa_supplicant v2.7-devel' in sbin/wpa_supplicant
- Also stated as: 2.7

### ethtool @ 6.1  (third-party, program, confidence high)
- Files: `sbin/ethtool`
- Version basis: 'ethtool version 6.1' in sbin/ethtool

### iproute2 @ not stated in image  (third-party, program, confidence medium)
- Files: `sbin/ip`, `sbin/tc`, `sbin/bridge`
- Version basis: 'ip utility, iproute2-ss%s' in sbin/ip, tc/bridge with -Version; the release string is not in the binaries

### chrony @ 4.8  (third-party, program, confidence medium)
- Files: `sbin/chronyd`, `sbin/chronyc`
- Version basis: 'chronyd (chrony) version %s (%s)' with the string '4.8' in sbin/chronyd

### libpcap @ 1.10.6  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libpcap.so.1.10.6`
- Version basis: 'libpcap version 1.10.6 (64-bit time_t, with TPACKET_V3)' in usr/lib/libpcap.so.1.10.6

### libnl @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libnl-3.so.200.26.0`, `usr/lib/libnl-genl-3.so.200.26.0`, `usr/lib/libnl-route-3.so.200.26.0`, `usr/lib/libnl-cli-3.so.200.26.0`, `usr/lib/libnl-nf-3.so.200.26.0`, `usr/lib/libnl-idiag-3.so.200.26.0`, `usr/lib/libnl-xfrm-3.so.200.26.0`
- Version basis: SONAME libnl-3.so.200 (files .so.200.26.0), symbol versions up to libnl_3_5; release not stated

### sqlite @ 3.8.11.1  (third-party, shared-lib, confidence high)
- Files: `lib/libsqlite3-3.8.11.1.so.0.8.6`
- Version basis: file/SONAME libsqlite3-3.8.11.1.so.0 and source id '2015-07-29 20:24:39 a0020c57859fd452a2b5c943f9c5cf5ec6f997e3' (SQLite 3.8.11.1)

### expat @ 2.8.3  (third-party, shared-lib, confidence high)
- Files: `lib/libexpat.so.1.12.3`
- Version basis: 'expat_2.8.3' in lib/libexpat.so.1.12.3

### libpng @ 1.6.58  (third-party, shared-lib, confidence high)
- Files: `lib/libpng16.so.16.58.0`
- Version basis: 'libpng version 1.6.58' in lib/libpng16.so.16.58.0

### libjpeg-turbo @ 3.1.4.1  (third-party, program, confidence high)
- Files: `bin/cjpeg`, `bin/djpeg`, `bin/rdjpgcom`
- Version basis: 'libjpeg-turbo version 3.1.4.1 (build 20260904)' in bin/cjpeg (statically linked; IJG API string '6b  27-Mar-1998')

### ffmpeg @ 3.0.2  (third-party, shared-lib, confidence medium)
- Files: `lib/libavcodec.so.57.48.101`, `lib/libavutil.so.55.28.100`, `bin/ffmpegconv`
- Version basis: 'FFmpeg version 3.0.2' in lib/libavcodec.so.57.48.101; build paths '/GU/MULTIMEDIA_FON_grx5_build/src/main/ffmpeg/ffmpeg-3.1.0/libavcodec/utils.c' in the same file (libavcodec 57.48 belongs to the 3.1 line) - the two statements conflict
- Also stated as: 3.1.0

### lua @ 5.1.4  (third-party, shared-lib, confidence high)
- Files: `lib/liblua.so`
- Version basis: 'Lua: Lua 5.1.4 Copyright (C) 1994-2008 Lua.org, PUC-Rio' in lib/liblua.so

### neon @ 0.36.0  (third-party, shared-lib, confidence high)
- Files: `lib/libneon.so.27.9.0`
- Version basis: 'neon 0.36.0' in lib/libneon.so.27.9.0

### flac @ 1.3.2  (third-party, shared-lib, confidence high)
- Files: `lib/libFLAC.so.1.3.2`
- Version basis: 'reference libFLAC 1.3.2 20170101' in lib/libFLAC.so.1.3.2

### opus @ 1.1  (third-party, shared-lib, confidence medium)
- Files: `lib/libceltcodec.so.1.0.0`
- Version basis: 'libopus 1.1-fixed' (opus_get_version_string) in lib/libceltcodec.so.1.0.0
- Also stated as: 1.1-fixed

### speex @ 1.1.11.1  (third-party, shared-lib, confidence high)
- Files: `lib/libspeex.so`
- Version basis: 'speex-1.1.11.1' in lib/libspeex.so

### libogg @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libogg.so.1.3.1`
- Version basis: lib/libogg.so.1.3.1 (SONAME libogg.so.1, AVM naming; upstream SONAME is libogg.so.0) exporting ogg_page_version; release not stated as a string

### tremor @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libvorbisidec.so.1.2.1`
- Version basis: lib/libvorbisidec.so.1.2.1 (Xiph integer Vorbis decoder); release not stated

### libexif @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libexif.so.12.3.4`
- Version basis: SONAME libexif.so.12 (file .so.12.3.4); release not stated

### bzip2 @ 1.0.8  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libbz2.so.1.0.8`, `usr/bin/bzip2`, `usr/bin/bunzip2`, `usr/bin/bzcat`, `usr/bin/bzip2recover`
- Version basis: '1.0.8, 13-Jul-2019' in usr/lib/libbz2.so.1.0.8 and usr/bin/bzip2

### pcre @ 8.45  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libpcre.so.1.2.13`
- Version basis: '8.45 2021-06-15' in usr/lib/libpcre.so.1.2.13

### ncurses @ 6.4  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libncurses.so.6.4`
- Version basis: 'ncurses 6.4.20230429' in usr/lib/libncurses.so.6.4
- Also stated as: 6.4.20230429

### libcap @ 2.69  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libcap.so.2.69`
- Version basis: '%s is the shared library version: libcap-2.69.' in usr/lib/libcap.so.2.69

### fuse @ 2.9.9  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libfuse.so.2.9.9`
- Version basis: library file name usr/lib/libfuse.so.2.9.9 (symbol versions FUSE_2.2..FUSE_2.9.1)

### fuse-exfat @ 1.4.0  (third-party, program, confidence medium)
- Files: `sbin/mount.exfat-fuse`
- Version basis: '1.4.0' with exfat_* functions in sbin/mount.exfat-fuse (relan exfat FUSE driver)

### davfs2 @ 1.3.3  (third-party, program, confidence high)
- Files: `sbin/mount.davfs`
- Version basis: 'davfs2 1.3.3' in sbin/mount.davfs

### eudev @ 3.2.11  (third-party, program, confidence high)
- Files: `sbin/udevd`, `usr/bin/udevadm`, `lib/libudev.so.1.6.3`, `lib/udev/scsi_id`
- Version basis: '<30>udevd[%u]: starting eudev-3.2.11' and 'udev-3.2.11' in sbin/udevd

### kmod @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/bin/kmod`, `usr/lib/libkmod.so.2.4.0`
- Version basis: usr/bin/kmod and usr/lib/libkmod.so.2.4.0 (kmod_* API); release not stated

### libgpiod @ 1.6.3  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libgpiod.so.2.2.2`, `usr/bin/gpioinfo`, `usr/bin/gpioget`, `usr/bin/gpioset`, `usr/bin/gpiomon`, `usr/bin/gpiodetect`, `usr/bin/gpiofind`
- Version basis: '1.6.3' (gpiod_version_string) in usr/lib/libgpiod.so.2.2.2

### pciutils @ 3.8.0  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libpci.so.3.8.0`, `usr/sbin/lspci`
- Version basis: usr/lib/libpci.so.3.8.0 and '3.8.0' in usr/sbin/lspci

### lm-sensors @ 3.6.0  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libsensors.so.5.0.0`, `usr/bin/sensors`
- Version basis: '3.6.0' (libsensors_version) in usr/lib/libsensors.so.5.0.0 and usr/bin/sensors

### rrdtool @ 1.7.2  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/librrd.so.8.2.1`, `usr/bin/rrdtool`, `usr/bin/rrdupdate`
- Version basis: ' 1.7.2' (rrd_strversion) in usr/lib/librrd.so.8.2.1; 'RRDtool %s  Copyright by Tobias Oetiker' in usr/bin/rrdtool

### libsrtp @ 1.5.4  (third-party, shared-lib, confidence high)
- Files: `usr/lib/libsrtp.so.1.0.4`
- Version basis: 'srtp 1.5.4' in usr/lib/libsrtp.so.1.0.4

### libosip2 @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libosip2.so.4.0.0`, `usr/lib/libosipparser2.so.4.0.0`
- Version basis: usr/lib/libosip2.so.4.0.0 / libosipparser2.so.4.0.0 (osip_* API); release not stated

### yajl @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libyajl.so.2.1.0`
- Version basis: usr/lib/libyajl.so.2.1.0 (yajl_* API); no release string

### safeclib @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/lib/libsafec.so.3.0.7`
- Version basis: usr/lib/libsafec.so.3.0.7 (safec_vsnprintf_s); release not stated

### mtd-utils @ 2.1.5  (third-party, program, confidence high)
- Files: `usr/sbin/ubinfo`, `usr/sbin/ubiattach`, `usr/sbin/ubiformat`, `usr/sbin/ubiupdatevol`, `usr/sbin/flash_erase`, `usr/sbin/nanddump`
- Version basis: 'ubinfo version 2.1.5 - a tool to print UBI information.' in usr/sbin/ubinfo

### wireguard-linux-compat @ 1.0.20211208  (third-party, kernel-module, confidence high)
- Files: `lib/modules/4.9.337/extra/wireguard.ko`
- Version basis: modinfo 'version=1.0.20211208' and 'wireguard: WireGuard 1.0.20211208 loaded.' in wireguard.ko

### wireguard-tools @ 1.0.20210914  (third-party, program, confidence high)
- Files: `bin/wg`
- Version basis: 'wireguard-tools v%s - https://git.zx2c4.com/wireguard-tools/' with '1.0.20210914' in bin/wg

### wireless-tools @ not stated in image  (third-party, program, confidence medium)
- Files: `sbin/iwconfig`
- Version basis: sbin/iwconfig with libiw code (iw_get_kernel_we_version, 'Recommend Wireless Extension v%d or later'); release not stated

### stress @ 1.0.5  (third-party, program, confidence medium)
- Files: `usr/bin/stress`
- Version basis: "`%s' imposes certain types of compute stress on your system" and '1.0.5' in usr/bin/stress

### hd-idle @ not stated in image  (third-party, program, confidence medium)
- Files: `sbin/hd-idle`
- Version basis: 'usage: hd-idle [-t <disk>] [-i <idle_time>] [-l <logfile>] [-d]' in sbin/hd-idle; no release string

### netpbm @ 10.35.73  (third-party, shared-lib, confidence medium)
- Files: `lib/libnetpbm.so.10.35.73`, `lib/libnetpbm2.so.10.60.0`, `bin/pngtopam`, `bin/giftopam`, `bin/pnmscale`
- Version basis: 'Using libnetpbm from Netpbm Version: %s' with '10.35.73' in lib/libnetpbm.so.10.35.73; a second copy lib/libnetpbm2.so.10.60.0 states '10.60.0'
- Also stated as: 10.60.0

### libcapi20 @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libcapi20.so.3.0.4`
- Version basis: lib/libcapi20.so.3.0.4 (capi20_* API, isdn4k-utils CAPI library); release not stated

### libresample @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libresample.so.1.0.0`
- Version basis: lib/libresample.so.1.0.0 (resample_init/resample_exit); release not stated

### mxml @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libmxml.so`
- Version basis: lib/libmxml.so (Mini-XML, '?xml version="%s"?'); release not stated

### qca-wifi @ not stated in image  (third-party, kernel-module, confidence medium)
- Files: `lib/modules/4.9.337/net/umac.ko`, `lib/modules/4.9.337/net/qca_ol.ko`, `lib/modules/4.9.337/net/qdf.ko`, `lib/modules/4.9.337/net/ath_dfs.ko`, `sbin/wlanconfig`, `sbin/athstats`
- Version basis: Qualcomm Atheros Wi-Fi driver modules (umac, qca_ol, qdf, ath_dfs, ath_spectral) and tools (wlanconfig, athstats, wifitool); no release string

Notes: the Windows corpus copy x/fritzbox-7590/fs is case-insensitive; one path collides by case (etc/init.d/e40-dsl). The complete case-sensitive tree was analysed in WSL. Samba/smbd is referenced by etc/init.d/rc.smb2 and bin/samba_config_gen but no smbd binary is in this image, so it is not listed.
