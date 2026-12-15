# Ground truth: linksys-mx4200

- Product: Linksys Velop MX4200 v1 mesh router (Qualcomm IPQ807x, device tree AP-OAK03; 32-bit ARM Cortex-A7 userland, QSDK/OpenWrt), firmware 1.0.13.216903
- Layout: FW_MX4200_1.0.13.216903_prod.img = FIT image ('ARM OpenWrt FIT', kernel@1 'ARM OpenWrt Linux-4.4.60', gzip at 0xe4 -> kernel.bin; device trees) followed by UBI at 0x600000 with one static volume 'squashfs' (squashfs 4.0 xz, 4269 files, 785 symlinks). No package database. Paths are relative to the squashfs root; kernel.bin is the gzip kernel of the FIT.

Summary: 103 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### linksys-mx4200-firmware @ 1.0.13.216903  (vendor, program, confidence high)
- Files: `usr/sbin/jnap`, `lib/libjnap_core.so`, `lib/libjnap_router.so`, `lib/libjnap_wirelessap.so`, `lib/libsyscfg.so.1.0.0`, `sbin/syscfg`, `lib/libsysevent.so.1.0.0`, `sbin/syseventd`, `lib/libutctx.so`, `lib/libutapi.so.1.0.0`, `sbin/utcmd`, `lib/libsrvmgr.so.1.0.0` (+15 more)
- Version basis: etc/version '1.0.13.216903'; etc/buildrev '216903'; etc/builddate '2026-05-14 07:15'; etc/builddetails 'changelist 216903 ... product chiron'; etc/system_defaults '@model_name=MX4200'; file name FW_MX4200_1.0.13.216903_prod.img; Linksys JNAP/syscfg/sysevent/utctx binaries

### linux @ 4.4.60  (third-party, image, confidence high)
- Files: `kernel.bin`, `lib/modules/4.4.60`
- Version basis: 'Linux version 4.4.60 (root@ip-10-0-0-144) (gcc version 5.2.0 (OpenWrt GCC 5.2.0 998fe11+r49254) ) #1 SMP Wed May 13 23:16:48 PDT 2026' in the gzip kernel of the FIT image (kernel@1 data at 0xe4); FIT description 'ARM OpenWrt Linux-4.4.60'

### openwrt @ not stated in image  (third-party, image, confidence medium)
- Files: `kernel.bin`
- Version basis: FIT description 'ARM OpenWrt FIT (Flattened Image Tree)', toolchain 'OpenWrt GCC 5.2.0 998fe11+r49254', staging path '.../qsdk/staging_dir/toolchain-arm_cortex-a7_gcc-5.2.0_uClibc-1.0.14_eabi' (usr/bin/lldpd); Qualcomm QSDK build of OpenWrt, no release stated, no opkg database

### busybox @ 1.25.1  (third-party, program, confidence high)
- Files: `bin/busybox`
- Version basis: 'BusyBox v1.25.1 (2026-05-13 23:19:07 PDT)' and 'udhcp 1.25.1' in bin/busybox

### uclibc-ng @ 1.0.14  (third-party, shared-lib, confidence high)
- Files: `lib/libuClibc-1.0.14.so`, `lib/ld-uClibc-1.0.14.so`, `lib/libpthread-1.0.14.so`, `lib/libm-1.0.14.so`
- Version basis: file names lib/libuClibc-1.0.14.so, ld-uClibc-1.0.14.so; 'NPTL 1.0.14' in lib/libuClibc-1.0.14.so; 'uClibc-1.0.14' toolchain path in lib/libstdc++.so.6.0.21

### gcc @ 5.2.0  (third-party, shared-lib, confidence high)
- Files: `lib/libgcc_s.so.1`, `lib/libstdc++.so.6.0.21`
- Version basis: 'GCC: (OpenWrt GCC 5.2.0 998fe11+r49254) 5.2.0' comments; 'toolchain-arm_cortex-a7_gcc-5.2.0' in lib/libstdc++.so.6.0.21 (libstdc++.so.6.0.21 is the gcc 5 runtime)

### openssl @ 1.0.2g  (third-party, shared-lib, confidence high)
- Files: `lib/libcrypto.so.1.0.0`, `lib/libssl.so.1.0.0`, `bin/openssl`
- Version basis: 'OpenSSL 1.0.2g  1 Mar 2016' in lib/libcrypto.so.1.0.0, lib/libssl.so.1.0.0, bin/openssl (also quoted in usr/sbin/hostapd, wpa_supplicant, stunnel)

### openssl @ 1.0.2a  (third-party, static-embedded, confidence high)
- Files: `bin/tsmb-server`, `bin/tsmb-passwd`
- Version basis: 'OpenSSL 1.0.2a 19 Mar 2015' statically linked into the Tuxera SMB server bin/tsmb-server and bin/tsmb-passwd

### curl @ 7.42.1  (third-party, program, confidence high)
- Files: `bin/curl`, `lib/libcurl.so.5.3.0`
- Version basis: 'curl 7.42.1 (' and 'curl/7.42.1' in bin/curl; 'libcurl/7.42.1' in lib/libcurl.so.5.3.0

### curl @ 7.57.0  (third-party, static-embedded, confidence high)
- Files: `bin/ookla/ookla_client`
- Version basis: 'libcurl/7.57.0' statically linked in bin/ookla/ookla_client (Ookla speedtest nano client)

### mbedtls @ 2.16.0  (third-party, static-embedded, confidence high)
- Files: `bin/ookla/ookla_client`
- Version basis: 'mbed TLS 2.16.0' statically linked in bin/ookla/ookla_client

### dnsmasq @ 2.78  (third-party, program, confidence high)
- Files: `sbin/dnsmasq`
- Version basis: 'dnsmasq-2.78' in sbin/dnsmasq

### ebtables @ 2.0.9  (third-party, program, confidence high)
- Files: `usr/sbin/ebtables`, `usr/sbin/ebtables-restore`, `usr/lib/libebtc.so`
- Version basis: 'ebtables v2.0.9-1 (June 2009)' in usr/lib/libebtc.so
- Also stated as: 2.0.9-1

### ethtool @ 2.6.38  (third-party, program, confidence high)
- Files: `sbin/ethtool`
- Version basis: 'ethtool version 2.6.38' in sbin/ethtool

### expat @ 2.0.1  (third-party, shared-lib, confidence high)
- Files: `lib/libexpat.so.1.5.2`
- Version basis: 'expat_2.0.1' in lib/libexpat.so.1.5.2

### e2fsprogs @ 1.42.12  (third-party, shared-lib, confidence high)
- Files: `lib/libext2fs.so.2.4`, `lib/libe2p.so.2.3`, `lib/libcom_err.so.2.1`, `sbin/mke2fs`, `sbin/resize2fs`
- Version basis: ' EXT2FS Library version 1.42.12' in lib/libext2fs.so.2.4

### util-linux @ 2.33  (third-party, program, confidence high)
- Files: `sbin/blkid`, `lib/libblkid.so.1.1.0`, `lib/libuuid.so.1.2`, `bin/uuidgen`
- Version basis: 'util-linux 2.33' in sbin/blkid

### libevent @ 2.0.21  (third-party, shared-lib, confidence high)
- Files: `lib/libevent-2.0.so.5.1.9`, `lib/libevent_core-2.0.so.5.1.9`, `lib/libevent_extra-2.0.so.5.1.9`, `lib/libevent_pthreads-2.0.so.5.1.9`
- Version basis: '2.0.21-stable' in lib/libevent-2.0.so.5.1.9 and lib/libevent_core-2.0.so.5.1.9
- Also stated as: 2.0.21-stable

### libpcap @ 1.1.1  (third-party, shared-lib, confidence high)
- Files: `lib/libpcap.so.1.1.1`
- Version basis: 'libpcap version 1.1.1' in lib/libpcap.so.1.1.1

### libupnp @ 1.6.19  (third-party, shared-lib, confidence high)
- Files: `lib/libupnp.so.6.3.3`, `lib/libixml.so.2.0.8`, `lib/libthreadutil.so.6.0.4`
- Version basis: 'Portable SDK for UPnP devices/1.6.19' in lib/libupnp.so.6.3.3

### libxml2 @ 2.9.2  (third-party, shared-lib, confidence high)
- Files: `lib/libxml2.so.2.9.2`
- Version basis: file name lib/libxml2.so.2.9.2; 'libxml2-2.9.2' in lib/libxml2.a

### lighttpd @ 1.4.39  (third-party, program, confidence high)
- Files: `usr/sbin/lighttpd`, `lib/mod_cgi.so`, `lib/mod_fastcgi.so`, `lib/mod_dirlisting.so`, `lib/mod_proxy.so`
- Version basis: 'lighttpd/1.4.39' in usr/sbin/lighttpd and lib/mod_cgi.so, mod_fastcgi.so, mod_dirlisting.so

### lua @ 5.1.4  (third-party, program, confidence high)
- Files: `usr/bin/lua`, `lib/liblua.so`
- Version basis: 'Lua 5.1.4  Copyright (C) 1994-...' in usr/bin/lua; 'Lua 5.1.4' in lib/liblua.so

### ncurses @ 5.6  (third-party, shared-lib, confidence high)
- Files: `lib/libncurses.so.5.6`
- Version basis: 'ncurses 5.6.20061217' in lib/libncurses.so.5.6
- Also stated as: 5.6.20061217

### pcre @ 7.8  (third-party, shared-lib, confidence high)
- Files: `lib/libpcre.so.0.0.1`
- Version basis: '7.8 2008-09-05' in lib/libpcre.so.0.0.1

### samba @ 3.0.28a  (third-party, shared-lib, confidence high)
- Files: `lib/libbigballofmud.so`, `sbin/nmbd`
- Version basis: source path '/build/root/chiron/output/production/samba/build/samba-3.0.28a/source/lib/pidfile.c' and '3.0.28a' in lib/libbigballofmud.so; nmbd links libbigballofmud ('samba_version_string')

### sqlite @ 3.6.23.1  (third-party, shared-lib, confidence high)
- Files: `lib/libsqlite3.so.0.8.6`, `bin/sqlite3`
- Version basis: '3.6.23.1' and source id '2010-03-26 22:28:06 b078b588d617e07886ad156e9f54ade6d823568e' in lib/libsqlite3.so.0.8.6

### sqlite @ 3.30.1  (third-party, static-embedded, confidence medium)
- Files: `usr/bin/WiFiRouter`
- Version basis: source id '2019-10-10 20:19:45 18db032d058f1436ce3dea84081f4ee5a0f2259ad97301d43c426bc7f3df1b0b' statically linked in usr/bin/WiFiRouter (the 3.30.1 release id); no version number string

### zlib @ 1.2.3  (third-party, shared-lib, confidence high)
- Files: `lib/libz.so.1.2.3`
- Version basis: 'deflate 1.2.3 Copyright 1995-2005 Jean-loup Gailly' and 'inflate 1.2.3 Copyright 1995-2005 Mark Adler' in lib/libz.so.1.2.3

### glib @ 2.34.1  (third-party, shared-lib, confidence medium)
- Files: `lib/libglib-2.0.so.0.3400.1`, `lib/libgio-2.0.so.0.3400.1`, `lib/libgobject-2.0.so.0.3400.1`, `lib/libgmodule-2.0.so.0.3400.1`, `lib/libgthread-2.0.so.0.3400.1`, `bin/gdbus`
- Version basis: library file names libglib-2.0.so.0.3400.1 etc. (GLib 2.34.1 naming); no version string in the code

### gettext @ 0.16.1  (third-party, shared-lib, confidence high)
- Files: `lib/libgettextlib-0.16.1.so`, `lib/libgettextsrc-0.16.1.so`, `lib/libgettextpo.so.0.3.0`, `lib/libintl.so.8.0.1`, `bin/msgfmt`, `bin/xgettext`
- Version basis: file names lib/libgettextlib-0.16.1.so, libgettextsrc-0.16.1.so; NEEDED 'libgettextsrc-0.16.1.so' in bin/msg*

### libiconv @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libiconv.so.2.0.4`, `lib/libcharset.so.1.0.0`
- Version basis: lib/libiconv.so.2.0.4, lib/libcharset.so.1.0.0; no release stated

### libffi @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libffi.so.6.0.0`
- Version basis: lib/libffi.so.6.0.0 (soname libffi.so.6, needed by GLib); no release stated

### acl @ not stated in image  (third-party, program, confidence high)
- Files: `lib/libacl.so.1.1.0`, `bin/getfacl`, `bin/setfacl`, `bin/chacl`
- Version basis: lib/libacl.so.1.1.0 with symbol versions ACL_1.0..ACL_1.2; bin/getfacl, setfacl, chacl; no release stated

### attr @ not stated in image  (third-party, program, confidence high)
- Files: `lib/libattr.so.1.1.0`, `bin/attr`, `bin/getfattr`, `bin/setfattr`
- Version basis: lib/libattr.so.1.1.0 with ATTR_1.0..ATTR_1.2; bin/attr, getfattr, setfattr; no release stated

### parted @ 1.8.7  (third-party, program, confidence high)
- Files: `sbin/parted`, `sbin/partprobe`, `lib/libparted-1.8.so.7.0.0`
- Version basis: 'Parted 1.8.7' in sbin/parted; lib/libparted-1.8.so.7.0.0

### libnet @ 1.2-rc3  (third-party, shared-lib, confidence high)
- Files: `lib/libnet.so.9.0.0`
- Version basis: 'libnet version 1.2-rc3' in lib/libnet.so.9.0.0
- Also stated as: 1.2

### quagga @ 0.99.16  (third-party, program, confidence high)
- Files: `lib/libzebra.so.0.0.0`, `usr/sbin/zebra`, `usr/sbin/ripd`
- Version basis: 'version 0.99.16' in lib/libzebra.so.0.0.0; usr/sbin/zebra and ripd link libzebra

### vsftpd @ 2.0.7  (third-party, program, confidence high)
- Files: `usr/local/sbin/vsftpd`
- Version basis: 'vsFTPd 2.0.7' in usr/local/sbin/vsftpd

### stunnel @ 5.33  (third-party, program, confidence high)
- Files: `usr/sbin/stunnel`
- Version basis: 'stunnel 5.33' and 'stunnel/5.33' in usr/sbin/stunnel

### ppp @ 2.4.4  (third-party, program, confidence high)
- Files: `usr/sbin/pppd`, `lib/pppd/2.4.4/pptp.so`, `lib/pppd/2.4.4/rp-pppoe.so`, `lib/pppd/2.4.4/pppol2tp.so`
- Version basis: 'pppd/2.4.4' in usr/sbin/pppd; plugin dir lib/pppd/2.4.4

### pptp-client @ 1.7.2  (third-party, program, confidence high)
- Files: `usr/sbin/pptp`
- Version basis: 'pptp version 1.7.2' in usr/sbin/pptp

### hostapd @ 2.10-devel  (third-party, program, confidence high)
- Files: `usr/sbin/hostapd`, `usr/sbin/hostapd_cli`, `usr/sbin/wpa_supplicant`, `usr/sbin/wpa_cli`
- Version basis: 'wpa_supplicant v2.10-devel' in usr/sbin/wpa_supplicant; 'hostapd_cli v2.10-devel' in usr/sbin/hostapd_cli, 'wpa_cli v2.10-devel'
- Also stated as: 2.10

### tree @ 1.7.0  (third-party, program, confidence high)
- Files: `usr/bin/tree`
- Version basis: 'tree v1.7.0' in usr/bin/tree

### dosfstools @ 2.11  (third-party, program, confidence high)
- Files: `sbin/dosfsck`, `sbin/mkdosfs`
- Version basis: 'dosfsck 2.11' in sbin/dosfsck

### mtd-utils @ 2.1.0  (third-party, program, confidence medium)
- Files: `usr/sbin/flash_erase`, `usr/sbin/flashcp`, `usr/sbin/nandwrite`, `usr/sbin/mtd_debug`, `usr/sbin/ubiattach`, `usr/sbin/ubiformat`, `usr/sbin/mkfs.jffs2`
- Version basis: 'version 2.1.0' in usr/sbin/flash_erase (mtd-utils version banner); per-tool versions 'ubiformat version 1.5', 'ubiattach version 1.1'

### luafilesystem @ 1.5.0  (third-party, shared-lib, confidence high)
- Files: `usr/local/lib/lua/5.1/lfs.so`
- Version basis: 'LuaFileSystem 1.5.0' in usr/local/lib/lua/5.1/lfs.so

### luaexpat @ 1.2.0  (third-party, shared-lib, confidence high)
- Files: `usr/local/lib/lua/5.1/lxp.so`
- Version basis: 'LuaExpat 1.2.0' and 'luaexpat-1.2.0' in usr/local/lib/lua/5.1/lxp.so

### luasocket @ 2.0.2  (third-party, shared-lib, confidence high)
- Files: `usr/local/lib/lua/5.1/socket/core.so`, `usr/local/lib/lua/5.1/mime/core.so`
- Version basis: 'LuaSocket 2.0.2' in usr/local/lib/lua/5.1/socket/core.so; 'MIME 1.0.2' in mime/core.so

### luasec @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/local/lib/lua/5.1/ssl.so`
- Version basis: usr/local/lib/lua/5.1/ssl.so (LuaSec binding, links libssl); no release stated

### lsqlite3 @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `usr/local/lib/lua/5.1/lsqlite3.so`
- Version basis: usr/local/lib/lua/5.1/lsqlite3.so; no release stated

### mosquitto @ 1.6.2  (third-party, program, confidence medium)
- Files: `usr/sbin/mosquitto`, `lib/libmosquitto.so.1`, `lib/libmosquittopp.so.1`, `usr/sbin/mosquitto_pub`, `usr/sbin/mosquitto_sub`
- Version basis: '1.6.2' at 0x49430 of usr/sbin/mosquitto (version string beside the 'mosquitto' banner and database messages); libmosquitto symbol versions up to MOSQ_1.6

### iw @ 5.0.1  (third-party, program, confidence medium)
- Files: `usr/sbin/iw`
- Version basis: 'iw version %s' with '5.0.1' at 0x2f3b4 in usr/sbin/iw

### wireless-tools @ 29  (third-party, program, confidence medium)
- Files: `lib/libiw.so.29`, `usr/sbin/iwconfig`, `usr/sbin/iwlist`, `usr/sbin/iwpriv`, `usr/sbin/iwevent`
- Version basis: lib/libiw.so.29 ('Wireless-Tools version %d'), iwconfig/iwlist/iwpriv; the library major 29 is the wireless_tools release

### iptables @ 1.4.12  (third-party, program, confidence medium)
- Files: `sbin/xtables-multi`, `lib/libxtables.so.7.0.0`, `lib/libiptc.so.0.0.0`, `lib/libip4tc.so.0.0.0`, `lib/libip6tc.so.0.0.0`
- Version basis: '1.4.12' at 0xc907 in sbin/xtables-multi (iptables version string); lib/libxtables.so.7.0.0

### iproute2 @ not stated in image  (third-party, program, confidence high)
- Files: `sbin/ip`, `sbin/tc`
- Version basis: 'ip utility, iproute2-ss%s' in sbin/ip; release not stated

### udev @ 130  (third-party, program, confidence high)
- Files: `sbin/udevd`, `sbin/udevadm`, `sbin/udevtrigger`, `sbin/vol_id`
- Version basis: '<6>udev: starting version 130' in sbin/udevd ('udevd-128' also present)
- Also stated as: 128

### radvd @ 1.8.3  (third-party, program, confidence medium)
- Files: `usr/sbin/radvd`, `usr/sbin/radvdump`
- Version basis: '1.8.3' beside 'Version: %s' / 'version %s started' in usr/sbin/radvd

### ndisc6 @ 1.0.4  (third-party, program, confidence medium)
- Files: `sbin/ndisc6`
- Version basis: '1.0.4' beside 'ndisc6: IPv6 Neighbor/Router Discovery' in sbin/ndisc6

### rp-pppoe @ 3.10  (third-party, program, confidence medium)
- Files: `sbin/pppoe`, `sbin/pppoe-relay`, `lib/pppd/2.4.4/rp-pppoe.so`
- Version basis: '3.10' version string and 'Roaring Penguin' in sbin/pppoe

### bridge-utils @ 1.2  (third-party, program, confidence medium)
- Files: `usr/sbin/brctl`
- Version basis: 'bridge-utils' with '1.2' in usr/sbin/brctl

### c-ares @ 1.10.0  (third-party, shared-lib, confidence medium)
- Files: `lib/libcares.so.2.1.0`
- Version basis: '1.10.0' at 0xc138 in lib/libcares.so.2.1.0 ('c-ares library initialization not yet performed')

### lzo @ 2.03  (third-party, shared-lib, confidence medium)
- Files: `lib/liblzo2.so.2.0.0`
- Version basis: '2.03' at 0x16451 in lib/liblzo2.so.2.0.0 (lzo_version_string)

### igmpproxy @ 0.1  (third-party, program, confidence medium)
- Files: `sbin/igmpproxy`
- Version basis: 'igmpproxy 0.1' in sbin/igmpproxy

### libnl @ not stated in image  (third-party, shared-lib, confidence high)
- Files: `lib/libnl-3.so.200.16.1`, `lib/libnl-genl-3.so.200.16.1`, `lib/libnl-route-3.so.200.16.1`, `lib/libnl-nf-3.so.200.16.1`, `lib/libnl-cli-3.so.200.16.1`
- Version basis: lib/libnl-3.so.200.16.1 family; no release string

### libnl-tiny @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libnl-tiny.so`
- Version basis: lib/libnl-tiny.so (OpenWrt); no release stated

### jansson @ not stated in image  (third-party, shared-lib, confidence high)
- Files: `lib/libjansson.so.4.11.0`
- Version basis: lib/libjansson.so.4.11.0; no release string

### libmnl @ not stated in image  (third-party, shared-lib, confidence high)
- Files: `lib/libmnl.so.0.1.0`
- Version basis: lib/libmnl.so.0.1.0 (LIBMNL_1.0, LIBMNL_1.1); no release stated

### libnfnetlink @ not stated in image  (third-party, shared-lib, confidence high)
- Files: `lib/libnfnetlink.so.0.2.0`
- Version basis: lib/libnfnetlink.so.0.2.0; no release stated

### libnetfilter_conntrack @ not stated in image  (third-party, shared-lib, confidence high)
- Files: `lib/libnetfilter_conntrack.so.3.1.3`
- Version basis: lib/libnetfilter_conntrack.so.3.1.3; no release stated

### libnetfilter_log @ not stated in image  (third-party, shared-lib, confidence high)
- Files: `lib/libnetfilter_log.so.1.1.0`, `lib/libnetfilter_log_libipulog.so.1.0.0`
- Version basis: lib/libnetfilter_log.so.1.1.0; no release stated

### libnetfilter_queue @ not stated in image  (third-party, shared-lib, confidence high)
- Files: `lib/libnetfilter_queue.so.1.1.0`
- Version basis: lib/libnetfilter_queue.so.1.1.0; no release stated

### libnetfilter_acct @ not stated in image  (third-party, shared-lib, confidence high)
- Files: `lib/libnetfilter_acct.so.1.0.0`
- Version basis: lib/libnetfilter_acct.so.1.0.0; no release stated

### conntrack-tools @ not stated in image  (third-party, program, confidence medium)
- Files: `usr/sbin/conntrack`
- Version basis: usr/sbin/conntrack; no release stated

### ulogd @ not stated in image  (third-party, program, confidence high)
- Files: `sbin/ulogd`, `lib/ulogd/ulogd_inppkt_NFLOG.so`
- Version basis: sbin/ulogd ('Version %s') and ulogd_* plugins; no release stated

### lldpd @ not stated in image  (third-party, program, confidence high)
- Files: `usr/bin/lldpd`, `usr/bin/lldpcli`, `lib/liblldpctl.so.4.8.0`
- Version basis: 'lldpd 2026-05-13 starting...' in usr/bin/lldpd (build date, not a release); lib/liblldpctl.so.4.8.0

### isc-dhcp @ not stated in image  (third-party, program, confidence high)
- Files: `sbin/dhclient`
- Version basis: 'Internet Systems Consortium DHCP Client', 'Copyright 2004-2011 Internet Systems Consortium.' and 'isc-dhclient-%s' in sbin/dhclient; the release is not stated

### wide-dhcpv6 @ not stated in image  (third-party, program, confidence medium)
- Files: `sbin/dhcp6s`, `lib/libdhcp6.so`
- Version basis: sbin/dhcp6s and lib/libdhcp6.so (WIDE DHCPv6 server); no release stated

### mdnsresponder @ not stated in image  (third-party, program, confidence high)
- Files: `sbin/mdnsd`, `sbin/dns-sd`, `lib/libdns_sd.so`
- Version basis: 'mDNSResponder (Engineering Build) (May 13 2...' in sbin/mdnsd; sbin/dns-sd, lib/libdns_sd.so; no release number

### hotplug2 @ not stated in image  (third-party, program, confidence medium)
- Files: `sbin/hotplug2`
- Version basis: 'Hotplug2 forking module', 'hotplug2-depwrap' in sbin/hotplug2; no release stated

### ez-ipupdate @ not stated in image  (third-party, program, confidence medium)
- Files: `sbin/ez-ipupdate`
- Version basis: 'ez-ipupdate.c,v 1.48' (RCS id) and 'justlinux v1.0' service names in sbin/ez-ipupdate; no release stated

### ssmtp @ not stated in image  (third-party, program, confidence medium)
- Files: `usr/sbin/ssmtp`
- Version basis: usr/sbin/ssmtp; no release stated

### thrulay @ not stated in image  (third-party, program, confidence medium)
- Files: `bin/thrulay`, `sbin/thrulayd`, `lib/libthrulay.so.0.0.0`
- Version basis: bin/thrulay, sbin/thrulayd, lib/libthrulay.so.0.0.0; no release stated

### ntpclient @ not stated in image  (third-party, program, confidence medium)
- Files: `sbin/ntpclient`
- Version basis: sbin/ntpclient; no release stated

### libroxml @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libroxml.so.0.0.0`
- Version basis: lib/libroxml.so.0.0.0; no release stated

### iniparser @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libiniparser.so.0`
- Version basis: lib/libiniparser.so.0; no release stated

### jsmn @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libjsmn.so`
- Version basis: lib/libjsmn.so; no release stated

### readline @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libreadline.so.5.2`, `lib/libhistory.so.5.2`
- Version basis: lib/libreadline.so.5.2, lib/libhistory.so.5.2; no release string in the code

### libusb-compat @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `lib/libusb-0.1.so.4.4.4`, `lib/libusbpp-0.1.so.4.4.4`
- Version basis: lib/libusb-0.1.so.4.4.4 and libusbpp-0.1.so.4.4.4 (libusb 0.1 API); no release stated

### qrtr @ not stated in image  (third-party, program, confidence medium)
- Files: `usr/sbin/qrtr-ns`, `usr/sbin/qrtr-cfg`, `usr/sbin/qrtr-lookup`
- Version basis: usr/sbin/qrtr-ns, qrtr-cfg, qrtr-lookup (Linaro QRTR tools); no release stated

### swconfig @ not stated in image  (third-party, program, confidence medium)
- Files: `sbin/swconfig`
- Version basis: sbin/swconfig (OpenWrt switch config); no release stated

### devmem2 @ not stated in image  (third-party, program, confidence medium)
- Files: `usr/sbin/devmem2`
- Version basis: usr/sbin/devmem2; no release stated

### rp-l2tp @ not stated in image  (third-party, program, confidence medium)
- Files: `usr/sbin/l2tpd`, `usr/sbin/l2tp-control`, `usr/local/lib/l2tp/plugins/sync-pppd.so`
- Version basis: usr/sbin/l2tpd, l2tp-control and usr/local/lib/l2tp/plugins (Roaring Penguin L2TP layout); no release stated

### jquery @ 1.7.1  (third-party, program, confidence high)
- Files: `www/ui/local/static/js/lib/jquery.js`
- Version basis: 'jQuery v1.7.1' banner in www/ui/local/static/js/lib/jquery.js

### jquery-ui @ 1.8.17  (third-party, program, confidence high)
- Files: `www/ui/local/static/js/lib/jquery-ui.js`, `www/ui/local/static/js/lib/jquery.ui.widget.js`
- Version basis: 'jQuery UI 1.8.17' in www/ui/local/static/js/lib/jquery-ui.js; a separate 'jQuery UI Widget 1.8.14' in jquery.ui.widget.js
- Also stated as: 1.8.14

### jquery-ui-touch-punch @ 0.2.2  (third-party, program, confidence high)
- Files: `www/ui/local/static/js/lib/jquery.ui.touch-punch.js`
- Version basis: 'jQuery UI Touch Punch 0.2.2' in www/ui/local/static/js/lib/jquery.ui.touch-punch.js

### backbone @ 1.0.0  (third-party, program, confidence high)
- Files: `www/ui/local/static/js/lib/backbone.js`
- Version basis: 'Backbone.js 1.0.0' in www/ui/local/static/js/lib/backbone.js

### lodash @ 4.17.4  (third-party, program, confidence high)
- Files: `www/ui/local/static/js/lib/lodash.js`
- Version basis: '.VERSION="4.17.4"' in www/ui/local/static/js/lib/lodash.js (banner 'Lodash lodash.com/license | Underscore.js 1.8.3')

### lodash @ 1.3.1  (third-party, program, confidence high)
- Files: `www/ui/local/static/js/lib/lodash.underscore.js`
- Version basis: 'Lo-Dash 1.3.1 (Custom Build)' banner (underscore build, 'Underscore.js 1.4.4') in www/ui/local/static/js/lib/lodash.underscore.js

### swfobject @ 2.2  (third-party, program, confidence high)
- Files: `www/ui/local/static/js/lib/swfobject.js`
- Version basis: 'SWFObject v2.2' in www/ui/local/static/js/lib/swfobject.js

### modernizr @ 2.5.2  (third-party, program, confidence high)
- Files: `www/ui/local/static/js/lib/webshim/extras/modernizr-custom.js`
- Version basis: 'Modernizr 2.5.2' in www/ui/local/static/js/lib/webshim/extras/modernizr-custom.js

### html5shiv @ 3.2  (third-party, program, confidence high)
- Files: `www/ui/local/static/js/lib/webshim/extras/html5shiv.js`
- Version basis: 'HTML5 Shiv v3.2' in www/ui/local/static/js/lib/webshim/extras/html5shiv.js

### webshims @ not stated in image  (third-party, program, confidence medium)
- Files: `www/ui/local/static/js/lib/webshim/shims/form-core.js`
- Version basis: www/ui/local/static/js/lib/webshim (webshims lib by alexander.farkas, polyfills); no release stated

### jquery-cookie @ not stated in image  (third-party, program, confidence medium)
- Files: `www/ui/local/static/js/lib/jquery.cookie.js`
- Version basis: 'jQuery Cookie plugin, Copyright (c) 2010 Klaus Hartl' in www/ui/local/static/js/lib/jquery.cookie.js; no release stated

Proprietary third-party code is left out of the truth as in set 2: Qualcomm Wi-Fi/NSS/SSDK/hyfi drivers and tools (qca_ol, wifi_3_0, qca-nss-*, ssdk_sh, hyd/wsplcd, lbd), Tuxera SMB/NTFS/HFS+ (bin/tsmb-*, tntfs.ko, thfsplus.ko, mkntfs, ntfsck), the Ookla speedtest client (bin/ookla/ookla_client, release-speedtest-nano-3.6.1.14), and the Apple HomeKit router component usr/bin/WiFiRouter. Open-source libraries statically linked inside them (OpenSSL 1.0.2a, curl 7.57.0, mbed TLS 2.16.0, SQLite) are listed.
Kernel modules are part of linux except the proprietary ones above; OpenWrt helpers without a version are listed only where the binaries are clearly upstream.
