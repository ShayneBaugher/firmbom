# Ground truth: mennekes-amtron-pro

- Product: MENNEKES AMTRON Professional / Professional+ wallbox charge controller (Bender/ebee CC612, ARM, Buildroot Linux), ECU firmware 5.33.11-21500
- Layout: ECU_Latest.deb = Debian ar archive: debian-binary, control.tar.gz (control, pre/postinst, ebee_opkg, system_update, inner_eichrecht_update_2_0.deb, prepare_update.deb, signatures), data.tar.gz (opt/ebee: statically linked Buildroot 2020.02.2 user land, home/charge: main application ebee_cp_plus_application_stripped (static, 25 MB) and web UI, lib/firmware), _gpgowner. inner_eichrecht_update_2_0.deb holds the Eichrecht (German calibration law) system part: boot/zImage (xz, Linux 4.14.181), DTBs, busybox, dbus, mtd-utils, evmd. Paths: 'data.tar.gz!/<path>', 'control.tar.gz!/<path>', 'control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/<path>', 'control.tar.gz!/prepare_update.deb!control.tar.gz!/<path>'. Almost every binary is statically linked against uClibc-ng 1.0.32, so library code is listed against the binaries that carry it. The package is an update, not a full root file system.

Summary: 69 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### ebee-charge-controller-firmware @ 5.33.11-21500  (vendor, image, confidence high)
- Files: `data.tar.gz!/home/charge/ebee_cp_plus_application_stripped`, `control.tar.gz!/control`, `data.tar.gz!/opt/ebee/usr/sbin/pic24_flash`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/home/eichrecht/evmd`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/sbin/system_update`, `data.tar.gz!/home/charge/tcp_proxy`, `data.tar.gz!/opt/ebee/usr/bin/dlmd`
- Version basis: control.tar.gz!/control 'Package: ebee-firmware' 'Version: 5.33.11-21500' 'Description: Ebee charge point firmware.'; application strings '5.33.11-21500' and '5.33.11-21500-6b444d1d2d' in ebee_cp_plus_application_stripped; MENNEKES download page lists ECU 5.33.11
- Also stated as: 5.33.11

### linux @ 4.14.181  (third-party, image, confidence high)
- Files: `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/boot/zImage`
- Version basis: zImage xz payload at 0x3ba8: 'Linux version 4.14.181 (...) (gcc version 7.5.0 (Buildroot 2020.02.2-00124-gef602b5e24)) #1 Thu Feb 26 17:14:52 CET 2026'

### busybox @ 1.31.1  (third-party, static-embedded, confidence high)
- Files: `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/share/busybox/busybox`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/sbin/reboot`
- Version basis: 'BusyBox v1.31.1 (2026-02-26 16:49:03 CET)', 'udhcp 1.31.1'

### uclibc-ng @ 1.0.32  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/opt/ebee/usr/lib/libc.so.0`, `data.tar.gz!/home/charge/ebee_cp_plus_application_stripped`
- Version basis: libc.so.0 (NEEDED ld-uClibc.so.1) 'release version 1.0.32', 'NPTL 1.0.32'; also linked statically into most binaries ('1.0.32' in uhubctl, dfu-util, mosquitto_sub, evmd)

### gcc @ 7.5.0  (third-party, static-embedded, confidence medium)
- Files: `data.tar.gz!/opt/ebee/usr/lib/libatomic.so.1`, `data.tar.gz!/home/charge/ebee_cp_plus_application_stripped`
- Version basis: libatomic.so.1 'LIBATOMIC_1.2'; static libstdc++ in the application; 'GCC: (Buildroot 2020.02.2-00124-gef602b5e24) 7.5.0'

### openssl @ 3.0.9  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/opt/ebee/usr/lib/libcrypto.so.3`, `data.tar.gz!/opt/ebee/usr/lib/libssl.so.3`, `data.tar.gz!/home/charge/ebee_cp_plus_application_stripped`, `data.tar.gz!/opt/ebee/usr/sbin/wpa_supplicant`, `data.tar.gz!/opt/ebee/usr/bin/dlmd`, `data.tar.gz!/opt/ebee/usr/bin/dlm-meterd`, `data.tar.gz!/opt/ebee/usr/sbin/mosquitto`
- Version basis: 'OpenSSL 3.0.9 30 May 2023' in libcrypto.so.3 and the application; a second, static copy 'OpenSSL 1.1.1k  25 Mar 2021' in dlmd, dlm-meterd and mosquitto
- Also stated as: 1.1.1k

### zlib @ 1.2.11  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/home/charge/ebee_cp_plus_application_stripped`, `data.tar.gz!/opt/ebee/usr/bin/opkg`, `data.tar.gz!/opt/ebee/usr/bin/gpg`, `data.tar.gz!/opt/ebee/usr/sbin/mosquitto`, `data.tar.gz!/opt/ebee/usr/bin/dlmd`, `control.tar.gz!/ebee_opkg`
- Version basis: 'deflate 1.2.11 Copyright 1995-2017 Jean-loup Gailly and Mark Adler', 'inflate 1.2.11 Copyright 1995-2017 Mark Adler' (static in opkg, gpg, mosquitto, dlmd ...)

### bzip2 @ 1.0.8  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/home/charge/ebee_cp_plus_application_stripped`, `data.tar.gz!/opt/ebee/usr/bin/gpg`, `data.tar.gz!/opt/ebee/usr/bin/zip`
- Version basis: '1.0.8, 13-Jul-2019' and 'bzip2/libbzip2: internal error number %d.'

### curl @ 7.68.0  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/home/charge/ebee_cp_plus_application_stripped`
- Version basis: 'libcurl/7.68.0' (application 0x15047d0)

### libssh2 @ 1.10.0  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/home/charge/ebee_cp_plus_application_stripped`
- Version basis: 'SSH-2.0-libssh2_1.10.0' (application 0x1509660)

### sqlite @ 3.30.1  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/home/charge/ebee_cp_plus_application_stripped`
- Version basis: '3.30.1' (0x1466eb7) and source id '2019-10-10 20:19:45 18db032d058f1436ce3dea84081f4ee5a0f2259ad97301d43c426bc7f3df1b0b'

### expat @ 2.5.0  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/home/charge/ebee_cp_plus_application_stripped`, `data.tar.gz!/opt/ebee/usr/sbin/avahi-daemon`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/bin/dbus-daemon`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/libexec/dbus-daemon-launch-helper`
- Version basis: 'expat_2.5.0'

### libarchive @ 3.4.2  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/home/charge/ebee_cp_plus_application_stripped`, `data.tar.gz!/opt/ebee/usr/bin/opkg`, `control.tar.gz!/ebee_opkg`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/home/eichrecht/ebee_opkg`
- Version basis: 'libarchive 3.4.2', 'software: libarchive/3.4.2'

### libevent @ 2.1.11  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/home/charge/ebee_cp_plus_application_stripped`, `data.tar.gz!/opt/ebee/usr/sbin/pic24_flash`, `data.tar.gz!/opt/ebee/usr/sbin/pic24_gpio`, `data.tar.gz!/opt/ebee/usr/sbin/pic24_versions`
- Version basis: '2.1.11-stable', 'libevent using: %s'
- Also stated as: 2.1.11-stable

### libwebsockets @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/home/charge/ebee_cp_plus_application_stripped`
- Version basis: 'User-agent: libwebsockets', lws_* function names ('lws_client_connect_via_info', 'lws_tls_server_certs_load'); version not stated

### jsoncpp @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `data.tar.gz!/home/charge/ebee_cp_plus_application_stripped`
- Version basis: jsoncpp sources in two renamed namespaces: 'in KEJson::Value::duplicateStringValue(): Failed to allocate string value buffer', 'N8keo_ship4Json13OurCharReaderE', 'in Json::Value::setComment(): Comments must start with /'; version not stated

### jquery @ 3.5.1  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/home/charge/ebee_cp_plus_application_stripped`
- Version basis: '/*! jQuery v3.5.1 | (c) JS Foundation and other contributors | jquery.org/license */' (application 0x17d777a)

### libusb @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/home/charge/ebee_cp_plus_application_stripped`, `data.tar.gz!/opt/ebee/usr/sbin/uhubctl`, `data.tar.gz!/opt/ebee/usr/bin/dfu-util`
- Version basis: 'libusb v%u.%u.%u.%u%s', 'http://libusb.info', LIBUSB_ERROR_* names (static); version not stated

### libmodbus @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `data.tar.gz!/home/charge/ebee_cp_plus_application_stripped`, `data.tar.gz!/opt/ebee/usr/bin/meter-cli`, `data.tar.gz!/opt/ebee/usr/bin/dlm-meterd`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/home/eichrecht/evmd`
- Version basis: 'Toggle verbose libmodbus debugging' (meter-cli), '-e is the only way to log libmodbus messages to syslog' (evmd), modbus_new_* code; version not stated

### jansson @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/bin/json-merge`, `data.tar.gz!/opt/ebee/usr/bin/json-merge`, `data.tar.gz!/opt/ebee/usr/sbin/nft`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/home/eichrecht/evmd`, `data.tar.gz!/opt/ebee/usr/bin/dlm-meterd`, `data.tar.gz!/home/charge/ebee_cp_plus_application_stripped`
- Version basis: 'jansson.h' assertion text (json-merge), jansson error messages "'[' or '{' expected", json_unpack (nft); version not stated

### avahi @ 0.7  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/opt/ebee/usr/sbin/avahi-daemon`, `data.tar.gz!/home/charge/tcp_proxy`, `data.tar.gz!/home/charge/ebee_cp_plus_application_stripped`
- Version basis: 'avahi 0.7' (avahi-daemon 0x8fa94); avahi client calls 'avahi_entry_group_add_service' in tcp_proxy

### dbus @ 1.12.16  (third-party, static-embedded, confidence high)
- Files: `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/bin/dbus-daemon`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/libexec/dbus-daemon-launch-helper`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/bin/dbus-uuidgen`, `data.tar.gz!/opt/ebee/usr/sbin/avahi-daemon`, `data.tar.gz!/opt/ebee/usr/sbin/dnsmasq`, `data.tar.gz!/home/charge/tcp_proxy`
- Version basis: 'libdbus 1.12.16' (static in dbus-daemon, avahi-daemon, dnsmasq, tcp_proxy)

### dnsmasq @ 2.80  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/opt/ebee/usr/sbin/dnsmasq`
- Version basis: 'dnsmasq-2.80'

### wpa_supplicant @ 2.10  (third-party, dynamic, confidence high)
- Files: `data.tar.gz!/opt/ebee/usr/sbin/wpa_supplicant`, `data.tar.gz!/opt/ebee/usr/sbin/wpa_cli`
- Version basis: 'wpa_supplicant v2.10 Copyright (c) 20..', 'wpa_cli v2.10'

### libnl @ 3.5.0  (third-party, dynamic, confidence medium)
- Files: `data.tar.gz!/opt/ebee/usr/lib/libnl-3.so.200`, `data.tar.gz!/opt/ebee/usr/lib/libnl-genl-3.so.200`, `data.tar.gz!/opt/ebee/usr/lib/libnl-route-3.so.200`
- Version basis: libnl-3.so.200 with newest symbol version 'libnl_3_5' (after libnl_3_2_26..29, libnl_3_4); exact release not stated
- Also stated as: 3.5

### ethtool @ 5.4  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/opt/ebee/usr/sbin/ethtool`
- Version basis: 'ethtool version 5.4'

### iproute2 @ 5.5.0  (third-party, static-embedded, confidence medium)
- Files: `data.tar.gz!/opt/ebee/sbin/ip`
- Version basis: 'ip utility, iproute2-ss%s' with snapshot '200127' (0x6a330) = iproute2 v5.5.0 (2020-01-27)
- Also stated as: ss200127

### net-tools @ 2.10  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/opt/ebee/sbin/ifconfig`, `data.tar.gz!/opt/ebee/sbin/route`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/bin/hostname`
- Version basis: 'net-tools 2.10'

### ifupdown @ 0.8.16  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/opt/ebee/sbin/ifup`
- Version basis: '%s version 0.8.16', 'IFUPDOWN_%s', '/lib/ifupdown/settle-dad.sh'

### dfu-util @ 0.9  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/opt/ebee/usr/bin/dfu-util`
- Version basis: 'dfu-util 0.9'

### gnupg @ 1.4.23  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/opt/ebee/usr/bin/gpg`
- Version basis: 'gpg (GnuPG)', 'gpg.conf-1.4.23'

### opkg @ 0.4.2  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/opt/ebee/usr/bin/opkg`, `control.tar.gz!/ebee_opkg`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/home/eichrecht/ebee_opkg`
- Version basis: 'opkg version 0.4.2' (opt/ebee/usr/bin/opkg); 'opkg version 0.4.1' (ebee_opkg copies)
- Also stated as: 0.4.1

### gpgme @ 1.13.1  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/opt/ebee/usr/bin/opkg`
- Version basis: 'GPGME 1.13.1' (static in opkg)

### libassuan @ 2.5.3  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/opt/ebee/usr/bin/opkg`
- Version basis: 'Libassuan 2.5.3' (static in opkg)

### libgpg-error @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `data.tar.gz!/opt/ebee/usr/bin/opkg`
- Version basis: gpg_strerror / GPG_ERR_* tables in opkg (needed by gpgme); version not stated

### sshpass @ 1.06  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/opt/ebee/usr/bin/sshpass`
- Version basis: 'sshpass 1.06', 'SSHPASS detected prompt. Sending password.'

### zip @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `data.tar.gz!/opt/ebee/usr/bin/zip`
- Version basis: Info-ZIP zip: 'Copyright (c) 1990-2008 Info-ZIP.  All rights reserved.', 'Zip %s (%s). Usage:'; version not stated as a plain string

### open-plc-utils @ 0.0.6  (third-party, static-embedded, confidence medium)
- Files: `data.tar.gz!/opt/ebee/usr/local/bin/plctool`, `data.tar.gz!/opt/ebee/usr/local/bin/plcboot`, `data.tar.gz!/opt/ebee/usr/local/bin/modpib`, `data.tar.gz!/opt/ebee/usr/local/bin/setpib`, `data.tar.gz!/opt/ebee/usr/local/bin/psin`, `data.tar.gz!/opt/ebee/usr/local/bin/psout`
- Version basis: 'open-plc-utils-' '0.0.6 ' (plctool 0x18ae2), 'Qualcomm Atheros Panther/Lynx Powerline Device Manager'

### mosquitto @ 2.0.10  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/opt/ebee/usr/sbin/mosquitto`, `data.tar.gz!/opt/ebee/usr/bin/mosquitto_sub`, `data.tar.gz!/opt/ebee/usr/bin/dlm-meterd`, `data.tar.gz!/opt/ebee/usr/bin/dlmd`
- Version basis: broker: '2.0.10' with 'mosquitto version %s starting'; mosquitto_sub: '1.6.9' with 'mosquitto_sub version %s running on libmosquitto %d.%d.%d.'; libmosquitto calls in dlm-meterd and dlmd
- Also stated as: 1.6.9

### nlopt @ 2.6.1  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/opt/ebee/usr/bin/dlmd`
- Version basis: 'DIRECT assertion failure at buildroot/build/nlopt-2.6.1/src/algs/direct/DIRsubrout.c:%d'

### logrotate @ 3.15.1  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/opt/ebee/usr/sbin/logrotate`
- Version basis: 'logrotate 3.15.1 - Copyright (C) 1995-2001 Red Hat, Inc.'

### popt @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `data.tar.gz!/opt/ebee/usr/sbin/logrotate`
- Version basis: 'option type (%u) not implemented in popt', '/etc/popt', '--POPTdesc=' (static in logrotate); version not stated

### nftables @ 0.9.3  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/opt/ebee/usr/sbin/nft`
- Version basis: '0.9.3' next to 'nftables' (nft 0xc5624, 0xebdc8)

### libnftnl @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `data.tar.gz!/opt/ebee/usr/sbin/nft`
- Version basis: nftnl_* symbols in the static nft binary; version not stated

### gmp @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `data.tar.gz!/opt/ebee/usr/sbin/nft`
- Version basis: 'gmp: overflow in mpz type' (nft 0xef131), 'gmputil.c'; GMP or nftables' bundled mini-gmp, version not stated

### bridge-utils @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `data.tar.gz!/opt/ebee/usr/sbin/brctl`
- Version basis: 'bridge-utils' (brctl 0x16721); version not stated

### uhubctl @ 2.1.0  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/opt/ebee/usr/sbin/uhubctl`
- Version basis: 'v2.1.0-ebee', 'uhubctl %s: utility to control USB port power for smart hubs.'
- Also stated as: 2.1.0-ebee

### dropbear @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/opt/ebee/usr/sbin/dropbear`
- Version basis: 'Dropbear SSH multi-purpose v%s', 'dropbearkey'; banner changed to 'SSH-2.0-ebee_1.0', release not stated

### libtommath @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `data.tar.gz!/opt/ebee/usr/sbin/dropbear`
- Version basis: 'LibTomMath' (bundled with dropbear, 0x50c50); version not stated

### sysklogd @ 1.6  (third-party, static-embedded, confidence high)
- Files: `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/sbin/syslogd`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/sbin/klogd`
- Version basis: 'syslogd v1.6: restart.', 'klogd v%s, log source = %s started.', 'https://github.com/troglobit/sysklogd/issues'

### acl @ 2.2.53  (third-party, static-embedded, confidence high)
- Files: `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/bin/setfacl`
- Version basis: '2.2.53' next to setfacl usage text

### attr @ 2.4.48  (third-party, static-embedded, confidence high)
- Files: `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/bin/setfattr`
- Version basis: '2.4.48' (setfattr 0x10f9a)

### libcap @ 2.27  (third-party, static-embedded, confidence medium)
- Files: `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/sbin/capsh`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/sbin/getcap`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/sbin/setcap`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/home/eichrecht/system_hash`
- Version basis: 'libcap-2.27' (system_hash), 'capability [%s] is unknown to libcap' (capsh)

### mtd-utils @ 2.1.1  (third-party, static-embedded, confidence high)
- Files: `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/sbin/flash_erase`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/sbin/nanddump`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/sbin/nandwrite`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/sbin/nandtest`, `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/sbin/mtd_debug`
- Version basis: '%s (mtd-utils) %s' with '2.1.1' (flash_erase 0x15b67)

### socat @ 1.7.3.4  (third-party, static-embedded, confidence high)
- Files: `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/bin/socat`
- Version basis: 'socat by Gerhard Rieger and contributors', '1.7.3.4' (0x39269)

### iptables @ 1.8.3  (third-party, static-embedded, confidence high)
- Files: `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/sbin/xtables-multi`
- Version basis: '1.8.3' with '%s v%s (legacy)', 'iptables-legacy-save', 'libxtables.so.12'

### ppp @ 2.4.8  (third-party, static-embedded, confidence high)
- Files: `control.tar.gz!/inner_eichrecht_update_2_0.deb!data.tar.gz!/usr/sbin/pppd`
- Version basis: 'pppd/2.4.8', 'pppd version %s'

### linux-firmware @ not stated in image  (third-party, image, confidence medium)
- Files: `data.tar.gz!/lib/firmware/rt2870.bin`, `data.tar.gz!/lib/firmware/mt7601u.bin`, `data.tar.gz!/lib/firmware/rtlwifi/rtl8192cufw.bin`, `data.tar.gz!/lib/firmware/mrvl/usb8801_uapsta.bin`
- Version basis: USB Wi-Fi blobs under lib/firmware (rt2561..rt3290, rt73, mt7601u, rtl8712u, rtlwifi/rtl8188eufw, rtl8192cufw*, mrvl/usb8801_uapsta); no release stated

### vue @ 2.7.16  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/home/charge/docroot/webui/static/js/vendor.decf57524bd93cfda265.js.gz`
- Version basis: ' * Vue.js v2.7.16' and 'var Ma="2.7.16"' in vendor.decf57524bd93cfda265.js (gunzipped)

### bootstrap-vue @ 2.23.1  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/home/charge/docroot/webui/static/js/vendor.decf57524bd93cfda265.js.gz`
- Version basis: ' * BootstrapVue 2.23.1'

### vue-router @ 3.6.5  (third-party, static-embedded, confidence medium)
- Files: `data.tar.gz!/home/charge/docroot/webui/static/js/vendor.decf57524bd93cfda265.js.gz`
- Version basis: 'Nt.install=J,Nt.version="3.6.5",Nt.isNavigationFail'

### vue-class-component @ 7.0.1  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/home/charge/docroot/webui/static/js/vendor.decf57524bd93cfda265.js.gz`
- Version basis: '  * vue-class-component v7.0.1'

### popper.js @ 1.16.1  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/home/charge/docroot/webui/static/js/vendor.decf57524bd93cfda265.js.gz`
- Version basis: ' * @version 1.16.1' after Federico Zivolo copyright

### es6-promise @ 4.2.8  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/home/charge/docroot/webui/static/js/vendor.decf57524bd93cfda265.js.gz`
- Version basis: ' * @version   v4.2.8+1e68dce6' (stefanpenner/es6-promise)
- Also stated as: 4.2.8+1e68dce6

### moment @ 2.24.0  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/home/charge/docroot/webui/static/js/vendor.decf57524bd93cfda265.js.gz`
- Version basis: 'r.version="2.24.0"' plus moment locale modules

### jsrsasign @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `data.tar.gz!/home/charge/docroot/webui/static/js/vendor.decf57524bd93cfda265.js.gz`
- Version basis: ' * @version asn1 1.0.13 (2017-Jun-02)', ' * @since jsrsasign 2.1' (module version only)

### core-js @ 2.6.3  (third-party, static-embedded, confidence medium)
- Files: `data.tar.gz!/home/charge/docroot/webui/static/js/vendor.decf57524bd93cfda265.js.gz`
- Version basis: 't.exports={version:"2.6.3"}' (two copies) and one 'version:"2.5.7"' copy
- Also stated as: 2.5.7

### axios @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `data.tar.gz!/home/charge/docroot/webui/static/js/vendor.decf57524bd93cfda265.js.gz`
- Version basis: axios adapter code 'Request failed with status code', config.validateStatus; version not stated

### is-buffer @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `data.tar.gz!/home/charge/docroot/webui/static/js/vendor.decf57524bd93cfda265.js.gz`
- Version basis: 'Feross Aboukhadijeh <https://feross.org>' is-buffer header; version not stated

### dygraphs @ 2.2.1  (third-party, static-embedded, confidence high)
- Files: `data.tar.gz!/home/charge/docroot/webui/static/js/0.42d6c9ba75329a0b48b6.js`
- Version basis: 'D.NAME="Dygraph",D.VERSION="2.2.1"' and Dan Vanderkam license headers (0.42d6c9ba75329a0b48b6.js)

Bender/ebee own programs (charge application, tcp_proxy, dlmd, dlm-meterd, meter-cli, evmd, evm-log, pic24_*, eo_*, system_update, json-merge, hexdec, lb_reader, nor_store(d), gpio_x, fs_crawld) are the vendor entry.
OpenSSL ships in two versions (3.0.9 shared and in the application; 1.1.1k static in dlmd, dlm-meterd, mosquitto); mosquitto broker 2.0.10 and mosquitto_sub 1.6.9: one entry each with the second version as alternative.
GCC 'GCC: (GNU) 3.3.2 20031005 (Debian prerelease)' comment strings come from prebuilt startup objects and are not a component.
Board boot blobs (boot/ebee_boot.*.bin) and DTBs are vendor parts.
