# Ground truth: teltonika-rut241

- Product: Teltonika RUT241 LTE router (MediaTek MT76x8 class, MIPS 24Kc LE), RutOS RUT2M_R_00.07.24.10
- Layout: RUT2M_R_00.07.24.10_WEBUI.bin = legacy uImage 'MIPS RUTOS Linux-5.15.200' (LZMA kernel at 0x40, 0x21859b bytes) followed by squashfs 4.0 xz at 0x220000 (3183 files, 315 symlinks). RutOS is OpenWrt-based: usr/lib/opkg/info holds 464 package control files (Version, Source, License, CPE-ID) that give the versions below. Paths are relative to the squashfs root, except kernel.bin (the LZMA kernel at 0x40).

Summary: 87 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### teltonika-rutos @ 00.07.24.10  (vendor, program, confidence high)
- Files: `lib/upgrade/keep.d/vuci.sysupgrade`, `usr/lib/lua/vuci.so`, `bin/trigger_vuci_routes_reload`, `usr/lib/uhttpd_api_subscriber.so`, `lib/upgrade/keep.d/legacy`, `sbin/api`, `usr/local/bin/backup_apn_db`, `usr/sbin/datasender`, `usr/sbin/dfota`, `usr/libexec/rpcd/rpc-dfota`, `sbin/lpac`, `sbin/esim_delete_profiles` (+18 more)
- Version basis: etc/version 'RUT2M_R_00.07.24.10'; usr/lib/os-release 'NAME="RUTOS"', 'VERSION="R_00.07.24.10"'; file name RUT2M_R_00.07.24.10_WEBUI.bin; opkg packages with License 'Teltonika-closed' (gsm 7.24.10-1, mobifd 7.24.10, apn_db 7.24.10); 183 opkg packages under the vendor licence/paths (api-core, apn_db, data-sender-mod-base, data-sender-mod-deflate, data-sender-mod-format-custom, data-sender-mod-gsm, data-sender-mod-gzip, data-sender-mod-http ...)

### openwrt @ r16279-5cc0535800  (third-party, image, confidence medium)
- Files: `bin/config_generate`, `sbin/user_defaults`, `sbin/reboot`, `lib/preinit/82_setup_homedir`, `lib/preinit/10_indicate_preinit`, `sbin/perm`, `usr/lib/os-release`, `sbin/sysupgrade`, `lib/upgrade/remap.conf`, `lib/preinit/02_sysinfo`, `lib/config.d/500-generate-device-identifier`, `lib/preinit/84_set_password`
- Version basis: usr/lib/opkg/info/base-files.control 'Version: 3065-r16279-5cc0535800'; 'OpenWrt GCC 8.4.0 r16279-5cc0535800' in kernel and ELF comments; usr/lib/os-release 'ID_LIKE="lede openwrt"', 'BUILD_ID="r16279-5cc0535800"'; no OpenWrt release number stated (etc/openwrt_release absent)
- Also stated as: 3065-r16279-5cc0535800

### busybox @ 1.34.1  (third-party, program, confidence high)
- Files: `bin/busybox`, `lib/upgrade/keep.d/busybox`, `sbin/udhcpc`, `usr/sbin/untpd`
- Version basis: usr/lib/opkg/info/busybox.control 'Version: 1.34.1-126.20' (Source: package/utils/busybox; packages busybox udhcpc untpd); 'BusyBox v1.34.1 (2026-11-26 07:52:30 UTC)' in bin/busybox; 'udhcp 1.34.1' in sbin/udhcpc
- Also stated as: 1.34.1-126.20

### ca-certificates @ 20240203  (third-party, program, confidence high)
- Files: `etc/permtab.d/ca-certificates`, `etc/uci-defaults/certificates-section`, `etc/ssl/certs/ca-certificates.crt`
- Version basis: usr/lib/opkg/info/ca-bundle.control 'Version: 20240203-2' (Source: package/system/ca-certificates; packages ca-bundle)
- Also stated as: 20240203-2

### curl @ 8.22.0  (third-party, program, confidence high)
- Files: `usr/bin/curl`, `usr/lib/libcurl.so.4.8.0`
- Version basis: usr/lib/opkg/info/curl.control 'Version: 8.22.0-32.1' (Source: package/network/utils/curl; packages curl libcurl4); 'curl/8.22.0' in usr/bin/curl, 'libcurl/8.22.0' in usr/lib/libcurl.so.4.8.0
- Also stated as: 8.22.0-32.1

### davici @ 1.4  (third-party, program, confidence high)
- Files: `usr/lib/libdavici.so.0.1.0`
- Version basis: usr/lib/opkg/info/davici.control 'Version: 1.4-1' (Source: package/libs/davici; packages davici)
- Also stated as: 1.4-1

### dnsmasq @ 2.90  (third-party, program, confidence high)
- Files: `lib/upgrade/keep.d/dnsmasq`, `usr/sbin/dnsmasq`
- Version basis: usr/lib/opkg/info/dnsmasq.control 'Version: 2.90-69.3' (Source: package/network/services/dnsmasq; packages dnsmasq)
- Also stated as: 2.90-69.3

### dropbear @ 2025.89  (third-party, program, confidence high)
- Files: `lib/preinit/99_10_failsafe_dropbear`, `usr/sbin/dropbear`
- Version basis: usr/lib/opkg/info/dropbear.control 'Version: 2025.89-8' (Source: package/network/services/dropbear; packages dropbear)
- Also stated as: 2025.89-8

### ethtool @ 6.15  (third-party, program, confidence high)
- Files: `usr/sbin/ethtool`
- Version basis: usr/lib/opkg/info/ethtool.control 'Version: 6.15-3' (Source: package/network/utils/ethtool; packages ethtool); 'ethtool version 6.15' in usr/sbin/ethtool
- Also stated as: 6.15-3

### firewall @ 2022-02-17-4cd7d4f3  (third-party, program, confidence high)
- Files: `sbin/fw3`, `usr/bin/attack_prevention`
- Version basis: usr/lib/opkg/info/firewall.control 'Version: 2022-02-17-4cd7d4f3-16' (Source: package/network/config/firewall; packages firewall)
- Also stated as: 2022-02-17-4cd7d4f3-16

### fstools @ 2022-05-03-9e11b372  (third-party, program, confidence high)
- Files: `sbin/mount_root`, `sbin/jffs2reset`, `lib/libfstools.so`
- Version basis: usr/lib/opkg/info/fstools.control 'Version: 2022-05-03-9e11b372-57' (Source: package/system/fstools; packages fstools)
- Also stated as: 2022-05-03-9e11b372-57

### fwtool @ 2019-11-12-8f7fe925  (third-party, program, confidence high)
- Files: `usr/bin/fwtool`
- Version basis: usr/lib/opkg/info/fwtool.control 'Version: 2019-11-12-8f7fe925-1' (Source: package/system/fwtool; packages fwtool)
- Also stated as: 2019-11-12-8f7fe925-1

### ubox @ 2020-10-25-9ef88681  (third-party, program, confidence high)
- Files: `usr/bin/getrandom`, `sbin/logread`, `sbin/logd`, `lib/config.d/150-generate-log-services`, `lib/libvalidate.so`, `sbin/validate_data`, `sbin/kmodloader`
- Version basis: usr/lib/opkg/info/getrandom.control 'Version: 2020-10-25-9ef88681-16' (Source: package/system/ubox; packages getrandom logd ubox)
- Also stated as: 2020-10-25-9ef88681-16

### libgpiod @ 1.6.3  (third-party, program, confidence high)
- Files: `usr/bin/gpioinfo`, `usr/bin/gpiofind`, `usr/bin/gpioset`, `usr/bin/gpioget`, `usr/lib/libgpiod.so.2.2.2`
- Version basis: usr/lib/opkg/info/gpiod-tools.control 'Version: 1.6.3-1' (Source: package/libs/libgpiod; packages gpiod-tools libgpiod)
- Also stated as: 1.6.3-1

### gre @ 15  (third-party, program, confidence high)
- Files: `usr/local/usr/lib/netifd/proto/gre.sh`, `etc/uci-defaults/7.24/99-gre_zone_device`, `etc/uci-defaults/7.21/99-gre_migrate_service`
- Version basis: usr/lib/opkg/info/gre.control 'Version: 15' (Source: package/network/config/gre; packages gre)

### hostapd @ 2.12-dev  (third-party, program, confidence high)
- Files: `usr/sbin/wpad`
- Version basis: usr/lib/opkg/info/hostapd-common.control 'Version: 2.12-dev-10' (Source: package/network/services/hostapd; packages hostapd-common wpad-openssl); 'wpa_supplicant v2.12-devel' in usr/sbin/wpad
- Also stated as: 2.12-devel, 2.12, 2.12-dev-10

### iproute2 @ 5.19.0  (third-party, program, confidence high)
- Files: `usr/libexec/ip-full`
- Version basis: usr/lib/opkg/info/ip-full.control 'Version: 5.19.0-13' (Source: package/network/utils/iproute2; packages ip-full)
- Also stated as: 5.19.0-13

### iptables @ 1.8.7  (third-party, program, confidence high)
- Files: `usr/sbin/xtables-legacy-multi`, `usr/local/usr/lib/libip4tc.so.2.0.0`, `usr/local/usr/lib/libiptext4.so`, `usr/local/usr/lib/libiptext6.so`, `usr/local/usr/lib/libip6tc.so.2.0.0`, `usr/local/usr/lib/libiptext.so`, `usr/local/usr/lib/libxtables.so.12.4.0`
- Version basis: usr/lib/opkg/info/ip6tables-mod-nat.control 'Version: 1.8.7-5' (Source: package/network/utils/iptables; packages ip6tables-mod-nat ip6tables iptables-mod-conntrack-extra iptables-mod-ipopt iptables-mod-ipsec iptables libip4tc2 libip6tc2)
- Also stated as: 1.8.7-5

### ipset @ 7.6  (third-party, program, confidence high)
- Files: `usr/sbin/ipset`, `usr/lib/libipset.so.13.1.0`
- Version basis: usr/lib/opkg/info/ipset.control 'Version: 7.6-1' (Source: package/network/utils/ipset; packages ipset libipset13)
- Also stated as: 7.6-1

### iw @ 5.19  (third-party, program, confidence high)
- Files: `usr/sbin/iw`
- Version basis: usr/lib/opkg/info/iw-515.control 'Version: 5.19-1' (Source: package/network/utils/iw-515; packages iw-515)
- Also stated as: 5.19-1

### iwinfo @ 2025-02-06-9cec6b4d  (third-party, program, confidence high)
- Files: `usr/bin/iwinfo`, `usr/lib/lua/iwinfo.so`, `usr/lib/libiwinfo.so.20230701`
- Version basis: usr/lib/opkg/info/iwinfo.control 'Version: 2025-02-06-9cec6b4d-5' (Source: package/network/utils/iwinfo; packages iwinfo libiwinfo-data libiwinfo-lua libiwinfo20230701)
- Also stated as: 2025-02-06-9cec6b4d-5

### libubox @ 2024-03-29-eb9bcb64  (third-party, program, confidence high)
- Files: `usr/bin/jshn`, `lib/libblobmsg_json.so.20240329`, `lib/libjson_script.so.20240329`, `usr/lib/lua/uloop.so`, `lib/libubox.so.20240329`
- Version basis: usr/lib/opkg/info/jshn.control 'Version: 2024-03-29-eb9bcb64-2' (Source: package/libs/libubox; packages jshn libblobmsg-json20240329 libjson-script20240329 libubox-lua libubox20240329)
- Also stated as: 2024-03-29-eb9bcb64-2

### jsonfilter @ 2018-02-04-c7e938d6  (third-party, program, confidence high)
- Files: `usr/bin/jsonfilter`
- Version basis: usr/lib/opkg/info/jsonfilter.control 'Version: 2018-02-04-c7e938d6-1' (Source: package/utils/jsonfilter; packages jsonfilter)
- Also stated as: 2018-02-04-c7e938d6-1

### linux @ 5.15.200  (third-party, image, confidence high)
- Files: `kernel.bin`, `lib/modules/5.15.200`
- Version basis: 'Linux version 5.15.200 (app@runner-...) (mipsel-openwrt-linux-musl-gcc (OpenWrt GCC 8.4.0 r16279-5cc0535800) 8.4.0, GNU ld (GNU Binutils) 2.34) #0 Thu Nov 26 07:52:30 2026' in the LZMA kernel at 0x40; uImage name 'MIPS RUTOS Linux-5.15.200'; lib/modules/5.15.200, vermagic=5.15.200; opkg 'kernel' 5.15.200-1-1853fb25...
- Also stated as: 5.15.200-1-1853fb254da5ddc2e1696d0dbefc0bff

### linux-backports @ 6.5  (third-party, kernel-module, confidence high)
- Files: `lib/modules/5.15.200/cfg80211.ko`, `lib/modules/5.15.200/compat.ko`, `lib/modules/5.15.200/mac80211.ko`
- Version basis: usr/lib/opkg/info/kmod-mac80211_515.control 'Version: 5.15.200+6.5-2' (backports 6.5 built for kernel 5.15.200); lib/modules/5.15.200/mac80211.ko, cfg80211.ko, compat.ko
- Also stated as: 5.15.200+6.5-2

### mt76 @ 2023-09-18-2afc7285  (third-party, kernel-module, confidence high)
- Files: `lib/modules/5.15.200/mt76.ko`, `lib/modules/5.15.200/mt7603e.ko`, `lib/firmware/mt7628_e2.bin`
- Version basis: usr/lib/opkg/info/kmod-mt76-core_515.control 'Version: 5.15.200+2023-09-18-2afc7285-3'; lib/modules/5.15.200/mt76.ko, mt7603e.ko
- Also stated as: 5.15.200+2023-09-18-2afc7285-3

### musl @ 1.2.4  (third-party, shared-lib, confidence high)
- Files: `lib/libc.so`, `lib/ld-musl-mipsel-sf.so.1`
- Version basis: usr/lib/opkg/info/libc.control 'Version: 1.2.4-3' (Source: package/libs/toolchain); 'musl libc (mipsel-sf)' in lib/libc.so
- Also stated as: 8.4.0-3

### libcap @ 2.69  (third-party, program, confidence high)
- Files: `usr/sbin/setcap`, `usr/sbin/getcap`, `usr/sbin/getpcaps`, `usr/lib/libcap.so.2.69`
- Version basis: usr/lib/opkg/info/libcap-bin.control 'Version: 2.69-1' (Source: package/libs/libcap; packages libcap-bin libcap)
- Also stated as: 2.69-1

### c-ares @ 1.19.1  (third-party, program, confidence high)
- Files: `usr/lib/libcares.so.2.6.1`
- Version basis: usr/lib/opkg/info/libcares.control 'Version: 1.19.1-2' (Source: package/libs/c-ares; packages libcares)
- Also stated as: 1.19.1-2

### json-c @ 0.15  (third-party, program, confidence high)
- Files: `usr/lib/libjson-c.so.5.1.0`
- Version basis: usr/lib/opkg/info/libjson-c5.control 'Version: 0.15-2' (Source: package/libs/libjson-c; packages libjson-c5)
- Also stated as: 0.15-2

### lzo @ 2.10  (third-party, program, confidence high)
- Files: `usr/lib/liblzo2.so.2.0.0`
- Version basis: usr/lib/opkg/info/liblzo2.control 'Version: 2.10-4' (Source: package/libs/lzo; packages liblzo2)
- Also stated as: 2.10-4

### libmnl @ 1.0.4  (third-party, program, confidence high)
- Files: `usr/lib/libmnl.so.0.2.0`
- Version basis: usr/lib/opkg/info/libmnl0.control 'Version: 1.0.4-2' (Source: package/libs/libmnl; packages libmnl0)
- Also stated as: 1.0.4-2

### mosquitto @ 2.0.21  (third-party, program, confidence high)
- Files: `usr/lib/libmosquitto.so.1`
- Version basis: usr/lib/opkg/info/libmosquitto-ssl.control 'Version: 2.0.21-4' (Source: package/network/services/mosquitto; packages libmosquitto-ssl)
- Also stated as: 2.0.21-4

### libnetfilter-conntrack @ 1.0.8  (third-party, program, confidence high)
- Files: `usr/lib/libnetfilter_conntrack.so.3.7.0`
- Version basis: usr/lib/opkg/info/libnetfilter-conntrack3.control 'Version: 1.0.8-1' (Source: package/libs/libnetfilter-conntrack; packages libnetfilter-conntrack3)
- Also stated as: 1.0.8-1

### libnfnetlink @ 1.0.1  (third-party, program, confidence high)
- Files: `usr/lib/libnfnetlink.so.0.2.0`
- Version basis: usr/lib/opkg/info/libnfnetlink0.control 'Version: 1.0.1-4' (Source: package/libs/libnfnetlink; packages libnfnetlink0)
- Also stated as: 1.0.1-4

### libnftnl @ 1.2.5  (third-party, program, confidence high)
- Files: `usr/lib/libnftnl.so.11.6.0`
- Version basis: usr/lib/opkg/info/libnftnl11.control 'Version: 1.2.5-5' (Source: package/libs/libnftnl; packages libnftnl11)
- Also stated as: 1.2.5-5

### nghttp2 @ 1.43.0  (third-party, program, confidence high)
- Files: `usr/lib/libnghttp2.so.14.20.1`
- Version basis: usr/lib/opkg/info/libnghttp2-14.control 'Version: 1.43.0-1' (Source: package/libs/nghttp2; packages libnghttp2-14)
- Also stated as: 1.43.0-1

### libnl @ 3.9.0  (third-party, program, confidence high)
- Files: `usr/lib/libnl-3.so.200.26.0`, `usr/lib/libnl-genl-3.so.200.26.0`
- Version basis: usr/lib/opkg/info/libnl-core200.control 'Version: 3.9.0-1' (Source: package/libs/libnl; packages libnl-core200 libnl-genl200)
- Also stated as: 3.9.0-1

### libnl-tiny @ 2023-04-02-11b7c5f0  (third-party, program, confidence high)
- Files: `usr/lib/libnl-tiny.so`
- Version basis: usr/lib/opkg/info/libnl-tiny2023-04-02.control 'Version: 2023-04-02-11b7c5f0-1' (Source: package/libs/libnl-tiny; packages libnl-tiny2023-04-02)
- Also stated as: 2023-04-02-11b7c5f0-1

### openssl @ 3.5.9  (third-party, program, confidence high)
- Files: `usr/lib/ossl-modules/legacy.so`, `usr/lib/libssl.so.3`, `usr/lib/libcrypto.so.3`, `usr/bin/openssl`
- Version basis: usr/lib/opkg/info/libopenssl-conf.control 'Version: 3.5.9-6' (Source: package/libs/openssl; packages libopenssl-conf libopenssl-legacy libopenssl3 openssl-util); 'OpenSSL 3.5.9 29 Sep 2026' in usr/lib/libcrypto.so.3, usr/bin/openssl
- Also stated as: 3.5.9-6

### pcre2 @ 10.37  (third-party, program, confidence high)
- Files: `usr/lib/libpcre2-8.so.0.10.2`, `usr/lib/libpcre2-posix.so.3.0.0`
- Version basis: usr/lib/opkg/info/libpcre2.control 'Version: 10.37-6' (Source: package/libs/pcre2; packages libpcre2); '10.37 2021-05-26' in usr/lib/libpcre2-8.so.0.10.2
- Also stated as: 10.37-6

### sqlite @ 3.50.4  (third-party, program, confidence high)
- Files: `usr/lib/libsqlite3.so.3.50.4`
- Version basis: usr/lib/opkg/info/libsqlite3-0.control 'Version: 3.50.4-3' (Source: package/libs/sqlite3; packages libsqlite3-0); source id '2025-07-30 19:33:53 4d8adfb30e03...' in usr/lib/libsqlite3.so.3.50.4
- Also stated as: 3500400, 3.50.4-3

### ubus @ 2025-10-19-6fdf7a97  (third-party, program, confidence high)
- Files: `usr/lib/lua/ubus.so`, `lib/libubus.so.20251019`, `bin/ubus`, `sbin/ubusd`
- Version basis: usr/lib/opkg/info/libubus-lua.control 'Version: 2025-10-19-6fdf7a97-2' (Source: package/system/ubus; packages libubus-lua libubus20251019 ubus ubusd)
- Also stated as: 2025-10-19-6fdf7a97-2

### uci @ 2021-10-22-f84f49f0  (third-party, program, confidence high)
- Files: `usr/lib/lua/uci.so`, `lib/libuci.so`, `sbin/uci`
- Version basis: usr/lib/opkg/info/libuci-lua.control 'Version: 2021-10-22-f84f49f0-24-24' (Source: package/system/uci; packages libuci-lua libuci20130104 uci)
- Also stated as: 2021-10-22-f84f49f0-24-24

### uclient @ 2021-05-15-6a6011df  (third-party, program, confidence high)
- Files: `usr/lib/libuclient.so`, `bin/uclient-fetch`
- Version basis: usr/lib/opkg/info/libuclient20201210.control 'Version: 2021-05-15-6a6011df-2' (Source: package/libs/uclient; packages libuclient20201210 uclient-fetch)
- Also stated as: 2021-05-15-6a6011df-2

### ucode @ 2023-06-06-c7d84aae  (third-party, program, confidence high)
- Files: `usr/lib/libucode.so.20220812`, `usr/lib/ucode/fs.so`, `usr/lib/ucode/nl80211.so`, `usr/lib/ucode/rtnl.so`, `usr/lib/ucode/ubus.so`, `usr/lib/ucode/uloop.so`, `usr/bin/ucode`
- Version basis: usr/lib/opkg/info/libucode20220812.control 'Version: 2023-06-06-c7d84aae-2' (Source: package/utils/ucode; packages libucode20220812 ucode-mod-fs ucode-mod-nl80211 ucode-mod-rtnl ucode-mod-ubus ucode-mod-uloop ucode)
- Also stated as: 2023-06-06-c7d84aae-2

### ustream-ssl @ 2026-03-01-99f1c0db  (third-party, program, confidence high)
- Files: `lib/libustream-ssl.so`
- Version basis: usr/lib/opkg/info/libustream-openssl20201210.control 'Version: 2026-03-01-99f1c0db-1' (Source: package/libs/ustream-ssl; packages libustream-openssl20201210)
- Also stated as: 2026-03-01-99f1c0db-1

### lua-lsqlite3 @ 0.9.5  (third-party, program, confidence high)
- Files: `usr/lib/lua/lsqlite3.so`
- Version basis: usr/lib/opkg/info/lsqlite3.control 'Version: 0.9.5-1' (Source: package/lang/lua/lua-lsqlite3; packages lsqlite3)
- Also stated as: 0.9.5-1

### luajit @ 2.1.2025.05.29  (third-party, program, confidence high)
- Files: `usr/bin/luajit`, `usr/lib/libluajit-5.1.so.2.1.ROLLING`
- Version basis: usr/lib/opkg/info/luajit2.control 'Version: 2.1.2025.05.29-2' (Source: package/lang/luajit2; packages luajit2)
- Also stated as: 2.1.2025.05.29-2

### luasec @ 0.9  (third-party, program, confidence high)
- Files: `usr/lib/lua/ssl.so`
- Version basis: usr/lib/opkg/info/luasec.control 'Version: 0.9-1' (Source: package/lang/lua/luasec; packages luasec)
- Also stated as: 0.9-1

### luasocket @ 2019-04-21-733af884  (third-party, program, confidence high)
- Files: `usr/lib/lua/socket-3.0-rc1.so`, `usr/lib/lua/socket/unix.so`, `usr/lib/lua/mime-1.0.3.so`
- Version basis: usr/lib/opkg/info/luasocket.control 'Version: 2019-04-21-733af884-2' (Source: package/lang/lua/luasocket; packages luasocket)
- Also stated as: 2019-04-21-733af884-2

### luci-lib-ip @ 2026-04-07  (third-party, program, confidence high)
- Files: `usr/lib/lua/luci/ip.so`
- Version basis: usr/lib/opkg/info/luci-lib-ip.control 'Version: 2026-04-07' (Source: package/lang/lua/luci-lib-ip; packages luci-lib-ip)

### luci-lib-jsonc @ 2026-05-22  (third-party, program, confidence high)
- Files: `usr/lib/lua/luci/jsonc.so`
- Version basis: usr/lib/opkg/info/luci-lib-jsonc.control 'Version: 2026-05-22' (Source: package/lang/lua/luci-lib-jsonc; packages luci-lib-jsonc)

### luci-lib-nixio @ 2026-04-07  (third-party, program, confidence high)
- Files: `usr/lib/lua/nixio.so`
- Version basis: usr/lib/opkg/info/luci-lib-nixio.control 'Version: 2026-04-07' (Source: package/lang/lua/luci-lib-nixio; packages luci-lib-nixio)

### minizip @ 4.0.7  (third-party, program, confidence high)
- Files: `usr/bin/minizip`
- Version basis: usr/lib/opkg/info/minizip.control 'Version: 4.0.7-2' (Source: package/utils/minizip; packages minizip)
- Also stated as: 4.0.7-2

### mtd @ 27  (third-party, program, confidence high)
- Files: `sbin/mtd`
- Version basis: usr/lib/opkg/info/mtd.control 'Version: 27' (Source: package/system/mtd; packages mtd)

### mwan3 @ 2.10.12  (third-party, program, confidence high)
- Files: `usr/local/usr/lib/mwan3/libwrap_mwan3_sockopt.so.1.0`, `usr/local/usr/sbin/mwan3`, `usr/local/usr/sbin/mwan3track`, `usr/local/usr/sbin/mwan3rtmon`, `usr/local/usr/libexec/rpcd/mwan3`
- Version basis: usr/lib/opkg/info/mwan3.control 'Version: 2.10.12-20' (Source: package/network/services/mwan3; packages mwan3)
- Also stated as: 2.10.12-20

### netifd @ 2025-05-23-7901e66c  (third-party, program, confidence high)
- Files: `lib/netifd/dhcp.script`, `sbin/wan_info`, `lib/upgrade/keep.d/netifd`, `sbin/netifd`, `sbin/devstatus`, `lib/network/300-setup-network`, `usr/libexec/rpcd/wan_info`, `sbin/ifstatus`, `sbin/ifup`, `lib/config.d/300-setup-network`
- Version basis: usr/lib/opkg/info/netifd.control 'Version: 2025-05-23-7901e66c-9' (Source: package/network/config/netifd; packages netifd)
- Also stated as: 2025-05-23-7901e66c-9

### ntpclient @ 2026-06-04  (third-party, program, confidence high)
- Files: `usr/sbin/ntpclient`
- Version basis: usr/lib/opkg/info/ntpclient.control 'Version: 2026-06-04-1' (Source: package/teltonika/ntpclient; packages ntpclient)
- Also stated as: 2026-06-04-1

### odhcp6c @ 2021-01-09-53f07e90  (third-party, program, confidence high)
- Files: `lib/netifd/dhcpv6.script`, `usr/sbin/odhcp6c`
- Version basis: usr/lib/opkg/info/odhcp6c.control 'Version: 2021-01-09-53f07e90-16' (Source: package/network/ipv6/odhcp6c; packages odhcp6c)
- Also stated as: 2021-01-09-53f07e90-16

### odhcpd @ 2021-07-18-bc9d317f  (third-party, program, confidence high)
- Files: `usr/sbin/odhcpd`, `usr/sbin/odhcpd-update`
- Version basis: usr/lib/opkg/info/odhcpd-ipv6only.control 'Version: 2021-07-18-bc9d317f-20.3' (Source: package/network/services/odhcpd; packages odhcpd-ipv6only)
- Also stated as: 2021-07-18-bc9d317f-20.3

### openssh @ 9.6p1  (third-party, program, confidence high)
- Files: `usr/lib/sftp-server`
- Version basis: usr/lib/opkg/info/openssh-sftp-server.control 'Version: 9.6p1-1' (Source: package/network/services/openssh; packages openssh-sftp-server)
- Also stated as: 9.6p1-1

### openvpn @ 2.6.22  (third-party, program, confidence high)
- Files: `usr/sbin/openvpn`, `usr/libexec/openvpn-hotplug`
- Version basis: usr/lib/opkg/info/openvpn-openssl.control 'Version: 2.6.22-25' (Source: package/network/services/openvpn; packages openvpn-openssl); 'OpenVPN 2.6.22' in usr/sbin/openvpn
- Also stated as: 2.6.22-25

### openwrt-keyring @ 2021-02-20-49283916  (third-party, program, confidence high)
- Files: `etc/opkg/keys/2f8b0b98e08306bf`
- Version basis: usr/lib/opkg/info/openwrt-keyring.control 'Version: 2021-02-20-49283916-2' (Source: package/system/openwrt-keyring; packages openwrt-keyring)
- Also stated as: 2021-02-20-49283916-2

### opkg @ 2021-06-13-1bf042dd  (third-party, program, confidence high)
- Files: `lib/upgrade/keep.d/opkg`, `bin/opkg`, `usr/sbin/opkg-key`, `sbin/opkg-cleanup`
- Version basis: usr/lib/opkg/info/opkg.control 'Version: 2021-06-13-1bf042dd-5' (Source: package/system/opkg; packages opkg)
- Also stated as: 2021-06-13-1bf042dd-5

### ppp @ 2.4.9  (third-party, program, confidence high)
- Files: `usr/lib/pppd/2.4.9/pppoe.so`, `usr/lib/pppd/2.4.9/pppol2tp.so`, `usr/lib/pppd/2.4.9/pptp.so`, `lib/upgrade/keep.d/ppp`, `usr/sbin/pppd`, `usr/libexec/rpcd/ip`, `lib/netifd/ppp-up`, `lib/netifd/ppp-down`, `lib/netifd/ppp6-up`
- Version basis: usr/lib/opkg/info/ppp-mod-pppoe.control 'Version: 2.4.9.git-2021-01-04-19' (Source: package/network/services/ppp; packages ppp-mod-pppoe ppp-mod-pppol2tp ppp-mod-pptp ppp)
- Also stated as: 2.4.9.git-2021-01-04, 2.4.9.git-2021-01-04-19

### pptpd @ 1.4.0  (third-party, program, confidence high)
- Files: `usr/sbin/pptpd`, `usr/sbin/pptpctrl`, `usr/lib/pptpd/pptpd-logwtmp.so`, `usr/sbin/bcrelay`
- Version basis: usr/lib/opkg/info/pptpd.control 'Version: 1.4.0-17' (Source: package/network/services/pptpd; packages pptpd)
- Also stated as: 1.4.0-17

### procd @ 2021-02-23-37eed131  (third-party, program, confidence high)
- Files: `sbin/init`, `sbin/askfirst`, `sbin/procd`, `lib/libsetlbf.so`, `sbin/udevtrigger`, `sbin/upgraded`, `sbin/reload_config`
- Version basis: usr/lib/opkg/info/procd-init.control 'Version: 2021-02-23-37eed131-58.4' (Source: package/system/procd; packages procd-init procd)
- Also stated as: 2021-02-23-37eed131-58.4

### resolveip @ 2  (third-party, program, confidence high)
- Files: `usr/bin/resolveip`
- Version basis: usr/lib/opkg/info/resolveip.control 'Version: 2' (Source: package/network/utils/resolveip; packages resolveip)

### rpcd @ 2026-09-14  (third-party, program, confidence high)
- Files: `usr/lib/rpcd/file.so`, `usr/lib/rpcd/iwinfo.so`, `usr/lib/rpcd/rc.so`, `usr/lib/rpcd/rpcsys.so`, `usr/lib/rpcd/uci.so`, `lib/upgrade/keep.d/rpcd`, `usr/libexec/rpcd/integrity`, `usr/libexec/rpcd/lan_info`, `usr/libexec/rpcd/rpc-sys-ext`, `sbin/rpcd`, `usr/sbin/session`
- Version basis: usr/lib/opkg/info/rpcd-mod-file.control 'Version: 2026-09-14-1' (Source: package/system/rpcd; packages rpcd-mod-file rpcd-mod-iwinfo rpcd-mod-rc rpcd-mod-rpcsys rpcd-mod-uci rpcd session)
- Also stated as: 2026-09-14-1

### rpcd-mod-rrdns @ 2025-03-25  (third-party, program, confidence high)
- Files: `usr/lib/rpcd/rrdns.so`
- Version basis: usr/lib/opkg/info/rpcd-mod-rrdns.control 'Version: 2025-03-25' (Source: package/libs/rpcd-mod-rrdns; packages rpcd-mod-rrdns)

### shellinabox @ 2026-09-02  (third-party, program, confidence high)
- Files: `usr/lib/uhttpd_cli.so`
- Version basis: usr/lib/opkg/info/shellinabox.control 'Version: 2026-09-02-6' (Source: package/teltonika/shellinabox; packages shellinabox)
- Also stated as: 2026-09-02-6

### strongswan @ 5.9.14  (third-party, program, confidence high)
- Files: `usr/lib/ipsec/libcharon.so.0.0.0`, `usr/lib/ipsec/charon`, `usr/local/usr/lib/ipsec/plugins/libstrongswan-connmark.so`, `usr/local/usr/lib/ipsec/plugins/libstrongswan-constraints.so`, `usr/local/usr/lib/ipsec/plugins/libstrongswan-eap-identity.so`, `usr/local/usr/lib/ipsec/plugins/libstrongswan-eap-mschapv2.so`, `usr/local/usr/lib/ipsec/plugins/libstrongswan-kernel-netlink.so`, `usr/local/usr/lib/ipsec/plugins/libstrongswan-md4.so`, `usr/local/usr/lib/ipsec/plugins/libstrongswan-mgf1.so`, `usr/local/usr/lib/ipsec/plugins/libstrongswan-nonce.so`, `usr/local/usr/lib/ipsec/plugins/libstrongswan-openssl.so`, `usr/local/usr/lib/ipsec/plugins/libstrongswan-pem.so`
- Version basis: usr/lib/opkg/info/strongswan5-charon.control 'Version: 5.9.14-3' (Source: package/network/services/strongswan5; packages strongswan5-charon strongswan5-minimal strongswan5-mod-connmark strongswan5-mod-constraints strongswan5-mod-eap-identity strongswan5-mod-eap-mschapv2 strongswan5-mod-kernel-netlink strongswan5-mod-md4); 'strongSwan 5.9.14' in usr/lib/ipsec/charon
- Also stated as: 5.9.14-3

### swanmon @ 0.3  (third-party, program, confidence high)
- Files: `usr/sbin/swanmon`
- Version basis: usr/lib/opkg/info/swanmon.control 'Version: 0.3-3' (Source: package/network/utils/swanmon; packages swanmon)
- Also stated as: 0.3-3

### swconfig @ 17  (third-party, program, confidence high)
- Files: `sbin/swconfig`
- Version basis: usr/lib/opkg/info/swconfig.control 'Version: 17' (Source: package/network/config/swconfig; packages swconfig)

### uhttpd @ 2021-03-21-15346de8  (third-party, program, confidence high)
- Files: `usr/lib/uhttpd_lua.so`, `usr/sbin/generate_uhttpd_certificates`, `usr/sbin/uhttpd`
- Version basis: usr/lib/opkg/info/uhttpd-mod-lua.control 'Version: 2021-03-21-15346de8-24' (Source: package/network/services/uhttpd; packages uhttpd-mod-lua uhttpd)
- Also stated as: 2021-03-21-15346de8-24

### uqmi @ 7.18  (third-party, program, confidence high)
- Files: `lib/netifd/dhcp_mobile.script`, `sbin/uqmi`, `usr/bin/qmuxtrack`
- Version basis: usr/lib/opkg/info/uqmi.control 'Version: 7.18-2' (Source: package/teltonika/uqmi; packages uqmi)
- Also stated as: 7.18-2

### urandom-seed @ 3  (third-party, program, confidence high)
- Files: `lib/preinit/81_urandom_seed`, `sbin/urandom_seed`
- Version basis: usr/lib/opkg/info/urandom-seed.control 'Version: 3' (Source: package/system/urandom-seed; packages urandom-seed)

### urngd @ 2020-01-21-c7f7b6b6  (third-party, program, confidence high)
- Files: `sbin/urngd`
- Version basis: usr/lib/opkg/info/urngd.control 'Version: 2020-01-21-c7f7b6b6-1' (Source: package/system/urngd; packages urngd)
- Also stated as: 2020-01-21-c7f7b6b6-1

### usign @ 2020-05-23-f1f65026  (third-party, program, confidence high)
- Files: `usr/bin/usign`
- Version basis: usr/lib/opkg/info/usign.control 'Version: 2020-05-23-f1f65026-1' (Source: package/system/usign; packages usign)
- Also stated as: 2020-05-23-f1f65026-1

### wifi-scripts @ 1.0  (third-party, program, confidence high)
- Files: `sbin/wifi`
- Version basis: usr/lib/opkg/info/wifi-scripts.control 'Version: 1.0-8' (Source: package/network/config/wifi-scripts; packages wifi-scripts)
- Also stated as: 1.0-8

### wireguard-tools @ 1.0.20210223  (third-party, program, confidence high)
- Files: `usr/bin/wg`, `usr/bin/wireguard_watchdog`
- Version basis: usr/lib/opkg/info/wireguard-tools.control 'Version: 1.0.20210223-12' (Source: package/network/utils/wireguard-tools; packages wireguard-tools)
- Also stated as: 1.0.20210223-12

### wireless-regdb @ 2026.05.30  (third-party, program, confidence high)
- Files: `lib/firmware/regulatory.db`
- Version basis: usr/lib/opkg/info/wireless-regdb.control 'Version: 2026.05.30-1' (Source: package/firmware/wireless-regdb; packages wireless-regdb)
- Also stated as: 2026.05.30-1

### wwan @ 2019-04-29  (third-party, program, confidence high)
- Files: `lib/netifd/wwan_up.sh`, `usr/local/usr/lib/netifd/proto/wwan.sh`, `lib/functions/modem.sh`
- Version basis: usr/lib/opkg/info/wwan.control 'Version: 2019-04-29-8' (Source: package/network/utils/wwan; packages wwan)
- Also stated as: 2019-04-29-8

### xfrm @ 4  (third-party, program, confidence high)
- Files: `usr/local/usr/lib/netifd/proto/xfrm.sh`
- Version basis: usr/lib/opkg/info/xfrm.control 'Version: 4' (Source: package/network/config/xfrm; packages xfrm)

### xl2tpd @ 1.3.16  (third-party, program, confidence high)
- Files: `lib/netifd/l2tp-down`, `usr/sbin/xl2tpd`, `lib/netifd/l2tp-up`, `usr/sbin/xl2tpd-control`
- Version basis: usr/lib/opkg/info/xl2tpd.control 'Version: 1.3.16-24' (Source: package/network/services/xl2tpd; packages xl2tpd)
- Also stated as: 1.3.16-24

### zlib @ 1.2.11  (third-party, program, confidence high)
- Files: `usr/lib/libz.so.1.2.11`
- Version basis: usr/lib/opkg/info/zlib.control 'Version: 1.2.11-4' (Source: package/libs/zlib; packages zlib); 'deflate 1.2.11 Copyright 1995-2017 Jean-loup Gailly and Mark Adler' in usr/lib/libz.so.1.2.11
- Also stated as: 1.2.11-4

### gcc @ 8.4.0  (third-party, shared-lib, confidence high)
- Files: `lib/libgcc_s.so.1`, `lib/libatomic.so.1`
- Version basis: usr/lib/opkg/info/libgcc.control 'Version: 8.4.0-3' (Source: package/libs/toolchain); 'GCC: (OpenWrt GCC 8.4.0 r16279-5cc0535800) 8.4.0' comments

Built from the opkg database in the image (usr/lib/opkg/info/*.control) and cross-checked against binary banners (BusyBox, curl, OpenSSL, strongSwan, OpenVPN, ethtool, zlib, pcre2, SQLite, wpa_supplicant, Linux). Package release suffixes ('-126.20') are dropped from the version and kept as an alternative. Kernel-module packages are folded into linux. Teltonika's own packages (License 'Teltonika-closed' / 'Teltonika-nda-source', vuci web UI, libtlt-*, mnfinfo, modems) form the vendor entry.
uboot-ath79 4.9 is listed in the opkg database but installs no file into the image; it is left out. The SoC (MT7628/MT7688 family) is inferred from the kernel's ralink/MT76x8 strings and the mt7603 Wi-Fi driver.
