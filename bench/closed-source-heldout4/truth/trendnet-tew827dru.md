# Ground truth: trendnet-tew827dru

- Product: TRENDnet TEW-827DRU v2.0R AC2600 Wi-Fi router (MediaTek MT7621 + MT7615, MIPS 1004Kc), firmware 2.11B01
- Layout: FW_TEW-827DRU_v2(2.11B01).zip holds TEW827DRU_FW211B01.bin (+ release notes, PDF). The .bin is a legacy uImage 'MIPS OpenWrt Linux-3.10' (LZMA kernel at 0x40, 8325568 bytes unpacked; header size covers the whole image) followed by squashfs 4.0 xz at 0x330000 (block 256 KiB, 2207 files, 529 symlinks). Rootfs is a Qualcomm QSDK/OpenWrt 12.09-rc1 tree with a MediaTek SDK kernel; usr/lib/opkg holds 190 package control/list files with versions. Paths are relative to the squashfs root, except TEW827DRU_FW211B01.bin#0x40 (the LZMA kernel).
- Scan target: TEW827DRU_FW211B01.bin (inner image of the downloaded zip)
- Versions from usr/lib/opkg/info/*.control cross-checked with binary banners; opkg release suffixes kept as version_alternatives.
- Cameo (ODM) own-feed packages, kmod-cameo-* modules and the TRENDnet web UI form the vendor entry.
- Not assessed: contents of the UPX-packed usr/trl-client/trl-client (no stdlib unpacker); unversioned small JS helpers written for the UI.

Summary: 101 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### trendnet-tew827dru-firmware @ 2.11B01  (vendor, program, confidence high)
- Files: `sbin/autofw`, `sbin/reg_read`, `sbin/bulkagent`, `usr/lib/libbulk.so`, `bin/log_awk`, `bin/vpn_st`, `bin/cli`, `sbin/ip6d`, `sbin/mtk_led`, `usr/lib/libvct.so`, `usr/lib/libxmo.so`, `bin/llmnr`, `sbin/mldc`, `sbin/mldproxy`, `sbin/ping_watchdog`, `sbin/cameo-schedule`, `usr/lib/libproject.so`, `usr/lib/libipv6.so`, `usr/lib/libsutil.so`, `sbin/cameo_sysupgrade`, `usr/sbin/set_vlan`, `bin/nmbd`, `lib/modules/3.10.14+/ipt_FORBID.ko`, `lib/modules/3.10.14+/ipt_PORTTRIGGER.ko`, `lib/modules/3.10.14+/ipt_weburl.ko`, `etc/hotplug.d/iface/80-autofw`, `etc/config/autofw`, `etc/bulk/mac_count`, `www/eap/login.cgi`, `www/cgi/ssi`, `www/dlcfg.cgi`, `www/eap/eap_info.cgi`, `www/eap/profile.cgi`, `www/seama.cgi`, `www/eap/eap_statistic.cgi`, `www/fwupload.cgi`, `etc/init.d/ipv6_sysctl`, `etc/init.d/ip6d_ctl`, `etc/init.d/mtk_led`, `etc/init.d/llmnr_script`, `etc/config/cameo`, `www/index.asp`, `www/apply.cgi`, `www/adm_upload_firmware.asp`, `bin/bulkcommand.sh`, `sbin/gen_dut_info.sh`, `usr/lib/iptables/libipt_FORBID.so`, `usr/lib/iptables/libipt_PORTTRIGGER.so`, `usr/lib/iptables/libipt_weburl.so`, `www/public_tew.js`, `www/js/general.js`
- Version basis: etc/config/cameo 'option fw_version_build '2.11B01'', 'option model_name 'TEW-827DRU'', 'option hw_version 'V2.0R''; TRENDnet Release Notes.txt 'Firmware Version: 2.11B01'; image name TEW827DRU_FW211B01.bin; written by the ODM Cameo Communications (opkg Source cameo/feeds/own/*: 21 packages, cameo-cgi web UI, kmod-cameo-* netfilter modules, bulk/mp test tools, *.asp/*.cgi pages under www)

### openwrt @ 12.09-rc1  (third-party, image, confidence medium)
- Files: `etc/openwrt_version`, `etc/openwrt_release`, `etc/banner`, `sbin/sound`, `lib/firstboot/99_10_no_fo_cleanup`, `lib/ramips.sh`, `lib/firstboot/50_pivot`, `sbin/mount_root`, `lib/firstboot/30_reset_copy_rom`, `lib/upgrade/platform.sh`, `lib/preinit/70_initramfs_test`, `lib/preinit/50_choose_console`
- Version basis: usr/lib/opkg/info/base-files.control 'Version: 117-r40021' (Source: package/base-files); usr/lib/opkg/info/block-mount.control 'Version: 0.2.0-9' (Source: package/block-mount); usr/lib/opkg/info/mtd.control 'Version: 18.1' (Source: package/mtd); etc/openwrt_version '12.09-rc1'; base-files Version '117-r40021' (OpenWrt svn r40021); Qualcomm QSDK tree (qca/feeds) on MediaTek SDK kernel; block-mount 0.2.0, mtd 18.1, maccalc, resolveip are OpenWrt package-tree utilities folded here

### linux @ 3.10.14  (third-party, kernel, confidence high)
- Files: `TEW827DRU_FW211B01.bin#0x40`, `lib/modules/3.10.14+/ip6_tables.ko`, `lib/modules/3.10.14+/nf_conntrack_ipv6.ko`, `lib/modules/3.10.14+/ntfs.ko`, `lib/modules/3.10.14+/tun.ko`, `lib/modules/3.10.14+/ip_gre.ko`, `lib/modules/3.10.14+/xt_layer7.ko`, `lib/modules/3.10.14+/ip_set.ko`, `lib/modules/3.10.14+/ppp_async.ko`, `lib/modules/3.10.14+/sch_htb.ko`
- Version basis: usr/lib/opkg/info/kernel.control 'Version: 3.10-1-a8e159d4be2b7153af1d3bd025f05be1' (Source: package/kernel); usr/lib/opkg/info/kmod-crypto-aes.control 'Version: 3.10-1' (Source: package/kernel); usr/lib/opkg/info/kmod-crypto-arc4.control 'Version: 3.10-1' (Source: package/kernel); 'Linux version 3.10.14+ (sth@e7f3ad921601) (gcc version 4.6.3 (Buildroot 2012.11.1) ) #2 SMP Mon Feb 26 07:24:58 UTC 2024' in the LZMA kernel at TEW827DRU_FW211B01.bin#0x40 (uImage 'MIPS OpenWrt Linux-3.10'); vermagic=3.10.14+ SMP mod_unload MIPS32_R2 in lib/modules/3.10.14+/*.ko; kernel source path /root/827v2/qsdk/mtk/linux-3.10.14 (MediaTek MT7621 SDK kernel)

### uclibc @ 0.9.33.2  (third-party, shared-library, confidence high)
- Files: `lib/libuClibc-0.9.33.2.so`, `lib/ld-uClibc-0.9.33.2.so`, `lib/libpthread-0.9.33.2.so`, `lib/librt-0.9.33.2.so`, `lib/libm-0.9.33.2.so`, `lib/libdl-0.9.33.2.so`, `lib/libcrypt-0.9.33.2.so`, `lib/libresolv-0.9.33.2.so`
- Version basis: usr/lib/opkg/info/libc.control 'Version: -1' (Source: package/toolchain); usr/lib/opkg/info/libpthread.control 'Version: -1' (Source: package/toolchain); usr/lib/opkg/info/librt.control 'Version: -1' (Source: package/toolchain); file names lib/ld-uClibc-0.9.33.2.so, lib/libuClibc-0.9.33.2.so (libc.so.0 -> libuClibc-0.9.33.2.so); opkg libc Version '-1' gives none

### gcc @ 4.6.3  (third-party, shared-library, confidence medium)
- Files: `lib/libgcc_s.so.1`
- Version basis: usr/lib/opkg/info/libgcc.control 'Version: -1' (Source: package/toolchain); 'GCC: (Buildroot 2012.11.1) 4.6.3' in usr/lib/libreadline.so.5.2 / libhistory.so.5.2; kernel built with 'gcc version 4.6.3 (Buildroot 2012.11.1)'; libgcc_s.so.1 itself has no version (opkg libgcc Version '-1')

### busybox @ 1.19.4  (third-party, program, confidence high)
- Files: `bin/busybox`, `etc/init.d/cron`, `etc/init.d/telnet`
- Version basis: usr/lib/opkg/info/busybox.control 'Version: 1.19.4-6' (Source: package/busybox); 'BusyBox v1.19.4 (2023-03-01 03:01:26 UTC)' and 'udhcp 1.19.4' in bin/busybox

### ca-certificates @ 20180409  (third-party, data, confidence high)
- Files: `etc/ssl/certs/ca-certificates.crt`, `etc/ssl/certs/Deutsche_Telekom_Root_CA_2.crt`, `etc/ssl/certs/TeliaSonera_Root_CA_v1.crt`, `etc/ssl/certs/SecureTrust_CA.crt`
- Version basis: usr/lib/opkg/info/ca-bundle.control 'Version: 20180409' (Source: package/ca-certificates); usr/lib/opkg/info/ca-certificates.control 'Version: 20180409' (Source: package/ca-certificates)

### avahi @ 0.6.31  (third-party, program, confidence high)
- Files: `usr/sbin/avahi-daemon`, `usr/lib/libavahi-core.so.7.0.2`, `usr/lib/libavahi-common.so.3.5.3`, `etc/init.d/avahi-daemon`, `etc/avahi/avahi-daemon.conf`, `etc/avahi/services/http.service`, `etc/avahi/services/ssh.service`
- Version basis: usr/lib/opkg/info/avahi-daemon.control 'Version: 0.6.31-5' (Source: qca/feeds/packages/libs/avahi); usr/lib/opkg/info/libavahi.control 'Version: 0.6.31-5' (Source: qca/feeds/packages/libs/avahi); SONAMEs libavahi-core.so.7.0.2, libavahi-common.so.3.5.3

### howl @ 1.0.0  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libhowl.so.0.0.0`, `usr/lib/libmDNSResponder.so.0.0.0`
- Version basis: usr/lib/opkg/info/libhowl.control 'Version: 1.0.0-4' (Source: qca/feeds/packages/libs/howl); usr/lib/libhowl.so.0.0.0 and libmDNSResponder.so.0.0.0 (howl mDNS compat libraries)

### util-linux @ 2.21.2  (third-party, program, confidence high)
- Files: `sbin/blkid`, `usr/lib/libblkid.so.1.1.0`, `usr/lib/libuuid.so.1.3.0`, `sbin/swaplabel`, `sbin/swapon`, `sbin/mkswap`
- Version basis: usr/lib/opkg/info/blkid.control 'Version: 2.21.2-1' (Source: package/util-linux); usr/lib/opkg/info/libblkid.control 'Version: 2.21.2-1' (Source: package/util-linux); usr/lib/opkg/info/libuuid.control 'Version: 2.21.2-1' (Source: package/util-linux); 'util-linux 2.21.2' in sbin/blkid, sbin/mkswap, sbin/swapon

### curl @ 7.29.0  (third-party, program, confidence high)
- Files: `usr/bin/curl`, `usr/lib/libcurl.so.4.3.0`
- Version basis: usr/lib/opkg/info/curl.control 'Version: 7.29.0-1' (Source: qca/feeds/packages/libs/curl); usr/lib/opkg/info/libcurl.control 'Version: 7.29.0-1' (Source: qca/feeds/packages/libs/curl); 'curl 7.29.0 (' in usr/bin/curl; 'libcurl/7.29.0' in usr/lib/libcurl.so.4.3.0

### ddns-scripts @ 1.0.0  (third-party, script, confidence high)
- Files: `usr/lib/ddns/url_escape.sed`, `usr/lib/ddns/dynamic_dns_updater.sh`, `usr/lib/ddns/services`, `usr/lib/ddns/dynamic_dns_functions.sh`, `etc/config/ddns`
- Version basis: usr/lib/opkg/info/ddns-scripts.control 'Version: 1.0.0-21' (Source: qca/feeds/packages/net/ddns-scripts)

### dnsmasq @ 2.78  (third-party, program, confidence high)
- Files: `usr/sbin/dnsmasq`, `etc/dnsmasq.conf`, `etc/hotplug.d/iface/25-dnsmasq`, `etc/config/dhcp`, `etc/init.d/dnsmasq`
- Version basis: usr/lib/opkg/info/dnsmasq.control 'Version: 2.78-1' (Source: package/dnsmasq); 'Dnsmasq version %s' + '2.78' strings in usr/sbin/dnsmasq

### firewall @ 2  (third-party, script, confidence medium)
- Files: `lib/firewall/core_interface.sh`, `lib/firewall/core_forwarding.sh`, `lib/firewall/config.sh`, `lib/firewall/core.sh`, `lib/firewall/fw.sh`, `lib/upgrade/keep.d/firewall`, `lib/firewall/core_rule.sh`, `lib/firewall/core_redirect.sh`, `lib/firewall/core_init.sh`, `sbin/fw`
- Version basis: usr/lib/opkg/info/firewall.control 'Version: 2-55.1' (Source: package/firewall); OpenWrt firewall (fw2 shell implementation)

### hotplug2 @ 1.0-beta  (third-party, program, confidence high)
- Files: `sbin/hotplug2`, `sbin/udevtrigger`, `etc/hotplug2.rules`
- Version basis: usr/lib/opkg/info/hotplug2.control 'Version: 1.0-beta-4' (Source: package/hotplug2)

### iproute2 @ 3.3.0  (third-party, program, confidence high)
- Files: `usr/sbin/ip`, `lib/debug/tc`, `usr/sbin/tc`, `etc/iproute2/rt_tables`, `etc/hotplug.d/iface/30-teql`
- Version basis: usr/lib/opkg/info/ip.control 'Version: 3.3.0-1' (Source: package/iproute2); usr/lib/opkg/info/tc.control 'Version: 3.3.0-1' (Source: package/iproute2)

### iptables @ 1.6.2  (third-party, program, confidence high)
- Files: `usr/sbin/xtables-multi`, `usr/lib/libiptext.so`, `usr/lib/libxtables.so.12.0.0`, `usr/lib/libip4tc.so.0.1.0`, `usr/lib/libiptext4.so`, `usr/lib/libiptext6.so`, `usr/lib/libip6tc.so.0.1.0`, `usr/lib/iptables/libxt_connbytes.so`, `usr/lib/iptables/libxt_CONNMARK.so`, `usr/lib/iptables/libxt_helper.so`
- Version basis: usr/lib/opkg/info/iptables.control 'Version: 1.6.2-1' (Source: package/iptables); usr/lib/opkg/info/ip6tables.control 'Version: 1.6.2-1' (Source: package/iptables); usr/lib/opkg/info/libxtables.control 'Version: 1.6.2-1' (Source: package/iptables); SONAME libxtables.so.12 (libxtables.so.12.0.0); Cameo libipt_FORBID/PORTTRIGGER/weburl extensions are counted as vendor

### ipset @ 6.24  (third-party, program, confidence high)
- Files: `usr/lib/libipset.so.3.6.0`, `usr/sbin/ipset`
- Version basis: usr/lib/opkg/info/ipset.control 'Version: 6.24-1' (Source: qca/feeds/packages/net/ipset); usr/lib/libipset.so.3.6.0

### libubox @ 2013-07-04-11e8afea0f7eb34f8c23a8e589ee659c46f3f8aa  (third-party, shared-library, confidence high)
- Files: `lib/libubox.so`, `usr/bin/jshn`, `lib/libblobmsg_json.so`, `usr/share/libubox/jshn.sh`
- Version basis: usr/lib/opkg/info/libubox.control 'Version: 2013-07-04-11e8afea0f7eb34f8c23a8e589ee659c46f3f8aa' (Source: package/libubox); usr/lib/opkg/info/jshn.control 'Version: 2013-07-04-11e8afea0f7eb34f8c23a8e589ee659c46f3f8aa' (Source: package/libubox); usr/lib/opkg/info/libblobmsg-json.control 'Version: 2013-07-04-11e8afea0f7eb34f8c23a8e589ee659c46f3f8aa' (Source: package/libubox)

### ubus @ 2013-01-13-bf566871bd6a633e4504c60c6fc55b2a97305a50  (third-party, program, confidence high)
- Files: `bin/ubus`, `sbin/ubusd`, `lib/lua/ubus.so`, `lib/libubus.so`, `etc/init.d/ubus`
- Version basis: usr/lib/opkg/info/ubus.control 'Version: 2013-01-13-bf566871bd6a633e4504c60c6fc55b2a97305a50' (Source: package/ubus); usr/lib/opkg/info/ubusd.control 'Version: 2013-01-13-bf566871bd6a633e4504c60c6fc55b2a97305a50' (Source: package/ubus); usr/lib/opkg/info/libubus.control 'Version: 2013-01-13-bf566871bd6a633e4504c60c6fc55b2a97305a50' (Source: package/ubus)

### uci @ g424292.1  (third-party, program, confidence medium)
- Files: `sbin/uci`, `lib/config/uci.sh`, `lib/libuci.so`
- Version basis: usr/lib/opkg/info/uci.control 'Version: g424292.1-1' (Source: package/uci); usr/lib/opkg/info/libuci.control 'Version: g424292.1-1' (Source: package/uci); version is the opkg string; upstream uci has no numbered releases

### netifd @ 2013-05-13-bc4a4bb127622c76085ecec7fd20448aad7bafaf  (third-party, program, confidence high)
- Files: `lib/netifd/proto/dhcp.sh`, `lib/netifd/netifd-proto.sh`, `lib/netifd/dhcp.script`, `lib/network/config.sh`, `sbin/netifd`, `sbin/devstatus`, `sbin/ifstatus`, `sbin/ifup`, `etc/init.d/network`, `etc/hotplug.d/iface/00-netstate`
- Version basis: usr/lib/opkg/info/netifd.control 'Version: 2013-05-13-bc4a4bb127622c76085ecec7fd20448aad7bafaf' (Source: package/netifd)

### uhttpd @ 2012-10-30-99f729378f69b2985c559bc8639b2edd06d75233  (third-party, program, confidence high)
- Files: `usr/sbin/uhttpd`, `lib/upgrade/keep.d/uhttpd`, `usr/lib/uhttpd_tls.so`, `etc/init.d/uhttpd`, `etc/config/uhttpd`
- Version basis: usr/lib/opkg/info/uhttpd.control 'Version: 2012-10-30-99f729378f69b2985c559bc8639b2edd06d75233' (Source: package/uhttpd); usr/lib/opkg/info/uhttpd-mod-tls.control 'Version: 2012-10-30-99f729378f69b2985c559bc8639b2edd06d75233' (Source: package/uhttpd)

### xtables-addons @ 2.3  (third-party, kernel-module, confidence medium)
- Files: `lib/modules/3.10.14+/nf_nat_rtsp.ko`, `lib/modules/3.10.14+/nf_conntrack_rtsp.ko`, `etc/modules.d/46-ipt-nathelper-rtsp`
- Version basis: usr/lib/opkg/info/kmod-ipt-nathelper-rtsp.control 'Version: 3.10+2.3-1' (Source: qca/feeds/packages/net/xtables-addons); package version '3.10+2.3-1' = kernel 3.10 + xtables-addons 2.3 (RTSP conntrack/NAT helper)

### l7-protocols @ 2009-05-28  (third-party, data, confidence high)
- Files: `etc/l7-protocols/extra/httpcachemiss.pat`, `etc/l7-protocols/protocols/xboxlive.pat`, `etc/l7-protocols/protocols/biff.pat`, `etc/l7-protocols/protocols/quake1.pat`
- Version basis: usr/lib/opkg/info/l7-protocols.control 'Version: 2009-05-28-1' (Source: qca/feeds/packages/net/l7-protocols)

### bzip2 @ 1.0.6  (third-party, shared-library, confidence high)
- Files: `usr/lib/libbz2.so.1.0.6`
- Version basis: usr/lib/opkg/info/libbz2.control 'Version: 1.0.6-1' (Source: qca/feeds/packages/utils/bzip2); usr/lib/libbz2.so.1.0.6

### libdaemon @ 0.14  (third-party, shared-library, confidence high)
- Files: `usr/lib/libdaemon.so.0.5.0`
- Version basis: usr/lib/opkg/info/libdaemon.control 'Version: 0.14-2' (Source: qca/feeds/packages/libs/libdaemon)

### libevent @ 2.0.19  (third-party, shared-library, confidence high)
- Files: `usr/lib/libevent-2.0.so.5.1.7`
- Version basis: usr/lib/opkg/info/libevent2.control 'Version: 2.0.19-1' (Source: qca/feeds/packages/libs/libevent2); '2.0.19-stable' in usr/lib/libevent-2.0.so.5.1.7

### libexif @ 0.6.19  (third-party, shared-library, confidence high)
- Files: `usr/lib/libexif.so.12.3.1`
- Version basis: usr/lib/opkg/info/libexif.control 'Version: 0.6.19-1' (Source: qca/feeds/packages/libs/libexif)

### expat @ 2.0.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libexpat.so.1.5.2`
- Version basis: usr/lib/opkg/info/libexpat.control 'Version: 2.0.1-1' (Source: qca/feeds/packages/libs/expat); 'expat_2.0.1' in usr/lib/libexpat.so.1.5.2

### ffmpeg @ 1.0.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libavutil.so.51.73.101`, `usr/lib/libavformat.so.54.29.104`, `usr/lib/libavdevice.so.54.2.101`, `usr/lib/libavcodec.so.54.59.100`
- Version basis: usr/lib/opkg/info/libffmpeg-custom.control 'Version: 1.0.1-1' (Source: qca/feeds/packages/multimedia/ffmpeg); 'Lavf54.29.104' in usr/lib/libavformat.so.54.29.104; libavcodec.so.54.59.100, libavutil.so.51.73.101

### flac @ 1.2.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libFLAC.so.8.2.0`
- Version basis: usr/lib/opkg/info/libflac.control 'Version: 1.2.1-1' (Source: qca/feeds/packages/libs/flac); 'reference libFLAC 1.2.1 20070917' in usr/lib/libFLAC.so.8.2.0

### gdbm @ 1.9.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libgdbm.so.4.0.0`
- Version basis: usr/lib/opkg/info/libgdbm.control 'Version: 1.9.1-2' (Source: qca/feeds/packages/libs/gdbm); 'GDBM version 1.9.1' in usr/lib/libgdbm.so.4.0.0

### libiconv @ 1.11.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libiconv.so.2.4.0`
- Version basis: usr/lib/opkg/info/libiconv-full.control 'Version: 1.11.1-1' (Source: qca/feeds/packages/libs/libiconv-full)

### libid3tag @ 0.15.1b  (third-party, shared-library, confidence high)
- Files: `usr/lib/libid3tag.so.0.3.0`
- Version basis: usr/lib/opkg/info/libid3tag.control 'Version: 0.15.1b-3' (Source: qca/feeds/packages/libs/libid3tag)

### libjpeg @ 6b  (third-party, shared-library, confidence high)
- Files: `usr/lib/libjpeg.so.62.0.0`
- Version basis: usr/lib/opkg/info/libjpeg.control 'Version: 6b-1' (Source: qca/feeds/packages/libs/jpeg); usr/lib/libjpeg.so.62.0.0 (IJG 6b ABI 62)

### json-c @ 0.9  (third-party, shared-library, confidence high)
- Files: `usr/lib/libjson.so.0.0.1`
- Version basis: usr/lib/opkg/info/libjson.control 'Version: 0.9-2' (Source: package/libjson-c); usr/lib/libjson.so.0.0.1 (pre-0.10 json-c library name)

### lzo @ 2.06  (third-party, shared-library, confidence high)
- Files: `usr/lib/liblzo2.so.2.0.0`
- Version basis: usr/lib/opkg/info/liblzo.control 'Version: 2.06-1' (Source: qca/feeds/packages/libs/lzo)

### miniupnpc @ 1.8  (third-party, shared-library, confidence high)
- Files: `usr/lib/libminiupnpc.so.9`
- Version basis: usr/lib/opkg/info/libminiupnpc.control 'Version: 1.8-1' (Source: qca/feeds/packages/net/miniupnpc); 'MiniUPnPc/1.8' in usr/lib/libminiupnpc.so.9

### libmnl @ 1.0.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libmnl.so.0.0.1`
- Version basis: usr/lib/opkg/info/libmnl.control 'Version: 1.0.1-1' (Source: qca/feeds/packages/libs/libmnl)

### ncurses @ 5.7  (third-party, shared-library, confidence high)
- Files: `usr/lib/libtinfo.so.5.7`, `usr/lib/libform.so.5.7`, `usr/lib/libpanel.so.5.7`, `usr/lib/libmenu.so.5.7`, `usr/lib/libncurses.so.5.7`
- Version basis: usr/lib/opkg/info/libncurses.control 'Version: 5.7-5' (Source: package/ncurses); 'ncurses 5.7.20081102' in usr/lib/libtinfo.so.5.7

### libnetfilter_conntrack @ 0.9.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libnetfilter_conntrack.so.3.1.3`
- Version basis: usr/lib/opkg/info/libnetfilter-conntrack.control 'Version: 0.9.1-1' (Source: qca/feeds/packages/libs/libnetfilter-conntrack)

### libnfnetlink @ 1.0.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libnfnetlink.so.0.2.0`
- Version basis: usr/lib/opkg/info/libnfnetlink.control 'Version: 1.0.0-2' (Source: qca/feeds/packages/libs/libnfnetlink)

### libnl-tiny @ 0.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libnl-tiny.so`
- Version basis: usr/lib/opkg/info/libnl-tiny.control 'Version: 0.1-3' (Source: package/libnl-tiny)

### libogg @ 1.1.4  (third-party, shared-library, confidence high)
- Files: `usr/lib/libogg.so.0.6.0`
- Version basis: usr/lib/opkg/info/libogg.control 'Version: 1.1.4-2' (Source: qca/feeds/packages/libs/libogg)

### openssl @ 1.0.2g  (third-party, shared-library, confidence high)
- Files: `usr/lib/libcrypto.so.1.0.0`, `usr/lib/libssl.so.1.0.0`, `usr/bin/openssl`, `etc/ssl/openssl.cnf`
- Version basis: usr/lib/opkg/info/libopenssl.control 'Version: 1.0.2g-1' (Source: package/openssl); usr/lib/opkg/info/openssl-util.control 'Version: 1.0.2g-1' (Source: package/openssl); 'OpenSSL 1.0.2g  1 Mar 2016' in usr/lib/libcrypto.so.1.0.0, usr/lib/libssl.so.1.0.0 and usr/bin/openssl

### libpcap @ 1.1.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libpcap.so.1.1.1`
- Version basis: usr/lib/opkg/info/libpcap.control 'Version: 1.1.1-2' (Source: package/libpcap); 'libpcap version 1.1.1' in usr/lib/libpcap.so.1.1.1

### readline @ 5.2  (third-party, shared-library, confidence high)
- Files: `usr/lib/libhistory.so.5.2`, `usr/lib/libreadline.so.5.2`
- Version basis: usr/lib/opkg/info/libreadline.control 'Version: 5.2-2' (Source: package/libreadline)

### sqlite @ 3.7.12.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libsqlite3.so.0.8.6`
- Version basis: usr/lib/opkg/info/libsqlite3.control 'Version: 3071201-1' (Source: qca/feeds/packages/libs/sqlite3); source id '2012-05-22 02:45:53 6d326d44fd1d626aae0e8456e5fa2049f1ce0789' in usr/lib/libsqlite3.so.0.8.6 (= SQLite 3.7.12.1); opkg '3071201'

### libvorbis @ 1.2.3  (third-party, shared-library, confidence high)
- Files: `usr/lib/libvorbisenc.so.2.0.6`, `usr/lib/libvorbis.so.0.4.3`, `usr/lib/libvorbisfile.so.3.3.2`
- Version basis: usr/lib/opkg/info/libvorbis.control 'Version: 1.2.3-1' (Source: qca/feeds/packages/libs/libvorbis); 'Xiph.Org libVorbis 1.2.3' in usr/lib/libvorbis.so.0.4.3

### zlib @ 1.2.7  (third-party, shared-library, confidence high)
- Files: `usr/lib/libz.so.1.2.7`
- Version basis: usr/lib/opkg/info/zlib.control 'Version: 1.2.7-1' (Source: package/zlib); 'deflate 1.2.7 Copyright 1995-2012 Jean-loup Gailly and Mark Adler' in usr/lib/libz.so.1.2.7

### miniupnpd @ 1.8.20130426  (third-party, program, confidence high)
- Files: `usr/sbin/miniupnpd`, `etc/config/upnpd`, `etc/hotplug.d/iface/50-miniupnpd`, `usr/share/miniupnpd/firewall.include`, `etc/uci-defaults/99-miniupnpd`, `etc/init.d/miniupnpd`
- Version basis: usr/lib/opkg/info/miniupnpd.control 'Version: 1.8.20130426-2' (Source: qca/feeds/packages/net/miniupnpd); 'MiniUPnPd/1.8' in usr/sbin/miniupnpd

### mt-daapd @ 0.2.4.2  (third-party, program, confidence high)
- Files: `usr/sbin/mt-daapd`, `usr/share/mt-daapd/admin-root/aspl-license.txt`, `usr/share/mt-daapd/admin-root/linkOpaque.gif`, `usr/share/mt-daapd/admin-root/hdr.html`, `etc/mt-daapd.playlist`, `usr/share/mt-daapd/admin-root/status.html`, `usr/share/mt-daapd/admin-root/gpl-license.txt`, `usr/share/mt-daapd/admin-root/config-update.html`, `usr/share/mt-daapd/admin-root/required.gif`, `usr/share/mt-daapd/admin-root/mt-daapd.png`
- Version basis: usr/lib/opkg/info/mt-daapd.control 'Version: 0.2.4.2-1' (Source: qca/feeds/packages/sound/mt-daapd); 'mt-daapd 0.2.4.2' in usr/sbin/mt-daapd

### nbtscan @ 1.5.1  (third-party, program, confidence high)
- Files: `usr/sbin/nbtscan`
- Version basis: usr/lib/opkg/info/nbtscan.control 'Version: 1.5.1' (Source: qca/feeds/packages/net/nbtscan); 'NBTscan version 1.5.1' in usr/sbin/nbtscan

### net-tools @ 1.60  (third-party, program, confidence high)
- Files: `usr/bin/arp`
- Version basis: usr/lib/opkg/info/net-tools-arp.control 'Version: 1.60-2' (Source: qca/feeds/packages/net/net-tools)

### ntfs-3g @ 2011.4.12  (third-party, program, confidence high)
- Files: `usr/bin/ntfs-3g.probe`, `usr/bin/ntfs-3g`, `usr/lib/libntfs-3g.so.81.0.0`
- Version basis: usr/lib/opkg/info/ntfs-3g.control 'Version: 2011.4.12-1-fuseint' (Source: qca/feeds/packages/utils/ntfs-3g); usr/lib/libntfs-3g.so.81.0.0

### ntpclient @ 2007_365  (third-party, program, confidence high)
- Files: `usr/sbin/adjtimex`, `usr/sbin/rate.awk`, `usr/sbin/ntpclient`, `etc/config/ntpclient`, `etc/hotplug.d/iface/20-ntpclient`
- Version basis: usr/lib/opkg/info/ntpclient.control 'Version: 2007_365-4' (Source: qca/feeds/packages/net/ntpclient)

### openvpn @ 2.2.2  (third-party, program, confidence high)
- Files: `usr/sbin/openvpn`, `lib/upgrade/keep.d/openvpn`, `usr/sbin/clean-all`, `usr/sbin/list-crl`, `usr/sbin/build-key-pass`, `usr/sbin/build-key`, `usr/sbin/revoke-full`, `usr/sbin/sign-req`, `usr/sbin/build-req-pass`, `usr/sbin/whichopensslcnf`
- Version basis: usr/lib/opkg/info/openvpn.control 'Version: 2.2.2-2' (Source: qca/feeds/packages/net/openvpn); usr/lib/opkg/info/openvpn-easy-rsa.control 'Version: 2.2.2-2' (Source: qca/feeds/packages/net/openvpn); 'OpenVPN 2.2.2' in usr/sbin/openvpn; easy-rsa 2 scripts from the same source package

### ppp @ 2.4.5  (third-party, program, confidence high)
- Files: `lib/upgrade/keep.d/ppp`, `usr/sbin/pppd`, `lib/netifd/ppp-up`, `lib/netifd/ppp-down`, `lib/netifd/proto/ppp.sh`, `usr/sbin/pppoe-discovery`, `usr/lib/pppd/2.4.5/rp-pppoe.so`, `usr/lib/pppd/2.4.5/pppol2tp.so`, `usr/lib/pppd/2.4.5/pptp.so`, `etc/ppp/filter`
- Version basis: usr/lib/opkg/info/ppp.control 'Version: 2.4.5-8' (Source: package/ppp); usr/lib/opkg/info/ppp-mod-pppoe.control 'Version: 2.4.5-8' (Source: package/ppp); usr/lib/opkg/info/ppp-mod-pppol2tp.control 'Version: 2.4.5-8' (Source: package/ppp); 'pppd/2.4.5' in usr/sbin/pppd; plugin dir usr/lib/pppd/2.4.5

### quagga @ 0.99.21  (third-party, program, confidence high)
- Files: `usr/sbin/quagga.init`, `usr/lib/libzebra.so.0.0.0`, `usr/sbin/ripd`, `usr/sbin/zebra`, `usr/bin/vtysh`, `usr/sbin/watchquagga`, `etc/hotplug.d/iface/70-quagga`, `etc/init.d/quagga`, `etc/config/ripd`, `etc/quagga/ripd.conf`
- Version basis: usr/lib/opkg/info/quagga.control 'Version: 0.99.21-6' (Source: qca/feeds/packages/net/quagga); usr/lib/opkg/info/quagga-libzebra.control 'Version: 0.99.21-6' (Source: qca/feeds/packages/net/quagga); usr/lib/opkg/info/quagga-ripd.control 'Version: 0.99.21-6' (Source: qca/feeds/packages/net/quagga)

### rp-pppoe @ 3.10  (third-party, program, confidence high)
- Files: `usr/sbin/pppoe-relay`, `etc/init.d/pppoe-relay`, `etc/config/pppoe`, `etc/default/pppoe-relay`, `etc/hotplug.d/iface/65-pppoe`
- Version basis: usr/lib/opkg/info/rp-pppoe-relay.control 'Version: 3.10-2' (Source: qca/feeds/packages/net/rp-pppoe)

### samba @ 3.6.25  (third-party, program, confidence high)
- Files: `usr/sbin/samba_multicall`, `etc/config/samba`, `etc/samba/smb.conf.template`, `etc/samba/valid.dat`, `etc/init.d/samba`, `etc/samba/upcase.dat`, `etc/samba/lowcase.dat`
- Version basis: usr/lib/opkg/info/samba36-server.control 'Version: 3.6.25-1' (Source: qca/feeds/packages/net/samba36); '3.6.25' version string in usr/sbin/samba_multicall

### tcpdump @ 4.2.1  (third-party, program, confidence high)
- Files: `usr/sbin/tcpdump`
- Version basis: usr/lib/opkg/info/tcpdump.control 'Version: 4.2.1-3' (Source: qca/feeds/packages/net/tcpdump); '4.2.1' version string in usr/sbin/tcpdump

### transmission @ 2.71  (third-party, program, confidence high)
- Files: `usr/bin/transmission-daemon`, `usr/bin/transmission-remote`, `etc/init.d/transmission`, `etc/config/transmission`, `usr/share/transmission/web/javascript/transmission.js`, `usr/share/transmission/web/style/transmission/images/toolbar-info.png`
- Version basis: usr/lib/opkg/info/transmission-daemon.control 'Version: 2.71-1' (Source: qca/feeds/packages/net/transmission); usr/lib/opkg/info/transmission-remote.control 'Version: 2.71-1' (Source: qca/feeds/packages/net/transmission); usr/lib/opkg/info/transmission-web.control 'Version: 2.71-1' (Source: qca/feeds/packages/net/transmission); 'Transmission 2.71' in usr/bin/transmission-daemon

### uboot-envtools @ 2012.04.01  (third-party, program, confidence high)
- Files: `usr/lib/libfw_env.so`, `usr/sbin/fw_printenv`, `lib/uboot-envtools.sh`, `lib/upgrade/keep.d/uboot-envtools`, `etc/uci-defaults/uboot-envtools`
- Version basis: usr/lib/opkg/info/uboot-envtools.control 'Version: 2012.04.01-1' (Source: package/uboot-envtools); fw_printenv from U-Boot 2012.04.01 tools

### wget @ 1.13.4  (third-party, program, confidence high)
- Files: `usr/bin/wget-ssl`
- Version basis: usr/lib/opkg/info/wget.control 'Version: 1.13.4-1' (Source: qca/feeds/packages/net/wget)

### xl2tpd @ 1.3.1  (third-party, program, confidence high)
- Files: `lib/netifd/proto/l2tp.sh`, `usr/sbin/xl2tpd`, `usr/sbin/xl2tpd-control`, `etc/xl2tpd/xl2tpd.conf`, `etc/init.d/xl2tpd`, `etc/ppp/options.xl2tpd`, `etc/xl2tpd/xl2tp-secrets`
- Version basis: usr/lib/opkg/info/xl2tpd.control 'Version: 1.3.1-1' (Source: qca/feeds/packages/net/xl2tpd); 'xl2tpd-1.3.1' in usr/sbin/xl2tpd

### minidlna @ 1.1.3  (third-party, program, confidence high)
- Files: `usr/bin/minidlna`, `etc/init.d/minidlna`, `etc/config/minidlna`
- Version basis: usr/lib/opkg/info/cameo-minidlna.control 'Version: 1.1.3-1' (Source: cameo/feeds/gpl/cameo-minidlna); 'MiniDLNA 1.1.3' in usr/bin/minidlna (Cameo GPL feed)

### proftpd @ 1.3.4b  (third-party, program, confidence high)
- Files: `usr/bin/ftpcount`, `usr/bin/ftpwho`, `usr/bin/ftptop`, `usr/sbin/proftpd`, `usr/sbin/ftpshut`, `etc/proftpd.conf`, `etc/init.d/proftpd`
- Version basis: usr/lib/opkg/info/cameo-proftpd.control 'Version: 1.3.4b-1' (Source: cameo/feeds/gpl/cameo-proftpd); 'ProFTPD 1.3.4b' in usr/sbin/proftpd

### radvd @ 1.8.3  (third-party, program, confidence high)
- Files: `usr/sbin/radvd`
- Version basis: usr/lib/opkg/info/cameo-radvd.control 'Version: 1.8.3-1' (Source: cameo/feeds/gpl/cameo-radvd); '1.8.3' version string in usr/sbin/radvd

### ndisc6 @ 0.9.9  (third-party, program, confidence high)
- Files: `usr/sbin/rdnssd`, `etc/rdnssd-script`, `etc/rdnssd-script.apmode`
- Version basis: usr/lib/opkg/info/cameo-ndisc.control 'Version: 0.9.9-1' (Source: cameo/feeds/gpl/cameo-ndisc); 'rdnssd: IPv6 Recursive DNS Server discovery Daemon %s' + '0.9.9' in usr/sbin/rdnssd

### wide-dhcpv6 @ 20080615  (third-party, program, confidence high)
- Files: `usr/sbin/dhcp6c`, `usr/sbin/dhcp6s`, `usr/sbin/dhcp6relay`, `usr/sbin/dhcp6ctl`, `etc/dhcp6c-script`, `etc/dhcp6c-script.apmode`
- Version basis: usr/lib/opkg/info/cameo-wide-dhcpv6-client.control 'Version: 20080615-11' (Source: cameo/feeds/gpl/cameo-wide-dhcpv6); usr/lib/opkg/info/cameo-wide-dhcpv6-server.control 'Version: 20080615-11' (Source: cameo/feeds/gpl/cameo-wide-dhcpv6); usr/lib/opkg/info/cameo-wide-dhcpv6-relay.control 'Version: 20080615-11' (Source: cameo/feeds/gpl/cameo-wide-dhcpv6)

### lltd-responder @ 1.2  (third-party, program, confidence medium)
- Files: `usr/sbin/lld2d`, `etc/init.d/lld2d`
- Version basis: usr/lib/opkg/info/cameo-lld2d.control 'Version: 1' (Source: cameo/feeds/gpl/cameo-lld2d); 'RELEASE 1.2' in usr/sbin/lld2d (Microsoft LLTD Porting Kit responder)

### wireless-tools @ 29  (third-party, program, confidence high)
- Files: `usr/sbin/iwconfig`
- Version basis: usr/lib/opkg/info/mtk-wireless-tools.control 'Version: 29-5' (Source: mtk/feeds/user/mtk-wireless-tools); 'Wireless-Tools version %d' in usr/sbin/iwconfig

### igmpproxy @ 0.1-beta2  (third-party, program, confidence medium)
- Files: `sbin/igmpproxy.sh`, `sbin/igmpproxy_config.sh`, `sbin/igmpproxy`
- Version basis: usr/lib/opkg/info/mtk-igmpproxy.control 'Version: 1' (Source: mtk/feeds/user/mtk-igmpproxy); 'igmpproxy, Version 0.1 beta2, Build 230301' in sbin/igmpproxy (MediaTek SDK copy)

### mediatek-mt-wifi-driver @ not stated in image  (third-party, kernel, confidence high)
- Files: `TEW827DRU_FW211B01.bin#0x40`, `etc_ro/wlan/MT7615E_EEPROM.bin`, `etc_ro/Wireless/RT2860AP/RT2860AP-DBDC.dat`, `etc_ro/Wireless/RT2860AP/7615_SingleSKU_BF.dat`
- Version basis: usr/lib/opkg/info/mtk-vendors.control 'Version: 1' (Source: mtk/feeds/mtk-vendors); MediaTek mt_wifi AP driver for MT7615 built into the kernel (TEW827DRU_FW211B01.bin#0x40: 'drivers/net/wireless/mt_wifi_ap/../mt_wifi/embedded/ap/ap.c', mt7615_init, MtCmdCr4Query); MT7615 EEPROM/profile data under etc_ro; no driver version string

### mediatek-linux-sdk @ not stated in image  (third-party, program, confidence high)
- Files: `lib/libnvram-0.9.28.so`, `bin/nvram_daemon`, `bin/ralink_init`, `bin/switch`, `sbin/reg`, `sbin/mii_mgr`, `bin/flash`, `bin/rt2860apd`, `lib/libutils.so`, `bin/wifi_scan`, `lib/modules/3.10.14+/hw_nat.ko`, `sbin/gpio`
- Version basis: usr/lib/opkg/info/mtk-libnvram.control 'Version: 1' (Source: mtk/feeds/lib/mtk-libnvram); usr/lib/opkg/info/mtk-nvram.control 'Version: 1' (Source: mtk/feeds/user/mtk-nvram); usr/lib/opkg/info/mtk-switch.control 'Version: 1' (Source: mtk/feeds/user/mtk-switch); opkg Source mtk/feeds/* (MediaTek SDK userland: nvram, switch, reg, mii_mgr, rt2860apd 802.1X daemon, libutils); hw_nat.ko PPE offload; lib/libnvram-0.9.28.so file name; no SDK release stated

### u-boot @ 1.1.3  (third-party, firmware-blob, confidence high)
- Files: `usr/uboot.bin`
- Version basis: 'U-Boot 1.1.3 (Apr  9 2018 - 14:06:40)' and 'Ralink UBoot Version: %s' / '5.0.0.0' in usr/uboot.bin (MediaTek MT7621 SDK boot loader, shipped as a file)

### uip @ 0.9  (third-party, static, confidence medium)
- Files: `usr/uboot.bin`
- Version basis: 'Server: uIP/0.9 (http://dunkels.com/adam/uip/)' in usr/uboot.bin (failsafe web server)

### router-limits-client @ not stated in image  (third-party, executable, confidence medium)
- Files: `usr/trl-client/trl-client`, `etc/config/TRL`
- Version basis: usr/trl-client/trl-client, configured by etc/config/TRL (Router Limits content filtering, release note 2.05B11 'Added Router Limits content filtering'); UPX-packed, so no version visible without unpacking

### upx @ 3.95  (third-party, static, confidence medium)
- Files: `usr/trl-client/trl-client`
- Version basis: 'UPX 3.95' packer stub string in usr/trl-client/trl-client

### qualcomm-streamboost-webui @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `www/js/fxNetwork.js`, `www/js/fxNode.js`, `www/js/fxPageMenu.js`, `www/js/app.js`, `www/js/Arrows.js`, `www/basic_sb_bandwidth.asp`, `www/js/angular-translate-partial-fallback-loader.js`, `www/luci-static/killersteel/html5.js`, `www/luci-static/resources/streamboost/css/ecm.css`
- Version basis: 'Copyright (c) 2014 Qualcomm Atheros, Inc. ... Qualcomm Atheros Confidential and Proprietary' and StreamBoost strings in www/js/fx*.js, www/basic_sb_*.asp; no release stated

### luci @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `www/luci-static/resources/cbi.js`, `www/luci-static/resources/xhr.js`, `www/luci-static/openwrt.org/cascade.css`
- Version basis: LuCI static resources only ('LuCI - Lua Configuration Interface' header in www/luci-static/resources/cbi.js); no Lua code, no version

### bootstrap @ 1.4.0  (third-party, web-asset, confidence medium)
- Files: `www/luci-static/killersteel/cascade.css`
- Version basis: 'Bootstrap 1.4.0' header in www/luci-static/killersteel/cascade.css

### jquery @ 1.7.2  (third-party, web-asset, confidence high)
- Files: `www/js/jquery-1.7.2.min.js`, `www/js/jquery-1.3.2.min.js`, `www/jquery.js`, `www/as/js/jquery.js`
- Version basis: 'jQuery v1.7.2' in www/js/jquery-1.7.2.min.js; 'jQuery JavaScript Library v1.4.4' in www/js/jquery-1.3.2.min.js (file name says 1.3.2); 'jQuery JavaScript Library v1.3.1' in www/jquery.js; 'jQuery v1.10.2' in www/as/js/jquery.js

### jquery-ui @ 1.8.21  (third-party, web-asset, confidence high)
- Files: `www/js/jquery-ui-1.8.21.custom.min.js`, `www/js/jquery-ui-1.8.11.custom.min.js`, `www/switcherplugin/jquery-ui-1.8.11.custom.min.js`, `www/as/calendar/jquery-ui.js`, `www/css/jquery-ui-1.8.7.css`, `www/css/custom-theme/jquery-ui-1.8.21.custom.css`
- Version basis: 'jQuery UI - v1.8.21' in www/js/jquery-ui-1.8.21.custom.min.js; 'jQuery UI 1.8.11' in www/js/jquery-ui-1.8.11.custom.min.js and www/switcherplugin/jquery-ui-1.8.11.custom.min.js; 'jQuery UI - v1.10.3' in www/as/calendar/jquery-ui.js; 'jQuery UI CSS Framework 1.8.7' in www/css/jquery-ui-1.8.7.css

### angularjs @ 1.2.0-rc.3  (third-party, web-asset, confidence high)
- Files: `www/js/angular.min.js`, `www/js/angular-route.min.js`, `www/js/angular-mocks.js`
- Version basis: 'AngularJS v1.2.0-rc.3' in www/js/angular.min.js, www/js/angular-route.min.js, www/js/angular-mocks.js

### angular-translate @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `www/js/angular-translate.min.js`
- Version basis: module 'pascalprecht.translate' in www/js/angular-translate.min.js; no version

### d3 @ 3.1.6  (third-party, web-asset, confidence high)
- Files: `www/js/d3.min.js`
- Version basis: version:"3.1.6" in www/js/d3.min.js

### raphael @ 2.1.0  (third-party, web-asset, confidence high)
- Files: `www/js/raphael-min.js`
- Version basis: 'Raphael 2.1.0' header and .version="2.1.0" in www/js/raphael-min.js

### flot @ 0.8.0  (third-party, web-asset, confidence high)
- Files: `www/js/jquery.flot.js`, `www/js/jquery.flot.pie.js`, `www/js/jquery.flot.time.js`, `www/js/jquery.flot.resize.js`, `www/js/jquery.flot.stack.js`
- Version basis: 'Javascript plotting library for jQuery, version 0.8.0' in www/js/jquery.flot.js

### jquery-sparkline @ 1.4.3  (third-party, web-asset, confidence high)
- Files: `www/js/jquery.sparkline.min.js`, `www/jquery.sparkline.min.js`
- Version basis: 'jquery.sparkline 1.4.3' in www/js/jquery.sparkline.min.js and www/jquery.sparkline.min.js

### uri.js @ 1.11.2  (third-party, web-asset, confidence high)
- Files: `www/js/URI.min.js`, `www/js/jquery.URI.min.js`, `www/js/URITemplate.js`, `www/js/SecondLevelDomains.js`
- Version basis: 'URI.js v1.11.2' in www/js/URI.min.js, jquery.URI.min.js; 'Version: 1.11.2' in URITemplate.js, SecondLevelDomains.js

### punycode.js @ 1.2.3  (third-party, web-asset, confidence high)
- Files: `www/js/punycode.js`
- Version basis: 'http://mths.be/punycode v1.2.3' in www/js/punycode.js

### fullcalendar @ 1.5.2  (third-party, web-asset, confidence high)
- Files: `www/js/fullcalendar.js`, `www/switcherplugin/fullcalendar.js`, `www/css/fullcalendar.css`, `www/as/calendar/fullcalendar.css`
- Version basis: 'FullCalendar v1.5.2' in www/js/fullcalendar.js and www/css/fullcalendar.css

### jscrollpane @ 2.0.0beta10  (third-party, web-asset, confidence high)
- Files: `www/js/jquery.jscrollpane.min.js`
- Version basis: 'jScrollPane - v2.0.0beta10 - 2011-04-17' in www/js/jquery.jscrollpane.min.js

### jquery-contextmenu @ 1.01  (third-party, web-asset, confidence medium)
- Files: `www/js/jquery.contextMenu.js`
- Version basis: 'jQuery Context Menu Plugin // Version 1.01' (A Beautiful Site) in www/js/jquery.contextMenu.js

### jquery-xml2json @ 1.3  (third-party, web-asset, confidence medium)
- Files: `www/js/jquery.xml2json.js`
- Version basis: 'jQuery XML to JSON Plugin v1.3 - 2013-02-18' in www/js/jquery.xml2json.js

### jquery-swapsie @ 1  (third-party, web-asset, confidence medium)
- Files: `www/js/jquery-swapsies.js`
- Version basis: 'jQuery Swapsie Plugin ... Version: 1' in www/js/jquery-swapsies.js

### css3pie @ 1.0.0  (third-party, web-asset, confidence high)
- Files: `www/PIE.htc`
- Version basis: 'PIE: CSS3 rendering for IE Version 1.0.0' in www/PIE.htc

### excanvas @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `www/js/excanvas.min.js`
- Version basis: minified ExplorerCanvas in www/js/excanvas.min.js; no version

### html5shiv @ 3  (third-party, web-asset, confidence medium)
- Files: `www/luci-static/killersteel/html5.js`
- Version basis: 'HTML5 Shiv v3' in www/luci-static/killersteel/html5.js (embedded in a Qualcomm file)
