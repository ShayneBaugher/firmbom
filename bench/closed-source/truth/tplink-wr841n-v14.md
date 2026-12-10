# Ground truth: tplink-wr841n-v14

- Product: TL-WR841N v14 (US), firmware 0.9.1 4.19 Build 260521 Rel.4725 (TP-Link)
- Image file: `TL-WR841Nv14_US_0.9.1_4.19_up_boot[260521-rel4725]_2026-05-20_10.19.37.bin`
- Layout: TP-Link "ver. 2.0" header; U-Boot at 0x0-0x10400, LZMA kernel at 0x10400, squashfs at 0x100200

Summary: 27 third-party components, 3 vendor components; 83 ELF files in the extracted rootfs, all accounted for.

## Extraction / coverage notes
- Rootfs: squashfs at 0x100200 extracted cleanly (only device-node creation warnings).
- Non-code data files: etc/MT7628_AP_2T2R-4L_V15.BIN, etc/MT7628_EEPROM_20140317.bin (Wi-Fi EEPROM/calibration), etc/default_config.xml (encrypted config).
- Web UI JavaScript (web/js/cryptoJS.min.js etc.) is not an executable code object in the sense of the spec and is not listed.
- All userland built with "GCC: (Buildroot 2012.11.1) 4.6.3"; no libgcc_s/libstdc++ shipped.

## Third-party components

### linux @ 2.6.36  (kernel, confidence high)
- Files: `@image:0x10400 (LZMA vmlinux)`, `lib/modules/kmdir/kernel/net/netfilter/nf_conntrack_ftp.ko`, `lib/modules/kmdir/kernel/net/netfilter/nf_conntrack_h323.ko`, `lib/modules/kmdir/kernel/net/netfilter/nf_conntrack_pptp.ko`, `lib/modules/kmdir/kernel/net/netfilter/nf_conntrack_proto_gre.ko`, `lib/modules/kmdir/kernel/net/netfilter/nf_conntrack_sip.ko`, `lib/modules/kmdir/kernel/net/netfilter/nf_conntrack_tftp.ko`, `lib/modules/kmdir/kernel/net/ipv4/netfilter/nf_nat_ftp.ko`, `lib/modules/kmdir/kernel/net/ipv4/netfilter/nf_nat_h323.ko`, `lib/modules/kmdir/kernel/net/ipv4/netfilter/nf_nat_pptp.ko`, `lib/modules/kmdir/kernel/net/ipv4/netfilter/nf_nat_proto_gre.ko`, `lib/modules/kmdir/kernel/net/ipv4/netfilter/nf_nat_sip.ko`, `lib/modules/kmdir/kernel/net/ipv4/netfilter/nf_nat_tftp.ko`, `lib/modules/l2tp_ppp.ko`, `lib/modules/pppol2tp.ko`
- Version basis: "Linux version 2.6.36 (tplink@2363eaf3e4ef) (gcc version 4.6.3 (Buildroot 2012.11.1) ) #1 Thu May 21 01:13:26 CST 2026" in decompressed kernel; modules vermagic=2.6.36
- Evidence: Kernel: LZMA stream at 0x10400 of the .bin decompresses to 2.98 MB vmlinux with the banner. MediaTek/Ralink-patched (MT7628, "Ralink System Tick Counter"). In-tree modules (vermagic 2.6.36, mainline authors in modinfo): nf_conntrack_{ftp,h323,pptp,proto_gre,sip,tftp}, nf_nat_{ftp,h323,pptp,proto_gre,sip,tftp}, l2tp_ppp.ko (PPP over L2TP, V2.0, James Chapman), pppol2tp.ko (modinfo description "L2TP core", i.e. l2tp_core under another file name). The 0x9a34 "uImage" magic is a false hit inside U-Boot code (no valid header follows).

### u-boot @ 1.1.3  (image, confidence high)
- Files: `@image:0x0-0x10400 (bootloader region)`
- Version basis: "U-Boot 1.1.3 (May 21 2026 - 01:11:33)" in .bin bytes 0x0-0x10400; "Ralink UBoot Version: %s" followed by "4.3.0.0"
- truth:sdk_version: Ralink UBoot Version 4.3.0.0
- Evidence: The "up_boot" image carries the MediaTek/Ralink SDK U-Boot (prompt "MT7628 # ", "Board: Ralink APSoC", raspi SPI flash routines).

### busybox @ 1.19.2  (program, confidence high)
- Files: `bin/busybox`
- Version basis: "BusyBox v1.19.2 (2026-05-21 01:15:41 CST)" in bin/busybox
- Evidence: Dynamically linked against uClibc; 42 applet symlinks (bin/sh, ls, mount, ping, sbin/init, usr/sbin/brctl, usr/bin/tftp ...).

### uclibc @ 0.9.33.2  (shared-lib, confidence high)
- Files: `lib/ld-uClibc-0.9.33.2.so`, `lib/libuClibc-0.9.33.2.so`, `lib/libcrypt-0.9.33.2.so`, `lib/libdl-0.9.33.2.so`, `lib/libm-0.9.33.2.so`, `lib/libnsl-0.9.33.2.so`, `lib/libpthread-0.9.33.2.so`, `lib/libresolv-0.9.33.2.so`, `lib/librt-0.9.33.2.so`, `lib/libutil-0.9.33.2.so`
- Version basis: library file names lib*-0.9.33.2.so (e.g. lib/libuClibc-0.9.33.2.so, SONAME libc.so.0)
- Evidence: All uClibc runtime libraries carry the 0.9.33.2 release in their file names; libc.so.0/ld-uClibc.so.0 etc. are symlinks to them.

### dropbear @ 2012.55  (program, confidence high)
- Files: `usr/bin/dropbearmulti`
- Version basis: "SSH-2.0-dropbear_2012.55" and "2012.55" in usr/bin/dropbearmulti
- Evidence: Multi-call binary (dropbear, dropbearkey, scp symlinks); "Dropbear multi-purpose version %s".

### openssl @ 0.9.8zh  (static-embedded, confidence high)
- Files: `lib/libgdpr.so`
- Version basis: "RSA part of OpenSSL 0.9.8zh 3 Dec 2015" etc. in lib/libgdpr.so
- Evidence: libgdpr.so (TP-Link library, no NEEDED on libcrypto) statically contains OpenSSL libcrypto parts (ASN.1, BN, RAND, RSA, SHA1/256/512, Stack, lhash banners "... part of OpenSSL 0.9.8zh 3 Dec 2015") and the build path "/opt/workdir/model_mtk/build/../apps/public/openssl-0.9.8/install/lib/engines". No separate libcrypto/libssl in the image.

### ppp @ 2.4.5  (program, confidence high)
- Files: `usr/sbin/pppd`
- Version basis: "/lib/pppd/2.4.5" and "2.4.5" in usr/sbin/pppd
- Evidence: pppd with PPPoE, PPPoL2TP and PPTP support compiled in (no plugin files).

### accel-pptp @ 0.8.5  (kernel-module, confidence medium)
- Files: `lib/modules/pptp.ko`, `usr/sbin/pppd`
- Version basis: "<6>PPTP driver version 0.8.5" in lib/modules/pptp.ko; "PPTP plugin version %s compiled for pppd-%s, linux-%s" with "0.8.5" in usr/sbin/pppd
- Evidence: pptp.ko modinfo: author "Kozlov D. (xeb@mail.ru)", "Point-to-Point Tunneling Protocol for Linux". Linux 2.6.36 has no in-tree PPTP driver (merged in 2.6.37), so this is the out-of-tree accel-pptp module; the matching accel-pptp pppd plugin is compiled into pppd (strings pptp_dispatch_packet, pptp_sock, version 0.8.5). MEDIUM: could alternatively be viewed as a backport of the later mainline pptp.c (same author, same 0.8.5 driver version).

### xl2tpd @ 1.1.12  (program, confidence high)
- Files: `usr/sbin/xl2tpd`
- Version basis: "xl2tpd version xl2tpd-1.1.12 started on %s PID:%d" in usr/sbin/xl2tpd

### iptables @ 1.4.17  (program, confidence high)
- Files: `usr/bin/xtables-multi`
- Version basis: "1.4.17" next to iptables-restore/iptables-xml strings in usr/bin/xtables-multi ("iptables-save v%s")
- Evidence: xtables-multi with iptables/ip6tables symlinks.

### ebtables @ 2.0.10-4  (program, confidence high)
- Files: `usr/bin/ebtables`
- Version basis: "ebtables v2.0.10-4 (December 2011)" in usr/bin/ebtables

### iproute2 @ ss110629  (program, confidence high)
- Files: `usr/bin/ip`
- Version basis: "ip utility, iproute2-ss%s" with SNAPSHOT string "110629" (file offset 0x35050) in usr/bin/ip
- Evidence: Image states only the snapshot id ss110629 (no x.y.z release); tc is from a different iproute2 snapshot (separate component).

### iproute2 @ ss080108  (program, confidence high)
- Files: `usr/bin/tc`
- Version basis: "tc utility, iproute2-ss%s" with SNAPSHOT string "080108" (offset 0x19ac0) in usr/bin/tc
- Evidence: tc was built from an older iproute2 snapshot (2008-01-08) than ip.

### radvd @ 1.5  (program, confidence high)
- Files: `usr/sbin/radvd`
- Version basis: "Version: %s" immediately followed by "1.5" in usr/sbin/radvd

### wide-dhcpv6 (no version stated)  (program, confidence high)
- Files: `usr/sbin/dhcp6c`, `usr/sbin/dhcp6s`
- Version basis: not stated in image
- Evidence: WIDE-DHCPv6 identifiers: dhcp6_* function set, /usr/local/etc/dhcp6c.conf, dhcp6cctlkey/dhcp6sctlkey, "dhcp6 relay: hop=%d, linkaddr=%s, peeraddr=%s". No version string.

### traceroute @ 2.0.3  (program, confidence high)
- Files: `usr/bin/traceroute`
- Version basis: "Modern traceroute for Linux, version 2.0.3, May 21 2026" in usr/bin/traceroute
- Evidence: Dmitry Butskoy traceroute ("Copyright (c) 2006  Dmitry Butskoy").

### wireless_tools @ 29  (program, confidence high)
- Files: `lib/libiw.so.29`, `usr/bin/iwconfig`, `usr/bin/iwpriv`
- Version basis: SONAME/file lib/libiw.so.29 and iw_print_version_info() in libiw.so.29 loads WT_VERSION constant 29 ("li a2,29" for "Wireless-Tools version %d")
- Evidence: wireless_tools names its library after the release (libiw.so.<WT_VERSION>); the disassembly confirms 29.

### libupnp @ 1.6.19  (shared-lib, confidence high)
- Files: `lib/libupnp.so`, `lib/libixml.so`, `lib/libthreadutil.so`
- Version basis: "%s/%s, UPnP/1.0, Portable SDK for UPnP devices/1.6.19" in lib/libupnp.so
- Evidence: pupnp: libupnp + libixml (ixml* API) + libthreadutil (ThreadPool* API); used by usr/bin/upnpd.

### libupnp @ 1.3.1  (static-embedded, confidence high)
- Files: `usr/bin/wscd`
- Version basis: "%s/%s, UPnP/1.0, Portable SDK for UPnP devices/1.3.1" in usr/bin/wscd
- Evidence: wscd (Ralink WPS daemon) does not link libupnp.so; it statically contains an older libupnp (http_CalcResponseVersion, http_SendMessage, Upnp server string 1.3.1).

### udhcp (no version stated)  (program, confidence medium)
- Files: `usr/bin/dhcpc`, `usr/bin/dhcpd`
- Version basis: not stated in image
- Evidence: udhcp-derived DHCP client/server: udhcp_logging, udhcp_addrNumToStr, udhcp_getSysUpTime, /var/tmp/dconf/udhcpc.conf, /var/tmp/udhcpd.leases. MEDIUM: heavily TP-Link-modified (links TP-Link libos.so) and no version string; could be scored as vendor code.

### nf_conntrack_rtsp @ 0.6.21  (kernel-module, confidence high)
- Files: `lib/modules/kmdir/kernel/net/netfilter/nf_conntrack_rtsp.ko`, `lib/modules/kmdir/kernel/net/ipv4/netfilter/nf_nat_rtsp.ko`
- Version basis: "nf_nat_rtsp v0.6.21 loading" in nf_nat_rtsp.ko
- Evidence: Out-of-tree RTSP conntrack/NAT helper (modinfo author "Tom Marshall <tmarshall at real.com>"); not part of mainline Linux.

### shortcut-fe (no version stated)  (kernel-module, confidence high)
- Files: `lib/modules/kmdir/kernel/net/shortcut-fe/shortcut-fe.ko`, `lib/modules/kmdir/kernel/net/shortcut-fe/shortcut-fe-cm.ko`
- Version basis: not stated in image
- Evidence: modinfo: "Shortcut Forwarding Engine - IPv4 edition" / "- Connection Manager", author "Qualcomm Atheros Inc.", license Dual BSD/GPL. Qualcomm open-source out-of-tree module; no version string.

### mediatek-mt7628-wifi-driver @ 4.1.0.0  (kernel-module, confidence high)
- Files: `lib/modules/kmdir/kernel/drivers/net/wireless/mt_wifi_ap/mt_wifi.ko`
- Version basis: string "4.1.0.0" in mt_wifi.ko referenced from RTMPAPQueryInformation (driver-version OID handler, relocation at .text.RTMPAPQueryInformation+0x2bc)
- Evidence: MediaTek MT7628 AP Wi-Fi driver (mt7628_* functions, "Ralink WPS AP", license=Proprietary). Includes the chip firmware internally. Calibration data files etc/MT7628_AP_2T2R-4L_V15.BIN and etc/MT7628_EEPROM_20140317.bin are EEPROM data, not code.

### ralink-raeth @ 3.1  (kernel-module, confidence high)
- Files: `lib/modules/kmdir/kernel/drivers/net/raeth/raeth.ko`
- Version basis: "Raeth %s (" format with "v3.1" in raeth.ko
- Evidence: "Ralink APSoC Ethernet Driver Initilization", drivers/net/raeth/raether.c; MediaTek/Ralink SDK Ethernet driver (with TP-Link hook init_raeth_tplink).

### mediatek-apsoc-sdk-tools (no version stated)  (program, confidence high)
- Files: `sbin/mii_mgr`, `sbin/mii_mgr_cl45`, `sbin/switch`, `lib/modules/kmdir/kernel/drivers/net/rt_rdm/rt_rdm.ko`
- Version basis: not stated in image
- Evidence: Ralink/MediaTek APSoC SDK utilities: mii_mgr ("mii_mgr -g -p [phy number] -r [register number]"), mii_mgr_cl45, switch (embedded switch table tool), rt_rdm.ko register-debug driver (rdm0, rdm_ioctl). No version strings. (rt_rdm.ko is a kernel module grouped here with its user-space SDK siblings.)

### ralink-rtdot1xd @ 2.6.0.0  (program, confidence high)
- Files: `usr/bin/rt2860apd`
- Version basis: "Ralink DOT1X daemon, version = '%s' " followed by "2.6.0.0" in usr/bin/rt2860apd
- Evidence: Ralink 802.1X authenticator daemon (rtdot1xd) from the MediaTek Wi-Fi SDK.

### ralink-wscd (no version stated)  (program, confidence high)
- Files: `usr/bin/wscd`
- Version basis: not stated in image
- Evidence: Ralink WPS (Wi-Fi Simple Config) UPnP daemon: "Interface name this daemon will run wsc protocol(if not set, will use the default interface name - ra0)", RAWSCMSG, WscUPnP*. No version string. Contains a static libupnp 1.3.1 (separate component).

## Vendor components

### tp-link cmm framework + daemons (no version stated)  (program, confidence high)
- Files: `lib/libcmm.so`, `lib/libcutil.so`, `lib/libos.so`, `lib/libxml.so`, `lib/libgdpr.so`, `usr/bin/httpd`, `usr/bin/cos`, `usr/bin/afcd`, `usr/bin/cmxdns`, `usr/bin/dnsProxy`, `usr/bin/dyndns`, `usr/bin/igmpd`, `usr/bin/noipdns`, `usr/bin/ntpc`, `usr/bin/pwdog`, `usr/bin/tddp`, `usr/bin/tdpd`, `usr/bin/tmpd`, `usr/bin/wanType`
- Version basis: not stated in image
- Evidence: TP-Link proprietary configuration-management stack: all link libcmm/libcutil/libos/libxml/libgdpr with RPATH /var/tmp/pc/; TDDP, TMP, DDNS (No-IP/Comexe/DynDNS clients written by TP-Link), web server httpd. libgdpr.so also hosts a static OpenSSL 0.9.8zh (separate component).

### tp-link utilities (no version stated)  (program, confidence high)
- Files: `usr/bin/ipping`, `usr/bin/wlNetlinkTool`, `usr/bin/ated_tp`, `usr/bin/upnpd`
- Version basis: not stated in image
- Evidence: TP-Link programs linking libos.so: ipping, wlNetlinkTool, ated_tp (TP-Link iwpriv-based ATE helper, "ated_iwpriv start"), upnpd (TP-Link IGD device on top of libupnp 1.6.19).

### tp-link kernel modules (no version stated)  (kernel-module, confidence high)
- Files: `lib/modules/afc.ko`, `lib/modules/ipt_STAT.ko`, `lib/modules/tp_domain.ko`
- Version basis: not stated in image
- Evidence: modinfo authors @tp-link.com.cn / @tp-link.net: afc.ko "Module for flow control", ipt_STAT.ko "Linux Netfilter module for network statistics", tp_domain.ko "The domain name tplinklogin.net."

## Medium-confidence items
- accel-pptp@0.8.5: pptp.ko modinfo: author "Kozlov D. (xeb@mail.ru)", "Point-to-Point Tunneling Protocol for Linux". Linux 2.6.36 has no in-tree PPTP driver (merged in 2.6.37), so this is the out-of-tree accel-pptp module; the matching accel-pptp pppd plugin is compiled into pppd (strings pptp_dispatch_packet, pptp_sock, version 0.8.5). MEDIUM: could alternatively be viewed as a backport of the later mainline pptp.c (same author, same 0.8.5 driver version).
- udhcp: udhcp-derived DHCP client/server: udhcp_logging, udhcp_addrNumToStr, udhcp_getSysUpTime, /var/tmp/dconf/udhcpc.conf, /var/tmp/udhcpd.leases. MEDIUM: heavily TP-Link-modified (links TP-Link libos.so) and no version string; could be scored as vendor code.
