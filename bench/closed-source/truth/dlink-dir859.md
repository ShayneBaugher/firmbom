# Ground truth: dlink-dir859

- Product: DIR-859 Rev A, firmware 1.03.B04 (D-Link)
- Image file: `DIR-859_REVA_FIRMWARE_1.03.B04.bin`
- Layout: SEAMA image (signature wrgac37_dlink.2013gui_dir859); LZMA kernel at 0x74, squashfs at 0x140094 (corrupt last block). ODM: Alpha Networks.

Summary: 33 third-party components, 3 vendor components; 113 ELF files in the extracted rootfs, all accounted for.

## Extraction / coverage notes
- squashfs @0x140094 extracted with sasquatch; one corrupt trailing block (read_block failed @0x7b93ff). The only file that could not be recovered is lib/libm.so.0 (uClibc libm). All other 1950 entries extracted.
- Static uClibc copies inside statically linked busybox, ssdk_sh, wlanconfig, 80211stats, athstats, radartool are not listed separately (no version banner).
- Web UI JavaScript (htdocs/web/js/jquery-1.8.2.min.js etc.) and htdocs PHP templates are not executable code objects in the sense of the spec and are not listed.
- Kernel extracted from SEAMA payload: LZMA stream at 0x74 (3.65 MB vmlinux).

## Third-party components

### linux @ 2.6.31  (kernel, confidence high)
- Files: `@image:0x74 (LZMA vmlinux)`, `lib/modules/nf_conntrack_ipv6.ko`, `lib/modules/nf_conntrack_pptp.ko`, `lib/modules/nf_conntrack_proto_gre.ko`, `lib/modules/nf_conntrack_sip.ko`, `lib/modules/nf_nat_pptp.ko`, `lib/modules/nf_nat_proto_gre.ko`, `lib/modules/nf_nat_sip.ko`
- Version basis: "Linux version 2.6.31-g6cc8052 (clone@localhost.localdomain) (gcc version 4.3.3 (GCC) ) #1 Wed May 6 16:09:45 CST 2015" in decompressed kernel; modules vermagic 2.6.31-g6cc8052
- Evidence: Qualcomm LSDK kernel (QCA956x, ath_* platform code). In-tree modules: nf_conntrack_{ipv6,pptp,proto_gre,sip}, nf_nat_{pptp,proto_gre,sip}.

### busybox @ 1.14.1  (program, confidence high)
- Files: `bin/busybox`
- Version basis: "BusyBox v1.14.1 (2015-05-06 18:37:01 CST)" in bin/busybox
- Evidence: Statically linked (static uClibc inside, not listed separately); 77 applet symlinks.

### uclibc @ 0.9.30  (shared-lib, confidence high)
- Files: `lib/ld-uClibc.so.0`, `lib/libc.so.0`, `lib/libcrypt.so.0`, `lib/libdl.so.0`, `lib/libnsl.so.0`, `lib/libpthread-0.9.30.so`, `lib/libresolv.so.0`, `lib/librt.so.0`, `lib/libm.so.0`
- Version basis: lib/libpthread-0.9.30.so file name; toolchain path "/opt/mips-gcc-4.3.3-uClibc-0.9.30" in debug info of several binaries
- Evidence: lib/libm.so.0 sits in the corrupt last squashfs block and could NOT be recovered (sasquatch: "failed to read/uncompress file .../lib/libm.so.0"); it is listed here by name only (symlink lib/libm.so -> libm.so.0 exists).

### gcc @ 4.3.3  (shared-lib, confidence high)
- Files: `lib/libgcc_s.so.1`
- Version basis: DWARF producer "GNU C 4.3.3 -g" and comp dir ".../toolchain_build_mips/gcc-4.3.3-final/mips-linux-uclibc/libgcc" in lib/libgcc_s.so.1
- Evidence: GCC runtime library libgcc_s.

### openssl @ 0.9.8zc  (shared-lib, confidence high)
- Files: `lib/libcrypto.so.0.9.8`, `lib/libssl.so.0.9.8`
- Version basis: "OpenSSL 0.9.8zc 15 Oct 2014" in libcrypto.so.0.9.8 and libssl.so.0.9.8

### zlib @ 1.2.3  (shared-lib, confidence high)
- Files: `lib/libz.so.1.2.3`
- Version basis: " deflate 1.2.3 Copyright 1995-2005 Jean-loup Gailly " in lib/libz.so.1.2.3

### libiconv @ 1.9  (shared-lib, confidence high)
- Files: `lib/libiconv.so.2.2.0`
- Version basis: exported data symbol _libiconv_version = 0x0109 (big-endian word in .data) in lib/libiconv.so.2.2.0
- Evidence: GNU libiconv; _libiconv_version encodes major<<8|minor = 1.9 (file name 2.2.0 is the libtool interface version).

### lzo @ 2.06  (shared-lib, confidence high)
- Files: `lib/liblzo2.so.2.0.0`
- Version basis: "2.06" and "Aug 12 2011" (LZO_VERSION_STRING / LZO_VERSION_DATE) in lib/liblzo2.so.2.0.0

### e2fsprogs (no version stated)  (shared-lib, confidence medium)
- Files: `lib/libuuid.so.1.0.0`
- Version basis: not stated in image
- Evidence: libuuid (gen_uuid.c, get_uuid_via_daemon, /var/lib/libuuid/clock.txt). MEDIUM: libuuid with this API exists in both e2fsprogs (>=1.41) and util-linux; Buildroot 2009.08 (the SDK toolchain) took libuuid from e2fsprogs. No version string.

### libnl-tiny (no version stated)  (shared-lib, confidence high)
- Files: `usr/lib/libnl-tiny.so`
- Version basis: not stated in image
- Evidence: OpenWrt libnl-tiny (nl_*/genl_*/nlmsg_* exports, genl_ctrl.c). No version.

### dnsmasq @ 2.45  (program, confidence high)
- Files: `usr/sbin/dnsmasq`
- Version basis: "dnsmasq-2.45" in usr/sbin/dnsmasq

### hostapd @ 0.5.9  (program, confidence high)
- Files: `usr/sbin/hostapd`, `lib/libwpa_common.so`, `lib/libwpa_ctrl.so`, `usr/sbin/wpatalk`
- Version basis: "hostapd v0.5.9" in usr/sbin/hostapd
- Evidence: Atheros/QCA fork of hostapd 0.5.9 ("Copyright (c) 2002-2007, Jouni Malinen", "Copyright (c) 2007-2008, Atheros Communications", madwifi driver, WPS). libwpa_common.so (TLSv1/X509 internal crypto) and libwpa_ctrl.so (wpa_ctrl_*) plus wpatalk come from the same Atheros hostapd/wpa_supplicant tree.

### iproute2 @ ss100224  (program, confidence high)
- Files: `usr/sbin/ip`, `usr/sbin/tc`
- Version basis: "ip utility, iproute2-ss%s" / "tc utility, iproute2-ss%s" with SNAPSHOT "100224" in usr/sbin/ip and usr/sbin/tc

### iptables @ 1.4.7  (program, confidence high)
- Files: `usr/sbin/iptables-multi`, `usr/sbin/ip6tables-multi`
- Version basis: "1.4.7" with "%s v%s" / "iptables-save v%s" in usr/sbin/iptables-multi and ip6tables-multi

### wireless_tools @ 29  (program, confidence high)
- Files: `usr/sbin/iwconfig`, `usr/sbin/iwlist`, `usr/sbin/iwpriv`
- Version basis: code loading "Wireless-Tools version %d" passes constant 29 ("li a2,29") in iwconfig, iwlist and iwpriv
- Evidence: libiw linked statically into each tool (no libiw.so in image).

### ppp @ 2.4.2b3  (program, confidence high)
- Files: `usr/sbin/pppd`
- Version basis: "pppd %s started by %s, uid %d" followed by "2.4.2b3" in usr/sbin/pppd
- Evidence: Alpha Networks-modified pppd with built-in pppoe/pptp/l2tp modules.

### radvd @ 1.8  (program, confidence high)
- Files: `usr/sbin/radvd`, `usr/sbin/radvdump`
- Version basis: "Version: %s" followed by "1.8" in radvd and radvdump

### ndisc6 @ 0.9.9  (program, confidence high)
- Files: `usr/sbin/rdisc6`
- Version basis: "ndisc6: IPv6 Neighbor/Router Discovery userland tool %s (%s)" followed by "0.9.9" and "$Rev: 625 $" in usr/sbin/rdisc6

### wide-dhcpv6 (no version stated)  (program, confidence high)
- Files: `usr/sbin/dhcp6-multi`
- Version basis: not stated in image
- Evidence: dhcp6c/dhcp6s multi-call (symlinks dhcp6c, dhcp6s); dhcp6c.conf, dhcp6cctlkey, dhcp6sctlkey, dhcp6s_duid. No version string.

### udhcp @ 0.9.8  (program, confidence high)
- Files: `usr/sbin/udhcpd`
- Version basis: "udhcpcd, version %s" followed by "0.9.8" in usr/sbin/udhcpd
- Evidence: Standalone udhcp 0.9.8 (client+server in one binary, /etc/udhcpd.conf, /usr/share/udhcpc/default.script).

### mdnsresponder (no version stated)  (program, confidence high)
- Files: `bin/mDNSResponderPosix`
- Version basis: not stated in image
- Evidence: Apple mDNSResponder POSIX build (mDNSCoreReceiveResponse, uDNS_ReceiveNATPacket, /var/run/mDNSResponder.pid). No version string.

### mtd-utils @ 1.4.5  (program, confidence high)
- Files: `usr/sbin/ubiattach`, `usr/sbin/ubidetach`, `usr/sbin/ubiformat`, `usr/sbin/ubimkvol`, `usr/sbin/ubirmvol`, `usr/sbin/ubiupdatevol`
- Version basis: DWARF comp dir "/opt/clone/dir859/progs.gpl/mtd-utils/mtd-utils-1.4.5/ubi-utils" in usr/sbin/ubi* (also "ubiformat version 1.5", "ubiattach version 1.1" tool versions)

### email @ 3.1.2  (program, confidence high)
- Files: `usr/sbin/email`
- Version basis: "email - By: Dean Jones. Email: deanjones@cleancode.org." and "Version %s - Date %s" with "3.1.2" in usr/sbin/email
- Evidence: Cleancode "email" command-line SMTP client.

### lld2d @ 1.2  (program, confidence medium)
- Files: `usr/sbin/lld2d`
- Version basis: "RELEASE 1.2" in usr/sbin/lld2d
- Evidence: Microsoft LLTD (Link Layer Topology Discovery) responder from the LLTD porting kit (lld2d.conf, lld2d.ico). MEDIUM on version: "RELEASE 1.2" is the only version-like string, not a conventional banner.

### bridge-utils (no version stated)  (static-embedded, confidence high)
- Files: `usr/sbin/nsbbox`
- Version basis: not stated in image
- Evidence: nsbbox (Alpha multi-call, brctl symlink) contains the libbridge API set (br_add_bridge, br_del_bridge, br_set_bridge_forward_delay, br_dump_bridge_id, br_get_version ...) and brctl command table ("addbr <bridge> add bridge", "addif <bridge> <device> add interface to bridge"). No version string.

### ntpclient (no version stated)  (static-embedded, confidence medium)
- Files: `usr/sbin/nsbbox`
- Version basis: not stated in image
- Evidence: nsbbox applet ntpclient_main with upstream ntpclient usage "Usage: %s [-c count] [-d] -h hostname [-i interval] [-l]" (Larry Doolittle ntpclient). MEDIUM: only the usage text and applet name identify it.

### smtpclient (no version stated)  (static-embedded, confidence medium)
- Files: `usr/sbin/nsbbox`
- Version basis: not stated in image
- Evidence: nsbbox applet smtpclient_main with "Usage: smtp [options] recipients ...", "-S, --smtp-host=HOST host where MTA can be contacted via SMTP" (Ralf S. Engelschall smtpclient). MEDIUM: identified from usage text only.

### nf_conntrack_rtsp @ 0.6.21  (kernel-module, confidence high)
- Files: `lib/modules/nf_conntrack_rtsp.ko`, `lib/modules/nf_nat_rtsp.ko`
- Version basis: "nf_conntrack_rtsp v0.6.21 loading" / "nf_nat_rtsp v0.6.21 loading"
- Evidence: Out-of-tree RTSP helper, author Tom Marshall.

### qca-lsdk-wlan @ 10.2-00082-4  (kernel-module, confidence high)
- Files: `lib/modules/umac.ko`, `lib/modules/ath_dev.ko`, `lib/modules/ath_hal.ko`, `lib/modules/ath_rate_atheros.ko`, `lib/modules/ath_dfs.ko`, `lib/modules/ath_pktlog.ko`, `lib/modules/adf.ko`, `lib/modules/asf.ko`, `sbin/wlanconfig`, `sbin/80211stats`, `sbin/athstats`, `sbin/radartool`
- Version basis: etc/config/drvver = "LSDK-WLAN-10.2-00082-4"; sources under "/opt/clone/dir859/progs.priv/madwifi_LSDK-WLAN-10.x/" in umac.ko and tools
- Evidence: QCA proprietary 802.11 driver stack (umac, ath_dev, ath_hal "0.9.17.1" HAL version, ath_rate_atheros, ath_dfs "Version 2.0.0", ath_pktlog, adf "Qualcomm Atheros Device Framework", asf) and its tools wlanconfig, 80211stats, athstats, radartool (DWARF comp dir .../wlan_modules/os/linux/tools).

### qca9880-firmware (no version stated)  (firmware-blob, confidence high)
- Files: `lib/modules/umac.ko`
- Version basis: not stated in image
- Evidence: umac.ko embeds target firmware arrays athwlan_AR9888v2_bin (228995 bytes), otp_AR9888v2_bin (7205 bytes) and utf_bin (169672 bytes) for the QCA9880/AR9888 v2 5 GHz radio (SGMT-segmented, compressed; no readable version string). lib/boardData_2_QC98XX_cus223_gld.bin is board calibration data, not code.

### qca-art2 (no version stated)  (program, confidence high)
- Files: `lib/modules/art.ko`, `sbin/nart.out`, `lib/libanwi.so`, `lib/libar9287.so`, `lib/libar9300.so`, `lib/libcal-2p.so`, `lib/libfield.so`, `lib/libLinkQc9K.so`, `lib/liblinkAr9k.so`, `lib/libpart.so`, `lib/libqc98xx.so`, `lib/libtlvtemplate.so`, `lib/libtlvutil.so`
- Version basis: not stated in image
- Evidence: Qualcomm Atheros Radio Test (ART2/NART) manufacturing test stack: nart.out, device libraries for AR9287/AR9300/QC98xx, art.ko ("Linux MDK driver 1.0", author muddin@atheros.com). Build paths "/swexport/Buildtools/PROJECTS/Art/UserAP9.2.0.413/..." and "/opt/tmp/LinuxART2CS10.2v4.9.286/sw/src/art2_main/..."; no single release version stated.

### qca-ssdk @ 1.2.2  (program, confidence high)
- Files: `usr/sbin/ssdk_sh`
- Version basis: " Welcome to SSDK Shell version: %s, at %s." with "1.2.2" and build date "2015-05-06-10:41:30" adjacent in usr/sbin/ssdk_sh
- Evidence: QCA switch SDK shell (prompt "dev0@qca>"), statically linked.

### qca-lsdk (no version stated)  (kernel-module, confidence high)
- Files: `lib/modules/athrs_gmac.ko`, `usr/sbin/ethreg`
- Version basis: not stated in image
- Evidence: Atheros LSDK Ethernet driver athrs_gmac.ko ("956x_GMAC: ..." messages) and the LSDK ethreg register tool (psts/slinktype symlinks). Toolchain path "/opt/clone/LSDK-10.2.00082-4/" appears in other binaries; no version string in these files.

## Vendor components

### alpha networks web/config framework (no version stated)  (program, confidence high)
- Files: `htdocs/cgibin`, `htdocs/fileaccess.cgi`, `sbin/httpd`, `usr/sbin/xmldb`, `usr/sbin/servd`, `usr/sbin/rgbin`, `usr/sbin/widget`, `usr/sbin/fileaccessd`, `usr/sbin/stunnel`, `usr/sbin/nsbbox`
- Version basis: not stated in image
- Evidence: D-Link/Alpha Networks proprietary stack: cgibin (HNAP, phpcgi, fwup/seama cgi; PHP-template engine for htdocs/*.php), httpd ("AlphaTCPNodelay"), xmldb ("Usage: xmldbc version 3"), servd/event/service, rgbin multi-call (seama "SEAMA version 0.20", httpc, login, scut ...), widget, fileaccess. usr/sbin/stunnel is an Alpha-written SSL tunnel ("stunnel: parse profile section", "print_all_session") linked to libssl, not upstream stunnel. nsbbox is the Alpha multi-call host for the embedded brctl/ntpclient/smtpclient (separate components).

### alpha networks daemons/utilities (no version stated)  (program, confidence high)
- Files: `usr/sbin/arpmonitor`, `usr/sbin/cwmHelper`, `usr/sbin/ddnsd`, `usr/sbin/gdataclient`, `usr/sbin/gpioc`, `usr/sbin/gpiod`, `usr/sbin/klogd`, `usr/sbin/logd`, `usr/sbin/logger`, `usr/sbin/mrd`, `usr/sbin/nameresolv`, `usr/sbin/peanut`, `usr/sbin/portt`, `usr/sbin/proxyd`, `usr/sbin/rndimage`, `usr/sbin/telnetd`, `usr/sbin/trigger`, `usr/sbin/ubcfg`, `usr/sbin/updateleases`
- Version basis: not stated in image
- Evidence: Alpha Networks programs: klogd/logger "version 0.01", logd "version 0.1", mrd (igmpproxy/mldproxy "%s versoin %s" 3.0 beta, own implementation), peanut "AlphaNetworks DynDNS Updater v1.0", proxyd "VERSION 0.0.1", rndimage (CAPTCHA, comment "Alphanetworks"), telnetd (small custom "TELNETD:" daemon), gdataclient (Google Docs device-info upload), ddnsd, portt/trigger, gpioc/gpiod, ubcfg, updateleases, arpmonitor, nameresolv, cwmHelper.

### alpha networks kernel modules (no version stated)  (kernel-module, confidence high)
- Files: `lib/modules/gpio.ko`, `lib/modules/rebootm.ko`, `lib/modules/nf_conntrack_ipsec_pass.ko`
- Version basis: not stated in image
- Evidence: gpio.ko (author yi_hung@alphanetworks.com), rebootm.ko ("Alphanetworks rebooting module"), nf_conntrack_ipsec_pass.ko (IPsec passthrough helper, no author, not mainline; assigned to the vendor).

## Medium-confidence items
- e2fsprogs: libuuid (gen_uuid.c, get_uuid_via_daemon, /var/lib/libuuid/clock.txt). MEDIUM: libuuid with this API exists in both e2fsprogs (>=1.41) and util-linux; Buildroot 2009.08 (the SDK toolchain) took libuuid from e2fsprogs. No version string.
- lld2d@1.2: Microsoft LLTD (Link Layer Topology Discovery) responder from the LLTD porting kit (lld2d.conf, lld2d.ico). MEDIUM on version: "RELEASE 1.2" is the only version-like string, not a conventional banner.
- ntpclient: nsbbox applet ntpclient_main with upstream ntpclient usage "Usage: %s [-c count] [-d] -h hostname [-i interval] [-l]" (Larry Doolittle ntpclient). MEDIUM: only the usage text and applet name identify it.
- smtpclient: nsbbox applet smtpclient_main with "Usage: smtp [options] recipients ...", "-S, --smtp-host=HOST host where MTA can be contacted via SMTP" (Ralf S. Engelschall smtpclient). MEDIUM: identified from usage text only.
