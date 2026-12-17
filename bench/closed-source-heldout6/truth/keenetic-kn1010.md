# Ground truth: keenetic-kn1010

- Product: Keenetic Giga (KN-1010) router, KeeneticOS 4.03.C.6.3-9 (4.3.6.3 stable), MediaTek MT7621 MIPS32 LE, musl
- Layout: KN-1010_stable_4.3.6.3_4.03.C.6.3-9.bin = legacy uImage 'KN-1010' (MIPS Linux, LZMA kernel at 0x40, 0x1a5b6a bytes, kernel 4.9-ndm-5) followed at 0x1e0000 by a squashfs (xz, 1652 files, 287 symlinks). Paths are relative to the squashfs root; the kernel entry points at the image#0x40.
- Image: dl/KN-1010_stable_4.3.6.3_4.03.C.6.3-9.bin

Summary: 72 third-party components, 3 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### musl @ 1.2.4  (third-party, shared-library, confidence high)
- Files: `usr/lib/libc.so`
- Version basis: usr/lib/libc.so is 'musl libc (mipsel-sf)' with version string 1.2.4 (__libc_version); ld-musl-mipsel-sf.path; srcpaths target-mipsel-linux-musl_musl

### gcc-runtime @ 13.4.0  (third-party, shared-library, confidence medium)
- Files: `lib/libgcc_s.so.1`, `lib/libatomic.so.1.2.0`, `lib/libssp.so.0.0.0`, `usr/lib/libsupc++.so`
- Version basis: 'GCC: (crosstool-NG 1.24.0-rc2-ndm-31-2 - NDMS Toolkit 1.0.0) 13.4.0' in every ELF; libgcc_s/libatomic/libssp/libsupc++ runtime libraries ship in the image

### openssl @ 3.0.16  (third-party, shared-library, confidence high)
- Files: `usr/lib/libcrypto.so.3`, `usr/lib/libssl.so.3`, `usr/lib/ossl-modules/legacy.so`
- Version basis: 'OpenSSL 3.0.16 11 Feb 2025' in libcrypto.so.3 and nginx

### zlib @ 1.3.1  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libz.so.1.3.1`
- Version basis: library file name libz.so.1.3.1 (full SONAME version); deflate/inflate API present

### curl @ 8.11.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libcurl.so.4.8.0`
- Version basis: 'libcurl/8.11.0' string in libcurl.so.4.8.0

### nghttp2 @ 1.63.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libnghttp2.so.14.28.2`
- Version basis: build path '.../nghttp2-1.63.0/lib/nghttp2_frame.c' embedded in libnghttp2.so.14.28.2

### libevent @ 2.1.12  (third-party, shared-library, confidence high)
- Files: `usr/lib/libevent-2.1.so.7.0.1`
- Version basis: '2.1.12-stable' (event_get_version) in libevent-2.1.so.7.0.1

### libpcap @ 1.9.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libpcap.so.1`
- Version basis: 'libpcap version 1.9.1 (with TPACKET_V3)' in libpcap.so.1

### pcre @ 8.45  (third-party, shared-library, confidence high)
- Files: `usr/lib/libpcre.so.1.2.13`, `usr/lib/libpcreposix.so.0.0.7`
- Version basis: '8.45 2021-06-15' version string in libpcre.so.1.2.13 (PCRE1, not PCRE2); libpcreposix is the POSIX wrapper

### sqlite @ 3.7.15.2  (third-party, shared-library, confidence high)
- Files: `usr/lib/libsqlite3.so.0.8.6`
- Version basis: sqlite3_libversion string '3.7.15.2' and source id '2013-01-09 11:53:05 c0e09560...' in libsqlite3.so.0.8.6; also dynamically used by minidlna and mod_webdav

### lz4 @ 1.9.2  (third-party, shared-library, confidence high)
- Files: `usr/lib/liblz4.so.1.9.2`
- Version basis: library file name liblz4.so.1.9.2 and string '1.9.2' in the library

### lzo @ not stated in image  (third-party, shared-library, confidence high)
- Files: `usr/lib/liblzo2.so.2.0.0`
- Version basis: liblzo2.so.2.0.0 exports lzo1*/lzo2 API; SONAME 2.0.0 is the ABI number, release not stated

### libnl @ not stated in image  (third-party, shared-library, confidence high)
- Files: `usr/lib/libnl-3.so.200.26.0`, `usr/lib/libnl-genl-3.so.200.26.0`
- Version basis: libnl-3.so.200 and libnl-genl-3.so.200 shared libraries (symbol versions up to libnl_3_6); upstream release number not stated

### libusb @ not stated in image  (third-party, shared-library, confidence high)
- Files: `usr/lib/libusb-1.0.so.0.1.0`
- Version basis: libusb-1.0.so.0.1.0 (libusb 1.0 API); upstream release not stated; needed by zted and nvox

### libunwind @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libunwind.so.8.0.1`
- Version basis: libunwind.so.8.0.1 shared library; SONAME 8.0.1 is the ABI number

### libcap-ng @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libcap-ng.so.0.0.0`
- Version basis: libcap-ng.so.0.0.0 shared library; SONAME is the ABI number

### libgcrypt @ 1.6.6  (third-party, static, confidence medium)
- Files: `usr/lib/uams/uams_dhx2_passwd.so`
- Version basis: statically linked in the netatalk DHX2 UAM: 'Libgcrypt warning: missing initialization...' messages and version string '1.6.6'

### libjpeg-turbo @ 2.1.2  (third-party, static, confidence high)
- Files: `usr/bin/minidlna`
- Version basis: 'libjpeg-turbo version 2.1.2 (build 20251015)' string in minidlna (static)
- Note: the string '6b  27-Mar-1998' is the IJG libjpeg API compat banner of the same library

### getdns @ 1.7.0  (third-party, static, confidence high)
- Files: `usr/sbin/stubby`
- Version basis: 'getdns 1.7.0 configured on 2025-10-15T19:14:02Z for the December 2015 version of the API' in stubby (static)

### lighttpd @ 1.4.55  (third-party, executable, confidence high)
- Files: `usr/sbin/lighttpd`, `usr/lib/lighttpd/mod_access.so`, `usr/lib/lighttpd/mod_accesslog.so`, `usr/lib/lighttpd/mod_alias.so`, `usr/lib/lighttpd/mod_dirlisting.so`, `usr/lib/lighttpd/mod_extforward.so`, `usr/lib/lighttpd/mod_indexfile.so`, `usr/lib/lighttpd/mod_ndmacl.so`, `usr/lib/lighttpd/mod_staticfile.so`, `usr/lib/lighttpd/mod_webdav.so`
- Version basis: 'lighttpd/1.4.55-1.4.55-13' in usr/sbin/lighttpd; mod_*.so modules ship alongside

### nginx @ 1.24.0  (third-party, executable, confidence high)
- Files: `usr/sbin/nginx`
- Version basis: 'nginx/1.24.0' in usr/sbin/nginx; links OpenSSL 3.0.16 (static copy 'OpenSSL 3.0.16 11 Feb 2025' also present) and PCRE

### dropbear @ 2022.82  (third-party, executable, confidence high)
- Files: `usr/sbin/dropbear`
- Version basis: 'Dropbear SSH multi-purpose v%s' with version string '2022.82' in usr/sbin/dropbear

### openvpn @ 2.6.13  (third-party, executable, confidence high)
- Files: `usr/sbin/openvpn`
- Version basis: 'OpenVPN 2.6.13 [SSL (OpenSSL)] [LZO] [LZ4] [EPOLL] [MH/PKTINFO] [AEAD] [DCO]' in usr/sbin/openvpn

### strongswan @ 5.9.14  (third-party, executable, confidence high)
- Files: `usr/lib/ipsec/charon`, `usr/lib/ipsec/starter`, `usr/lib/ipsec/stroke`, `usr/sbin/swanctl`, `usr/lib/ipsec/libcharon.so.0.0.0`, `usr/lib/ipsec/libradius.so.0.0.0`, `usr/lib/ipsec/libstrongswan.so.0.0.0`, `usr/lib/ipsec/libtls.so.0.0.0`, `usr/lib/ipsec/libvici.so.0.0.0`, `etc/strongswan.conf`, `etc/strongswan.d/charon/basic-plugins.conf`
- Version basis: 'Status of IKE charon daemon (strongSwan 5.9.14, ...' in usr/lib/ipsec/libcharon.so.0.0.0; charon links libstrongswan

### ppp @ 2.4.4  (third-party, executable, confidence medium)
- Files: `usr/sbin/pppd`, `usr/sbin/chat`, `usr/lib/pppd/pppol2tp.so`, `usr/lib/pppd/rp-pppoe.so`, `usr/lib/pppd/pptp.so`
- Version basis: pppd binary holds 'pppd version %s' and the version string '2.4.4-4' (Keenetic patched build)

### accel-ppp @ 1.12  (third-party, executable, confidence high)
- Files: `usr/sbin/accel-pppd`, `usr/lib/accel-ppp/libauth_mschap_v2.so`, `usr/lib/accel-ppp/libauth_pap.so`, `usr/lib/accel-ppp/libchap-secrets.so`, `usr/lib/accel-ppp/libippool.so`, `usr/lib/accel-ppp/libipv6_dhcp.so`, `usr/lib/accel-ppp/libipv6_nd.so`, `usr/lib/accel-ppp/libipv6pool.so`, `usr/lib/accel-ppp/libl2tp.so`, `usr/lib/accel-ppp/liblog_syslog.so`, `usr/lib/accel-ppp/libpppd_compat.so`, `usr/lib/accel-ppp/libpppoe.so`, `usr/lib/accel-ppp/libpptp.so`, `usr/lib/accel-ppp/libradius.so`, `usr/lib/accel-ppp/libsigchld.so`, `usr/lib/accel-ppp/libsstp.so`, `usr/lib/accel-ppp/libtriton.so`, `usr/share/accel-ppp/l2tp/dictionary`, `usr/share/accel-ppp/l2tp/dictionary.rfc2661`, `usr/share/accel-ppp/l2tp/dictionary.rfc3931`, `usr/share/accel-ppp/radius/dictionary`, `usr/share/accel-ppp/radius/dictionary.alcatel`, `usr/share/accel-ppp/radius/dictionary.cisco`, `usr/share/accel-ppp/radius/dictionary.dhcp`, `usr/share/accel-ppp/radius/dictionary.microsoft`, `usr/share/accel-ppp/radius/dictionary.rfc2865`, `usr/share/accel-ppp/radius/dictionary.rfc2866`, `usr/share/accel-ppp/radius/dictionary.rfc2867`, `usr/share/accel-ppp/radius/dictionary.rfc2868`, `usr/share/accel-ppp/radius/dictionary.rfc2869`, `usr/share/accel-ppp/radius/dictionary.rfc3162`, `usr/share/accel-ppp/radius/dictionary.rfc3576`, `usr/share/accel-ppp/radius/dictionary.rfc3580`, `usr/share/accel-ppp/radius/dictionary.rfc4072`, `usr/share/accel-ppp/radius/dictionary.rfc4372`, `usr/share/accel-ppp/radius/dictionary.rfc4675`, `usr/share/accel-ppp/radius/dictionary.rfc4679`, `usr/share/accel-ppp/radius/dictionary.rfc4818`, `usr/share/accel-ppp/radius/dictionary.rfc4849`, `usr/share/accel-ppp/radius/dictionary.rfc5176`, `usr/share/accel-ppp/radius/dictionary.rfc6911`
- Version basis: 'accel-ppp version 1.12-20' in usr/sbin/accel-pppd; plugin libs under usr/lib/accel-ppp; RADIUS/L2TP dictionaries under usr/share/accel-ppp

### sstp-client @ 1.0.12  (third-party, executable, confidence medium)
- Files: `usr/bin/sstpc`, `usr/lib/libsstp_api-0.so`, `usr/lib/pppd/sstp-pppd-plugin.so`
- Version basis: '1.0.12' next to 'http://sourceforge.net/projects/sstp-client' in usr/bin/sstpc

### coovachilli @ 1.6  (third-party, executable, confidence high)
- Files: `usr/sbin/chilli`, `usr/sbin/chilli_opt`, `usr/sbin/chilli_query`
- Version basis: built-in HTML 'CoovaChilli 1.6' (Copyright Mondru AB / David Bird, coova.github.io) in usr/sbin/chilli

### netatalk @ 3.1.18  (third-party, executable, confidence high)
- Files: `usr/sbin/afpd`, `usr/sbin/netatalk`, `usr/sbin/cnid_dbd`, `usr/sbin/cnid_metad`, `usr/lib/libatalk.so.0.0.0`, `usr/lib/uams/uams_guest.so`, `usr/lib/uams/uams_dhx2_passwd.so`
- Version basis: '3.1.18' beside 'afpd %s - Apple Filing Protocol (AFP) daemon of Netatalk' in usr/sbin/afpd

### avahi @ 0.8  (third-party, executable, confidence medium)
- Files: `usr/sbin/avahi-daemon`
- Version basis: '%s 0.8 starting up.' in usr/sbin/avahi-daemon

### isc-dhcp @ 4.4.3  (third-party, executable, confidence medium)
- Files: `usr/sbin/dhcpd`
- Version basis: 'ISC DHCP Server', 'isc-dhcpd-' and version string '4.4.3' in usr/sbin/dhcpd

### miniupnpd @ not stated in image  (third-party, executable, confidence medium)
- Files: `usr/sbin/miniupnpd`
- Version basis: server banner 'Keenetic Ltd. UPnP/1.1 MiniUPnPd/2.0' and 'version 2.0 starting'; 2.0 is the banner constant of a patched build, treated as not a reliable upstream release

### minidlna @ not stated in image  (third-party, executable, confidence medium)
- Files: `usr/bin/minidlna`
- Version basis: MiniDLNA server binary (id3, sqlite3, libjpeg-turbo statically/dynamically linked); release string not found

### mini_snmpd @ 1.4-rc1  (third-party, executable, confidence high)
- Files: `usr/sbin/mini_snmpd`
- Version basis: 'Mini snmpd v1.4-rc1 -- Minimal SNMP daemon for embedded UNIX systems' in usr/sbin/mini_snmpd

### pure-ftpd @ 1.0.36  (third-party, executable, confidence high)
- Files: `usr/sbin/pure-ftpd`
- Version basis: 'pure-ftpd v1.0.36 [privsep]' in usr/sbin/pure-ftpd

### radvd @ 2.15  (third-party, executable, confidence medium)
- Files: `usr/sbin/radvd`
- Version basis: '2.15' adjacent to 'Version: %s' (radvd -V banner) in usr/sbin/radvd

### odhcp6c @ not stated in image  (third-party, executable, confidence high)
- Files: `usr/sbin/odhcp6c`
- Version basis: odhcp6c client ('Usage: odhcp6c [options] <interface>'); upstream release not stated

### stubby @ 0.4.0  (third-party, executable, confidence high)
- Files: `usr/sbin/stubby`
- Version basis: 'Stubby 0.4.0' in usr/sbin/stubby

### https_dns_proxy @ 2024.12.12  (third-party, executable, confidence high)
- Files: `usr/sbin/https_dns_proxy`
- Version basis: 'Version 2024.12.12-9e7bf6c' in usr/sbin/https_dns_proxy

### deadwood @ not stated in image  (third-party, executable, confidence high)
- Files: `usr/sbin/deadwood`
- Version basis: MaraDNS Deadwood recursive resolver ('Usage: Deadwood [-f dwood3rc]'); only 'git-8886bcbb01' build id, no release number

### transmission @ 3.00  (third-party, executable, confidence high)
- Files: `usr/sbin/transmissiond`
- Version basis: '3.00 (ab47000043)' version string and /transmission/ web paths in usr/sbin/transmissiond; 'Bits on Wheels 1.0.5' text is the bundled libtransmission/ dht strings

### hev-socks5-tunnel @ not stated in image  (third-party, executable, confidence high)
- Files: `usr/bin/hev-socks5-tunnel`
- Version basis: HevSocks5Client/Session class names and 'Version: %u.%u.%u %s' format; numeric version compiled in separately, not found as a string

### badvpn @ 1.999.130  (third-party, executable, confidence high)
- Files: `usr/bin/badvpn-tun2socks`
- Version basis: build path '.../badvpn-1.999.130-2/tun2socks/tun2socks.c' in usr/bin/badvpn-tun2socks

### udpxy @ not stated in image  (third-party, executable, confidence high)
- Files: `usr/bin/udpxy`
- Version basis: 'udpxy v. %s (Build %d)' footer and 'Copyright (C) 2008-2013 Pavel V. Cherenkov' in usr/bin/udpxy; release not stated

### iperf3 @ 3.12  (third-party, executable, confidence medium)
- Files: `usr/bin/iperf3`
- Version basis: '3.12' version constant next to iperf3 option parsing strings in usr/bin/iperf3

### wpa_supplicant @ 0.5.9  (third-party, executable, confidence high)
- Files: `usr/sbin/ndot1x`
- Version basis: 'wpa_supplicant v0.5.9 Copyright (c) 2' in usr/sbin/ndot1x (802.1X wired supplicant)

### tuxera-smb @ 3020.9.24.21  (third-party, executable, confidence high)
- Files: `sbin/tsmb-server`, `bin/tsmb-cfg`, `bin/tsmb-passwd`, `bin/tsmb-privilege`, `lib/modules/4.9-ndm-5/tsmb.ko`
- Version basis: 'tsmb-server version %s' + '3020.9.24.21' in sbin/tsmb-server; tsmb.ko modinfo version=3020.9.24.21 author Tuxera Inc., license Proprietary; helper tools built with a separate GCC 13.2.0 toolchain
- Note: Tuxera SMB (TSMB) server, proprietary

### tuxera-fat @ 3021.3.22.31  (third-party, kernel-module, confidence high)
- Files: `lib/modules/4.9-ndm-5/tfat.ko`
- Version basis: tfat.ko modinfo version=3021.3.22.31, 'Commercial. For support email support@tuxera.com', author Tuxera Inc.

### tuxera-ntfs @ 3022.5.18.12  (third-party, kernel-module, confidence high)
- Files: `lib/modules/4.9-ndm-5/tntfs.ko`
- Version basis: tntfs.ko modinfo version=3022.5.18.12, 'Commercial. For support email support@tuxera.com', author Tuxera Inc.

### ipoque-pace2 @ 4.0.52  (third-party, shared-library, confidence high)
- Files: `usr/lib/libipoque_pace2.so.4.0.52`, `usr/lib/plugin-custom-service-classifier.so.0.3.9`, `usr/bin/ntced`
- Version basis: SONAME/file name libipoque_pace2.so.4.0.52 (R&S/ipoque PACE 2 DPI engine; exports pace2_get_version etc.); ntced and the classifier plugin call pace2_* APIs
- Note: proprietary DPI engine used for traffic classification

### mediatek-mt7615-driver @ 5.1.0.1  (third-party, kernel-module, confidence high)
- Files: `lib/modules/4.9-ndm-5/mt7615_ap.ko`
- Version basis: build path '.../mt7615-5.1.0.1-135/...' embedded in mt7615_ap.ko; proprietary MediaTek Wi-Fi driver

### mediatek-hwnat @ 5.0.7.0  (third-party, kernel-module, confidence high)
- Files: `lib/modules/4.9-ndm-5/hw_nat.ko`
- Version basis: build path '.../mtk-hwnat-5.0.7.0-15/...' in hw_nat.ko, 'MediaTek Hardware NAT', Proprietary

### mediatek-mt7615-firmware @ not stated in image  (third-party, firmware-blob, confidence medium)
- Files: `lib/firmware/WIFI_RAM_CODE_MT7615.bin`, `lib/firmware/mt7615_patch_e3_hdr.bin`, `lib/firmware/MT7615_cr4_noReOrdering.bin`, `etc/wlan/MT7615_EEPROM1.bin`, `etc/wlan/SingleSKU_.dat`, `etc/wlan/SingleSKU_EU.dat`
- Version basis: MT7615 Wi-Fi RAM code, patch and CR4 firmware plus EEPROM and SingleSKU tables, file names

### realtek-rtl_nic-firmware @ not stated in image  (third-party, firmware-blob, confidence medium)
- Files: `lib/firmware/rtl_nic/rtl8153a-2.fw`, `lib/firmware/rtl_nic/rtl8153a-3.fw`, `lib/firmware/rtl_nic/rtl8153a-4.fw`, `lib/firmware/rtl_nic/rtl8153b-2.fw`, `lib/firmware/rtl_nic/rtl8153c-1.fw`, `lib/firmware/rtl_nic/rtl8156a-2.fw`, `lib/firmware/rtl_nic/rtl8156b-2.fw`
- Version basis: rtl8153a/8153b/8153c/8156a/8156b firmware blobs under lib/firmware/rtl_nic (used by r8152.ko)

### realtek-r8152 @ v1.12.12  (third-party, kernel-module, confidence medium)
- Files: `lib/modules/4.9-ndm-5/r8152.ko`
- Version basis: r8152.ko modinfo version=v1.12.12, author Realtek linux nic maintainers

### mediatek-eip93 @ not stated in image  (third-party, kernel-module, confidence medium)
- Files: `lib/modules/4.9-ndm-5/eip93_cryptoapi.ko`
- Version basis: eip93_cryptoapi.ko crypto engine driver (EIP93 hardware crypto, MediaTek SoC SDK); no release string

### exfat-linux @ 5.11.16  (third-party, kernel-module, confidence high)
- Files: `lib/modules/4.9-ndm-5/exfat.ko`
- Version basis: build path '.../exfat-linux-5.11.16-1/...' in exfat.ko; author Samsung Electronics

### ipt_NETFLOW @ 2.4  (third-party, kernel-module, confidence high)
- Files: `lib/modules/4.9-ndm-5/ipt_NETFLOW.ko`
- Version basis: ipt_NETFLOW.ko modinfo version=2.4-1 (author abc@openwall.com), build path '.../ipt-netflow-2.4-1/'

### ovpn-dco @ 2.6.5  (third-party, kernel-module, confidence medium)
- Files: `lib/modules/4.9-ndm-5/ovpn-dco.ko`
- Version basis: build path '.../ovpn-dco-2.6.5-3/...' in ovpn-dco.ko; modinfo version=2.0.0 (OpenVPN, Inc.)

### wireguard @ 1.0.20200623  (third-party, kernel-module, confidence high)
- Files: `lib/modules/4.9-ndm-5/wireguard.ko`
- Version basis: wireguard.ko modinfo version=1.0.20200623 and build path '.../wireguard-1.0.20200623-18/'

### sch_cake @ 0.6  (third-party, kernel-module, confidence medium)
- Files: `lib/modules/4.9-ndm-5/sch_cake.ko`
- Version basis: build path '.../sch_cake-0.6/sch_cake.c' in sch_cake.ko

### nat46 @ not stated in image  (third-party, kernel-module, confidence medium)
- Files: `lib/modules/4.9-ndm-5/nat46.ko`
- Version basis: nat46.ko stateless NAT46 translation (author Andrew Yourtchenko); release not stated

### xtables-addons @ 2.14  (third-party, kernel-module, confidence high)
- Files: `lib/modules/4.9-ndm-5/compat_xtables.ko`, `lib/modules/4.9-ndm-5/xt_ACCOUNT.ko`, `lib/modules/4.9-ndm-5/xt_CHAOS.ko`, `lib/modules/4.9-ndm-5/xt_DELUDE.ko`, `lib/modules/4.9-ndm-5/xt_DHCPMAC.ko`, `lib/modules/4.9-ndm-5/xt_DNETMAP.ko`, `lib/modules/4.9-ndm-5/xt_IPMARK.ko`, `lib/modules/4.9-ndm-5/xt_LOGMARK.ko`, `lib/modules/4.9-ndm-5/xt_SYSRQ.ko`, `lib/modules/4.9-ndm-5/xt_TARPIT.ko`, `lib/modules/4.9-ndm-5/xt_condition.ko`, `lib/modules/4.9-ndm-5/xt_fuzzy.ko`, `lib/modules/4.9-ndm-5/xt_geoip.ko`, `lib/modules/4.9-ndm-5/xt_iface.ko`, `lib/modules/4.9-ndm-5/xt_ipp2p.ko`, `lib/modules/4.9-ndm-5/xt_ipv4options.ko`, `lib/modules/4.9-ndm-5/xt_length2.ko`, `lib/modules/4.9-ndm-5/xt_lscan.ko`, `lib/modules/4.9-ndm-5/xt_psd.ko`, `lib/modules/4.9-ndm-5/xt_quota2.ko`
- Version basis: build path '.../xtables-addons-2.14/extensions/xt_TARPIT.c' in xt_TARPIT.ko and xt_geoip.ko; the other listed xt_* modules are xtables-addons extensions (authors Jan Engelhardt et al.)

### angular @ 18.2.13  (third-party, web-asset, confidence medium)
- Files: `usr/share/htdocs_/vendor.238eaa341d3874ba.js`, `usr/share/htdocs_/main.a672db597999c561.js`, `usr/share/htdocs_/wizards/vendor.405712d63431e2b9.js`, `usr/share/htdocs_/wizards/main.05214e70b24b1f3f.js`
- Version basis: version string '18.2.13' in the @angular/core bundle usr/share/htdocs_/vendor.*.js; the setup-wizard bundle wizards/vendor.*.js carries Angular 16.2.12

### lodash @ 4.17.21  (third-party, web-asset, confidence high)
- Files: `usr/share/htdocs_/vendor.238eaa341d3874ba.js`, `usr/share/htdocs_/wizards/vendor.405712d63431e2b9.js`
- Version basis: lodash VERSION="4.17.21" in both vendor bundles

### core-js @ 3.39.0  (third-party, web-asset, confidence high)
- Files: `usr/share/htdocs_/polyfills.cf3d3c09b1529154.js`, `usr/share/htdocs_/wizards/polyfills.c370a66450c30ae3.js`
- Version basis: core-js shared store version 3.39.0 (2014-2024 Denis Pushkarev) in polyfills.*.js; the wizard polyfills bundle carries core-js 3.16.4 (2021)

### zone.js @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `usr/share/htdocs_/polyfills.cf3d3c09b1529154.js`, `usr/share/htdocs_/wizards/polyfills.c370a66450c30ae3.js`
- Version basis: 'Zone.js (Polyfilling Promise api...' strings in both polyfills bundles; release number not stated

### roboto-font @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `usr/share/htdocs_/assets/fonts/roboto/Roboto-Bold.woff2`, `usr/share/htdocs_/assets/fonts/roboto/Roboto-Italic.woff2`, `usr/share/htdocs_/assets/fonts/roboto/Roboto-Regular.woff2`, `usr/share/htdocs_/wizards/assets/fonts/roboto/Roboto-Bold.woff2`, `usr/share/htdocs_/wizards/assets/fonts/roboto/Roboto-Regular.woff2`
- Version basis: Roboto-Regular/Bold/Italic woff2 font files (Google, Apache 2.0)

### material-icons-font @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `usr/share/htdocs_/wizards/assets/fonts/material-icons/MaterialIcons-Regular.woff2`
- Version basis: MaterialIcons-Regular.woff2 (Google Material Icons font)

### ca-certificates @ not stated in image  (third-party, data, confidence medium)
- Files: `etc/ssl/certs/ACCVRAIZ1.crt`, `etc/ssl/certs/AC_RAIZ_FNMT-RCM.crt`, `etc/ssl/certs/AC_RAIZ_FNMT-RCM_SERVIDORES_SEGUROS.crt`, `etc/ssl/certs/ANF_Secure_Server_Root_CA.crt`, `etc/ssl/certs/Actalis_Authentication_Root_CA.crt`, `etc/ssl/certs/AffirmTrust_Commercial.crt`, `etc/ssl/certs/AffirmTrust_Networking.crt`, `etc/ssl/certs/AffirmTrust_Premium.crt`, `etc/ssl/certs/AffirmTrust_Premium_ECC.crt`, `etc/ssl/certs/Amazon_Root_CA_1.crt`, `etc/ssl/certs/Amazon_Root_CA_2.crt`, `etc/ssl/certs/Amazon_Root_CA_3.crt`, `etc/ssl/certs/Amazon_Root_CA_4.crt`, `etc/ssl/certs/Atos_TrustedRoot_2011.crt`, `etc/ssl/certs/Atos_TrustedRoot_Root_CA_ECC_TLS_2021.crt`, `etc/ssl/certs/Atos_TrustedRoot_Root_CA_RSA_TLS_2021.crt`, `etc/ssl/certs/Autoridad_de_Certificacion_Firmaprofesional_CIF_A62634068.crt`, `etc/ssl/certs/BJCA_Global_Root_CA1.crt`, `etc/ssl/certs/BJCA_Global_Root_CA2.crt`, `etc/ssl/certs/Baltimore_CyberTrust_Root.crt`, `etc/ssl/certs/Buypass_Class_2_Root_CA.crt`, `etc/ssl/certs/Buypass_Class_3_Root_CA.crt`, `etc/ssl/certs/CA_Disig_Root_R2.crt`, `etc/ssl/certs/CFCA_EV_ROOT.crt`, `etc/ssl/certs/COMODO_Certification_Authority.crt`, `etc/ssl/certs/COMODO_ECC_Certification_Authority.crt`, `etc/ssl/certs/COMODO_RSA_Certification_Authority.crt`, `etc/ssl/certs/Certainly_Root_E1.crt`, `etc/ssl/certs/Certainly_Root_R1.crt`, `etc/ssl/certs/Certigna.crt`, `etc/ssl/certs/Certigna_Root_CA.crt`, `etc/ssl/certs/Certum_EC-384_CA.crt`, `etc/ssl/certs/Certum_Trusted_Network_CA.crt`, `etc/ssl/certs/Certum_Trusted_Network_CA_2.crt`, `etc/ssl/certs/Certum_Trusted_Root_CA.crt`, `etc/ssl/certs/CommScope_Public_Trust_ECC_Root-01.crt`, `etc/ssl/certs/CommScope_Public_Trust_ECC_Root-02.crt`, `etc/ssl/certs/CommScope_Public_Trust_RSA_Root-01.crt`, `etc/ssl/certs/CommScope_Public_Trust_RSA_Root-02.crt`, `etc/ssl/certs/Comodo_AAA_Services_root.crt`, `etc/ssl/certs/D-TRUST_BR_Root_CA_1_2020.crt`, `etc/ssl/certs/D-TRUST_EV_Root_CA_1_2020.crt`, `etc/ssl/certs/D-TRUST_Root_Class_3_CA_2_2009.crt`, `etc/ssl/certs/D-TRUST_Root_Class_3_CA_2_EV_2009.crt`, `etc/ssl/certs/DigiCert_Assured_ID_Root_CA.crt`, `etc/ssl/certs/DigiCert_Assured_ID_Root_G2.crt`, `etc/ssl/certs/DigiCert_Assured_ID_Root_G3.crt`, `etc/ssl/certs/DigiCert_Global_Root_CA.crt`, `etc/ssl/certs/DigiCert_Global_Root_G2.crt`, `etc/ssl/certs/DigiCert_Global_Root_G3.crt`, `etc/ssl/certs/DigiCert_High_Assurance_EV_Root_CA.crt`, `etc/ssl/certs/DigiCert_TLS_ECC_P384_Root_G5.crt`, `etc/ssl/certs/DigiCert_TLS_RSA4096_Root_G5.crt`, `etc/ssl/certs/DigiCert_Trusted_Root_G4.crt`, `etc/ssl/certs/Entrust.net_Premium_2048_Secure_Server_CA.crt`, `etc/ssl/certs/Entrust_Root_Certification_Authority.crt`, `etc/ssl/certs/Entrust_Root_Certification_Authority_-_EC1.crt`, `etc/ssl/certs/Entrust_Root_Certification_Authority_-_G2.crt`, `etc/ssl/certs/Entrust_Root_Certification_Authority_-_G4.crt`, `etc/ssl/certs/GDCA_TrustAUTH_R5_ROOT.crt`, `etc/ssl/certs/GLOBALTRUST_2020.crt`, `etc/ssl/certs/GTS_Root_R1.crt`, `etc/ssl/certs/GTS_Root_R2.crt`, `etc/ssl/certs/GTS_Root_R3.crt`, `etc/ssl/certs/GTS_Root_R4.crt`, `etc/ssl/certs/GlobalSign_ECC_Root_CA_-_R4.crt`, `etc/ssl/certs/GlobalSign_ECC_Root_CA_-_R5.crt`, `etc/ssl/certs/GlobalSign_Root_CA.crt`, `etc/ssl/certs/GlobalSign_Root_CA_-_R3.crt`, `etc/ssl/certs/GlobalSign_Root_CA_-_R6.crt`, `etc/ssl/certs/GlobalSign_Root_E46.crt`, `etc/ssl/certs/GlobalSign_Root_R46.crt`, `etc/ssl/certs/Go_Daddy_Class_2_CA.crt`, `etc/ssl/certs/Go_Daddy_Root_Certificate_Authority_-_G2.crt`, `etc/ssl/certs/HARICA_TLS_ECC_Root_CA_2021.crt`, `etc/ssl/certs/HARICA_TLS_RSA_Root_CA_2021.crt`, `etc/ssl/certs/Hellenic_Academic_and_Research_Institutions_ECC_RootCA_2015.crt`, `etc/ssl/certs/Hellenic_Academic_and_Research_Institutions_RootCA_2015.crt`, `etc/ssl/certs/HiPKI_Root_CA_-_G1.crt`, `etc/ssl/certs/Hongkong_Post_Root_CA_3.crt`, `etc/ssl/certs/ISRG_Root_X1.crt`, `etc/ssl/certs/ISRG_Root_X2.crt`, `etc/ssl/certs/IdenTrust_Commercial_Root_CA_1.crt`, `etc/ssl/certs/IdenTrust_Public_Sector_Root_CA_1.crt`, `etc/ssl/certs/Izenpe.com.crt`, `etc/ssl/certs/Microsec_e-Szigno_Root_CA_2009.crt`, `etc/ssl/certs/Microsoft_ECC_Root_Certificate_Authority_2017.crt`, `etc/ssl/certs/Microsoft_RSA_Root_Certificate_Authority_2017.crt`, `etc/ssl/certs/NAVER_Global_Root_Certification_Authority.crt`, `etc/ssl/certs/NetLock_Arany_=Class_Gold=_Főtanúsítvány.crt`, `etc/ssl/certs/OISTE_WISeKey_Global_Root_GB_CA.crt`, `etc/ssl/certs/OISTE_WISeKey_Global_Root_GC_CA.crt`, `etc/ssl/certs/QuoVadis_Root_CA_1_G3.crt`, `etc/ssl/certs/QuoVadis_Root_CA_2.crt`, `etc/ssl/certs/QuoVadis_Root_CA_2_G3.crt`, `etc/ssl/certs/QuoVadis_Root_CA_3.crt`, `etc/ssl/certs/QuoVadis_Root_CA_3_G3.crt`, `etc/ssl/certs/SSL.com_EV_Root_Certification_Authority_ECC.crt`, `etc/ssl/certs/SSL.com_EV_Root_Certification_Authority_RSA_R2.crt`, `etc/ssl/certs/SSL.com_Root_Certification_Authority_ECC.crt`, `etc/ssl/certs/SSL.com_Root_Certification_Authority_RSA.crt`, `etc/ssl/certs/SSL.com_TLS_ECC_Root_CA_2022.crt`, `etc/ssl/certs/SSL.com_TLS_RSA_Root_CA_2022.crt`, `etc/ssl/certs/SZAFIR_ROOT_CA2.crt`, `etc/ssl/certs/Sectigo_Public_Server_Authentication_Root_E46.crt`, `etc/ssl/certs/Sectigo_Public_Server_Authentication_Root_R46.crt`, `etc/ssl/certs/SecureSign_RootCA11.crt`, `etc/ssl/certs/SecureTrust_CA.crt`, `etc/ssl/certs/Secure_Global_CA.crt`, `etc/ssl/certs/Security_Communication_ECC_RootCA1.crt`, `etc/ssl/certs/Security_Communication_RootCA2.crt`, `etc/ssl/certs/Security_Communication_RootCA3.crt`, `etc/ssl/certs/Security_Communication_Root_CA.crt`, `etc/ssl/certs/Starfield_Class_2_CA.crt`, `etc/ssl/certs/Starfield_Root_Certificate_Authority_-_G2.crt`, `etc/ssl/certs/Starfield_Services_Root_Certificate_Authority_-_G2.crt`, `etc/ssl/certs/SwissSign_Gold_CA_-_G2.crt`, `etc/ssl/certs/SwissSign_Silver_CA_-_G2.crt`, `etc/ssl/certs/T-TeleSec_GlobalRoot_Class_2.crt`, `etc/ssl/certs/T-TeleSec_GlobalRoot_Class_3.crt`, `etc/ssl/certs/TUBITAK_Kamu_SM_SSL_Kok_Sertifikasi_-_Surum_1.crt`, `etc/ssl/certs/TWCA_Global_Root_CA.crt`, `etc/ssl/certs/TWCA_Root_Certification_Authority.crt`, `etc/ssl/certs/TeliaSonera_Root_CA_v1.crt`, `etc/ssl/certs/Telia_Root_CA_v2.crt`, `etc/ssl/certs/TrustAsia_Global_Root_CA_G3.crt`, `etc/ssl/certs/TrustAsia_Global_Root_CA_G4.crt`, `etc/ssl/certs/Trustwave_Global_Certification_Authority.crt`, `etc/ssl/certs/Trustwave_Global_ECC_P256_Certification_Authority.crt`, `etc/ssl/certs/Trustwave_Global_ECC_P384_Certification_Authority.crt`, `etc/ssl/certs/TunTrust_Root_CA.crt`, `etc/ssl/certs/UCA_Extended_Validation_Root.crt`, `etc/ssl/certs/UCA_Global_G2_Root.crt`, `etc/ssl/certs/USERTrust_ECC_Certification_Authority.crt`, `etc/ssl/certs/USERTrust_RSA_Certification_Authority.crt`, `etc/ssl/certs/XRamp_Global_CA_Root.crt`, `etc/ssl/certs/certSIGN_ROOT_CA.crt`, `etc/ssl/certs/certSIGN_Root_CA_G2.crt`, `etc/ssl/certs/e-Szigno_Root_CA_2017.crt`, `etc/ssl/certs/ePKI_Root_Certification_Authority.crt`, `etc/ssl/certs/emSign_ECC_Root_CA_-_C3.crt`, `etc/ssl/certs/emSign_ECC_Root_CA_-_G3.crt`, `etc/ssl/certs/emSign_Root_CA_-_C1.crt`, `etc/ssl/certs/emSign_Root_CA_-_G1.crt`, `etc/ssl/certs/vTrus_ECC_Root_CA.crt`, `etc/ssl/certs/vTrus_Root_CA.crt`
- Version basis: 146 root CA .crt files under etc/ssl/certs (Mozilla-style bundle: ISRG, Amazon, DigiCert, etc.); bundle date not stated

### iana-root-hints @ not stated in image  (third-party, data, confidence medium)
- Files: `etc/named.root`
- Version basis: etc/named.root (IANA root hints file)

### linux @ 4.9  (third-party, kernel, confidence high)
- Files: `KN-1010_stable_4.3.6.3_4.03.C.6.3-9.bin#0x40`, `lib/modules/4.9-ndm-5/act_connmark.ko`, `lib/modules/4.9-ndm-5/act_ipt.ko`, `lib/modules/4.9-ndm-5/act_mirred.ko`, `lib/modules/4.9-ndm-5/act_police.ko`, `lib/modules/4.9-ndm-5/act_skbedit.ko`, `lib/modules/4.9-ndm-5/aead.ko`, `lib/modules/4.9-ndm-5/af_key.ko`, `lib/modules/4.9-ndm-5/ah4.ko`, `lib/modules/4.9-ndm-5/ah6.ko`, `lib/modules/4.9-ndm-5/ansi_cprng.ko`, `lib/modules/4.9-ndm-5/arp_tables.ko`, `lib/modules/4.9-ndm-5/arpt_mangle.ko`, `lib/modules/4.9-ndm-5/arptable_filter.ko`, `lib/modules/4.9-ndm-5/asix.ko`, `lib/modules/4.9-ndm-5/authenc.ko`, `lib/modules/4.9-ndm-5/ax88179_178a.ko`, `lib/modules/4.9-ndm-5/cbc.ko`, `lib/modules/4.9-ndm-5/ccm.ko`, `lib/modules/4.9-ndm-5/cdc-acm.ko`, `lib/modules/4.9-ndm-5/cdc-wdm.ko`, `lib/modules/4.9-ndm-5/cdc_ether.ko`, `lib/modules/4.9-ndm-5/cdc_ncm.ko`, `lib/modules/4.9-ndm-5/cdrom.ko`, `lib/modules/4.9-ndm-5/cfq-iosched.ko`, `lib/modules/4.9-ndm-5/ch341.ko`, `lib/modules/4.9-ndm-5/chacha20poly1305.ko`, `lib/modules/4.9-ndm-5/chacha_generic.ko`, `lib/modules/4.9-ndm-5/cls_basic.ko`, `lib/modules/4.9-ndm-5/cls_flow.ko`, `lib/modules/4.9-ndm-5/cls_fw.ko`, `lib/modules/4.9-ndm-5/cls_route.ko`, `lib/modules/4.9-ndm-5/cls_tcindex.ko`, `lib/modules/4.9-ndm-5/cls_u32.ko`, `lib/modules/4.9-ndm-5/cp210x.ko`, `lib/modules/4.9-ndm-5/crc16.ko`, `lib/modules/4.9-ndm-5/crc32c_generic.ko`, `lib/modules/4.9-ndm-5/crypto_null.ko`, `lib/modules/4.9-ndm-5/ctr.ko`, `lib/modules/4.9-ndm-5/cypress_m8.ko`, `lib/modules/4.9-ndm-5/deadline-iosched.ko`, `lib/modules/4.9-ndm-5/deflate.ko`, `lib/modules/4.9-ndm-5/des_generic.ko`, `lib/modules/4.9-ndm-5/dm9601.ko`, `lib/modules/4.9-ndm-5/drbg.ko`, `lib/modules/4.9-ndm-5/dummy.ko`, `lib/modules/4.9-ndm-5/ebt_802_3.ko`, `lib/modules/4.9-ndm-5/ebt_among.ko`, `lib/modules/4.9-ndm-5/ebt_arp.ko`, `lib/modules/4.9-ndm-5/ebt_arpreply.ko`, `lib/modules/4.9-ndm-5/ebt_dnat.ko`, `lib/modules/4.9-ndm-5/ebt_ip.ko`, `lib/modules/4.9-ndm-5/ebt_ip6.ko`, `lib/modules/4.9-ndm-5/ebt_limit.ko`, `lib/modules/4.9-ndm-5/ebt_mark.ko`, `lib/modules/4.9-ndm-5/ebt_mark_m.ko`, `lib/modules/4.9-ndm-5/ebt_pkttype.ko`, `lib/modules/4.9-ndm-5/ebt_redirect.ko`, `lib/modules/4.9-ndm-5/ebt_snat.ko`, `lib/modules/4.9-ndm-5/ebt_stp.ko`, `lib/modules/4.9-ndm-5/ebt_vlan.ko`, `lib/modules/4.9-ndm-5/ebtable_broute.ko`, `lib/modules/4.9-ndm-5/ebtable_filter.ko`, `lib/modules/4.9-ndm-5/ebtable_nat.ko`, `lib/modules/4.9-ndm-5/ebtables.ko`, `lib/modules/4.9-ndm-5/echainiv.ko`, `lib/modules/4.9-ndm-5/em_cmp.ko`, `lib/modules/4.9-ndm-5/em_meta.ko`, `lib/modules/4.9-ndm-5/em_nbyte.ko`, `lib/modules/4.9-ndm-5/em_text.ko`, `lib/modules/4.9-ndm-5/em_u32.ko`, `lib/modules/4.9-ndm-5/esp4.ko`, `lib/modules/4.9-ndm-5/esp6.ko`, `lib/modules/4.9-ndm-5/ext4.ko`, `lib/modules/4.9-ndm-5/ftdi_sio.ko`, `lib/modules/4.9-ndm-5/gcm.ko`, `lib/modules/4.9-ndm-5/gf128mul.ko`, `lib/modules/4.9-ndm-5/ghash-generic.ko`, `lib/modules/4.9-ndm-5/hmac.ko`, `lib/modules/4.9-ndm-5/huawei_cdc_ncm.ko`, `lib/modules/4.9-ndm-5/ip6_tunnel.ko`, `lib/modules/4.9-ndm-5/ip6_udp_tunnel.ko`, `lib/modules/4.9-ndm-5/ip6_vti.ko`, `lib/modules/4.9-ndm-5/ip6t_MASQUERADE.ko`, `lib/modules/4.9-ndm-5/ip6t_NPT.ko`, `lib/modules/4.9-ndm-5/ip6t_ah.ko`, `lib/modules/4.9-ndm-5/ip6t_eui64.ko`, `lib/modules/4.9-ndm-5/ip6t_frag.ko`, `lib/modules/4.9-ndm-5/ip6t_hbh.ko`, `lib/modules/4.9-ndm-5/ip6t_ipv6header.ko`, `lib/modules/4.9-ndm-5/ip6t_mh.ko`, `lib/modules/4.9-ndm-5/ip6t_rt.ko`, `lib/modules/4.9-ndm-5/ip6table_raw.ko`, `lib/modules/4.9-ndm-5/ip_gre.ko`, `lib/modules/4.9-ndm-5/ip_set_bitmap_ip.ko`, `lib/modules/4.9-ndm-5/ip_set_bitmap_ipmac.ko`, `lib/modules/4.9-ndm-5/ip_set_bitmap_port.ko`, `lib/modules/4.9-ndm-5/ip_set_hash_ipport.ko`, `lib/modules/4.9-ndm-5/ip_set_hash_ipportip.ko`, `lib/modules/4.9-ndm-5/ip_set_hash_ipportnet.ko`, `lib/modules/4.9-ndm-5/ip_set_hash_netport.ko`, `lib/modules/4.9-ndm-5/ip_set_list_set.ko`, `lib/modules/4.9-ndm-5/ip_vti.ko`, `lib/modules/4.9-ndm-5/ipcomp.ko`, `lib/modules/4.9-ndm-5/ipcomp6.ko`, `lib/modules/4.9-ndm-5/ipt_ECN.ko`, `lib/modules/4.9-ndm-5/ipt_ah.ko`, `lib/modules/4.9-ndm-5/iptable_raw.ko`, `lib/modules/4.9-ndm-5/jbd2.ko`, `lib/modules/4.9-ndm-5/jffs2.ko`, `lib/modules/4.9-ndm-5/jitterentropy_rng.ko`, `lib/modules/4.9-ndm-5/l2tp_core.ko`, `lib/modules/4.9-ndm-5/l2tp_ppp.ko`, `lib/modules/4.9-ndm-5/libphy.ko`, `lib/modules/4.9-ndm-5/loop.ko`, `lib/modules/4.9-ndm-5/mbcache.ko`, `lib/modules/4.9-ndm-5/md5.ko`, `lib/modules/4.9-ndm-5/nf_conntrack_ftp.ko`, `lib/modules/4.9-ndm-5/nf_conntrack_h323.ko`, `lib/modules/4.9-ndm-5/nf_conntrack_pptp.ko`, `lib/modules/4.9-ndm-5/nf_conntrack_proto_esp.ko`, `lib/modules/4.9-ndm-5/nf_conntrack_proto_gre.ko`, `lib/modules/4.9-ndm-5/nf_conntrack_rtsp.ko`, `lib/modules/4.9-ndm-5/nf_conntrack_sip.ko`, `lib/modules/4.9-ndm-5/nf_dup_ipv4.ko`, `lib/modules/4.9-ndm-5/nf_dup_ipv6.ko`, `lib/modules/4.9-ndm-5/nf_nat_ftp.ko`, `lib/modules/4.9-ndm-5/nf_nat_h323.ko`, `lib/modules/4.9-ndm-5/nf_nat_masquerade_ipv6.ko`, `lib/modules/4.9-ndm-5/nf_nat_pptp.ko`, `lib/modules/4.9-ndm-5/nf_nat_proto_gre.ko`, `lib/modules/4.9-ndm-5/nf_nat_rtsp.ko`, `lib/modules/4.9-ndm-5/nf_nat_sip.ko`, `lib/modules/4.9-ndm-5/nfnetlink_log.ko`, `lib/modules/4.9-ndm-5/nfnetlink_queue.ko`, `lib/modules/4.9-ndm-5/nls_base.ko`, `lib/modules/4.9-ndm-5/nls_cp1251.ko`, `lib/modules/4.9-ndm-5/nls_cp437.ko`, `lib/modules/4.9-ndm-5/nls_cp866.ko`, `lib/modules/4.9-ndm-5/nls_utf8.ko`, `lib/modules/4.9-ndm-5/option.ko`, `lib/modules/4.9-ndm-5/pl2303.ko`, `lib/modules/4.9-ndm-5/poly1305_generic.ko`, `lib/modules/4.9-ndm-5/qcserial.ko`, `lib/modules/4.9-ndm-5/qmi_wwan.ko`, `lib/modules/4.9-ndm-5/rndis_host.ko`, `lib/modules/4.9-ndm-5/rtl8150.ko`, `lib/modules/4.9-ndm-5/sch_codel.ko`, `lib/modules/4.9-ndm-5/sch_drr.ko`, `lib/modules/4.9-ndm-5/sch_dsmark.ko`, `lib/modules/4.9-ndm-5/sch_gred.ko`, `lib/modules/4.9-ndm-5/sch_hfsc.ko`, `lib/modules/4.9-ndm-5/sch_htb.ko`, `lib/modules/4.9-ndm-5/sch_ingress.ko`, `lib/modules/4.9-ndm-5/sch_prio.ko`, `lib/modules/4.9-ndm-5/sch_red.ko`, `lib/modules/4.9-ndm-5/sch_sfq.ko`, `lib/modules/4.9-ndm-5/sch_tbf.ko`, `lib/modules/4.9-ndm-5/sch_teql.ko`, `lib/modules/4.9-ndm-5/scsi_mod.ko`, `lib/modules/4.9-ndm-5/sd_mod.ko`, `lib/modules/4.9-ndm-5/seqiv.ko`, `lib/modules/4.9-ndm-5/sg.ko`, `lib/modules/4.9-ndm-5/sha512_generic.ko`, `lib/modules/4.9-ndm-5/sierra.ko`, `lib/modules/4.9-ndm-5/sit.ko`, `lib/modules/4.9-ndm-5/sr_mod.ko`, `lib/modules/4.9-ndm-5/thfsplus.ko`, `lib/modules/4.9-ndm-5/tunnel6.ko`, `lib/modules/4.9-ndm-5/ubi.ko`, `lib/modules/4.9-ndm-5/ubifs.ko`, `lib/modules/4.9-ndm-5/udp_tunnel.ko`, `lib/modules/4.9-ndm-5/usb-common.ko`, `lib/modules/4.9-ndm-5/usb-storage.ko`, `lib/modules/4.9-ndm-5/usb_wwan.ko`, `lib/modules/4.9-ndm-5/usbcore.ko`, `lib/modules/4.9-ndm-5/usblp.ko`, `lib/modules/4.9-ndm-5/usbnet.ko`, `lib/modules/4.9-ndm-5/usbserial.ko`, `lib/modules/4.9-ndm-5/veth.ko`, `lib/modules/4.9-ndm-5/vxlan.ko`, `lib/modules/4.9-ndm-5/xfrm4_mode_beet.ko`, `lib/modules/4.9-ndm-5/xfrm4_mode_transport.ko`, `lib/modules/4.9-ndm-5/xfrm4_mode_tunnel.ko`, `lib/modules/4.9-ndm-5/xfrm4_tunnel.ko`, `lib/modules/4.9-ndm-5/xfrm6_mode_beet.ko`, `lib/modules/4.9-ndm-5/xfrm6_mode_transport.ko`, `lib/modules/4.9-ndm-5/xfrm6_mode_tunnel.ko`, `lib/modules/4.9-ndm-5/xfrm6_tunnel.ko`, `lib/modules/4.9-ndm-5/xfrm_algo.ko`, `lib/modules/4.9-ndm-5/xfrm_interface.ko`, `lib/modules/4.9-ndm-5/xfrm_ipcomp.ko`, `lib/modules/4.9-ndm-5/xfrm_user.ko`, `lib/modules/4.9-ndm-5/xhci-hcd.ko`, `lib/modules/4.9-ndm-5/xhci-mtk.ko`, `lib/modules/4.9-ndm-5/xt_CLASSIFY.ko`, `lib/modules/4.9-ndm-5/xt_CT.ko`, `lib/modules/4.9-ndm-5/xt_NETMAP.ko`, `lib/modules/4.9-ndm-5/xt_NFLOG.ko`, `lib/modules/4.9-ndm-5/xt_NFQUEUE.ko`, `lib/modules/4.9-ndm-5/xt_TEE.ko`, `lib/modules/4.9-ndm-5/xt_TPROXY.ko`, `lib/modules/4.9-ndm-5/xt_addrtype.ko`, `lib/modules/4.9-ndm-5/xt_comment.ko`, `lib/modules/4.9-ndm-5/xt_connbytes.ko`, `lib/modules/4.9-ndm-5/xt_dscp.ko`, `lib/modules/4.9-ndm-5/xt_ecn.ko`, `lib/modules/4.9-ndm-5/xt_esp.ko`, `lib/modules/4.9-ndm-5/xt_hashlimit.ko`, `lib/modules/4.9-ndm-5/xt_hl.ko`, `lib/modules/4.9-ndm-5/xt_iprange.ko`, `lib/modules/4.9-ndm-5/xt_multiport.ko`, `lib/modules/4.9-ndm-5/xt_owner.ko`, `lib/modules/4.9-ndm-5/xt_policy.ko`, `lib/modules/4.9-ndm-5/xt_quota.ko`, `lib/modules/4.9-ndm-5/xt_recent.ko`, `lib/modules/4.9-ndm-5/xt_socket.ko`, `lib/modules/4.9-ndm-5/xt_string.ko`, `lib/modules/4.9-ndm-5/xt_time.ko`, `lib/modules/4.9-ndm-5/xt_u32.ko`, `lib/modules/4.9-ndm-5/xxhash.ko`, `lib/modules/4.9-ndm-5/zlib_deflate.ko`, `lib/modules/4.9-ndm-5/zlib_inflate.ko`, `lib/modules/4.9-ndm-5/zram.ko`, `lib/modules/4.9-ndm-5/zstd.ko`, `lib/modules/4.9-ndm-5/zstd_compress.ko`, `lib/modules/4.9-ndm-5/zstd_decompress.ko`
- Version basis: 'Linux version 4.9-ndm-5 (developers@keenetic.com) (gcc version 13.4.0 ...) #0 SMP Wed Oct 15 19:14:02 2025' at 0x437344 of the decompressed kernel (uImage LZMA at 0x40); vermagic=4.9-ndm-5 in every module. Upstream patch level not stated. Built-in: squashfs xz, PPP 2.4.2, PPTP driver 0.8.5, MediaTek MT7621 SoC

### keenetic-ndms @ 4.03.C.6.3-9  (vendor, program, confidence high)
- Files: `bin/bndstrg`, `bin/cfgmgr`, `bin/coalagent`, `bin/dslcli`, `bin/mtkiappd`, `bin/ndm`, `bin/ndmc`, `bin/ndmf`, `bin/rt2860apd`, `bin/sh`, `bin/wind`, `bin/zted`, `sbin/dhcp`, `sbin/init`, `sbin/nprint`, `sbin/reboot`, `usr/lib/libndm.so`, `usr/lib/libndmacl.so`, `usr/lib/libndmacl_stub.so`, `lib/libndmAccess.so`, `lib/libndmAcme.so`, `lib/libndmAfpServer.so`, `lib/libndmBase.so`, `lib/libndmChilli.so`, `lib/libndmCifs.so`, `lib/libndmCifsTsmb.so`, `lib/libndmCloud.so`, `lib/libndmCloudControl.so`, `lib/libndmCloudNdmp.so`, `lib/libndmCorePack.so`, `lib/libndmDlna.so`, `lib/libndmDnsFilter.so`, `lib/libndmDnsHttps.so`, `lib/libndmDnsTls.so`, `lib/libndmDot1x.so`, `lib/libndmDynDnsClient.so`, `lib/libndmEasyConfig.so`, `lib/libndmEoip.so`, `lib/libndmEspAlg.so`, `lib/libndmExec.so`, `lib/libndmFtpAlg.so`, `lib/libndmFtpServer.so`, `lib/libndmGre.so`, `lib/libndmIgmp.so`, `lib/libndmIkeClient.so`, `lib/libndmInterfaceExtras.so`, `lib/libndmIp6.so`, `lib/libndmIpSec.so`, `lib/libndmIpip.so`, `lib/libndmKabinet.so`, `lib/libndmL2tp.so`, `lib/libndmL2tpServer.so`, `lib/libndmMdns.so`, `lib/libndmMobile.so`, `lib/libndmMonitor.so`, `lib/libndmMws.so`, `lib/libndmMwsController.so`, `lib/libndmNdns.so`, `lib/libndmNetflow.so`, `lib/libndmNextDnsClient.so`, `lib/libndmNtce.so`, `lib/libndmNvox.so`, `lib/libndmOpenVpn.so`, `lib/libndmOpkg.so`, `lib/libndmPingCheckClient.so`, `lib/libndmPpeMtk.so`, `lib/libndmPpp.so`, `lib/libndmPppoe.so`, `lib/libndmPppoePass.so`, `lib/libndmPptp.so`, `lib/libndmProxy.so`, `lib/libndmRadius.so`, `lib/libndmSafeDnsClient.so`, `lib/libndmSftpServer.so`, `lib/libndmSipAlg.so`, `lib/libndmSkyDnsClient.so`, `lib/libndmSnmp.so`, `lib/libndmSsh.so`, `lib/libndmSstp.so`, `lib/libndmSstpServer.so`, `lib/libndmStorage.so`, `lib/libndmTorrent.so`, `lib/libndmTrafficControl.so`, `lib/libndmTunnel.so`, `lib/libndmUPnP.so`, `lib/libndmUdpxy.so`, `lib/libndmUsb.so`, `lib/libndmUsbDsl.so`, `lib/libndmUsbEthernet.so`, `lib/libndmUsbLte.so`, `lib/libndmUsbModem.so`, `lib/libndmUsbQmi.so`, `lib/libndmVpn.so`, `lib/libndmVpnServer.so`, `lib/libndmWebDav.so`, `lib/libndmWifiMtk.so`, `lib/libndmWireguard.so`, `lib/libndmWpaEapMtk.so`, `usr/lib/libfatalsig.so`, `usr/sbin/greckad`, `usr/sbin/lanauth`, `usr/sbin/ndnproxy`, `usr/sbin/nimproxy`, `usr/sbin/nllda`, `usr/sbin/nlldo`, `usr/sbin/npdump`, `usr/sbin/npkg`, `usr/sbin/opkg_led_ctl`, `usr/sbin/ssl_wrapper`, `usr/lib/sftp-server`, `usr/sbin/telnetd`, `usr/sbin/ping`, `usr/sbin/traceroute`, `usr/sbin/arping`, `usr/bin/nvox`, `etc/components.xml`, `etc/board.conf`, `flash/default-config`, `flash/default-config.WifiMaster1`, `flash/default-config.ap`, `flash/default-config.ap.WifiMaster1`, `flash/default-config.client`, `flash/default-config.client.WifiMaster1`, `flash/default-config.repeater`, `flash/default-config.repeater.WifiMaster1`
- Version basis: Keenetic KeeneticOS (NDMS) programs: ndm/cfgmgr/ndmc/libndm*.so, components.xml states model KN-1010 version 4.03.C.6.3-9, srcpaths ndwrt_KN-1010; nvox (VoIP), ntced and others are Keenetic code

### keenetic-kernel-modules @ 4.03.C.6.3-9  (vendor, kernel-module, confidence high)
- Files: `lib/modules/4.9-ndm-5/igmpsn.ko`, `lib/modules/4.9-ndm-5/nacct.ko`, `lib/modules/4.9-ndm-5/fastvpn.ko`, `lib/modules/4.9-ndm-5/phr.ko`, `lib/modules/4.9-ndm-5/ntc.ko`, `lib/modules/4.9-ndm-5/pppoe_pt.ko`, `lib/modules/4.9-ndm-5/ipv6_pt.ko`, `lib/modules/4.9-ndm-5/resetnds.ko`, `lib/modules/4.9-ndm-5/kpdsl.ko`, `lib/modules/4.9-ndm-5/ndm_storage.ko`, `lib/modules/4.9-ndm-5/mt7621_eth.ko`, `lib/modules/4.9-ndm-5/nnfm.ko`, `lib/modules/4.9-ndm-5/usbextras.ko`, `lib/modules/4.9-ndm-5/mtdoops_proc.ko`, `lib/modules/4.9-ndm-5/vdsl.ko`
- Version basis: Proprietary or NDM-authored kernel modules (igmpsn 4.3.5, nacct, fastvpn, phr, ntc 9.0.13, pppoe_pt, ipv6_pt, mt7621_eth 1.3.45 'NDM Ethernet Switch Driver', kpdsl, ndm_storage, nnfm)

### keenetic-web-ui @ 4.03.C.6.3-9  (vendor, web-asset, confidence high)
- Files: `usr/share/htdocs_/index.html`, `usr/share/htdocs_/runtime.2fb25874618f03d2.js`, `usr/share/htdocs_/ndmLanguages.json`, `usr/share/htdocs_/wizards/index.html`, `usr/share/htdocs_/assets/language/locale.da.json`, `usr/share/htdocs_/assets/language/locale.de.json`, `usr/share/htdocs_/assets/language/locale.en.json`, `usr/share/htdocs_/assets/language/locale.es.json`, `usr/share/htdocs_/assets/language/locale.fi.json`, `usr/share/htdocs_/assets/language/locale.fr.json`, `usr/share/htdocs_/assets/language/locale.it.json`, `usr/share/htdocs_/assets/language/locale.pl.json`, `usr/share/htdocs_/assets/language/locale.pt.json`, `usr/share/htdocs_/assets/language/locale.ru.json`, `usr/share/htdocs_/assets/language/locale.sv.json`, `usr/share/htdocs_/assets/language/locale.tr.json`, `usr/share/htdocs_/assets/language/locale.uk.json`, `usr/share/dpn/EA/20230223/manifest.json`, `usr/share/dpn/EU/20200501/manifest.json`, `usr/share/dpn/EU/20220822/manifest.json`, `usr/share/dpn/EU/20230112/manifest.json`, `usr/share/dpn/TR/manifest.json`, `usr/share/dpn/UA/manifest.json`, `usr/share/dpn/ZZ/20230223/manifest.json`
- Version basis: Keenetic web configurator (Angular app shell, locale JSON files, wizard)
