# Ground truth: fanvil-x5u

- Product: Fanvil X5U Pro IP phone (SigmaStar SSD21x ARMv7, Linux 4.9.84), firmware 2.12.26.4
- Layout: x5upro-fanvil-release-ff01-6907-2.12.26.4-krnlvUT2026-09-18-17.06.40.z is a Fanvil 'IMAG6907' container: 0x40 header, uImage (ARM Linux 4.9.84, xz, 0x24b47c bytes) at 0x174, SquashFS 4 (xz) root at 0x24b630 (269 files, 466 symlinks, mounted /), SquashFS at 0x16cb630 (134 files, mounted /config: kernel modules, SigmaStar MI libraries, Wi-Fi tools), a firmwarefs (littlefs-like) block store at 0x1d2f630 with boot logos/panel list, SquashFS at 0x1d8f770 (502 files, mounted /customer: web UI, scripts, default configuration). Paths in this truth are relative to the on-device layout: root fs files as-is, 'config/...' = squashfs 0x16cb630, 'customer/...' = squashfs 0x1d8f770, 'fw.z#0x1b4' = the kernel.

Summary: 87 third-party components, 3 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### linux @ 4.9.84  (third-party, kernel, confidence high)
- Files: `fw.z#0x1b4`, `config/modules/4.9.84/cifs.ko`, `config/modules/4.9.84/ehci-hcd.ko`, `config/modules/4.9.84/fat.ko`, `config/modules/4.9.84/grace.ko`, `config/modules/4.9.84/ip_tables.ko`, `config/modules/4.9.84/iptable_filter.ko`, `config/modules/4.9.84/iptable_nat.ko`, `config/modules/4.9.84/lockd.ko`, `config/modules/4.9.84/mii.ko`, `config/modules/4.9.84/mmc_block.ko`, `config/modules/4.9.84/msdos.ko`, `config/modules/4.9.84/nf_nat.ko`, `config/modules/4.9.84/nf_nat_ipv4.ko`, `config/modules/4.9.84/nfs.ko`, `config/modules/4.9.84/nfsv2.ko`, `config/modules/4.9.84/nls_utf8.ko`, `config/modules/4.9.84/ntfs.ko`, `config/modules/4.9.84/sd_mod.ko`, `config/modules/4.9.84/sunrpc.ko`, `config/modules/4.9.84/usb-storage.ko`, `config/modules/4.9.84/vfat.ko`
- Version basis: uImage (ARM Linux, xz) at 0x1b4 decompresses to a kernel containing 'Linux version 4.9.84 (root@... ) (gcc version 9.1.0 (GCC)) #1 SMP PREEMPT Fri Sep 18 17:01:31 CST 2026'; every .ko carries vermagic=4.9.84 SMP preempt mod_unload ARMv7. The in-tree modules (cifs, nfs, ntfs, vfat, netfilter nat, usb-storage ...) are listed here. SigmaStar/MStar BSP (sstar,infinity device tree strings).

### glibc @ 2.30  (third-party, shared-library, confidence high)
- Files: `lib/ld-2.30.so`, `lib/libc-2.30.so`, `lib/libdl-2.30.so`, `lib/libm-2.30.so`, `lib/libpthread-2.30.so`, `lib/libresolv-2.30.so`, `lib/librt-2.30.so`, `lib/libpcprofile.so`, `config/wifi/libnss_files-2.30.so`, `customer/libdns/libnsl-2.30.so`, `customer/libdns/libnss_compat-2.30.so`, `customer/libdns/libnss_db-2.30.so`, `customer/libdns/libnss_dns-2.30.so`, `customer/libdns/libnss_files-2.30.so`, `customer/libdns/libnss_hesiod-2.30.so`, `customer/libdns/libresolv-2.30.so`, `usr/sbin/3cxsbc`
- Version basis: lib/libc-2.30.so string 'GNU C Library (GNU libc) stable release version 2.30.'; companion libs are named -2.30.so; NSS libs under customer/libdns and config/wifi are libnss_*-2.30.so / libresolv-2.30.so | also: static copy in usr/sbin/3cxsbc: 3cxsbc is statically linked (no DT_NEEDED) and carries glibc runtime messages ('Fatal glibc error: gconv module reference counter overflow', 'glibc-ld.so.cache1.1', GLIBC_TUNABLES); its release is not stated

### libcrypt @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `customer/ssh/lib/libcrypt.so`, `customer/ssh/lib/libutil.so`
- Version basis: customer/ssh/lib holds libcrypt.so and libutil.so, loaded by pppd (DT_NEEDED libcrypt.so.1 libutil.so.1); both are glibc-family libraries but no release string is present, so no version

### gcc @ 9.1.0  (third-party, shared-library, confidence high)
- Files: `lib/libgcc_s.so.1`, `lib/libstdc++.so.6.0.26`, `usr/lib/libatomic.so.1.2.0`
- Version basis: 'GCC: (GNU) 9.1.0' in .comment of every ELF and in the kernel banner; libstdc++.so.6.0.26 provides GLIBCXX_3.4.26 (GCC 9.1 era); libgcc_s.so.1 and libatomic are the matching runtime

### busybox @ 1.37.0  (third-party, executable, confidence high)
- Files: `bin/busybox`
- Version basis: bin/busybox strings 'BusyBox v1.37.0 (2026-09-18 17:02:32 CST)' and 'udhcp 1.37.0'

### openssl @ 3.5.7  (third-party, shared-library, confidence high)
- Files: `usr/lib/libcrypto.so.3`, `usr/lib/libssl.so.3`, `config/wifi/hostapd`, `config/wifi/wpa_supplicant`, `usr/sbin/3cxsbc`
- Version basis: libcrypto.so.3 string 'OpenSSL 3.5.7 9 Jun 2026'; hostapd and wpa_supplicant carry the same OPENSSL_VERSION text and import libssl.so.3/libcrypto.so.3; used by curl, openvpn, ldapsearch, pppd, XGUI | also: static copy in usr/sbin/3cxsbc: 3cxsbc (statically linked) string 'OpenSSL 1.1.1n  15 Mar 2022' with the OpenSSL 1.1.1 error-string tables (ssl_choose_client_version, tls_construct_ctos_supported_versions)

### mbedtls @ 2.4.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libmbedcrypto.so.2.4.1`, `usr/lib/libmbedtls.so.2.4.1`, `usr/lib/libmbedx509.so.2.4.1`
- Version basis: libmbedcrypto.so.2.4.1 string 'mbed TLS 2.4.1'; file names carry 2.4.1; loaded by bctoolbox/XGUI as libmbedtls.so.10, libmbedx509.so.0, libmbedcrypto.so.0

### curl @ 8.21.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libcurl.so.4.8.0`
- Version basis: libcurl.so.4.8.0 string 'libcurl/8.21.0'

### cyrus-sasl @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libsasl2.so.3.0.0`
- Version basis: libsasl2.so.3.0.0 contains 'Cyrus SASL'; release not stated (SONAME 3.0.0 is a libtool version)

### openldap @ 2.6.13  (third-party, executable, confidence high)
- Files: `usr/sbin/ldapsearch`, `customer/userdata/ldaprc`
- Version basis: usr/sbin/ldapsearch string 'OpenLDAP: ldapsearch 2.6.13 (Jul 27 20...)'; links libsasl2, libssl.so.3

### zlib @ 1.3.2  (third-party, shared-library, confidence high)
- Files: `usr/lib/libz.so.1.3.2`
- Version basis: libz.so.1.3.2 strings 'deflate 1.3.2 Copyright 1995-2026 Jean-loup Gailly and Mark Adler', 'inflate 1.3.2 Copyright 1995-2026 Mark Adler'

### expat @ 2.8.2  (third-party, shared-library, confidence high)
- Files: `lib/libexpat.so.1.12.2`, `usr/sbin/XGUI`
- Version basis: libexpat.so.1.12.2 string 'expat_2.8.2' | also: static copy in usr/sbin/XGUI: XGUI string 'expat_2.8.2' and the xmlparse.c accounting messages ('expat: Allocations(%p): ... amplification', xmlparse.c) in .rodata although libexpat is not in its DT_NEEDED: statically linked copy

### libpng @ 1.6.53  (third-party, shared-library, confidence high)
- Files: `usr/lib/libpng16.so.16.53.0`
- Version basis: libpng16.so.16.53.0 string 'libpng version 1.6.53'; XGUI passes the matching '1.6.53' string to png_create_read_struct

### libjpeg @ 9e  (third-party, shared-library, confidence high)
- Files: `usr/lib/libjpeg.so.9.5.0`
- Version basis: libjpeg.so.9.5.0 banner '9e  16-Jan-2022' (Independent JPEG Group libjpeg 9e)

### libtiff @ 4.3.0  (third-party, shared-library, confidence high)
- Files: `lib/libtiff.so.5.7.0`
- Version basis: lib/libtiff.so.5.7.0 string 'LIBTIFF, Version 4.3.0'

### freetype @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libfreetype.so.6.17.0`
- Version basis: usr/lib/libfreetype.so.6.17.0 exports FT_Init_FreeType and reads FREETYPE_PROPERTIES; release string absent (libtool 6.17.0 only)

### lame @ 3.100  (third-party, shared-library, confidence high)
- Files: `usr/lib/libmp3lame.so.0.0.0`
- Version basis: libmp3lame.so.0.0.0 string 'LAME3.100 '

### spandsp @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libspandsp.so.3.0.0`
- Version basis: lib/libspandsp.so.3.0.0 (needs libtiff.so.5); XGUI links it; release not stated (SONAME 3.0.0 is the libtool version)

### liblzo2 @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/liblzo2.so.2.0.0`
- Version basis: usr/lib/liblzo2.so.2.0.0 exports the lzo1*/lzo2 symbols; needed by openvpn; release not stated

### mxml @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libmxml4.so.2`
- Version basis: usr/lib/libmxml4.so.2 exports mxmlElementGetAttr/mxmlNewXML (Mini-XML 4.x API, 'libmxml4'); no release string

### cjson @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `config/lib/libcjson.so`
- Version basis: config/lib/libcjson.so exports cJSON_Version/cJSON_GetStringValue (cJSON >= 1.7); the version number itself is computed at build time and not present as a string

### libusb @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libusb-1.0.so.0.3.0`
- Version basis: lib/libusb-1.0.so.0.3.0 (libusb-1.0 API incl. libusb_get_port_number); release string absent

### libpcap @ 1.10.5  (third-party, shared-library, confidence high)
- Files: `usr/lib/libpcap.so.1.10.5`
- Version basis: libpcap.so.1.10.5 string 'libpcap version 1.10.5 (with TPACKET_V3)'

### tcpdump @ 4.99.5  (third-party, executable, confidence high)
- Files: `usr/sbin/tcpdump`
- Version basis: usr/sbin/tcpdump string '%s version 4.99.5' next to 'libpcap version 1.10.5 (with TPACKET_V3)'

### libnl @ 3.5.0  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libnl-3.so.200.26.0`, `usr/lib/libnl-genl-3.so.200.26.0`
- Version basis: libnl-3.so.200.26.0 version-script nodes libnl_3_2_26 ... libnl_3_5 (newest node libnl_3_5) and SONAME 200.26.0, the numbering of libnl 3.5.0; the release number itself is not a string

### libnet @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libnet.so.9.0.0`
- Version basis: usr/lib/libnet.so.9.0.0 exports libnet_build_asn1_* (libnet 1.1/1.2 family, SNMP builders); needed by ipwatchd; release not stated

### ipwatchd @ 1.3.0  (third-party, executable, confidence high)
- Files: `usr/sbin/ipwatchd`, `usr/sbin/ipwatchd-script`, `etc/ipwatchd.conf`
- Version basis: usr/sbin/ipwatchd string 'IPwatchD 1.3.0' and 'IPwatchD - IP conflict detection tool for Linux'

### iptables @ 1.8.11  (third-party, executable, confidence high)
- Files: `usr/sbin/iptables`, `usr/lib/libxtables.so.12.7.0`, `usr/lib/libip4tc.so.2.0.0`, `usr/lib/libip6tc.so.2.0.0`
- Version basis: usr/sbin/iptables strings '1.8.11 (legacy)' and build path 'iptables-1.8.11'; libxtables.so.12.7.0, libip4tc, libip6tc are its libraries

### arptables @ not stated in image  (third-party, executable, confidence medium)
- Files: `bin/arptables-legacy`
- Version basis: bin/arptables-legacy (arptables-legacy messages 'Perhaps arptables or your kernel needs to be upgraded'); release not stated

### ethtool @ 4.10  (third-party, executable, confidence high)
- Files: `usr/sbin/ethtool`
- Version basis: usr/sbin/ethtool string 'ethtool version 4.10.'

### openvpn @ 2.6.17  (third-party, executable, confidence high)
- Files: `usr/sbin/openvpn`
- Version basis: usr/sbin/openvpn banner 'OpenVPN 2.6.17' (strings also mention 2.6.0 as a feature threshold); linked to libssl.so.3 and liblzo2.so.2

### ppp @ 2.5.2  (third-party, executable, confidence high)
- Files: `usr/sbin/pppd`, `usr/sbin/pppoe-discovery`, `lib/pppd/2.5.2/pppoe.so`, `lib/pppd/2.5.2/pppol2tp.so`, `sbin/pppoe.sh`
- Version basis: usr/sbin/pppd string '/lib/pppd/2.5.2'; pppoe-discovery prints 'pppd 2.5.2'; plugins live in lib/pppd/2.5.2 (pppoe.so, pppol2tp.so)

### dibbler @ not stated in image  (third-party, executable, confidence medium)
- Files: `usr/sbin/dibbler-client`, `etc/dibbler/client.conf`, `sbin/dibbler-notify.sh`
- Version basis: usr/sbin/dibbler-client messages 'Dibbler client: RUNNING, pid=' and the strict-rfc-no-routing text referring to 1.0.0RC2; its own release is not stated

### dnsmasq @ 2.91  (third-party, executable, confidence high)
- Files: `config/wifi/dnsmasq`, `config/wifi/dnsmasq.conf`
- Version basis: config/wifi/dnsmasq string 'dnsmasq-2.91'

### hostapd @ 2.11  (third-party, executable, confidence medium)
- Files: `config/wifi/hostapd`, `config/wifi/hostapd_cli`, `config/wifi/hostapd.conf`
- Version basis: config/wifi/hostapd .rodata '2.11' next to 'hostapd v%s' and 'User space daemon for IEEE 802.11 AP management'; same source tree as wpa_supplicant v2.11

### wpa_supplicant @ 2.11  (third-party, executable, confidence high)
- Files: `config/wifi/wpa_supplicant`, `config/wifi/wpa_cli`, `customer/userdata/etc/wpa_supplicant.conf`, `customer/userdata/etc/wpa_supplicant.conf-eap-md5`, `customer/userdata/etc/wpa_supplicant.conf-eap-tls`, `customer/userdata/etc/wpa_supplicant.conf-peap-mschapv2`, `customer/userdata/wpa_supplicant.conf`, `customer/userdata/wpa_supplicant.conf_bak`
- Version basis: config/wifi/wpa_supplicant string 'wpa_supplicant v2.11'; wpa_cli prints 'wpa_cli v2.11'

### wireless-tools @ not stated in image  (third-party, executable, confidence medium)
- Files: `bin/iwconfig`, `bin/iwlist`, `bin/iwpriv`, `bin/iwspy`, `lib/libiw.so.29`, `config/wifi/iwlist`, `config/wifi/libiw.so.29`
- Version basis: libiw.so.29 prints 'Wireless-Tools version %d.' (value from the header, not a string); the .29 is a SONAME major only, so no version is recorded

### haveged @ 1.9.2  (third-party, executable, confidence medium)
- Files: `usr/sbin/haveged`, `usr/lib/libhavege.so.1.1.0`, `usr/lib/libhavege.so`, `usr/lib/libhavege.so.1`
- Version basis: usr/sbin/haveged embeds the build path '/home/fanvil/share/haveged/haveged-1.9.2/ssd21x_build/lib'; libhavege.so.1.1.0 is the companion library

### i2c-tools @ 4.1  (third-party, executable, confidence medium)
- Files: `usr/sbin/i2cdetect`, `usr/sbin/i2cdump`, `usr/sbin/i2cget`, `usr/sbin/i2cset`, `usr/sbin/i2ctransfer`, `usr/sbin/i2c-stub-from-dump`, `usr/lib/libi2c.so.0.1.1`
- Version basis: usr/sbin/i2cdetect prints 'i2cdetect version %s' with the adjacent literal '4.1'; i2ctransfer exists only since i2c-tools 4.0; libi2c.so.0.1.1 is the library

### u-boot-tools @ not stated in image  (third-party, executable, confidence medium)
- Files: `bin/fw_printenv`, `etc/fw_env.config`
- Version basis: bin/fw_printenv usage text 'fw_printenv/fw_setenv, a command line tool to ...U-Boot environment'; release not stated

### flex @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libfl.so.2.0.0`
- Version basis: usr/lib/libfl.so.2.0.0 is the flex runtime (yylex, yywrap); release not stated

### fuse @ 2.9.9  (third-party, shared-library, confidence high)
- Files: `lib/libfuse.so.2.9.9`
- Version basis: file name libfuse.so.2.9.9 (full version; symbol versions FUSE_2.2..FUSE_2.9 in the library); fwfs imports FUSE_2.6

### bluez @ 4.95  (third-party, executable, confidence medium)
- Files: `sbin/bluetoothd`, `sbin/hciconfig`, `bin/hcitool`, `bin/sdptool`, `bin/l2ping`, `lib/libbluetooth.so.3.13.0`, `etc/bluetooth/audio.conf`, `etc/bluetooth/main.conf`, `etc/bluetooth/rfcomm.conf`, `etc/dbus-1/system.d/bluetooth.conf`
- Version basis: sbin/bluetoothd embeds the build path '/home/sun/share/ssd21x/bsp_tools/bluez-4.95/output/install/sigmastar/lib' and the org.bluez.Headset/AudioSink interfaces of the 4.x series

### bluez-hcidump @ not stated in image  (third-party, executable, confidence medium)
- Files: `sbin/hcidump`
- Version basis: sbin/hcidump usage 'Usage: hcidump [OPTION...] [filter]'; release not stated

### dbus @ 1.5.12  (third-party, executable, confidence medium)
- Files: `bin/dbus-daemon`, `lib/libdbus-1.so.3.7.0`, `etc/dbus-1/session.conf`, `etc/dbus-1/system.conf`
- Version basis: bin/dbus-daemon string 'libdbus 1.5.12'; lib/libdbus-1.so.3.7.0 is the matching library

### glib @ 2.30.0  (third-party, shared-library, confidence medium)
- Files: `lib/libglib-2.0.so.0.3000.0`, `lib/libgmodule-2.0.so.0.3000.0`
- Version basis: libglib-2.0.so.0.3000.0 / libgmodule-2.0.so.0.3000.0: glib libtool naming 0.<minor*100+micro>.0 means 2.30.0 (not printed as a string); compiled with the arm-rel-8.23 gcc 8.2.1 toolchain used for the bluez bundle

### libical @ 1.0.1  (third-party, shared-library, confidence high)
- Files: `lib/libical.so.1.0.1`
- Version basis: lib/libical.so.1.0.1 contains build paths '/home/sun/share/bluetooth/output/sourcecode/libical-1.0.1/src/libical/...'

### openobex @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `lib/libopenobex.so.1.4.1`
- Version basis: lib/libopenobex.so.1.4.1 needed by XGUI (Bluetooth OBEX); release not stated

### sbc @ 1.3  (third-party, shared-library, confidence medium)
- Files: `lib/libsbc.so.1.3.0`
- Version basis: file name libsbc.so.1.3.0 with symbol versions SBC_1.0 .. SBC_1.3 (BlueZ SBC codec library 1.3)

### alsa-lib @ 1.0.23  (third-party, shared-library, confidence medium)
- Files: `lib/libasound.so.2.0.0`, `etc/alsa/alsa.conf`, `etc/alsa/cards/AACI.conf`, `etc/alsa/cards/ATIIXP-MODEM.conf`, `etc/alsa/cards/ATIIXP-SPDMA.conf`, `etc/alsa/cards/ATIIXP.conf`, `etc/alsa/cards/AU8810.conf`, `etc/alsa/cards/AU8820.conf`, `etc/alsa/cards/AU8830.conf`, `etc/alsa/cards/Audigy.conf`, `etc/alsa/cards/Audigy2.conf`, `etc/alsa/cards/Aureon51.conf`, `etc/alsa/cards/Aureon71.conf`, `etc/alsa/cards/CA0106.conf`, `etc/alsa/cards/CMI8338-SWIEC.conf`, `etc/alsa/cards/CMI8338.conf`, `etc/alsa/cards/CMI8738-MC6.conf`, `etc/alsa/cards/CMI8738-MC8.conf`, `etc/alsa/cards/CMI8788.conf`, `etc/alsa/cards/CS46xx.conf`, `etc/alsa/cards/EMU10K1.conf`, `etc/alsa/cards/EMU10K1X.conf`, `etc/alsa/cards/ENS1370.conf`, `etc/alsa/cards/ENS1371.conf`, `etc/alsa/cards/ES1968.conf`, `etc/alsa/cards/FM801.conf`, `etc/alsa/cards/GUS.conf`, `etc/alsa/cards/HDA-Intel.conf`, `etc/alsa/cards/ICE1712.conf`, `etc/alsa/cards/ICE1724.conf`, `etc/alsa/cards/ICH-MODEM.conf`, `etc/alsa/cards/ICH.conf`, `etc/alsa/cards/ICH4.conf`, `etc/alsa/cards/Maestro3.conf`, `etc/alsa/cards/NFORCE.conf`, `etc/alsa/cards/PC-Speaker.conf`, `etc/alsa/cards/PMac.conf`, `etc/alsa/cards/PMacToonie.conf`, `etc/alsa/cards/PS3.conf`, `etc/alsa/cards/RME9636.conf`, `etc/alsa/cards/RME9652.conf`, `etc/alsa/cards/SB-XFi.conf`, `etc/alsa/cards/SI7018.conf`, `etc/alsa/cards/SI7018/sndoc-mixer.alisp`, `etc/alsa/cards/SI7018/sndop-mixer.alisp`, `etc/alsa/cards/TRID4DWAVENX.conf`, `etc/alsa/cards/USB-Audio.conf`, `etc/alsa/cards/VIA686A.conf`, `etc/alsa/cards/VIA8233.conf`, `etc/alsa/cards/VIA8233A.conf`, `etc/alsa/cards/VIA8237.conf`, `etc/alsa/cards/VX222.conf`, `etc/alsa/cards/VXPocket.conf`, `etc/alsa/cards/VXPocket440.conf`, `etc/alsa/cards/YMF744.conf`, `etc/alsa/cards/aliases.alisp`, `etc/alsa/cards/aliases.conf`, `etc/alsa/pcm/center_lfe.conf`, `etc/alsa/pcm/default.conf`, `etc/alsa/pcm/dmix.conf`, `etc/alsa/pcm/dpl.conf`, `etc/alsa/pcm/dsnoop.conf`, `etc/alsa/pcm/front.conf`, `etc/alsa/pcm/hdmi.conf`, `etc/alsa/pcm/iec958.conf`, `etc/alsa/pcm/modem.conf`, `etc/alsa/pcm/rear.conf`, `etc/alsa/pcm/side.conf`, `etc/alsa/pcm/surround40.conf`, `etc/alsa/pcm/surround41.conf`, `etc/alsa/pcm/surround50.conf`, `etc/alsa/pcm/surround51.conf`, `etc/alsa/pcm/surround71.conf`, `etc/alsa/smixer.conf`, `etc/alsa/sndo-mixer.alisp`, `etc/asound.conf`, `etc/aclocal/alsa.m4`
- Version basis: lib/libasound.so.2.0.0 version string '1.0.23' (snd_asoundlib_version) adjacent to its /lib/alsa-lib plug-in paths; the etc/alsa card configs are alsa-lib's

### alsa-utils @ not stated in image  (third-party, executable, confidence medium)
- Files: `bin/amixer`, `bin/aplay`
- Version basis: bin/aplay string 'alsa-utils'; release not stated

### ncurses @ not stated in image  (third-party, data, confidence medium)
- Files: `config/terminfo/v/vt100`, `config/terminfo/v/vt100+`, `config/terminfo/v/vt100+enq`, `config/terminfo/v/vt100+fnkeys`, `config/terminfo/v/vt100+keypad`, `config/terminfo/v/vt100+pfkeys`, `config/terminfo/v/vt100-am`, `config/terminfo/v/vt100-bm`, `config/terminfo/v/vt100-bm-o`, `config/terminfo/v/vt100-bot-s`, `config/terminfo/v/vt100-nam`, `config/terminfo/v/vt100-nam-w`, `config/terminfo/v/vt100-nav`, `config/terminfo/v/vt100-nav-w`, `config/terminfo/v/vt100-putty`, `config/terminfo/v/vt100-s`, `config/terminfo/v/vt100-s-bot`, `config/terminfo/v/vt100-s-top`, `config/terminfo/v/vt100-top-s`, `config/terminfo/v/vt100-vb`, `config/terminfo/v/vt100-w`, `config/terminfo/v/vt100-w-am`, `config/terminfo/v/vt100-w-nam`, `config/terminfo/v/vt100-w-nav`, `config/terminfo/v/vt100nam`, `config/terminfo/v/vt102`, `config/terminfo/v/vt102+enq`, `config/terminfo/v/vt102-nsgr`, `config/terminfo/v/vt102-w`
- Version basis: config/terminfo/v/vt100* vt102* terminfo database entries (ncurses terminfo format); release not stated

### ffmpeg @ 2.8.3  (third-party, shared-library, confidence high)
- Files: `usr/lib/libavcodec.so.56.60.100`, `usr/lib/libavformat.so.56.40.101`, `usr/lib/libavutil.so.54.31.100`, `usr/lib/libswscale.so.3.1.101`, `usr/lib/libswresample.so.1.2.101`
- Version basis: libavcodec/libavformat/libavutil/libswresample string 'FFmpeg version n2.8.3-5-g2a4377081e'; libavcodec reports Lavc56.60.100, libavformat Lavf56.40.101

### mediastreamer2 @ 2.16.1  (third-party, shared-library, confidence high)
- Files: `usr/lib/libmediastreamer.so.10`
- Version basis: libmediastreamer.so.10 string 'Mediastreamer2 factory 2.16.1 (git: 2.16.1-1058-g1d36d866) initialized.'

### ortp @ 1.0.2  (third-party, shared-library, confidence high)
- Files: `usr/lib/libortp.so.13`
- Version basis: libortp.so.13 strings 'oRTP-1.0.2 initialized.' and 'oRTP-1.0.2'

### bctoolbox @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libbctoolbox.so.1`
- Version basis: usr/lib/libbctoolbox.so.1 (Belledonne bctoolbox, SONAME .1, uses mbedtls); required by oRTP/mediastreamer; release not stated

### bcg729 @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libbcg729.so.0`
- Version basis: usr/lib/libbcg729.so.0 exports bcg729Decoder/bcg729Encoder/bcg729GetRFC3389Payload; release not stated

### libsrtp @ 2.2.0-pre  (third-party, static, confidence high)
- Files: `usr/lib/libmediastreamer.so.10`
- Version basis: libmediastreamer.so.10 string 'libsrtp2 2.2.0-pre' (SRTP library compiled into mediastreamer)

### opus @ 1.1  (third-party, static, confidence medium)
- Files: `usr/lib/libmediastreamer.so.10`
- Version basis: libmediastreamer.so.10 string 'libopus 1.1-fixed' (fixed-point Opus build inside the mediastreamer library)

### speex @ not stated in image  (third-party, static, confidence medium)
- Files: `usr/lib/libmediastreamer.so.10`
- Version basis: libmediastreamer.so.10 contains SpeexEnc/SpeexDec/Speex_Noise_Suppress/'Speex AGC is not available' (speexdsp codecs/processing); release not stated

### mswebrtc @ 1.1.1  (third-party, shared-library, confidence medium)
- Files: `usr/lib/mediastreamer/libmswebrtc.so`, `usr/lib/mediastreamer/plugins/libmswebrtc.so`
- Version basis: libmswebrtc.so string 'webrtc 1.1.1 plugin loaded,' (Linphone mediastreamer WebRTC AEC/NS plug-in; embeds WebRTC signal-processing code)

### rnnoise @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/librnnoise.so.0.4.1`
- Version basis: usr/lib/librnnoise.so.0.4.1 exports rnnoise_create/rnnoise_init; file name carries 0.4.1 (library version, not necessarily the project release)

### ncnn @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libncnn.so.1.0.0`
- Version basis: usr/lib/libncnn.so.1.0.0 ncnn::PoolAllocator/Net symbols (Tencent ncnn neural network inference); release not stated

### sqlite @ 3.53.4  (third-party, static, confidence high)
- Files: `usr/sbin/XGUI`
- Version basis: XGUI .rodata '3.53.4' next to SQLite window-function names (percent_rank, dense_rank, row_number), 'SQLite format 3', sqlite_schema, SQLITE_TMPDIR; libsqlite3 is not in DT_NEEDED so it is built in. sqlite3_sourceid '2026-07-24 19:02:57 bf7c7f30...' found in the same binary

### libosip2 @ not stated in image  (third-party, static, confidence medium)
- Files: `usr/sbin/XGUI`
- Version basis: XGUI contains the oSIP API (osip_dialog_find, osip_dialog_make_response, osip_dialog_accept_invite ...), 84 osip_* strings, no shared osip library; release not stated

### gsoap @ 2.8  (third-party, static, confidence medium)
- Files: `usr/sbin/XGUI`
- Version basis: XGUI strings 'gSOAP Web Service', 'gSOAP/2.8', soap_malloc/soap_poll/soap_ready messages and 'Zlib/gzip not installed ... -DWITH_GZIP' (ONVIF-style SOAP stack)

### rapidlogic-httpd @ 1.1  (third-party, static, confidence medium)
- Files: `usr/sbin/XGUI`
- Version basis: XGUI strings 'Server: Rapid Logic/1.1' and 'Server: RapidLogic/1.1' (embedded HTTP server header)

### 3cx-smartsbc @ 20.0.101  (third-party, executable, confidence high)
- Files: `usr/sbin/3cxsbc`, `usr/sbin/3cxsbc-reprovision`, `customer/userdata/etc/3cxsbc.conf.local`, `customer/userdata/etc/default/cert/3cxSBC/user_cert_fanvil.pem`, `customer/userdata/etc/default/cert/3cxSBC/user_key_clinet.pem`
- Version basis: usr/sbin/3cxsbc startup banner '====================== 3CX SmartSBC 20.0.101 ======================'; 3CX Ltd. proprietary code, paths /home/fanvil/share/3cxsbc/Sources/Projects/3CXSBC/*.cpp show it was built by Fanvil from the 3CX source

### resiprocate @ not stated in image  (third-party, static, confidence high)
- Files: `usr/sbin/3cxsbc`
- Version basis: 3cxsbc contains reSIProcate classes (N5resip12CSeqCategoryE, N5resip14ParserCategory9ExceptionE, ../../rutil/ParseBuffer.hxx, resiprocate.log); the log banner prints 'resip = ' with a runtime value, so no release string

### c-ares @ not stated in image  (third-party, static, confidence medium)
- Files: `usr/sbin/3cxsbc`
- Version basis: 3cxsbc contains dns/AresDns.cxx messages 'Build mismatch (ipv4/ipv6) problem in ares library' and ares_process.c; release not stated

### rtl8188eu @ 5.2.2.4_25483.20171222  (third-party, kernel-module, confidence high)
- Files: `config/modules/4.9.84/8188eu.ko`
- Version basis: modinfo version=v5.2.2.4_25483.20171222, author=Realtek Semiconductor Corp., description=Realtek Wireless Lan Driver (out-of-tree vendor driver)

### rtl8192eu @ 5.6.4_35685.20191108_COEX20171113-0047  (third-party, kernel-module, confidence high)
- Files: `config/modules/4.9.84/8192eu.ko`
- Version basis: modinfo version=v5.6.4_35685.20191108_COEX20171113-0047, author=Realtek Semiconductor Corp., description=Realtek Wireless Lan Driver (out-of-tree vendor driver)

### rtl8812au @ 5.6.4.2_35491.20191025  (third-party, kernel-module, confidence high)
- Files: `config/modules/4.9.84/8812au.ko`
- Version basis: modinfo version=v5.6.4.2_35491.20191025, author=Realtek Semiconductor Corp., description=Realtek Wireless Lan Driver (out-of-tree vendor driver)

### rtl8821au @ 5.8.2.3_36567.20200401_COEX20190509-6d6f  (third-party, kernel-module, confidence high)
- Files: `config/modules/4.9.84/8821au.ko`
- Version basis: modinfo version=v5.8.2.3_36567.20200401_COEX20190509-6d6f, author=Realtek Semiconductor Corp., description=Realtek Wireless Lan Driver (out-of-tree vendor driver)

### rtl8821cu @ 5.8.1.5_36625.20200416_COEX20200321-4141  (third-party, kernel-module, confidence high)
- Files: `config/modules/4.9.84/8821cu.ko`
- Version basis: modinfo version=v5.8.1.5_36625.20200416_COEX20200321-4141, author=Realtek Semiconductor Corp., description=Realtek Wireless Lan Driver (out-of-tree vendor driver)

### realtek-rtl83xx-phy @ not stated in image  (third-party, kernel-module, confidence medium)
- Files: `config/modules/4.9.84/rtl8304.ko`, `config/modules/4.9.84/rtl8363.ko`
- Version basis: rtl8304.ko modinfo description=Realtek PHY driver (rtl8363.ko same family); no version string

### qca-ssdk @ not stated in image  (third-party, kernel-module, confidence high)
- Files: `config/modules/4.9.84/qca-ssdk.ko`
- Version basis: qca-ssdk.ko modinfo description='QCA SSDK Driver', license Dual BSD/GPL; no version string

### ssw101b-wifi-driver @ not stated in image  (third-party, kernel-module, confidence medium)
- Files: `config/wifi/ssw101b_wifi_usb.ko`
- Version basis: config/wifi/ssw101b_wifi_usb.ko description 'Softmac sigmastar apollo wifi common code', author wifi_software@sigmastar.com, source path .../WIFI_Driver/wifi/SSW101B/.../hal_apollo/mac80211 (mac80211 fork); no version string

### realtek-bluetooth @ not stated in image  (third-party, firmware-blob, confidence high)
- Files: `config/firmware/rtlbt/rtl8761b_config`, `config/firmware/rtlbt/rtl8761b_fw`, `config/firmware/mp_rtl8761b_fw`, `config/firmware/mp_rtl8761bt_config`, `usr/sbin/rtlbtmp`, `usr/sbin/rtlbtmp_clt`, `usr/sbin/rtlbtmp_skt`, `bin/rtk_hciattach`
- Version basis: rtl8761b_fw / mp_rtl8761b_fw begin with the 'Realtech' signature (Realtek Bluetooth patch format); rtlbtmp* print CHIP_ID_RTL8723D/8821C/8763B/8773B; rtk_hciattach is Realtek's HCI attach tool; no version string

### sigmastar-sdk @ not stated in image  (third-party, firmware-blob, confidence high)
- Files: `config/lib/libcam_os_wrapper.so`, `config/lib/libcjson.so`, `config/lib/libcus3a.so`, `config/lib/libispalgo.so`, `config/lib/libmi_ai.so`, `config/lib/libmi_ao.so`, `config/lib/libmi_common.so`, `config/lib/libmi_disp.so`, `config/lib/libmi_divp.so`, `config/lib/libmi_gfx.so`, `config/lib/libmi_gyro.so`, `config/lib/libmi_ipu.so`, `config/lib/libmi_iqserver.so`, `config/lib/libmi_isp.so`, `config/lib/libmi_ldc.so`, `config/lib/libmi_panel.so`, `config/lib/libmi_pspi.so`, `config/lib/libmi_rgn.so`, `config/lib/libmi_sed.so`, `config/lib/libmi_sensor.so`, `config/lib/libmi_shadow.so`, `config/lib/libmi_sys.so`, `config/lib/libmi_vdf.so`, `config/lib/libmi_vdisp.so`, `config/lib/libmi_venc.so`, `config/lib/libmi_vif.so`, `config/lib/libmi_vpe.so`, `config/lib/libmi_wlan.so`, `config/lib/libsigma3a.so`, `config/modules/4.9.84/mi_ai.ko`, `config/modules/4.9.84/mi_ao.ko`, `config/modules/4.9.84/mi_common.ko`, `config/modules/4.9.84/mi_disp.ko`, `config/modules/4.9.84/mi_divp.ko`, `config/modules/4.9.84/mi_gfx.ko`, `config/modules/4.9.84/mi_gyro.ko`, `config/modules/4.9.84/mi_panel.ko`, `config/modules/4.9.84/mi_pspi.ko`, `config/modules/4.9.84/mi_rgn.ko`, `config/modules/4.9.84/mi_sensor.ko`, `config/modules/4.9.84/mi_shadow.ko`, `config/modules/4.9.84/mi_sys.ko`, `config/modules/4.9.84/mi_vdisp.ko`, `config/modules/4.9.84/mi_venc.ko`, `config/modules/4.9.84/mi_vif.ko`, `config/modules/4.9.84/mi_vpe.ko`, `config/modules/4.9.84/mhal.ko`, `config/modules/4.9.84/fbdev.ko`, `config/modules/4.9.84/kdrv_emac.ko`, `config/iqfile/isp_api.xml`, `config/PQConfig.ini`, `config/board.ini`, `config/fbdev.ini`, `config/mmap.ini`, `config/config_tool`, `config/model/Customer.ini`, `customer/PQ.bin`, `customer/riu_r`, `customer/riu_w`, `customer/riux32_r`, `customer/riux32_w`
- Version basis: proprietary SigmaStar/MStar MI SDK: libmi_*.so, libispalgo/libcus3a/libsigma3a, mi_*.ko and mhal.ko (license=Proprietary, author Sigmastar/colin.hu@sigmastar.com.cn), kernel strings 'sstar,infinity-*', config ini files and riu tools; no SDK release string

### microsoft-yahei @ 6.020  (third-party, font, confidence high)
- Files: `etc/ttf-fonts.ttf`
- Version basis: name table of etc/ttf-fonts.ttf: 'Microsoft YaHei', 'Version 6.020;October 31, 2025;FontCreator 15.0.0.2970', copyright Microsoft Corporation 2009

### noto-naskh-arabic @ 2.018  (third-party, font, confidence high)
- Files: `etc/ar-fonts.ttf`
- Version basis: name table of etc/ar-fonts.ttf: 'Noto Naskh Arabic Regular', 'Version 2.018', Noto Project Authors (SIL OFL)

### vazir @ 16.1.0  (third-party, font, confidence high)
- Files: `etc/fa-fonts.ttf`
- Version basis: name table of etc/fa-fonts.ttf: 'Vazir Medium' 'Version 16.1.0'; the file also carries the Bitstream Vera/DejaVu licence text

### sarabun @ 1.000  (third-party, font, confidence high)
- Files: `etc/th-fonts.ttf`
- Version basis: name table of etc/th-fonts.ttf: 'Sarabun Light' 'Version 1.000', Copyright 2018 The Sarabun Project Authors

### jquery @ 2.1.4  (third-party, web-asset, confidence high)
- Files: `customer/romfs/html_simp/jquery.js.gz`
- Version basis: gzip-compressed header '/*! jQuery JavaScript Library v2.1.4 ... Includes Sizzle.js'

### sizzle @ 2.2.0-pre  (third-party, web-asset, confidence high)
- Files: `customer/romfs/html_simp/jquery.js.gz`
- Version basis: inside jquery.js.gz: 'Sizzle CSS Selector Engine v2.2.0-pre'

### ca-certificates @ not stated in image  (third-party, data, confidence medium)
- Files: `customer/userdata/etc/default/cert/permission/AddTrustExternalCARoot.crt`, `customer/userdata/etc/default/cert/permission/COMODORSAAddTrustCA.crt`, `customer/userdata/etc/default/cert/permission/COMODORSADomainValidationSecureServerCA.crt`, `customer/userdata/etc/default/cert/permission/DST-Root-CA-X3.crt`, `customer/userdata/etc/default/cert/permission/DigiCert-High-Assurance-EV-Root-CA.crt`, `customer/userdata/etc/default/cert/permission/GeoTrust-Global-CA.crt`, `customer/userdata/etc/default/cert/permission/VeriSign-Class-3-Public-Primary-Certification-Authority-G5.crt`, `customer/userdata/etc/default/cert/permission/VeriSign-Universal-Root-Certification-Authority.crt`, `customer/userdata/etc/default/cert/permission/ca.crt`, `customer/userdata/etc/default/cert/permission/isrgrootx1.pem`, `customer/userdata/etc/default/cert/permission/lets-encrypt-x3-cross-signed.crt`, `customer/userdata/etc/default/cert/permission/thawte-Primary-Root-CA-G3.crt`, `customer/userdata/etc/default/cert/permission/thawte-Primary-Root-CA.crt`
- Version basis: customer/userdata/etc/default/cert/permission holds public root certificates (ISRG Root X1, DigiCert High Assurance EV Root, VeriSign G5, thawte, GeoTrust, COMODO/AddTrust, DST Root CA X3, Let's Encrypt X3 cross-signed); bundle release not stated

### fanvil-xgui @ 2.12.26.4  (vendor, executable, confidence high)
- Files: `usr/sbin/XGUI`, `customer/romfs/html_simp/RTCP-XR.htm`, `customer/romfs/html_simp/SIPAccountsInfo.xml`, `customer/romfs/html_simp/accountmodify.htm`, `customer/romfs/html_simp/action.htm`, `customer/romfs/html_simp/actionPlan.htm`, `customer/romfs/html_simp/actionPlanMdf.htm`, `customer/romfs/html_simp/adaptive.js.gz`, `customer/romfs/html_simp/alert.htm`, `customer/romfs/html_simp/asc.jpg.gz`, `customer/romfs/html_simp/backgroundList.xml`, `customer/romfs/html_simp/blacklist.htm`, `customer/romfs/html_simp/blacklist.xml`, `customer/romfs/html_simp/bottom_bg.gif.gz`, `customer/romfs/html_simp/calendar.css.gz`, `customer/romfs/html_simp/calendar.js.gz`, `customer/romfs/html_simp/callFirewall.htm`, `customer/romfs/html_simp/callInfo.xml`, `customer/romfs/html_simp/calllog.htm`, `customer/romfs/html_simp/calllog.xml`, `customer/romfs/html_simp/close.png.gz`, `customer/romfs/html_simp/cloudPBook.htm`, `customer/romfs/html_simp/cloudPbook.xml`, `customer/romfs/html_simp/codec.js.gz`, `customer/romfs/html_simp/comm.js.gz`, `customer/romfs/html_simp/common/functionKey.js.gz`, `customer/romfs/html_simp/components/calendar.css.gz`, `customer/romfs/html_simp/components/calendar.js.gz`, `customer/romfs/html_simp/components/rule.txt`, `customer/romfs/html_simp/config.htm`, `customer/romfs/html_simp/config.js.gz`, `customer/romfs/html_simp/contacts.htm`, `customer/romfs/html_simp/contacts.xml`, `customer/romfs/html_simp/cookieUtil.js.gz`, `customer/romfs/html_simp/default_user_config.dot`, `customer/romfs/html_simp/default_user_config.txt`, `customer/romfs/html_simp/default_user_config.xml`, `customer/romfs/html_simp/desc.jpg.gz`, `customer/romfs/html_simp/device-10.ddl`, `customer/romfs/html_simp/dialPeer.htm`, `customer/romfs/html_simp/dialPeerMdf.htm`, `customer/romfs/html_simp/dialPlan.htm`, `customer/romfs/html_simp/dialog.js.gz`, `customer/romfs/html_simp/doorphone.htm`, `customer/romfs/html_simp/doorphoneList.xml`, `customer/romfs/html_simp/downloadProgress.htm`, `customer/romfs/html_simp/dsskeyOption.xml`, `customer/romfs/html_simp/empty.jpg.gz`, `customer/romfs/html_simp/error.htm`, `customer/romfs/html_simp/externConsolekeyset.htm`, `customer/romfs/html_simp/eye_close.png.gz`, `customer/romfs/html_simp/eye_open.png.gz`, `customer/romfs/html_simp/fdms.htm`, `customer/romfs/html_simp/filter.htm`, `customer/romfs/html_simp/firewall.htm`, `customer/romfs/html_simp/firewallMdf.htm`, `customer/romfs/html_simp/first.html`, `customer/romfs/html_simp/footer.htm`, `customer/romfs/html_simp/funKey.htm`, `customer/romfs/html_simp/globalKey.htm`, `customer/romfs/html_simp/greetvoice.bin`, `customer/romfs/html_simp/groupdata.xml`, `customer/romfs/html_simp/groups.xml`, `customer/romfs/html_simp/help.js.gz`, `customer/romfs/html_simp/help.png.gz`, `customer/romfs/html_simp/help.xst.gz`, `customer/romfs/html_simp/iaxset.htm`, `customer/romfs/html_simp/index.htm`, `customer/romfs/html_simp/information.htm`, `customer/romfs/html_simp/jquery.js.gz`, `customer/romfs/html_simp/lanset.htm`, `customer/romfs/html_simp/ldap.txt`, `customer/romfs/html_simp/left_list_normal.png.gz`, `customer/romfs/html_simp/left_menu_current.png.gz`, `customer/romfs/html_simp/left_menu_hover.png.gz`, `customer/romfs/html_simp/lineGSetting.htm`, `customer/romfs/html_simp/lineList.xml`, `customer/romfs/html_simp/lines.htm`, `customer/romfs/html_simp/loading.gif.gz`, `customer/romfs/html_simp/logon.htm`, `customer/romfs/html_simp/logon_bg.gif.gz`, `customer/romfs/html_simp/main.css.gz`, `customer/romfs/html_simp/main.html`, `customer/romfs/html_simp/mcast.htm`, `customer/romfs/html_simp/media.htm`, `customer/romfs/html_simp/menu.htm`, `customer/romfs/html_simp/ncConfig.txt`, `customer/romfs/html_simp/netAdv.htm`, `customer/romfs/html_simp/netservice.htm`, `customer/romfs/html_simp/network.htm`, `customer/romfs/html_simp/pBookAdv.htm`, `customer/romfs/html_simp/parsingTranslationFiles.js.gz`, `customer/romfs/html_simp/phone.htm`, `customer/romfs/html_simp/phoneAdv.htm`, `customer/romfs/html_simp/process.htm`, `customer/romfs/html_simp/profile.htm`, `customer/romfs/html_simp/progress.xml`, `customer/romfs/html_simp/provision.htm`, `customer/romfs/html_simp/realws.htm`, `customer/romfs/html_simp/reboot.htm`, `customer/romfs/html_simp/record.htm`, `customer/romfs/html_simp/restrictOut.xml`, `customer/romfs/html_simp/returnPage.htm`, `customer/romfs/html_simp/security.htm`, `customer/romfs/html_simp/servercrf.htm`, `customer/romfs/html_simp/sideKey.htm`, `customer/romfs/html_simp/sipHotspot.htm`, `customer/romfs/html_simp/softKey.htm`, `customer/romfs/html_simp/style.css.gz`, `customer/romfs/html_simp/styleswitcher.js.gz`, `customer/romfs/html_simp/time.htm`, `customer/romfs/html_simp/timePlan.htm`, `customer/romfs/html_simp/timePlanList.xml`, `customer/romfs/html_simp/timeZone_list.xst`, `customer/romfs/html_simp/title.htm`, `customer/romfs/html_simp/title.html`, `customer/romfs/html_simp/title_bg.png.gz`, `customer/romfs/html_simp/title_logo.png.gz`, `customer/romfs/html_simp/tone.htm`, `customer/romfs/html_simp/tools.htm`, `customer/romfs/html_simp/tzLocation.xml`, `customer/romfs/html_simp/upgrade.htm`, `customer/romfs/html_simp/versionInfo.xml`, `customer/romfs/html_simp/video.xml`, `customer/romfs/html_simp/vpn.htm`, `customer/romfs/html_simp/warn.htm`, `customer/romfs/html_simp/warning.png.gz`, `customer/romfs/html_simp/webdial.htm`, `customer/romfs/html_simp/websocket.htm`, `customer/romfs/html_simp/whitelist.xml`, `customer/romfs/html_simp/wifiAssociate.xml`, `customer/romfs/html_simp/wifiList.xml`, `customer/romfs/html_simp/wifiMdf.htm`, `customer/romfs/html_simp/wifiScan.xml`, `customer/romfs/html_simp/wireless.htm`, `customer/romfs/html_simp/xmlUtil.js.gz`, `customer/romfs/html_simp/xml/api.js.gz`, `customer/romfs/html_simp/xml/dot1xCaCertList.xml`, `customer/romfs/html_simp/xml/dot1xDeviceCertList.xml`, `customer/romfs/html_simp/xml/dot1xSecretKeyCertList.xml`, `customer/romfs/pages.txt`, `customer/romfs/xstr_errorlist.xst`, `customer/romfs/xstr_list.xst`, `customer/resource/bmp/acous_shield.png`, `customer/resource/bmp/arrow_left.png`, `customer/resource/bmp/arrow_release.png`, `customer/resource/bmp/arrow_right.png`, `customer/resource/bmp/background.bmp`, `customer/resource/bmp/blue_dss_blflist.png`, `customer/resource/bmp/blue_dss_dtmf.png`, `customer/resource/bmp/blue_dss_edit.png`, `customer/resource/bmp/blue_dss_keyevent.png`, `customer/resource/bmp/blue_dss_line.png`, `customer/resource/bmp/blue_dss_mcast.png`, `customer/resource/bmp/blue_dss_mem_axfer.png`, `customer/resource/bmp/blue_dss_mem_bxfer.png`, `customer/resource/bmp/blue_dss_mem_callpark.png`, `customer/resource/bmp/blue_dss_mem_cfw.png`, `customer/resource/bmp/blue_dss_mem_conf.png`, `customer/resource/bmp/blue_dss_mem_dtmf.png`, `customer/resource/bmp/blue_dss_mem_intercome.png`, `customer/resource/bmp/blue_dss_mem_mwi.png`, `customer/resource/bmp/blue_dss_mem_newcall.png`, `customer/resource/bmp/blue_dss_mem_none.png`, `customer/resource/bmp/blue_dss_mem_present.png`, `customer/resource/bmp/blue_dss_mem_spdial.png`, `customer/resource/bmp/blue_dss_url.png`, `customer/resource/bmp/bluetooth_computer.png`, `customer/resource/bmp/bluetooth_headset.png`, `customer/resource/bmp/bluetooth_phone.png`, `customer/resource/bmp/bluetooth_unknown.png`, `customer/resource/bmp/call_forward.png`, `customer/resource/bmp/call_in.png`, `customer/resource/bmp/call_miss.png`, `customer/resource/bmp/call_out.png`, `customer/resource/bmp/checkbox_off.png`, `customer/resource/bmp/checkbox_on.png`, `customer/resource/bmp/conf.png`, `customer/resource/bmp/contact1.png`, `customer/resource/bmp/contact2.png`, `customer/resource/bmp/contact3.png`, `customer/resource/bmp/contact4.png`, `customer/resource/bmp/contact5.png`, `customer/resource/bmp/contact6.png`, `customer/resource/bmp/contact7.png`, `customer/resource/bmp/contact8.png`, `customer/resource/bmp/contact9.png`, `customer/resource/bmp/dss_blflist.png`, `customer/resource/bmp/dss_dtmf.png`, `customer/resource/bmp/dss_edit.png`, `customer/resource/bmp/dss_keyevent.png`, `customer/resource/bmp/dss_left_bg.png`, `customer/resource/bmp/dss_left_long_bg.png`, `customer/resource/bmp/dss_left_middle_bg.png`, `customer/resource/bmp/dss_line.png`, `customer/resource/bmp/dss_mcast.png`, `customer/resource/bmp/dss_mem_axfer.png`, `customer/resource/bmp/dss_mem_bxfer.png`, `customer/resource/bmp/dss_mem_callpark.png`, `customer/resource/bmp/dss_mem_cfw.png`, `customer/resource/bmp/dss_mem_conf.png`, `customer/resource/bmp/dss_mem_dtmf.png`, `customer/resource/bmp/dss_mem_intercome.png`, `customer/resource/bmp/dss_mem_mwi.png`, `customer/resource/bmp/dss_mem_newcall.png`, `customer/resource/bmp/dss_mem_none.png`, `customer/resource/bmp/dss_mem_present.png`, `customer/resource/bmp/dss_mem_spdial.png`, `customer/resource/bmp/dss_url.png`, `customer/resource/bmp/edit_password.png`, `customer/resource/bmp/edit_selected.png`, `customer/resource/bmp/edit_unselected.png`, `customer/resource/bmp/group_listening.png`, `customer/resource/bmp/handfree.png`, `customer/resource/bmp/handset.png`, `customer/resource/bmp/hd_audio.png`, `customer/resource/bmp/headset.png`, `customer/resource/bmp/held.png`, `customer/resource/bmp/hold.png`, `customer/resource/bmp/info_mark.png`, `customer/resource/bmp/item_dial_selected.bmp`, `customer/resource/bmp/item_mid_selected.bmp`, `customer/resource/bmp/item_normal_selected.png`, `customer/resource/bmp/item_normal_unselected.png`, `customer/resource/bmp/item_shot_selected.png`, `customer/resource/bmp/item_shot_unselected.png`, `customer/resource/bmp/lang_updata_mark.png`, `customer/resource/bmp/large_dnd.png`, `customer/resource/bmp/large_mute.png`, `customer/resource/bmp/memo_new.png`, `customer/resource/bmp/memo_old.png`, `customer/resource/bmp/menu_adv_set.png`, `customer/resource/bmp/menu_app.png`, `customer/resource/bmp/menu_calllog.png`, `customer/resource/bmp/menu_features.png`, `customer/resource/bmp/menu_mailbox.png`, `customer/resource/bmp/menu_phonebook.png`, `customer/resource/bmp/menu_select.png`, `customer/resource/bmp/menu_set.png`, `customer/resource/bmp/menu_status.png`, `customer/resource/bmp/mik_mute.png`, `customer/resource/bmp/noise_cancellation.png`, `customer/resource/bmp/notify_bg.png`, `customer/resource/bmp/notify_disdnd.png`, `customer/resource/bmp/notify_dnd.png`, `customer/resource/bmp/notify_misscall.png`, `customer/resource/bmp/notify_misscall_digit.png`, `customer/resource/bmp/notify_sms.png`, `customer/resource/bmp/notify_sms_digit.png`, `customer/resource/bmp/notify_vmsg.png`, `customer/resource/bmp/notify_vmsg_digit.png`, `customer/resource/bmp/progress_back.bmp`, `customer/resource/bmp/progress_fore.png`, `customer/resource/bmp/purple_dss_blflist.png`, `customer/resource/bmp/purple_dss_dtmf.png`, `customer/resource/bmp/purple_dss_edit.png`, `customer/resource/bmp/purple_dss_keyevent.png`, `customer/resource/bmp/purple_dss_line.png`, `customer/resource/bmp/purple_dss_mcast.png`, `customer/resource/bmp/purple_dss_mem_axfer.png`, `customer/resource/bmp/purple_dss_mem_bxfer.png`, `customer/resource/bmp/purple_dss_mem_callpark.png`, `customer/resource/bmp/purple_dss_mem_cfw.png`, `customer/resource/bmp/purple_dss_mem_conf.png`, `customer/resource/bmp/purple_dss_mem_dtmf.png`, `customer/resource/bmp/purple_dss_mem_intercome.png`, `customer/resource/bmp/purple_dss_mem_mwi.png`, `customer/resource/bmp/purple_dss_mem_newcall.png`, `customer/resource/bmp/purple_dss_mem_none.png`, `customer/resource/bmp/purple_dss_mem_present.png`, `customer/resource/bmp/purple_dss_mem_spdial.png`, `customer/resource/bmp/purple_dss_url.png`, `customer/resource/bmp/recording.png`, `customer/resource/bmp/red_dss_blflist.png`, `customer/resource/bmp/red_dss_dtmf.png`, `customer/resource/bmp/red_dss_edit.png`, `customer/resource/bmp/red_dss_keyevent.png`, `customer/resource/bmp/red_dss_line.png`, `customer/resource/bmp/red_dss_mcast.png`, `customer/resource/bmp/red_dss_mem_axfer.png`, `customer/resource/bmp/red_dss_mem_bxfer.png`, `customer/resource/bmp/red_dss_mem_callpark.png`, `customer/resource/bmp/red_dss_mem_cfw.png`, `customer/resource/bmp/red_dss_mem_conf.png`, `customer/resource/bmp/red_dss_mem_dtmf.png`, `customer/resource/bmp/red_dss_mem_intercome.png`, `customer/resource/bmp/red_dss_mem_mwi.png`, `customer/resource/bmp/red_dss_mem_newcall.png`, `customer/resource/bmp/red_dss_mem_none.png`, `customer/resource/bmp/red_dss_mem_present.png`, `customer/resource/bmp/red_dss_mem_spdial.png`, `customer/resource/bmp/red_dss_url.png`, `customer/resource/bmp/ringing.png`, `customer/resource/bmp/rtcp_level0.png`, `customer/resource/bmp/rtcp_level1.png`, `customer/resource/bmp/rtcp_level2.png`, `customer/resource/bmp/rtcp_level3.png`, `customer/resource/bmp/rtcp_level4.png`, `customer/resource/bmp/screensave_logo.png`, `customer/resource/bmp/search_cut.png`, `customer/resource/bmp/side_dss_blflist.png`, `customer/resource/bmp/side_dss_dtmf.png`, `customer/resource/bmp/side_dss_edit.png`, `customer/resource/bmp/side_dss_keyevent.png`, `customer/resource/bmp/side_dss_line.png`, `customer/resource/bmp/side_dss_mcast.png`, `customer/resource/bmp/side_dss_mem_axfer.png`, `customer/resource/bmp/side_dss_mem_bxfer.png`, `customer/resource/bmp/side_dss_mem_callpark.png`, `customer/resource/bmp/side_dss_mem_cfw.png`, `customer/resource/bmp/side_dss_mem_conf.png`, `customer/resource/bmp/side_dss_mem_dtmf.png`, `customer/resource/bmp/side_dss_mem_intercome.png`, `customer/resource/bmp/side_dss_mem_mwi.png`, `customer/resource/bmp/side_dss_mem_newcall.png`, `customer/resource/bmp/side_dss_mem_none.png`, `customer/resource/bmp/side_dss_mem_present.png`, `customer/resource/bmp/side_dss_mem_spdial.png`, `customer/resource/bmp/side_dss_url.png`, `customer/resource/bmp/sms_readed.png`, `customer/resource/bmp/sms_send_failed.png`, `customer/resource/bmp/sms_send_succeed.png`, `customer/resource/bmp/sms_unread.png`, `customer/resource/bmp/softkey.png`, `customer/resource/bmp/srtp.png`, `customer/resource/bmp/state_aa.png`, `customer/resource/bmp/state_bluetooth_failed.png`, `customer/resource/bmp/state_bluetooth_sycn.png`, `customer/resource/bmp/state_bt.png`, `customer/resource/bmp/state_cfw.png`, `customer/resource/bmp/state_dnd.png`, `customer/resource/bmp/state_headset_ring.png`, `customer/resource/bmp/state_hotspot.png`, `customer/resource/bmp/state_ip_conflict.png`, `customer/resource/bmp/state_lock.png`, `customer/resource/bmp/state_miss_call.png`, `customer/resource/bmp/state_mute.png`, `customer/resource/bmp/state_net_con.png`, `customer/resource/bmp/state_net_discon.png`, `customer/resource/bmp/state_net_storm_h.png`, `customer/resource/bmp/state_net_storm_l.png`, `customer/resource/bmp/state_net_storm_m.png`, `customer/resource/bmp/state_sms_unread.png`, `customer/resource/bmp/state_usb_con.png`, `customer/resource/bmp/state_usb_overload.png`, `customer/resource/bmp/state_vlan.png`, `customer/resource/bmp/state_vpn.png`, `customer/resource/bmp/state_vsms_unread.png`, `customer/resource/bmp/state_wlan_broken.png`, `customer/resource/bmp/state_wlan_conn.png`, `customer/resource/bmp/state_wlan_conn_level1.png`, `customer/resource/bmp/state_wlan_conn_level2.png`, `customer/resource/bmp/state_wlan_conn_level3.png`, `customer/resource/bmp/state_wlan_conn_level4.png`, `customer/resource/bmp/state_wlan_disconn.png`, `customer/resource/bmp/sub_scn_bg.bmp`, `customer/resource/bmp/subscreensave_logo.bmp`, `customer/resource/bmp/time_am.png`, `customer/resource/bmp/time_bg.png`, `customer/resource/bmp/time_pm.png`, `customer/resource/bmp/titlebar.png`, `customer/resource/bmp/triangle_left.png`, `customer/resource/bmp/triangle_right.png`, `customer/resource/bmp/trying.png`, `customer/resource/bmp/trying_model.png`, `customer/resource/bmp/vol_ring.png`, `customer/resource/bmp/vol_ring_mute.png`, `customer/resource/bmp/vol_talk.png`, `customer/resource/bmp/warning_mark.png`, `customer/resource/bmp/wifi_connected.png`, `customer/resource/bmp/wifi_connecting.png`, `customer/resource/bmp/wifi_flag.png`, `customer/resource/bmp/wifi_level1.png`, `customer/resource/bmp/wifi_level2.png`, `customer/resource/bmp/wifi_level3.png`, `customer/resource/bmp/wifi_level4.png`, `customer/resource/bmp/yellow_dss_blflist.png`, `customer/resource/bmp/yellow_dss_dtmf.png`, `customer/resource/bmp/yellow_dss_edit.png`, `customer/resource/bmp/yellow_dss_keyevent.png`, `customer/resource/bmp/yellow_dss_line.png`, `customer/resource/bmp/yellow_dss_mcast.png`, `customer/resource/bmp/yellow_dss_mem_axfer.png`, `customer/resource/bmp/yellow_dss_mem_bxfer.png`, `customer/resource/bmp/yellow_dss_mem_callpark.png`, `customer/resource/bmp/yellow_dss_mem_cfw.png`, `customer/resource/bmp/yellow_dss_mem_conf.png`, `customer/resource/bmp/yellow_dss_mem_dtmf.png`, `customer/resource/bmp/yellow_dss_mem_intercome.png`, `customer/resource/bmp/yellow_dss_mem_mwi.png`, `customer/resource/bmp/yellow_dss_mem_newcall.png`, `customer/resource/bmp/yellow_dss_mem_none.png`, `customer/resource/bmp/yellow_dss_mem_present.png`, `customer/resource/bmp/yellow_dss_mem_spdial.png`, `customer/resource/bmp/yellow_dss_url.png`, `customer/resource/lang/x5uprostr_list.xst`, `webroot/cgi-bin/ota-upgrade-cgi`, `webroot/cgi-bin/webconfig`, `webroot/html/banner.html`, `webroot/html/footer.html`, `webroot/html/header.html`, `webroot/html/httpdState.xml`, `webroot/html/navi_gen.html`, `webroot/html/reboot.html`, `webroot/html/top.html`, `webroot/html/upgrade.html`, `webroot/images/arrow_dn.gif`, `webroot/images/arrow_up.gif`, `webroot/images/logo_bg.jpg`, `webroot/index.html`, `customer/userdata/default_sys_config.txt`, `customer/userdata/default_user_temporary_config.txt`, `customer/userdata/tone_config.txt`, `customer/userdata/vNcDotNameMap.txt`, `customer/common.db`, `customer/etc/gpio.conf`, `customer/etc/hw_ver.conf`, `customer/etc/led.conf`, `customer/etc/material.conf`, `customer/etc/pic.conf`, `customer/etc/product`, `customer/etc/pwm.conf`, `customer/etc/userlog.conf`, `customer/userdata/etc/default/keymap/keymaps.txt`, `customer/userdata/etc/default/mmiset/version/version.txt`, `customer/userdata/vdsp/audio_config.txt`, `customer/userdata/vdsp/vdsp_prop_default`, `customer/ehs_active_tone_16k.pcm`, `customer/ehs_inactive_tone_16k.pcm`, `customer/userdata/etc/default/other/atetest.wav`, `customer/userdata/etc/default/ring/1.wav`, `customer/userdata/etc/default/ring/10.wav`, `customer/userdata/etc/default/ring/2.wav`, `customer/userdata/etc/default/ring/3.wav`, `customer/userdata/etc/default/ring/4.wav`, `customer/userdata/etc/default/ring/5.wav`, `customer/userdata/etc/default/ring/6.wav`, `customer/userdata/etc/default/ring/7.wav`, `customer/userdata/etc/default/ring/8.wav`, `customer/userdata/etc/default/ring/9.wav`, `customer/userdata/etc/default/ring/default.wav`, `customer/userdata/logo_backup/fanvil_logo.jpg`, `customer/userdata/logo_backup/recovery.jpg`
- Version basis: usr/sbin/XGUI (SIP phone GUI/application, 6.5 MB, built under /home/fanvil), the web UI in webroot and customer/romfs/html_simp, language tables, default configuration; customer/userdata/etc/default/mmiset/version/version.txt says softwareVersion=2.12.26.4 and buildprop.txt sys.product.name=x5upro

### fanvil-platform-libs @ 2.12.26.4  (vendor, shared-library, confidence high)
- Files: `lib/libota.so`, `lib/libsigmagpio.so`, `lib/libtty.so`, `lib/libxprop.so`, `lib/libxutils.so`, `usr/lib/libathena-signal.so`, `usr/lib/libdfnet2.so`, `usr/lib/libaudio_dsp_hifi.so`, `usr/lib/libaudio_linear.so`, `usr/lib/libmul_audio_dsp.so`, `usr/lib/libplc_handle.so`, `usr/lib/libplatform_curlservice.so.0.0.0`, `usr/lib/libvcore_curlclient.so.0.0.0`, `usr/lib/mediastreamer/libmssndcard.so`, `usr/sbin/init_codec`, `usr/sbin/prog_codec`, `usr/sbin/gpioTest`, `config/modules/4.9.84/ip175d.ko`
- Version basis: Fanvil-built libraries and tools: ELF paths /home/fanvil/workspace/vdsp/build/output/ssd21x-armv7/lib, author=fanvil in ip175d.ko; audio DSP (vdsp), OTA, GPIO and curl service wrappers

### fanvil-system-tools @ 2.12.26.4  (vendor, executable, confidence high)
- Files: `bin/fwfs`, `bin/gen_version`, `bin/get_user_config`, `bin/log_client`, `bin/post`, `bin/printctrl`, `bin/print_hwpid`, `bin/prop_get`, `bin/prop_set`, `bin/setctrl`, `bin/user_logd`, `bin/wdog_damon`, `bin/xprop_srv`, `etc/default.prop`, `etc/fstab`, `etc/init.d/fwfs_mount.script`, `etc/init.d/rcS`, `etc/init.d/sigmastar_init.sh`, `etc/init.d/udhcpc.script`, `etc/inittab`, `etc/mdev.conf`, `etc/mdev/input.sh`, `etc/mdev/udisk.sh`, `etc/mdev/usb_bluetooth.sh`, `etc/mdev/usb_camera.sh`, `etc/mdev/usb_expand.sh`, `etc/mdev/usb_headset.sh`, `etc/mdev/usb_hid.sh`, `etc/mdev/usb_wifi.sh`, `etc/profile`, `etc/property_contexts`, `etc/sysctl.conf`, `etc/partition_maps.txt`, `overlay/customer/.gitkeep`, `overlay/upper/.gitkeep`, `overlay/file_overlay.txt`, `sbin/add-driver.sh`, `sbin/config-pppoe.sh`, `sbin/dibbler-notify.sh`, `sbin/move-driver.sh`, `sbin/pppoe.sh`, `sbin/udhcpc.sh`, `usr/sbin/config-openvpn.sh`, `customer/base_srv.sh`, `customer/bt_init.sh`, `customer/config-vlan.sh`, `customer/core_iteration.sh`, `customer/demo.sh`, `customer/es7243deinit.sh`, `customer/es7243dump.sh`, `customer/es7243init.sh`, `customer/es8156dump.sh`, `customer/es8156init.sh`, `customer/fv_0_boot.sh`, `customer/insmod_eth_ko.sh`, `customer/misc_init.sh`, `customer/network_init.sh`, `customer/package_logs.sh`, `customer/post.sh`, `customer/product_common.sh`, `customer/pwm_init.sh`, `customer/sbc_damon.sh`, `customer/usb_init.sh`, `customer/x_app_init.sh`, `customer/xui_damon.sh`, `customer/zram.sh`, `customer/buildprop.txt`, `customer/productprop.txt`, `customer/i2c_read_write`, `customer/etc/gpio.conf`, `customer/etc/hw_ver.conf`, `customer/etc/led.conf`, `customer/etc/material.conf`, `customer/etc/pic.conf`, `customer/etc/product`, `customer/etc/pwm.conf`, `customer/etc/userlog.conf`, `customer/etc/gpio.conf`, `customer/etc/hw_ver.conf`, `customer/etc/led.conf`, `customer/etc/material.conf`, `customer/etc/pic.conf`, `customer/etc/product`, `customer/etc/pwm.conf`, `customer/etc/userlog.conf`, `customer/userdata/etc/username`, `customer/userdata/symbolic/group`, `customer/userdata/symbolic/passwd`, `customer/userdata/symbolic/passwd-`, `customer/userdata/symbolic/ppp/chap-secrets`, `customer/userdata/symbolic/ppp/peers/sstp-test`, `customer/userdata/etc/wpa_supplicant.conf`, `customer/userdata/etc/wpa_supplicant.conf-eap-md5`, `customer/userdata/etc/wpa_supplicant.conf-eap-tls`, `customer/userdata/etc/wpa_supplicant.conf-peap-mschapv2`, `config/wifi/sigma_wifi_close.sh`, `config/wifi/sigma_wifi_deinit.sh`, `config/wifi/sigma_wifi_init.sh`, `config/wifi/wlan.json`, `customer/userdata/wireless/apConfig/dnsmasq.conf`, `customer/userdata/wireless/apConfig/hostapd.conf`, `etc/asound.conf`, `customer/userdata/etc/default/cert/ca/ca.crt`, `customer/userdata/etc/default/cert/ca/ca.key`, `customer/userdata/etc/default/cert/https/https.pem`
- Version basis: Fanvil init scripts and helper programs (rcS, sigmastar_init.sh, x_app_init.sh, fwfs firmwarefs FUSE daemon, printctrl, prop_get/prop_set, log/watchdog daemons), default keys and certificates
