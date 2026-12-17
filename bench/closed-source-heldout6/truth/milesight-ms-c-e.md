# Ground truth: milesight-ms-c-e

- Product: Milesight MS-Cxxxx-xxE network camera firmware MSFImage_61.8.0.5-r6 (Novatek NA51055/NT9852x ARMv7, Linux 4.19.91)
- Layout: Download zip holds one raw 97,548,288 byte NAND dump MSFImage_61.8.0.5-r6. It has a 0x800 byte header, Novatek U-Boot (partly compressed) near 0xc0000, a Linux-4.19.91 uImage at 0xcf800, and two UBI regions (PEB 128 KiB, VID 0x800, data 0x1000): rootfs (UBIFS, zlib) at 0x547800 and ai (UBIFS, model files) at 0x4247800, plus a second kernel/fdt copy. Paths are relative to the UBIFS rootfs volume (x/rootfs); symlinks appear as .symlink files and are not listed. Tarball contents (Axxon agent) are in x/axxon.

Summary: 79 third-party components, 3 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### linux @ 4.19.91  (third-party, kernel, confidence high)
- Files: `MSFImage_61.8.0.5-r6#0xcf800`, `lib/modules/4.19.91/kernel/crypto/arc4.ko`, `lib/modules/4.19.91/kernel/crypto/ccm.ko`, `lib/modules/4.19.91/kernel/crypto/cmac.ko`, `lib/modules/4.19.91/kernel/crypto/crypto_engine.ko`, `lib/modules/4.19.91/kernel/crypto/des_generic.ko`, `lib/modules/4.19.91/kernel/crypto/echainiv.ko`, `lib/modules/4.19.91/kernel/crypto/gcm.ko`, `lib/modules/4.19.91/kernel/drivers/base/firmware_loader/firmware_class.ko`, `lib/modules/4.19.91/kernel/drivers/crypto/virtio/virtio_crypto.ko`, `lib/modules/4.19.91/kernel/drivers/iio/adc/nvt_adc.ko`, `lib/modules/4.19.91/kernel/drivers/iio/industrialio-configfs.ko`, `lib/modules/4.19.91/kernel/drivers/iio/industrialio.ko`, `lib/modules/4.19.91/kernel/drivers/mmc/core/mmc_block.ko`, `lib/modules/4.19.91/kernel/drivers/mmc/core/mmc_core.ko`, `lib/modules/4.19.91/kernel/drivers/mmc/core/pwrseq_emmc.ko`, `lib/modules/4.19.91/kernel/drivers/mmc/core/pwrseq_simple.ko`, `lib/modules/4.19.91/kernel/drivers/mmc/host/mmc_na51055.ko`, `lib/modules/4.19.91/kernel/drivers/net/ethernet/novatek/na51055/ntkimethmac.ko`, `lib/modules/4.19.91/kernel/drivers/net/mii.ko`, `lib/modules/4.19.91/kernel/drivers/net/phy/fixed_phy.ko`, `lib/modules/4.19.91/kernel/drivers/net/phy/libphy.ko`, `lib/modules/4.19.91/kernel/drivers/net/phy/na51055_phy.ko`, `lib/modules/4.19.91/kernel/drivers/net/wireless/intersil/hostap/hostap.ko`, `lib/modules/4.19.91/kernel/drivers/of/of_mdio.ko`, `lib/modules/4.19.91/kernel/drivers/scsi/scsi_mod.ko`, `lib/modules/4.19.91/kernel/drivers/scsi/sd_mod.ko`, `lib/modules/4.19.91/kernel/drivers/spi/spi-na51055.ko`, `lib/modules/4.19.91/kernel/drivers/usb/common/usb-common.ko`, `lib/modules/4.19.91/kernel/drivers/usb/core/usbcore.ko`, `lib/modules/4.19.91/kernel/drivers/usb/gadget/function/u_serial.ko`, `lib/modules/4.19.91/kernel/drivers/usb/gadget/function/usb_f_acm.ko`, `lib/modules/4.19.91/kernel/drivers/usb/gadget/function/usb_f_mass_storage.ko`, `lib/modules/4.19.91/kernel/drivers/usb/gadget/function/usb_f_obex.ko`, `lib/modules/4.19.91/kernel/drivers/usb/gadget/function/usb_f_serial.ko`, `lib/modules/4.19.91/kernel/drivers/usb/gadget/legacy/g_mass_storage.ko`, `lib/modules/4.19.91/kernel/drivers/usb/gadget/legacy/g_serial.ko`, `lib/modules/4.19.91/kernel/drivers/usb/gadget/libcomposite.ko`, `lib/modules/4.19.91/kernel/drivers/usb/gadget/udc/udc-core.ko`, `lib/modules/4.19.91/kernel/drivers/usb/host/ehci-hcd.ko`, `lib/modules/4.19.91/kernel/drivers/usb/storage/usb-storage.ko`, `lib/modules/4.19.91/kernel/drivers/video/fbdev/core/cfbcopyarea.ko`, `lib/modules/4.19.91/kernel/drivers/video/fbdev/core/cfbfillrect.ko`, `lib/modules/4.19.91/kernel/drivers/video/fbdev/core/cfbimgblt.ko`, `lib/modules/4.19.91/kernel/drivers/virtio/virtio.ko`, `lib/modules/4.19.91/kernel/drivers/virtio/virtio_balloon.ko`, `lib/modules/4.19.91/kernel/drivers/virtio/virtio_mmio.ko`, `lib/modules/4.19.91/kernel/drivers/virtio/virtio_ring.ko`, `lib/modules/4.19.91/kernel/drivers/watchdog/na51055_wdt.ko`, `lib/modules/4.19.91/kernel/fs/configfs/configfs.ko`, `lib/modules/4.19.91/kernel/fs/fat/msdos.ko`, `lib/modules/4.19.91/kernel/fs/nfs/flexfilelayout/nfs_layout_flexfiles.ko`, `lib/modules/4.19.91/kernel/fs/nls/mac-celtic.ko`, `lib/modules/4.19.91/kernel/fs/nls/mac-centeuro.ko`, `lib/modules/4.19.91/kernel/fs/nls/mac-croatian.ko`, `lib/modules/4.19.91/kernel/fs/nls/mac-cyrillic.ko`, `lib/modules/4.19.91/kernel/fs/nls/mac-gaelic.ko`, `lib/modules/4.19.91/kernel/fs/nls/mac-greek.ko`, `lib/modules/4.19.91/kernel/fs/nls/mac-iceland.ko`, `lib/modules/4.19.91/kernel/fs/nls/mac-inuit.ko`, `lib/modules/4.19.91/kernel/fs/nls/mac-roman.ko`, `lib/modules/4.19.91/kernel/fs/nls/mac-romanian.ko`, `lib/modules/4.19.91/kernel/fs/nls/mac-turkish.ko`, `lib/modules/4.19.91/kernel/fs/nls/nls_cp936.ko`, `lib/modules/4.19.91/kernel/fs/nls/nls_cp950.ko`, `lib/modules/4.19.91/kernel/fs/nls/nls_iso8859-13.ko`, `lib/modules/4.19.91/kernel/fs/nls/nls_iso8859-14.ko`, `lib/modules/4.19.91/kernel/fs/nls/nls_iso8859-15.ko`, `lib/modules/4.19.91/kernel/fs/nls/nls_iso8859-3.ko`, `lib/modules/4.19.91/kernel/fs/nls/nls_iso8859-4.ko`, `lib/modules/4.19.91/kernel/fs/nls/nls_iso8859-5.ko`, `lib/modules/4.19.91/kernel/fs/nls/nls_iso8859-6.ko`, `lib/modules/4.19.91/kernel/fs/nls/nls_iso8859-7.ko`, `lib/modules/4.19.91/kernel/fs/nls/nls_iso8859-9.ko`, `lib/modules/4.19.91/kernel/fs/nls/nls_utf8.ko`, `lib/modules/4.19.91/kernel/net/ipv4/inet_diag.ko`, `lib/modules/4.19.91/kernel/net/ipv4/tcp_diag.ko`, `lib/modules/4.19.91/kernel/net/ipv4/udp_diag.ko`, `lib/modules/4.19.91/kernel/net/mac80211/mac80211.ko`, `lib/modules/4.19.91/kernel/net/packet/af_packet.ko`, `lib/modules/4.19.91/kernel/net/packet/af_packet_diag.ko`, `lib/modules/4.19.91/kernel/net/unix/unix.ko`, `lib/modules/4.19.91/kernel/net/unix/unix_diag.ko`, `lib/modules/4.19.91/kernel/net/wireless/cfg80211.ko`, `lib/modules/4.19.91/kernel/net/wireless/lib80211.ko`, `lib/modules/4.19.91/kernel/net/wireless/lib80211_crypt_ccmp.ko`, `lib/modules/4.19.91/kernel/net/wireless/lib80211_crypt_tkip.ko`, `lib/modules/4.19.91/kernel/net/wireless/lib80211_crypt_wep.ko`
- Version basis: uImage header name 'Linux-4.19.91' at raw offset 0xcf800 (zImage); plain string 'Linux/ARM 4.19.91 #2 SMP PREEMPT Fri Sep 6 10:11:08 CST 2024' with compiler 'gcc 6.5.0 (Buildroot 2019.05.2)' at raw 0x44d161; all .ko files carry vermagic=4.19.91 SMP preempt mod_unload modversions ARMv7
- Note: Kernel-tree modules (mac80211, cfg80211, hostap, usb, mmc, nls, crypto, scsi, virtio ...) under lib/modules/4.19.91/kernel are folded into this entry.

### u-boot @ not stated in image  (third-party, firmware-blob, confidence medium)
- Files: `MSFImage_61.8.0.5-r6#0xc0200`
- Version basis: strings 'type "%.32s" (expect "U-Boot")', 'Flattened Device Tree', 'u-boot.bin' partition name in the partition table at raw 0x507dc; build is Novatek NA51055 (na51055 EVB dts name 'nvt-na51055-evb.bin')

### glibc @ 2.29  (third-party, shared-library, confidence high)
- Files: `lib/ld-2.29.so`, `lib/libc-2.29.so`, `lib/libcrypt-2.29.so`, `lib/libdl-2.29.so`, `lib/libm-2.29.so`, `lib/libnss_db-2.29.so`, `lib/libnss_dns-2.29.so`, `lib/libnss_files-2.29.so`, `lib/libpthread-2.29.so`, `lib/libresolv-2.29.so`, `lib/librt-2.29.so`, `lib/libutil-2.29.so`
- Version basis: lib/libc-2.29.so string 'GNU C Library (Buildroot) stable release version 2.29.'; companion libraries carry the same -2.29 file names

### gcc @ 6.5.0  (third-party, shared-library, confidence high)
- Files: `lib/libgcc_s.so.1`, `usr/lib/libstdc++.so.6.0.22`
- Version basis: 'GCC: (Buildroot 2019.05.2) 6.5.0' in .comment of every ELF; libstdc++.so.6.0.22 is the GCC 6 runtime (libgcc_s and libstdc++ are the shipped runtime libraries)

### busybox @ 1.24.1  (third-party, executable, confidence high)
- Files: `bin/busybox`
- Version basis: banner 'BusyBox v1.24.1 (2022-08-22 15:55:15 CST)' in bin/busybox; 'udhcp 1.24.1'
- Note: opt/app/www/SoftwareLicenses.txt claims 'busybox 1.20.2'; the binary states 1.24.1, which is used.

### openssl @ 1.1.1k  (third-party, shared-library, confidence high)
- Files: `usr/lib/libcrypto.so.1.1`, `usr/lib/libssl.so.1.1`, `usr/lib/libssl.a`, `usr/bin/openssl`, `opt/app/bin/xsupplicant`
- Version basis: 'OpenSSL 1.1.1k  25 Mar 2021' in libcrypto.so.1.1, libssl.so.1.1, usr/bin/openssl, libssl.a; opt/app/bin/xsupplicant (no NEEDED libssl) embeds 'OpenSSL 1.0.2h  3 May 2016' statically
- Note: SoftwareLicenses.txt lists OpenSSL 1.0.2h too; that string is only found statically linked in xsupplicant.

### zlib @ 1.2.12  (third-party, shared-library, confidence high)
- Files: `usr/lib/libz.so.1.2.12`, `usr/lib/libxlsxwriter.so`
- Version basis: 'deflate 1.2.12 Copyright 1995-2022 Jean-loup Gailly and Mark Adler' in libz.so.1.2.12; libxlsxwriter.so embeds zlib-1.2.11 (source path 3rdparty/zlib-1.2.11, version string 1.2.11)

### curl @ 7.60.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libcurl.so.4.5.0`, `opt/app/bin/camcloudsecuretunnel`
- Version basis: 'libcurl/7.60.0' in usr/lib/libcurl.so.4.5.0 (string also lists libssh2-1.10.0, openssl-1.1.1k, zlib-1.2.12); camcloudsecuretunnel embeds 'libcurl 8.5.0' statically

### libssh2 @ 1.10.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libssh2.so.1.0.1`
- Version basis: 'libssh2-1.10.0' and 'SSH-2.0-libssh2_1.10.0' strings

### nghttp2 @ 1.39.2  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libnghttp2.so.14.18.0`
- Version basis: 'nghttp2-1.39.2' build-path string in libnghttp2.so.14.18.0

### mbedtls @ 2.25.0  (third-party, executable, confidence high)
- Files: `opt/app/bin/msserver`, `opt/app/bin/camcloudsecuretunnel`
- Version basis: msserver: 'mbed TLS 2.25.0' and source paths .../mbedtls-2.25.0/library/ssl_*.c; camcloudsecuretunnel: 'Mbed TLS 3.5.1'

### tinycbor @ 0.6.0  (third-party, executable, confidence high)
- Files: `opt/app/bin/camcloudsecuretunnel`
- Version basis: source path '.../tinycbor/tinycbor-0.6.0/src/cbor.h' in camcloudsecuretunnel

### libupnp @ 1.6.19  (third-party, shared-library, confidence high)
- Files: `usr/lib/libixml.so.2.0.8`, `usr/lib/libthreadutil.so.6.0.4`, `opt/app/bin/msserver`
- Version basis: 'libupnp-1.6.19' strings in libixml and libthreadutil; 'Portable SDK for UPnP devices/1.6.19' in msserver

### miniupnpc @ 1.8  (third-party, executable, confidence medium)
- Files: `opt/app/bin/msserver`
- Version basis: 'MiniUPnPc/1.8' user-agent string in msserver

### libpcap @ 1.7.4  (third-party, shared-library, confidence high)
- Files: `usr/lib/libpcap.so.1.7.4`
- Version basis: 'libpcap version 1.7.4'

### libevent @ 2.1.12  (third-party, shared-library, confidence high)
- Files: `usr/lib/libevent-2.1.so.7.0.1`, `usr/lib/libevent-2.1.so.7.symlink`, `usr/lib/libevent.so.symlink`, `usr/lib/libevent_core-2.1.so.7.0.1`, `usr/lib/libevent_core-2.1.so.7.symlink`, `usr/lib/libevent_core.so.symlink`, `usr/lib/libevent_extra-2.1.so.7.0.1`, `usr/lib/libevent_extra-2.1.so.7.symlink`, `usr/lib/libevent_extra.so.symlink`, `usr/lib/libevent_openssl-2.1.so.7.0.1`, `usr/lib/libevent_openssl-2.1.so.7.symlink`, `usr/lib/libevent_openssl.so.symlink`, `usr/lib/libevent_pthreads-2.1.so.7.0.1`, `usr/lib/libevent_pthreads-2.1.so.7.symlink`, `usr/lib/libevent_pthreads.so.symlink`
- Version basis: '2.1.12-stable' string in libevent-2.1.so.7.0.1 and libevent_core

### libnl @ 1.1  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libnl.so`, `usr/lib/libnl.so.1`, `usr/lib/libnl.so.1.1`
- Version basis: source/build path strings 'libnl-1.1/...' in libnl.so.1.1 and dhcp6c

### libuv @ 1.24.0  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libuv.so.1.0.0`
- Version basis: string '1.24.0' next to libuv source file names (src/unix/async.c) in libuv.so.1.0.0

### paho.mqtt.c @ 1.3.12  (third-party, shared-library, confidence high)
- Files: `usr/lib/libpaho-mqtt3a.so.1.3.12`, `usr/lib/libpaho-mqtt3a.so.1.symlink`, `usr/lib/libpaho-mqtt3a.so.symlink`, `usr/lib/libpaho-mqtt3as.so.1.3.12`, `usr/lib/libpaho-mqtt3as.so.1.symlink`, `usr/lib/libpaho-mqtt3as.so.symlink`, `usr/lib/libpaho-mqtt3c.so.1.3.12`, `usr/lib/libpaho-mqtt3c.so.1.symlink`, `usr/lib/libpaho-mqtt3c.so.symlink`, `usr/lib/libpaho-mqtt3cs.so.1.3.12`, `usr/lib/libpaho-mqtt3cs.so.1.symlink`, `usr/lib/libpaho-mqtt3cs.so.symlink`
- Version basis: 'MQTTAsyncV3_Version 1.3.12' / 'MQTTClientV3_Version 1.3.12' strings, file names .so.1.3.12

### sqlite @ 3.36.0  (third-party, shared-library, confidence high)
- Files: `usr/lib/libsqlite3.so`
- Version basis: version string '3.36.0 2021-06-18 18:36:39 5c9a6c06871cb9fe...' in libsqlite3.so

### libxml2 @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libxml2.so.2.8.0`
- Version basis: SONAME file libxml2.so.2.8.0 and symbol-version tags LIBXML2_2.4.30..2.8.0 only; no release string

### freetype @ 2.6.3  (third-party, shared-library, confidence high)
- Files: `usr/lib/libfreetype.so.6.12.3`
- Version basis: source paths '.../3rdparty/freetype-2.6.3/src/...' and 'freetype-2.6.3' string; SoftwareLicenses.txt also lists freetype-2.6.3

### libiconv @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libiconv.so.2.5.1`
- Version basis: libiconv.so.2.5.1 SONAME (libtool version, not the release); SoftwareLicenses.txt lists libiconv-1.14

### util-linux @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libuuid.so.1.3.0`
- Version basis: libuuid.so.1.3.0 with symbol versions UUID_1.0 / UUID_2.20 / UUID_2.31; no release string

### cjson @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `opt/app/libs/libcjson.so`
- Version basis: exports the cJSON_* API; no version string found

### librtmp @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/librtmp.so.1`
- Version basis: librtmp.so.1 (rtmpdump) with RTMP strings; SoftwareLicenses.txt lists librmtp-2.3

### sdl2 @ 2.0.5  (third-party, static-library, confidence high)
- Files: `usr/lib/libSDL2.a`, `usr/lib/libttf_font.so`
- Version basis: source paths '.../thirdparty/SDL2-2.0.5/src/...' in libSDL2.a and libttf_font.so

### sdl2_ttf @ not stated in image  (third-party, static-library, confidence medium)
- Files: `usr/lib/libSDL2_ttf.a`
- Version basis: static archive libSDL2_ttf.a

### libsamplerate @ 0.1.9  (third-party, shared-library, confidence high)
- Files: `opt/app/libs/libavmedia.so`, `opt/app/libs/libaudio_process.so`
- Version basis: 'libsamplerate-0.1.9 (c) 2002-2008 Erik de Castro Lopo' string

### speex @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `opt/app/libs/libavmedia.so`
- Version basis: imports/embeds speex_resampler_* and speex_preprocess_* (speexdsp) symbols; no version string

### xlsxwriter @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libxlsxwriter.so`
- Version basis: libxlsxwriter.so built from '3rdparty/libxlsxwriter-master'; no release string

### ffmpeg @ 4.3.5  (third-party, shared-library, confidence high)
- Files: `usr/lib/libavcodec.so.58.91.100`, `usr/lib/libavcodec.so.58.symlink`, `usr/lib/libavcodec.so.symlink`, `usr/lib/libavdevice.so.58.10.100`, `usr/lib/libavdevice.so.58.symlink`, `usr/lib/libavdevice.so.symlink`, `usr/lib/libavformat.so.58.45.100`, `usr/lib/libavformat.so.58.symlink`, `usr/lib/libavformat.so.symlink`, `usr/lib/libavutil.so.56.51.100`, `usr/lib/libavutil.so.56.symlink`, `usr/lib/libavutil.so.symlink`, `opt/app/www/decoder.wasm`
- Version basis: 'FFmpeg version 4.3.5' strings in libavcodec, libavformat, libavutil, libavdevice (soname 58.91.100 / 58.45.100 / 56.51.100) | also: web-asset copy in opt/app/www/decoder.wasm: WebAssembly build (Emscripten) of libavcodec (HEVC, H264, MJPEG decoders; 'libavcodec/hevc_ps.c', 'FFMpegContextCreate'); no version string

### x264 @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `opt/app/www/decoder.wasm`
- Version basis: string 'x264 - core' in decoder.wasm

### live555 @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `usr/lib/libnvtlive555.so`, `opt/app/bin/wis-streamer`
- Version basis: 'LIVE555' strings (Live555 media server) in libnvtlive555.so and wis-streamer; no version

### ortp @ 0.20.0  (third-party, executable, confidence high)
- Files: `opt/app/bin/sipc`
- Version basis: 'oRTP-0.20.0' string in sipc

### exosip2 @ 4.0.0  (third-party, executable, confidence high)
- Files: `opt/app/bin/sipc`
- Version basis: 'eXosip/4.0.0' user-agent string in sipc

### dropbear @ 2019.78  (third-party, executable, confidence high)
- Files: `usr/sbin/dropbear`
- Version basis: 'SSH-2.0-dropbear_2019.78'

### openssh @ 8.3p1  (third-party, executable, confidence high)
- Files: `usr/sbin/scp`
- Version basis: string 'openssh-8.3p1' in usr/sbin/scp

### dnsmasq @ 2.91  (third-party, executable, confidence high)
- Files: `usr/sbin/dnsmasq`
- Version basis: 'dnsmasq-2.91' string

### ppp @ 2.4.9  (third-party, executable, confidence high)
- Files: `usr/sbin/pppd`
- Version basis: 'pppd/2.4.9' / 'ppp-2.4.9' strings
- Note: SoftwareLicenses.txt lists ppp 2.4.5; the binary states 2.4.9.

### rp-pppoe @ 3.8  (third-party, executable, confidence high)
- Files: `usr/sbin/pppoe`
- Version basis: 'rp-pppoe-3.8' string in usr/sbin/pppoe

### iptables @ 1.6.2  (third-party, executable, confidence high)
- Files: `usr/sbin/iptables`, `usr/sbin/xtables-multi`, `usr/lib/libxtables.so.12.0.0`, `usr/lib/libip4tc.so.0.1.0`, `usr/lib/libip6tc.so.0.1.0`, `usr/lib/libiptc.so.0.0.0`
- Version basis: 'iptables-1.6.2' strings

### openvpn @ 2.5.7  (third-party, executable, confidence high)
- Files: `usr/bin/openvpn`
- Version basis: 'OpenVPN 2.5.7' banner

### socat @ 1.7.3.3  (third-party, executable, confidence medium)
- Files: `usr/bin/socat`
- Version basis: VERSION string '1.7.3.3' next to the 'socat version %s on %s' message in usr/bin/socat

### iperf @ 3.0.12  (third-party, executable, confidence high)
- Files: `usr/bin/iperf3`, `lib/libiperf.so.0.0.0`
- Version basis: 'iperf-3.0.12' string in usr/bin/iperf3; libiperf.so.0.0.0

### ethtool @ 4.0  (third-party, executable, confidence high)
- Files: `opt/app/bin/ethtool`
- Version basis: 'ethtool version 4.0'

### e2fsprogs @ 1.44.6  (third-party, executable, confidence high)
- Files: `sbin/e2fsck`, `sbin/mkfs.ext4`
- Version basis: 'Library version 1.44.6' and 'e2fsprogs-1.44.6'

### dosfstools @ 3.0.26  (third-party, executable, confidence high)
- Files: `opt/app/bin/mkdosfs`, `opt/app/bin/dosfsck`, `sbin/fsck.fat`
- Version basis: 'mkfs.fat 3.0.26' and 'fsck.fat 3.0.26' in opt/app/bin; sbin/fsck.fat states 'fsck.fat 4.2'

### mtd-utils @ 2.1.1  (third-party, executable, confidence high)
- Files: `usr/sbin/ubiattach`, `usr/sbin/ubiformat`, `usr/sbin/ubimkvol`
- Version basis: 'ubiattach version 2.1.1', 'ubiformat version 2.1.1', 'ubimkvol version 2.1.1'

### lldpd @ not stated in image  (third-party, executable, confidence medium)
- Files: `usr/sbin/lldpd`, `usr/sbin/lldpcli`, `usr/lib/liblldpctl.so.4.9.1`, `usr/lib/liblldpctl.a`
- Version basis: banner 'lldpd 2024-09-10' is a build date; liblldpctl SONAME 4.9 is not a release; no release string

### dhcpcd @ 1.3.22-pl4  (third-party, executable, confidence high)
- Files: `opt/app/bin/dhcpcd`, `usr/bin/dhcpcd`
- Version basis: 'DHCP Client Daemon v.1.3.22-pl4 Copyright (C) 1996 - 1997 Yoichi Hariguchi'

### dhcpv6 @ 1.2.0  (third-party, executable, confidence medium)
- Files: `usr/local/bin/dhcp6c`
- Version basis: build-path string 'dhcpv6-1.2.0' in dhcp6c

### wpa_supplicant @ 2.10  (third-party, executable, confidence high)
- Files: `opt/app/bin/wpa_supplicant`
- Version basis: 'wpa_supplicant v2.10 Copyright' banner; dynamically links libssl/libcrypto 1.1

### xsupplicant @ not stated in image  (third-party, executable, confidence medium)
- Files: `opt/app/bin/xsupplicant`
- Version basis: Open1X xsupplicant ('open1x-xsupplicant@lists.sourceforge.net' string); no version

### net-snmp @ not stated in image  (third-party, executable, confidence medium)
- Files: `opt/app/bin/snmpd`
- Version basis: 'NET-SNMP version %s' banner template, net-snmp.org strings; version is a format placeholder

### vsftpd @ 2.2.2  (third-party, executable, confidence high)
- Files: `opt/app/bin/vsftpd`
- Version basis: 'vsFTPd 2.2.2' / 'version 2.2.2'
- Note: Needs libssl.so.1.0.0, libwrap, libpam, libcap which are not shipped; the binary still ships.

### inadyn @ 1.96.2  (third-party, executable, confidence high)
- Files: `opt/app/bin/inadyn`
- Version basis: 'inadyn/1.96.2' user-agent string

### ntpclient @ not stated in image  (third-party, executable, confidence medium)
- Files: `opt/app/bin/ntpclient`
- Version basis: source path '.../src/third-party/exe/ntpcl...' (ntpclient); no version

### mdnsd @ not stated in image  (third-party, executable, confidence medium)
- Files: `usr/sbin/mdnsd`, `usr/lib/libdns_sd.so`, `usr/bin/dns-sd`
- Version basis: Apple mDNSResponder daemon, client library and dns-sd tool; no release string

### stuntman @ not stated in image  (third-party, executable, confidence medium)
- Files: `usr/local/bin/stunclient`
- Version basis: stunclient (stuntman) usage text; no version

### quectel-cm @ 1.6.5.1  (third-party, executable, confidence high)
- Files: `usr/bin/quectel-CM`
- Version basis: 'QConnectManager_Linux_V1.6.5.1' string

### quectel-qlog @ not stated in image  (third-party, executable, confidence medium)
- Files: `usr/bin/QLog`
- Version basis: Quectel QLog diagnostic logger binary

### gsoap @ 2.8  (third-party, executable, confidence medium)
- Files: `opt/app/bin/webserver`
- Version basis: HTTP Server header string 'gSOAP/2.8' and 'gSOAP Web Service' in webserver

### cryptodev-linux @ not stated in image  (third-party, kernel-module, confidence medium)
- Files: `lib/modules/4.19.91/extra/crypto/cryptodev-linux/cryptodev.ko`
- Version basis: out-of-tree module cryptodev.ko

### rtl8189fs @ not stated in image  (third-party, kernel-module, confidence medium)
- Files: `lib/modules/4.19.91/extra/net/rtl8189fs/8189fs.ko`
- Version basis: Realtek RTL8189FS SDIO Wi-Fi driver module 8189fs.ko

### novatek-nt9852x-sdk @ V2.05.007  (third-party, firmware-blob, confidence high)
- Files: `usr/lib/libhdal.so`, `usr/lib/libvos.so`, `usr/lib/libfdt.so`, `usr/lib/libvendor_ai.so`, `usr/lib/libvendor_ai2.so`, `usr/lib/libvendor_ai2_pub.so`, `usr/lib/libvendor_ai_pub.so`, `usr/lib/libvendor_cv.so`, `usr/lib/libvendor_isp.so`, `usr/lib/libvendor_mau.so`, `usr/lib/libvendor_media.so`, `usr/lib/libprebuilt_ai.so`, `usr/lib/libprebuilt_cv.so`, `usr/lib/libprebuilt_fdcnn.so`, `usr/lib/libprebuilt_fdcnn_ai2.so`, `usr/lib/libprebuilt_isp.so`, `usr/lib/libprebuilt_pdcnn.so`, `usr/lib/libprebuilt_pdcnn_ai2.so`, `usr/lib/libprebuilt_pdcnn_fastboot.so`, `usr/lib/libprebuilt_pvdcnn.so`, `usr/lib/libprebuilt_pvdcnn_ai2.so`, `usr/lib/libnvtlibc.so`, `lib/modules/4.19.91/hdal/ae/nvt_ae.ko`, `lib/modules/4.19.91/hdal/af/nvt_af.ko`, `lib/modules/4.19.91/hdal/aud_ac108/nvt_aud_ac108.ko`, `lib/modules/4.19.91/hdal/aud_emu/nvt_aud_emu.ko`, `lib/modules/4.19.91/hdal/awb/nvt_awb.ko`, `lib/modules/4.19.91/hdal/comm/drvdump/drvdump.ko`, `lib/modules/4.19.91/hdal/comm/dummy/drvdummy.ko`, `lib/modules/4.19.91/hdal/comm/kdrv_comm.ko`, `lib/modules/4.19.91/hdal/comm/nvtmem/nvtmem.ko`, `lib/modules/4.19.91/hdal/comm/tse/nvt_tse.ko`, `lib/modules/4.19.91/hdal/comm/usb2dev8/nvt_usb2dev8.ko`, `lib/modules/4.19.91/hdal/comm/usb2dev/nvt_usb2dev.ko`, `lib/modules/4.19.91/hdal/comm/usb_chrgdet/nvt_usb_chrgdet.ko`, `lib/modules/4.19.91/hdal/disp_off/disp_off.ko`, `lib/modules/4.19.91/hdal/display_panel/disp_if8b_lcd1_aucn01/disp_if8b_lcd1_aucn01.ko`, `lib/modules/4.19.91/hdal/display_panel/disp_if8b_lcd1_psd300_ili8961/disp_if8b_lcd1_psd300_ili8961.ko`, `lib/modules/4.19.91/hdal/display_panel/disp_if8b_lcd1_pw35p00_hx8238d/disp_if8b_lcd1_pw35p00.ko`, `lib/modules/4.19.91/hdal/display_panel/disp_if8b_lcd1_tp2803/disp_if8b_lcd1_tp2803.ko`, `lib/modules/4.19.91/hdal/display_panel/disp_ifdsi_lcd1_lt9611/disp_ifdsi_lcd1_lt9611.ko`, `lib/modules/4.19.91/hdal/display_panel/disp_ifdsi_lcd1_nt35510/disp_ifdsi_lcd1_nt35510.ko`, `lib/modules/4.19.91/hdal/display_panel/disp_ifdsi_lcd1_tb118/disp_ifdsi_lcd1_tb118.ko`, `lib/modules/4.19.91/hdal/display_panel/disp_ifdsi_lcd1_ut35067a0_ili9488/disp_ifdsi_lcd1_ut35067a0_ili9488.ko`, `lib/modules/4.19.91/hdal/display_panel/disp_ifpa_lcd1_wm08001_sn75lvds83b/disp_if8b_lcd1_wm08001_sn75lvds83b.ko`, `lib/modules/4.19.91/hdal/display_panel/nvt_dispdev_panel.ko`, `lib/modules/4.19.91/hdal/dummy/drvdummy.ko`, `lib/modules/4.19.91/hdal/iq/nvt_iq.ko`, `lib/modules/4.19.91/hdal/isp/nvt_isp.ko`, `lib/modules/4.19.91/hdal/kdrv_ai/kdrv_ai.ko`, `lib/modules/4.19.91/hdal/kdrv_audioio/audio_common/nvt_audio.ko`, `lib/modules/4.19.91/hdal/kdrv_audioio/audio_device/ac108/nvt_audext_ac108.ko`, `lib/modules/4.19.91/hdal/kdrv_audioio/audio_device/emu/nvt_audext_emu.ko`, `lib/modules/4.19.91/hdal/kdrv_audioio/audlib_aac/nvt_audlib_aac.ko`, `lib/modules/4.19.91/hdal/kdrv_audioio/audlib_adpcm/nvt_audlib_adpcm.ko`, `lib/modules/4.19.91/hdal/kdrv_audioio/audlib_aec/nvt_audlib_aec.ko`, `lib/modules/4.19.91/hdal/kdrv_audioio/audlib_agc/nvt_audlib_agc.ko`, `lib/modules/4.19.91/hdal/kdrv_audioio/audlib_anr/nvt_audlib_anr.ko`, `lib/modules/4.19.91/hdal/kdrv_audioio/audlib_filt/nvt_audlib_filt.ko`, `lib/modules/4.19.91/hdal/kdrv_audioio/audlib_g711/nvt_audlib_g711.ko`, `lib/modules/4.19.91/hdal/kdrv_audioio/audlib_src/nvt_audlib_src.ko`, `lib/modules/4.19.91/hdal/kdrv_audioio/kdrv_audio/nvt_kdrv_audio.ko`, `lib/modules/4.19.91/hdal/kdrv_builtin/kdrv_builtin.ko`, `lib/modules/4.19.91/hdal/kdrv_dis/kdrv_dis.ko`, `lib/modules/4.19.91/hdal/kdrv_gfx2d/kdrv_affine/affine_neon/kdrv_afn_neon.ko`, `lib/modules/4.19.91/hdal/kdrv_gfx2d/kdrv_affine/kdrv_afn.ko`, `lib/modules/4.19.91/hdal/kdrv_gfx2d/kdrv_gfx2d.ko`, `lib/modules/4.19.91/hdal/kdrv_ive/kdrv_ive.ko`, `lib/modules/4.19.91/hdal/kdrv_md/kdrv_md.ko`, `lib/modules/4.19.91/hdal/kdrv_videocapture/kdrv_videocapture.ko`, `lib/modules/4.19.91/hdal/kdrv_videocodec/kdrv_h26x.ko`, `lib/modules/4.19.91/hdal/kdrv_videoout/display_obj/kdrv_videoout.ko`, `lib/modules/4.19.91/hdal/kdrv_videoout/dsi/nvt_dsi.ko`, `lib/modules/4.19.91/hdal/kdrv_videoout/fbdev/nvt_fb.ko`, `lib/modules/4.19.91/hdal/kdrv_videoout/ide/nvt_ide.ko`, `lib/modules/4.19.91/hdal/kdrv_videoprocess/kdrv_videoprocess.ko`, `lib/modules/4.19.91/hdal/kdrv_videoprocess/kdrv_vpe/kdrv_vpe.ko`, `lib/modules/4.19.91/hdal/kflow_ai/kflow_ai.ko`, `lib/modules/4.19.91/hdal/kflow_audiocapture/unit/kflow_audiocap.ko`, `lib/modules/4.19.91/hdal/kflow_audiodec/unit/kflow_audiodec.ko`, `lib/modules/4.19.91/hdal/kflow_audioenc/unit/kflow_audioenc.ko`, `lib/modules/4.19.91/hdal/kflow_audioout/unit/kflow_audioout.ko`, `lib/modules/4.19.91/hdal/kflow_common/kflow_common.ko`, `lib/modules/4.19.91/hdal/kflow_dis/kflow_dis.ko`, `lib/modules/4.19.91/hdal/kflow_gfx/nvt_gfx.ko`, `lib/modules/4.19.91/hdal/kflow_gfx/videosprite/nvt_videosprite.ko`, `lib/modules/4.19.91/hdal/kflow_videocapture/kflow_videocapture.ko`, `lib/modules/4.19.91/hdal/kflow_videodec/unit/kflow_videodec.ko`, `lib/modules/4.19.91/hdal/kflow_videoenc/unit/kflow_videoenc.ko`, `lib/modules/4.19.91/hdal/kflow_videoout/unit/kflow_videoout.ko`, `lib/modules/4.19.91/hdal/kflow_videoprocess/kflow_videoprocess.ko`, `lib/modules/4.19.91/hdal/mtr_an41908/nvt_mtr_an41908.ko`, `lib/modules/4.19.91/hdal/mtr_ms41949/nvt_mtr_ms41949.ko`, `lib/modules/4.19.91/hdal/mtr_ti8833/nvt_mtr_ti8833.ko`, `lib/modules/4.19.91/hdal/net_flow_sample/netflowsample.ko`, `lib/modules/4.19.91/hdal/nvt_vencrc/nvt_vencrc.ko`, `lib/modules/4.19.91/hdal/rmt_em4100/nvt_rmt_em4100.ko`, `lib/modules/4.19.91/hdal/samples/sample_ae/sample_nvt_ae.ko`, `lib/modules/4.19.91/hdal/samples/sample_af/sample_nvt_af.ko`, `lib/modules/4.19.91/hdal/samples/sample_awb/sample_nvt_awb.ko`, `lib/modules/4.19.91/hdal/samples/sample_iq/sample_nvt_iq.ko`, `lib/modules/4.19.91/hdal/sen_ad_dummy/nvt_sen_ad_dummy.ko`, `lib/modules/4.19.91/hdal/sen_ad_nvp6124b/nvt_sen_ad_nvp6124b.ko`, `lib/modules/4.19.91/hdal/sen_ad_nvp6188/nvt_sen_ad_nvp6188.ko`, `lib/modules/4.19.91/hdal/sen_ad_pr2020k/nvt_sen_ad_pr2020k.ko`, `lib/modules/4.19.91/hdal/sen_ad_pr2100k/nvt_sen_ad_pr2100k.ko`, `lib/modules/4.19.91/hdal/sen_ad_tc358743/nvt_sen_ad_tc358743.ko`, `lib/modules/4.19.91/hdal/sen_ad_tc358840/nvt_sen_ad_tc358840.ko`, `lib/modules/4.19.91/hdal/sen_ad_tp2854/nvt_sen_ad_tp2854.ko`, `lib/modules/4.19.91/hdal/sen_ad_tp2855/nvt_sen_ad_tp2855.ko`, `lib/modules/4.19.91/hdal/sen_ad_tp9930/nvt_sen_ad_tp9930.ko`, `lib/modules/4.19.91/hdal/sen_ad_tp9950/nvt_sen_ad_tp9950.ko`, `lib/modules/4.19.91/hdal/sen_ad_tp9963/nvt_sen_ad_tp9963.ko`, `lib/modules/4.19.91/hdal/sen_ar0144/nvt_sen_ar0144.ko`, `lib/modules/4.19.91/hdal/sen_ar0221/nvt_sen_ar0221.ko`, `lib/modules/4.19.91/hdal/sen_ar0237/nvt_sen_ar0237.ko`, `lib/modules/4.19.91/hdal/sen_ar0237ir/nvt_sen_ar0237ir.ko`, `lib/modules/4.19.91/hdal/sen_f35/nvt_sen_f35.ko`, `lib/modules/4.19.91/hdal/sen_f37/nvt_sen_f37.ko`, `lib/modules/4.19.91/hdal/sen_f37p/nvt_sen_f37p.ko`, `lib/modules/4.19.91/hdal/sen_f51/nvt_sen_f51.ko`, `lib/modules/4.19.91/hdal/sen_f53/nvt_sen_f53.ko`, `lib/modules/4.19.91/hdal/sen_gc2053/nvt_sen_gc2053.ko`, `lib/modules/4.19.91/hdal/sen_gc2375/nvt_sen_gc2375.ko`, `lib/modules/4.19.91/hdal/sen_gc4653/nvt_sen_gc4653.ko`, `lib/modules/4.19.91/hdal/sen_gc4663/nvt_sen_gc4663.ko`, `lib/modules/4.19.91/hdal/sen_gc4c33/nvt_sen_gc4c33.ko`, `lib/modules/4.19.91/hdal/sen_gc5035/nvt_sen_gc5035.ko`, `lib/modules/4.19.91/hdal/sen_gc8034/nvt_sen_gc8034.ko`, `lib/modules/4.19.91/hdal/sen_imx178/nvt_sen_imx178.ko`, `lib/modules/4.19.91/hdal/sen_imx230/nvt_sen_imx230.ko`, `lib/modules/4.19.91/hdal/sen_imx258/nvt_sen_imx258.ko`, `lib/modules/4.19.91/hdal/sen_imx265/nvt_sen_imx265.ko`, `lib/modules/4.19.91/hdal/sen_imx290/nvt_sen_imx290.ko`, `lib/modules/4.19.91/hdal/sen_imx307/nvt_sen_imx307.ko`, `lib/modules/4.19.91/hdal/sen_imx307_slave/nvt_sen_imx307_slave.ko`, `lib/modules/4.19.91/hdal/sen_imx317/nvt_sen_imx317.ko`, `lib/modules/4.19.91/hdal/sen_imx322/nvt_sen_imx322.ko`, `lib/modules/4.19.91/hdal/sen_imx326/nvt_sen_imx326.ko`, `lib/modules/4.19.91/hdal/sen_imx327/nvt_sen_imx327.ko`, `lib/modules/4.19.91/hdal/sen_imx334/nvt_sen_imx334.ko`, `lib/modules/4.19.91/hdal/sen_imx335/nvt_sen_imx335.ko`, `lib/modules/4.19.91/hdal/sen_imx347/nvt_sen_imx347.ko`, `lib/modules/4.19.91/hdal/sen_imx385/nvt_sen_imx385.ko`, `lib/modules/4.19.91/hdal/sen_imx415/nvt_sen_imx415.ko`, `lib/modules/4.19.91/hdal/sen_imx462/nvt_sen_imx462.ko`, `lib/modules/4.19.91/hdal/sen_imx464/nvt_sen_imx464.ko`, `lib/modules/4.19.91/hdal/sen_imx577/nvt_sen_imx577.ko`, `lib/modules/4.19.91/hdal/sen_imx586/nvt_sen_imx586.ko`, `lib/modules/4.19.91/hdal/sen_imx664/nvt_sen_imx664.ko`, `lib/modules/4.19.91/hdal/sen_imx675/nvt_sen_imx675.ko`, `lib/modules/4.19.91/hdal/sen_imx678/nvt_sen_imx678.ko`, `lib/modules/4.19.91/hdal/sen_jinglin_ti_module/nvt_sen_jinglin_ti_module.ko`, `lib/modules/4.19.91/hdal/sen_jinglin_ti_raw_module/nvt_sen_jinglin_ti_raw_module.ko`, `lib/modules/4.19.91/hdal/sen_off/nvt_sen_off.ko`, `lib/modules/4.19.91/hdal/sen_os02d10/nvt_sen_os02d10.ko`, `lib/modules/4.19.91/hdal/sen_os02g10/nvt_sen_os02g10.ko`, `lib/modules/4.19.91/hdal/sen_os02h10/nvt_sen_os02h10.ko`, `lib/modules/4.19.91/hdal/sen_os02k10/nvt_sen_os02k10.ko`, `lib/modules/4.19.91/hdal/sen_os04a10/nvt_sen_os04a10.ko`, `lib/modules/4.19.91/hdal/sen_os04a10_slave/nvt_sen_os04a10_slave.ko`, `lib/modules/4.19.91/hdal/sen_os04b10/nvt_sen_os04b10.ko`, `lib/modules/4.19.91/hdal/sen_os04c10/nvt_sen_os04c10.ko`, `lib/modules/4.19.91/hdal/sen_os05a10/nvt_sen_os05a10.ko`, `lib/modules/4.19.91/hdal/sen_os06a10/nvt_sen_os06a10.ko`, `lib/modules/4.19.91/hdal/sen_os08a10/nvt_sen_os08a10.ko`, `lib/modules/4.19.91/hdal/sen_os12d40/nvt_sen_os12d40.ko`, `lib/modules/4.19.91/hdal/sen_ov12895/nvt_sen_ov12895.ko`, `lib/modules/4.19.91/hdal/sen_ov12d/nvt_sen_ov12d.ko`, `lib/modules/4.19.91/hdal/sen_ov13b10/nvt_sen_ov13b10.ko`, `lib/modules/4.19.91/hdal/sen_ov2715/nvt_sen_ov2715.ko`, `lib/modules/4.19.91/hdal/sen_ov2718/nvt_sen_ov2718.ko`, `lib/modules/4.19.91/hdal/sen_ov2736ir/nvt_sen_ov2736ir.ko`, `lib/modules/4.19.91/hdal/sen_ov2740/nvt_sen_ov2740.ko`, `lib/modules/4.19.91/hdal/sen_ov2775/nvt_sen_ov2775.ko`, `lib/modules/4.19.91/hdal/sen_ov48b/nvt_sen_ov48b.ko`, `lib/modules/4.19.91/hdal/sen_ps5268/nvt_sen_ps5268.ko`, `lib/modules/4.19.91/hdal/sen_s5k231y/nvt_sen_s5k231y.ko`, `lib/modules/4.19.91/hdal/sen_s5k4h7/nvt_sen_s5k4h7.ko`, `lib/modules/4.19.91/hdal/sen_sc200ai/nvt_sen_sc200ai.ko`, `lib/modules/4.19.91/hdal/sen_sc2232h/nvt_sen_sc2232h.ko`, `lib/modules/4.19.91/hdal/sen_sc2239/nvt_sen_sc2239.ko`, `lib/modules/4.19.91/hdal/sen_sc223a/nvt_sen_sc223a.ko`, `lib/modules/4.19.91/hdal/sen_sc230ai/nvt_sen_sc230ai.ko`, `lib/modules/4.19.91/hdal/sen_sc2310/nvt_sen_sc2310.ko`, `lib/modules/4.19.91/hdal/sen_sc2335/nvt_sen_sc2335.ko`, `lib/modules/4.19.91/hdal/sen_sc2335_slave/nvt_sen_sc2335_slave.ko`, `lib/modules/4.19.91/hdal/sen_sc235ai/nvt_sen_sc235ai.ko`, `lib/modules/4.19.91/hdal/sen_sc301iot/nvt_sen_sc301iot.ko`, `lib/modules/4.19.91/hdal/sen_sc3335/nvt_sen_sc3335.ko`, `lib/modules/4.19.91/hdal/sen_sc3336/nvt_sen_sc3336.ko`, `lib/modules/4.19.91/hdal/sen_sc3338/nvt_sen_sc3338.ko`, `lib/modules/4.19.91/hdal/sen_sc401ai/nvt_sen_sc401ai.ko`, `lib/modules/4.19.91/hdal/sen_sc4210/nvt_sen_sc4210.ko`, `lib/modules/4.19.91/hdal/sen_sc4238/nvt_sen_sc4238.ko`, `lib/modules/4.19.91/hdal/sen_sc430ai/nvt_sen_sc430ai.ko`, `lib/modules/4.19.91/hdal/sen_sc4336/nvt_sen_sc4336.ko`, `lib/modules/4.19.91/hdal/sen_sc450ai/nvt_sen_sc450ai.ko`, `lib/modules/4.19.91/hdal/sen_sc500ai/nvt_sen_sc500ai.ko`, `lib/modules/4.19.91/hdal/sen_sc500cs/nvt_sen_sc500cs.ko`, `lib/modules/4.19.91/hdal/sen_sc530ai/nvt_sen_sc530ai.ko`, `lib/modules/4.19.91/hdal/sen_sc535hai/nvt_sen_sc535hai.ko`, `lib/modules/4.19.91/hdal/sen_sc8238/nvt_sen_sc8238.ko`, `lib/modules/4.19.91/hdal/sen_sc830ai/nvt_sen_sc830ai.ko`, `lib/modules/4.19.91/hdal/sen_sc835hai/nvt_sen_sc835hai.ko`, `lib/modules/4.19.91/hdal/sen_sc850sl/nvt_sen_sc850sl.ko`, `lib/modules/4.19.91/hdal/sen_vd55g0/nvt_sen_vd55g0.ko`, `lib/modules/4.19.91/hdal/vpe/nvt_vpe.ko`, `lib/modules/4.19.91/vos/kwrap/kwrap.ko`, `lib/modules/4.19.91/exdrv/drv8833_nvt.ko`, `lib/modules/4.19.91/exdrv/drv_af_nvt.ko`, `lib/modules/4.19.91/exdrv/gpio_nvt.ko`, `lib/modules/4.19.91/exdrv/mmc_lock_nvt.ko`, `lib/modules/4.19.91/exdrv/na51055_wdt.ko`, `lib/modules/4.19.91/exdrv/piris_nvt.ko`, `lib/modules/4.19.91/exdrv/pwm_nvt.ko`, `lib/modules/4.19.91/extra/msdcnvt/msdcnvt/msdcnvt.ko`, `lib/modules/4.19.91/extra/msdcnvt/msdcnvt_adj/msdcnvt_adj.ko`, `lib/modules/4.19.91/extra/msdcnvt/msdcnvt_custom_si/msdcnvt_custom_si.ko`, `lib/modules/4.19.91/extra/usb/nvtboot/nvt_boot.ko`, `lib/modules/4.19.91/extra/debug/nvt_data_breakpoint/nvt_data_breakpoint.ko`, `usr/bin/msdcnvt`, `usr/bin/isp_demon`, `usr/bin/mem`, `usr/bin/nvt_neon_array_add`, `usr/bin/nvt_neon_array_mul`, `usr/bin/nvt_neon_array_shift_add`, `usr/bin/nvt_neon_array_sub`, `usr/bin/nvt_neon_fir_filter`, `bin/nvtrtspd`, `bin/pq_video_rtsp`, `bin/test_vos`, `opt/app/libs/libnvtai.so`
- Version basis: 'NT9852X_Linux_V2.05.007' and 'nt9852x_linux_sdk_release_glibc_v2.05.007' strings in sbin/e2fsck, usr/bin/iperf3, memcpy tools; kernel/driver modules (hdal, kdrv_*, kflow_*, nvt_*) and libhdal/libvendor_*/libprebuilt_* are Novatek NA51055/NT9852x SDK parts
- Note: uImage also holds 'NVT_NT96660_Linux_V0.4.8' firmware-build strings (bootloader side).

### axxon-agent @ 1.23.154  (third-party, archive, confidence high)
- Files: `opt/app/AxxonAgent-MSP_1.23.154.tar.gz`
- Version basis: tarball name AxxonAgent-MSP_1.23.154.tar.gz; cammetaCfg.sh inside sets cfg_packageVersion="1.23.154"; contains cammetaAxxonAgent and platformTool binaries

### boost @ 1.87  (third-party, static-library, confidence medium)
- Files: `opt/app/AxxonAgent-MSP_1.23.154.tar.gz`
- Version basis: string 'boost_1_87' in cammetaAxxonAgent and platformTool inside the tarball (static C++ libraries)
- Note: Inside the gz tarball, not visible to a scanner that does not unpack it.

### 3deye @ not stated in image  (third-party, archive, confidence medium)
- Files: `opt/app/3dEye.tar.gz`
- Version basis: tarball with 3dEyePushModule, 3dEyeUpdateModule, lib3dEyeCommon.so (3dEYE push integration)

### yolov8 @ not stated in image  (third-party, model, confidence medium)
- Files: `ai/yolov8-544-960-npu-0919.bin`, `ai/yolov8-960-544-npu-0310.bin`, `ai/yolov8n-5-960-544-top-npu.bin`
- Version basis: model file names yolov8-*.bin / yolov8n-*.bin on the ai UBIFS volume (YOLOv8 networks converted for the Novatek NPU)

### retinaface @ not stated in image  (third-party, executable, confidence medium)
- Files: `opt/app/bin/face`
- Version basis: string 'RetinaFace_1.1.20.12.29' in opt/app/bin/face

### deepsort @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `opt/app/libs/libdeepsort.so`, `opt/app/libs/libdeepsort_feature.so`, `opt/app/libs/libdeepsort_hungary.so`, `opt/app/libs/libdeepsort_munkres.so`, `opt/app/libs/libdeepsort_tool.so`
- Version basis: library names libdeepsort*.so (DeepSORT tracker, Hungarian/Munkres matching)

### bytetrack @ not stated in image  (third-party, shared-library, confidence medium)
- Files: `opt/app/libs/libbytetrack.so`
- Version basis: library name libbytetrack.so (ByteTrack tracker)

### vue @ 2.6.11  (third-party, web-asset, confidence high)
- Files: `opt/app/www/js/app.bd22aa83.js`
- Version basis: banner '/*! Vue.js v2.6.11 (c) 2014-2019 Evan You'

### vuex @ 3.6.2  (third-party, web-asset, confidence high)
- Files: `opt/app/www/js/app.bd22aa83.js`
- Version basis: banner 'vuex v3.6.2' and version:"3.6.2"

### modernizr @ 3.0.0  (third-party, web-asset, confidence medium)
- Files: `opt/app/www/js/app.bd22aa83.js`
- Version basis: banner 'Modernizr 3.0.0' inside app.bd22aa83.js (jsbanners scan)

### element-ui @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `opt/app/www/js/elementUI.c32baa41.js`, `opt/app/www/css/elementUI.fb526683.css`
- Version basis: ElementUI bundle and stylesheet (file names, element-icons fonts); no version string

### jmuxer @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `opt/app/www/worker/mseWorker/jmuxer.min.js`
- Version basis: JMuxer factory ('global.JMuxer') in jmuxer.min.js

### emscripten @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `opt/app/www/decoder.js`
- Version basis: Emscripten Module glue in decoder.js loading decoder.wasm

### milesight-camera-firmware @ 61.8.0.5-r6  (vendor, program, confidence high)
- Files: `opt/app/bin/msserver`, `opt/app/bin/webserver`, `opt/app/bin/msdebug`, `opt/app/bin/mskb`, `opt/app/bin/update`, `opt/app/bin/daemon`, `opt/app/bin/cmdExecutor`, `opt/app/bin/dbtools`, `opt/app/bin/debug`, `opt/app/bin/avserver`, `opt/app/bin/arm_loading`, `opt/app/bin/check_bad_block`, `opt/app/bin/check_sensor_id`, `opt/app/bin/mschip_update`, `opt/app/bin/oem_write`, `opt/app/bin/quftp`, `opt/app/bin/smtp`, `opt/app/bin/sipc`, `opt/app/bin/wis-streamer`, `opt/app/bin/rtmpclient`, `opt/app/bin/face`, `opt/app/bin/camcloudsecuretunnel`, `opt/app/www/dataloader.cgi`, `opt/app/www/snapshot.cgi`, `opt/app/www/update.cgi`, `bin/merge_fdtapp`, `bin/nvtrtspd_2ch`, `bin/nvtrtspd_ipc`, `bin/rc_profile`, `opt/app/start_app.sh`, `opt/app/msserver.sh`, `opt/app/webserver.sh`, `init`, `opt/app/libs/libmsbmp.so`, `opt/app/libs/libmscellular.so`, `opt/app/libs/libmscommon.so`, `opt/app/libs/libmscrypt.so`, `opt/app/libs/libmscurl.so`, `opt/app/libs/libmsdb.so`, `opt/app/libs/libmsfs.so`, `opt/app/libs/libmsjpg.so`, `opt/app/libs/libmsjpg_soft.so`, `opt/app/libs/libmslog.so`, `opt/app/libs/libmsp2p.so`, `opt/app/libs/libmsptz.so`, `opt/app/libs/libmssocket.so`, `opt/app/libs/libmsstd.so`, `opt/app/libs/libmswifi.so`, `opt/app/libs/libavmedia.so`, `opt/app/libs/libaudio.so`, `opt/app/libs/libaudio_process.so`, `opt/app/libs/libavilib.so`, `opt/app/libs/libmov.so`, `opt/app/libs/libmdware.so`, `opt/app/libs/libgpio.so`, `opt/app/libs/libpwm.so`, `opt/app/libs/libchipinfo.so`, `opt/app/libs/libregmm.so`, `opt/app/libs/libbsreader.so`, `opt/app/libs/libvideoextend.so`, `opt/app/libs/libnt52x_comm.so`, `opt/app/libs/libalpha_blend.so`
- Version basis: download MSFImage_61.8.0.5-r6.zip; Milesight msserver/webserver application set in /opt/app (libms*.so, libavmedia.so), UI copyright 'Milesight' in the web app

### milesight-web-ui @ 61.8.0.5-r6  (vendor, web-asset, confidence high)
- Files: `opt/app/www/index.html`, `opt/app/www/js/app.bd22aa83.js`, `opt/app/www/js/runtime.faa8218b.js`, `opt/app/www/css/app.da6caafd.css`, `opt/app/www/web.tar.gz`, `opt/app/www/utils.js`, `opt/app/www/talkWorker.js`, `opt/app/www/videoWorker.js`, `opt/app/www/audioCommon.js`, `opt/app/www/audioDecoder.js`, `opt/app/www/avifileWriter.js`, `opt/app/www/js/chunk-0272643e.bee9afe8.js`, `opt/app/www/js/chunk-04f63cf2.a40e0a6c.js`, `opt/app/www/js/chunk-072987d6.dda1a7a9.js`, `opt/app/www/js/chunk-0763e17c.62425cc0.js`, `opt/app/www/js/chunk-076e4916.b45d109d.js`, `opt/app/www/js/chunk-07d6c820.341bc95d.js`, `opt/app/www/js/chunk-0855b2f8.09ea415b.js`, `opt/app/www/js/chunk-08911170.fe33f5dd.js`, `opt/app/www/js/chunk-0b993fe8.a5c1dfd1.js`, `opt/app/www/js/chunk-0b9a4bb3.bb41a334.js`, `opt/app/www/js/chunk-0df31d58.671e4a9e.js`, `opt/app/www/js/chunk-124d0619.27bfa58e.js`, `opt/app/www/js/chunk-14276925.e30b1714.js`, `opt/app/www/js/chunk-19a479f8.c92837ed.js`, `opt/app/www/js/chunk-1c09651a.8f56e4ba.js`, `opt/app/www/js/chunk-1e616efe.bbb3eeb0.js`, `opt/app/www/js/chunk-219ab0c4.1d10ad19.js`, `opt/app/www/js/chunk-21c6fcb8.f8369a9f.js`, `opt/app/www/js/chunk-22210a40.91149b36.js`, `opt/app/www/js/chunk-230282a8.cb89503c.js`, `opt/app/www/js/chunk-2310d96a.34068d6d.js`, `opt/app/www/js/chunk-23db38e3.b10dd086.js`, `opt/app/www/js/chunk-271069c1.7f62078a.js`, `opt/app/www/js/chunk-2a387966.e76e59fa.js`, `opt/app/www/js/chunk-2cd11c89.04061607.js`, `opt/app/www/js/chunk-2d0ceeb6.e63e534f.js`, `opt/app/www/js/chunk-2d0d3e49.ff4bb7c3.js`, `opt/app/www/js/chunk-2d0d7653.21c8df82.js`, `opt/app/www/js/chunk-2d0d7e54.b0d6bcad.js`, `opt/app/www/js/chunk-2d0e9ae6.b38b609a.js`, `opt/app/www/js/chunk-2d2134ce.77c37861.js`, `opt/app/www/js/chunk-2d216084.8d84b883.js`, `opt/app/www/js/chunk-2d2178b7.a8b3b3bc.js`, `opt/app/www/js/chunk-2d21f87a.6b645827.js`, `opt/app/www/js/chunk-2d22fd80.aa331d79.js`, `opt/app/www/js/chunk-2d9666a9.5def674a.js`, `opt/app/www/js/chunk-2e5476f2.b5068918.js`, `opt/app/www/js/chunk-2f2174c3.713f1a8c.js`, `opt/app/www/js/chunk-3023daf2.35c95650.js`, `opt/app/www/js/chunk-31952ff1.f8e576c8.js`, `opt/app/www/js/chunk-32047c3e.846ba512.js`, `opt/app/www/js/chunk-3213e4e6.197211fd.js`, `opt/app/www/js/chunk-34b72f28.51a174b2.js`, `opt/app/www/js/chunk-371ae68d.4c853deb.js`, `opt/app/www/js/chunk-37587c08.ad21236a.js`, `opt/app/www/js/chunk-3764f302.912eae4b.js`, `opt/app/www/js/chunk-38a5c0e6.28004a01.js`, `opt/app/www/js/chunk-3c1f4fe6.48b4750f.js`, `opt/app/www/js/chunk-3d7e4507.a5584093.js`, `opt/app/www/js/chunk-3f11fb90.93811c32.js`, `opt/app/www/js/chunk-3f4e350a.e5177388.js`, `opt/app/www/js/chunk-40a12b64.5387d660.js`, `opt/app/www/js/chunk-442e4c9f.d1e43d54.js`, `opt/app/www/js/chunk-4571d14b.318187bc.js`, `opt/app/www/js/chunk-475fa164.e4a61704.js`, `opt/app/www/js/chunk-4a0c720c.60a7bbbf.js`, `opt/app/www/js/chunk-4cc199aa.3fb470e5.js`, `opt/app/www/js/chunk-4e4339cf.f57d7bc9.js`, `opt/app/www/js/chunk-4fbb6414.6992db29.js`, `opt/app/www/js/chunk-50837096.47dc4775.js`, `opt/app/www/js/chunk-50c9ff14.b1a27188.js`, `opt/app/www/js/chunk-5223439b.8472abba.js`, `opt/app/www/js/chunk-52d9a8b2.7d6d107f.js`, `opt/app/www/js/chunk-532a31a5.0c0b80a9.js`, `opt/app/www/js/chunk-53577d08.5a944159.js`, `opt/app/www/js/chunk-56f84e23.442d4214.js`, `opt/app/www/js/chunk-59766d6e.8331daba.js`, `opt/app/www/js/chunk-5a4a54fb.3bfc1dc5.js`, `opt/app/www/js/chunk-5b6a6380.d9b02593.js`, `opt/app/www/js/chunk-5bac5b76.79cc66b0.js`, `opt/app/www/js/chunk-5c9a81ee.a1f1a53c.js`, `opt/app/www/js/chunk-5cd8109b.b6d143d8.js`, `opt/app/www/js/chunk-5d1e2a08.613646c3.js`, `opt/app/www/js/chunk-5d472a8a.7245d23b.js`, `opt/app/www/js/chunk-5d8a99de.91f2e856.js`, `opt/app/www/js/chunk-5df97240.a9bd00cc.js`, `opt/app/www/js/chunk-5e23d350.dc0f933a.js`, `opt/app/www/js/chunk-5e7cec45.f549d1f7.js`, `opt/app/www/js/chunk-5fab5316.f37ed4e6.js`, `opt/app/www/js/chunk-6097a312.f7a08b35.js`, `opt/app/www/js/chunk-62b1d138.707e3959.js`, `opt/app/www/js/chunk-63be6253.9d6fe192.js`, `opt/app/www/js/chunk-6688ce07.298c7ea3.js`, `opt/app/www/js/chunk-68719d1c.074066ef.js`, `opt/app/www/js/chunk-69363d7b.db15f695.js`, `opt/app/www/js/chunk-6a034850.6763ae48.js`, `opt/app/www/js/chunk-6b18751a.49a9cf4d.js`, `opt/app/www/js/chunk-6ded3e1c.0e70c624.js`, `opt/app/www/js/chunk-6ebda916.830a06e0.js`, `opt/app/www/js/chunk-7187942c.99e06b41.js`, `opt/app/www/js/chunk-7420c596.e9b8e3d0.js`, `opt/app/www/js/chunk-74deb3ae.ae29305c.js`, `opt/app/www/js/chunk-756caaf4.1277d149.js`, `opt/app/www/js/chunk-757b5726.3516d1d5.js`, `opt/app/www/js/chunk-76c7b6f6.ace12b4e.js`, `opt/app/www/js/chunk-79432815.9d055701.js`, `opt/app/www/js/chunk-79620d0b.49a89c55.js`, `opt/app/www/js/chunk-7b28be80.fdf77548.js`, `opt/app/www/js/chunk-7be08e8d.18ba995c.js`, `opt/app/www/js/chunk-7c115330.b770d575.js`, `opt/app/www/js/chunk-7e2bdce6.dd807310.js`, `opt/app/www/js/chunk-7fa60ce4.cc74d899.js`, `opt/app/www/js/chunk-82df46ec.69cfd1d6.js`, `opt/app/www/js/chunk-84feee42.041179bb.js`, `opt/app/www/js/chunk-8e6908ac.d06f11bf.js`, `opt/app/www/js/chunk-8f8b547a.53493ff7.js`, `opt/app/www/js/chunk-90e06b0e.eaa74bc9.js`, `opt/app/www/js/chunk-968825c0.f5c148ec.js`, `opt/app/www/js/chunk-9820cefe.c53eb856.js`, `opt/app/www/js/chunk-9eb70796.78a34897.js`, `opt/app/www/js/chunk-a22fc728.a9f5b214.js`, `opt/app/www/js/chunk-a3765f06.21dfb600.js`, `opt/app/www/js/chunk-ae5aabc0.04f010bd.js`, `opt/app/www/js/chunk-afe84c8a.0a95c571.js`, `opt/app/www/js/chunk-b389fd12.5b08bbe2.js`, `opt/app/www/js/chunk-b5067754.6486670f.js`, `opt/app/www/js/chunk-b72d7884.4833dd5f.js`, `opt/app/www/js/chunk-bda53404.c8fedad1.js`, `opt/app/www/js/chunk-c3d147dc.1bbe89c0.js`, `opt/app/www/js/chunk-c4befbae.23c1bf81.js`, `opt/app/www/js/chunk-c7fa9588.ae8c6690.js`, `opt/app/www/js/chunk-c9cd7f24.bbd89acb.js`, `opt/app/www/js/chunk-cc753f6c.93f278b1.js`, `opt/app/www/js/chunk-d354d0e0.64a22f55.js`, `opt/app/www/js/chunk-d64e919e.4ceb79a4.js`, `opt/app/www/js/chunk-d96bb052.83addf1b.js`, `opt/app/www/js/chunk-d9cb2002.d06bcbc5.js`, `opt/app/www/js/chunk-d9d66012.6f4c178f.js`, `opt/app/www/js/chunk-d9f914c2.46660aad.js`, `opt/app/www/js/chunk-dc523b8e.a36589fb.js`, `opt/app/www/js/chunk-de19c66c.7d9024e1.js`, `opt/app/www/js/chunk-e3f42b3a.a0c82a57.js`, `opt/app/www/js/chunk-e81654c0.2916b06d.js`, `opt/app/www/js/chunk-e9d3b460.0e128704.js`, `opt/app/www/js/chunk-eb8e8798.9e5c2c4f.js`, `opt/app/www/js/chunk-ef67f0a2.2c61419e.js`, `opt/app/www/js/chunk-efda6628.8e34a52e.js`, `opt/app/www/js/chunk-fe1c6c70.0feaf68f.js`, `opt/app/www/css/chunk-0272643e.17b14422.css`, `opt/app/www/css/chunk-04f63cf2.38d1cba3.css`, `opt/app/www/css/chunk-072987d6.f003d64d.css`, `opt/app/www/css/chunk-0763e17c.38627e26.css`, `opt/app/www/css/chunk-076e4916.8f513066.css`, `opt/app/www/css/chunk-07d6c820.f1adae55.css`, `opt/app/www/css/chunk-08911170.cd04f79f.css`, `opt/app/www/css/chunk-0b993fe8.81ea3525.css`, `opt/app/www/css/chunk-0b9a4bb3.c53b6686.css`, `opt/app/www/css/chunk-0df31d58.ed0a45a1.css`, `opt/app/www/css/chunk-124d0619.c7daa093.css`, `opt/app/www/css/chunk-14276925.b5c0eae8.css`, `opt/app/www/css/chunk-19a479f8.f6534095.css`, `opt/app/www/css/chunk-1c09651a.3928dae7.css`, `opt/app/www/css/chunk-1e616efe.a40f02c5.css`, `opt/app/www/css/chunk-219ab0c4.4a2ed53d.css`, `opt/app/www/css/chunk-21c6fcb8.ad851eb9.css`, `opt/app/www/css/chunk-22210a40.a426276b.css`, `opt/app/www/css/chunk-2310d96a.3065f923.css`, `opt/app/www/css/chunk-23db38e3.2cc6e316.css`, `opt/app/www/css/chunk-271069c1.0692016b.css`, `opt/app/www/css/chunk-2a387966.aa3e5a5e.css`, `opt/app/www/css/chunk-2cd11c89.8c88ab02.css`, `opt/app/www/css/chunk-2d9666a9.f683bd42.css`, `opt/app/www/css/chunk-2e5476f2.000d7be5.css`, `opt/app/www/css/chunk-3023daf2.b5f46249.css`, `opt/app/www/css/chunk-31952ff1.f2a0667c.css`, `opt/app/www/css/chunk-34b72f28.2189c9ca.css`, `opt/app/www/css/chunk-371ae68d.d1eefafb.css`, `opt/app/www/css/chunk-3764f302.ba408606.css`, `opt/app/www/css/chunk-38a5c0e6.7840a6cb.css`, `opt/app/www/css/chunk-3c1f4fe6.b7ce2754.css`, `opt/app/www/css/chunk-3f4e350a.04c08234.css`, `opt/app/www/css/chunk-442e4c9f.eefc8a47.css`, `opt/app/www/css/chunk-4571d14b.ce25d685.css`, `opt/app/www/css/chunk-475fa164.db09e7b5.css`, `opt/app/www/css/chunk-4a0c720c.5794df69.css`, `opt/app/www/css/chunk-4cc199aa.fc032bab.css`, `opt/app/www/css/chunk-4e4339cf.3364e2bf.css`, `opt/app/www/css/chunk-4fbb6414.c2cb7d4a.css`, `opt/app/www/css/chunk-50837096.277cdeee.css`, `opt/app/www/css/chunk-50c9ff14.84ce3183.css`, `opt/app/www/css/chunk-5223439b.0d1552bb.css`, `opt/app/www/css/chunk-52d9a8b2.ae5d214c.css`, `opt/app/www/css/chunk-532a31a5.945d19d0.css`, `opt/app/www/css/chunk-53577d08.b015155b.css`, `opt/app/www/css/chunk-56f84e23.d41d539a.css`, `opt/app/www/css/chunk-59766d6e.5bc503c8.css`, `opt/app/www/css/chunk-5a4a54fb.44a47bbe.css`, `opt/app/www/css/chunk-5bac5b76.bae16c60.css`, `opt/app/www/css/chunk-5c9a81ee.cdb5ebe6.css`, `opt/app/www/css/chunk-5cd8109b.0c1fcfa5.css`, `opt/app/www/css/chunk-5d1e2a08.104e7969.css`, `opt/app/www/css/chunk-5d472a8a.64fe06d2.css`, `opt/app/www/css/chunk-5d8a99de.7b6827d1.css`, `opt/app/www/css/chunk-5e23d350.d0ebc1df.css`, `opt/app/www/css/chunk-5fab5316.bb9e6d9d.css`, `opt/app/www/css/chunk-6097a312.f78f9027.css`, `opt/app/www/css/chunk-62b1d138.97e542bc.css`, `opt/app/www/css/chunk-63be6253.abef3a58.css`, `opt/app/www/css/chunk-6688ce07.2aa01105.css`, `opt/app/www/css/chunk-69363d7b.718b7143.css`, `opt/app/www/css/chunk-6a034850.139990a8.css`, `opt/app/www/css/chunk-6b18751a.b9ad5cdb.css`, `opt/app/www/css/chunk-6ded3e1c.75dd94da.css`, `opt/app/www/css/chunk-6ebda916.4a9253a9.css`, `opt/app/www/css/chunk-7187942c.875a0dfa.css`, `opt/app/www/css/chunk-7420c596.711fd281.css`, `opt/app/www/css/chunk-74deb3ae.eefc5b9c.css`, `opt/app/www/css/chunk-756caaf4.9860621f.css`, `opt/app/www/css/chunk-757b5726.40141657.css`, `opt/app/www/css/chunk-76c7b6f6.cdb5ebe6.css`, `opt/app/www/css/chunk-79432815.bd4e4eb4.css`, `opt/app/www/css/chunk-79620d0b.cebd90d0.css`, `opt/app/www/css/chunk-7b28be80.6984492b.css`, `opt/app/www/css/chunk-7be08e8d.8dd53a6e.css`, `opt/app/www/css/chunk-7c115330.9eea674e.css`, `opt/app/www/css/chunk-7e2bdce6.44309886.css`, `opt/app/www/css/chunk-82df46ec.582a0e4d.css`, `opt/app/www/css/chunk-84feee42.ee9b3516.css`, `opt/app/www/css/chunk-8e6908ac.88342666.css`, `opt/app/www/css/chunk-8f8b547a.ba55fc44.css`, `opt/app/www/css/chunk-968825c0.aa971ba5.css`, `opt/app/www/css/chunk-9820cefe.c502035a.css`, `opt/app/www/css/chunk-9eb70796.c614068c.css`, `opt/app/www/css/chunk-a22fc728.443ae72a.css`, `opt/app/www/css/chunk-a3765f06.bf8cf7ce.css`, `opt/app/www/css/chunk-ae5aabc0.e3583d63.css`, `opt/app/www/css/chunk-afe84c8a.10962bee.css`, `opt/app/www/css/chunk-b389fd12.7fc05702.css`, `opt/app/www/css/chunk-b5067754.e806c90a.css`, `opt/app/www/css/chunk-bda53404.77fa9cad.css`, `opt/app/www/css/chunk-c3d147dc.32fe81ab.css`, `opt/app/www/css/chunk-c4befbae.75159ff6.css`, `opt/app/www/css/chunk-c7fa9588.7f69063c.css`, `opt/app/www/css/chunk-c9cd7f24.758704fe.css`, `opt/app/www/css/chunk-cc753f6c.ff813a57.css`, `opt/app/www/css/chunk-d354d0e0.79bc4957.css`, `opt/app/www/css/chunk-d64e919e.9a7c2eda.css`, `opt/app/www/css/chunk-d9cb2002.7f9e57ed.css`, `opt/app/www/css/chunk-d9d66012.e0a68ba4.css`, `opt/app/www/css/chunk-d9f914c2.99fd45f9.css`, `opt/app/www/css/chunk-dc523b8e.09f3367e.css`, `opt/app/www/css/chunk-e3f42b3a.23ee75d9.css`, `opt/app/www/css/chunk-e81654c0.a51280aa.css`, `opt/app/www/css/chunk-e9d3b460.b5645299.css`, `opt/app/www/css/chunk-ef67f0a2.c5bfeceb.css`, `opt/app/www/css/chunk-efda6628.ac66a5c1.css`, `opt/app/www/css/chunk-fe1c6c70.5ddf6842.css`
- Version basis: Vue single page web UI (webpack app/chunk bundles) served by webserver

### milesight-ptz-mcu-firmware @ not stated in image  (vendor, firmware-blob, confidence high)
- Files: `opt/app/MR62_V1.0.28.bin`, `opt/app/bullet_gd_f303.bin`, `opt/app/pro_bulletv2_mcu_103.bin`, `opt/app/pro_bulletv2_mcu_303.bin`, `opt/app/ptzbullet_gd_f303.bin`, `opt/app/ptzbullet_gd_f303_tmr.bin`, `opt/app/ptzbullet_gd_mcu.bin`, `opt/app/ptzdome_gd_f303.bin`, `opt/app/ptzdome_gd_mcu.bin`, `opt/app/ptzdome_stm_mcu.bin`, `opt/app/speedome_gd_f303.bin`, `opt/app/speedome_gd_mcu.bin`, `opt/app/speedome_mot4051_gd_f303.bin`, `opt/app/speedome_stm_mcu.bin`
- Version basis: MCU firmware images (GD32/STM32 PTZ and bullet controllers) in /opt/app
