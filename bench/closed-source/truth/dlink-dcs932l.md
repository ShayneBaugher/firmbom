# Ground truth: dlink-dcs932l

- Product: DCS-932L Rev B1, firmware 2.18.01 (D-Link)
- Image file: `DCS-932L_B1_v2.18.01.bin`
- Layout: 4 MiB flash image: uImage@0x0 "SPI Flash Image" (standalone, U-Boot), uImage@0x50000 "Linux Kernel Image" (LZMA, embeds LZMA-compressed initramfs cpio at vmlinux+0x3ac000). ODM: Alpha Networks; SoC Ralink RT5350.

Summary: 22 third-party components, 3 vendor components; 58 ELF files in the extracted rootfs, all accounted for.

## Extraction / coverage notes
- Extraction: uImage@0x50000 payload (LZMA, 0x39b88e bytes at 0x50040) -> 6.44 MB vmlinux; its built-in 120-byte cpio at +0x32bae4 is the kernel's default list; the real initramfs is an LZMA stream at vmlinux+0x3ac000 -> 7.77 MB newc cpio, unpacked with cpio -idm into ~/cc/dlink-dcs932l/rootfs (only device nodes failed to mknod).
- First uImage at 0x0 ("SPI Flash Image", standalone type, 0x1b20c bytes) is the Ralink SDK U-Boot 1.1.3 bootloader (listed as component u-boot).
- Flash 0x1b24c-0x50000 and after 0x3eb8ce are padding (0xff).
- Non-code data: etc_ro/wlan/RT5350_AP_1T1R_V1_0.bin (EEPROM defaults), etc_ro/web/pack/*.lzma (compressed web pages), PEM keys/certs.

## Third-party components

### linux @ 2.6.21  (kernel, confidence high)
- Files: `@image:0x50040 (LZMA vmlinux)`
- Version basis: "Linux version 2.6.21 (andy@ipcam-linux.alphanetworks.com) (gcc version 3.4.2) #545 Mon Jan 28 16:41:40 CST 2019" in decompressed kernel
- Evidence: Ralink RT288x SDK kernel; no loadable modules in the initramfs (all drivers built in).

### u-boot @ 1.1.3  (image, confidence high)
- Files: `@image:0x0 (uImage "SPI Flash Image", 0x1b20c bytes)`
- Version basis: "U-Boot 1.1.3" and "Ralink UBoot Version: %s" followed by "4.1.2.0" in the uImage payload at 0x40
- truth:sdk_version: Ralink UBoot Version 4.1.2.0
- Evidence: The first uImage (type standalone, load/entry 0x80200000, uncompressed, name "SPI Flash Image", 2019-01-28) is the Ralink SDK U-Boot bootloader for RT5350 (prompt "RT5350 # ", "Board: Ralink APSoC").

### busybox @ 1.12.1  (program, confidence high)
- Files: `bin/busybox`
- Version basis: "BusyBox v1.12.1 (2019-01-28 16:36:42 CST)" in bin/busybox
- Evidence: Includes busybox udhcpc ("udhcp 1.12.1"); 52 applet symlinks; links Ralink libnvram.

### uclibc @ 0.9.28  (shared-lib, confidence high)
- Files: `lib/ld-uClibc-0.9.28.so`, `lib/libuClibc-0.9.28.so`, `lib/libcrypt-0.9.28.so`, `lib/libdl-0.9.28.so`, `lib/libintl-0.9.28.so`, `lib/libm-0.9.28.so`, `lib/libnsl-0.9.28.so`, `lib/libpthread-0.9.28.so`, `lib/librt-0.9.28.so`, `lib/libutil-0.9.28.so`
- Version basis: library file names lib*-0.9.28.so

### openssl @ 0.9.8o  (shared-lib, confidence high)
- Files: `lib/libcrypto.so.0.9.8`, `lib/libssl.so.0.9.8`, `bin/openssl`
- Version basis: "OpenSSL 0.9.8o 01 Jun 2010" in libcrypto.so.0.9.8, libssl.so.0.9.8 and bin/openssl
- Evidence: msmtp RPATH also names ".../RT288x_SDK/source/user/openssl-0.9.8o/lib".

### openssl @ 0.9.6  (static-embedded, confidence high)
- Files: `bin/pppoecd`
- Version basis: "SHA1 part of OpenSSL 0.9.6 24 Sep 2000" in bin/pppoecd
- Evidence: pppoecd does not link libcrypto; it carries OpenSSL 0.9.6 SHA1 code statically (used for MS-CHAP).

### ppp @ 2.4.1  (program, confidence high)
- Files: `bin/pppoecd`
- Version basis: "pppd %s started by %s, uid %d" followed by "2.4.1" in bin/pppoecd
- Evidence: pppoecd = pppd 2.4.1 with built-in PPPoE (Broadcom/Linksys-style pppoecd), PPPD_PID, /tmp/ppp/ip-up.

### speex @ 1.2rc1  (shared-lib, confidence high)
- Files: `lib/libspeexdsp.so.1.5.0`
- Version basis: DWARF path "/home/andy/ipcam5350/RT288x_SDK/source/lib/speex-1.2rc1/libspeex" in lib/libspeexdsp.so.1.5.0
- Evidence: libspeexdsp from the speex-1.2rc1 source tree (used by pcmcmd).

### salsa-lib @ 0.0.26  (shared-lib, confidence high)
- Files: `lib/libsalsa.so.0.0.1`
- Version basis: DWARF path ".../RT288x_SDK/source/lib/salsa-lib-0.0.26/src" in lib/libsalsa.so.0.0.1
- Evidence: Small ALSA library replacement (salsa-lib).

### msmtp @ 1.4.12  (program, confidence high)
- Files: `bin/msmtp`
- Version basis: "%s version %s" with "1.4.12" and "Copyright (C) 2007 Martin Lambers and others." in bin/msmtp

### iperf @ 2.0.5  (program, confidence high)
- Files: `bin/iperf`
- Version basis: "iperf version 2.0.5 (08 Jul 2010) pthreads" in bin/iperf

### inadyn (no version stated)  (program, confidence high)
- Files: `bin/inadyn`
- Version basis: not stated in image
- Evidence: "INADYN is a dynamic DNS client", inadyn_main, /etc/inadyn.conf; --version option present but no version string in the binary.

### ntpclient (no version stated)  (program, confidence high)
- Files: `bin/ntpclient`
- Version basis: not stated in image
- Evidence: Larry Doolittle ntpclient usage "Usage: %s [-c count] [-d] [-g goodness] -h hostname [-i interval]"; vendor-patched (links libnvram). No version.

### lld2d @ 1.2  (program, confidence medium)
- Files: `bin/lld2d`
- Version basis: "RELEASE 1.2" in bin/lld2d
- Evidence: Microsoft LLTD responder (etc_ro/lld2d.conf). MEDIUM on version: "RELEASE 1.2" is the only version-like string.

### wireless_tools @ 29  (program, confidence high)
- Files: `bin/iwpriv`
- Version basis: code loading "Wireless-Tools version %d" passes constant 29 ("li a2,29") in bin/iwpriv
- Evidence: libiw linked statically.

### ez-ipupdate @ 3.0.10  (static-embedded, confidence high)
- Files: `mydlink/upnpc-ddns`
- Version basis: "3.0.10" adjacent to "by Angus Mackay", "ez-update", "/dyn/ez-ipupdate.php" in mydlink/upnpc-ddns
- Evidence: D-Link mydlink upnpc-ddns statically contains the ez-ipupdate dynamic-DNS client (User-Agent format "%s-%s %s [%s] (%s)").

### miniupnpc (no version stated)  (static-embedded, confidence high)
- Files: `mydlink/upnpc-ddns`
- Version basis: not stated in image
- Evidence: "User-Agent: POSIX, UPnP/1.0, miniUPnPc/1.0", "Miniupnpc Invalid Arguments", "Miniupnpc Unknown Error" in mydlink/upnpc-ddns. The "miniUPnPc/1.0" token is a hard-coded UA string in old miniupnpc, not a reliable release number, so no version is recorded.

### uvc_stream @ 1.0  (program, confidence medium)
- Files: `bin/uvc_stream`
- Version basis: "UVC Streamer Version: %s" followed by "Compilation Date....: %s" and "1.0" in bin/uvc_stream
- Evidence: Tom Stoeveken's uvc_stream (predecessor of mjpg-streamer) banner layout. MEDIUM: heavily vendor-modified (links libnvram, "Lens model", hw id) and could be counted as vendor code; "1.0" is adjacent but the reference was not disassembled.

### linux-uvc @ r209  (static-embedded, confidence medium)
- Files: `@image:0x50040 (LZMA vmlinux)`
- Version basis: "<6>USB Video Class driver (SVN r209)" in the decompressed kernel
- Evidence: uvcvideo was merged into mainline only in 2.6.26; this 2.6.21 kernel carries the out-of-tree linux-uvc driver, SVN revision 209, built in. MEDIUM: SVN revision rather than a release; could be scored as part of linux.

### ralink-rt2860v2-wifi-driver (no version stated)  (static-embedded, confidence high)
- Files: `@image:0x50040 (LZMA vmlinux)`
- Version basis: not stated in image
- Evidence: Kernel contains "drivers/net/wireless/rt2860v2_sta/../rt2860v2/..." assertion paths, /etc/Wireless/RT2860STA/RT2860STA.dat, /etc_ro/wlan/RT5350_AP_1T1R_V1_0.bin (EEPROM data file in initramfs). Ralink proprietary Wi-Fi driver built into the kernel; no version string.

### ralink-raeth (no version stated)  (static-embedded, confidence high)
- Files: `@image:0x50040 (LZMA vmlinux)`
- Version basis: not stated in image
- Evidence: "drivers/net/raeth/raether.c: No ethernet port found." in kernel; Ralink SDK Ethernet driver built in; no version string.

### ralink-sdk-tools (no version stated)  (program, confidence high)
- Files: `bin/ated`, `bin/mii_mgr`, `bin/switch`, `bin/reg`, `bin/i2c`, `bin/gpio`, `bin/mtd_write`, `bin/ralink_init`, `bin/nvram_daemon`, `lib/libnvram-0.9.28.so`
- Version basis: not stated in image
- Evidence: Ralink RT288x SDK user tools (SDK path "/home/andy/ipcam5350/RT288x_SDK/source/"): ated ("usage: ated [-i] <interface>"), mii_mgr, switch, reg ("To use wireless register: reg s 1"), i2c/gpio test tools, mtd_write, ralink_init (nvram_get/nvram_set), nvram_daemon, libnvram (named with the uClibc version suffix but it is the SDK NVRAM library). No version strings.

## Vendor components

### alpha networks camera applications (no version stated)  (program, confidence high)
- Files: `bin/alphapd`, `bin/audiopush`, `bin/htmlunpack`, `bin/imagetp`, `bin/ipush`, `bin/lanconfig`, `bin/mail`, `bin/mdb`, `bin/mydlinkevent`, `bin/notifystream`, `bin/ov7740`, `bin/pcmcmd`, `bin/schedule`, `bin/sounddb`, `bin/upgradefw`, `sbin/ucp`, `sbin/udev`
- Version basis: not stated in image
- Evidence: Camera firmware programs: alphapd web server (/mjpeg.cgi, /version.htm), audio/video/upload helpers, ov7740 sensor control, pcmcmd, htmlunpack (unpacks etc_ro/web/pack/*.lzma), ucp/udev ("SERVER: Cellvision UPnP/1.0").

### d-link mydlink agent (no version stated)  (program, confidence high)
- Files: `mydlink/dcp`, `mydlink/factoryReset`, `mydlink/httpd_check`, `mydlink/signalc`, `mydlink/tdb`, `mydlink/tsa`, `mydlink/upnpc-ddns`
- Version basis: not stated in image
- Evidence: mydlink cloud agent: tsa "%s (C) D-Link Corp. Version: %s, Build Time: %s by %s", signalc, dcp, tdb. upnpc-ddns hosts static ez-ipupdate 3.0.10 and miniupnpc (separate components).

### d-link browser plug-ins (no version stated)  (program, confidence high)
- Files: `etc_ro/web/api/aplugLiteDL.cab`, `etc_ro/web/api/aplug.jar`, `etc_ro/web/api/sounddb.jar`
- Version basis: not stated in image
- Evidence: Code served to the viewer's browser, not executed on the camera: aplugLiteDL.cab contains aplugLiteDL.ocx (PE32 DLL ActiveX, PDB path "c:\atx_prj\build_new_version_for_certificate_crack\2.3.2.41\xplugLite\..."), aplug.jar and sounddb.jar Java applets (classes aplug*, sounddb*). No third-party library banners found inside.

## Medium-confidence items
- lld2d@1.2: Microsoft LLTD responder (etc_ro/lld2d.conf). MEDIUM on version: "RELEASE 1.2" is the only version-like string.
- uvc_stream@1.0: Tom Stoeveken's uvc_stream (predecessor of mjpg-streamer) banner layout. MEDIUM: heavily vendor-modified (links libnvram, "Lens model", hw id) and could be counted as vendor code; "1.0" is adjacent but the reference was not disassembled.
- linux-uvc@r209: uvcvideo was merged into mainline only in 2.6.26; this 2.6.21 kernel carries the out-of-tree linux-uvc driver, SVN revision 209, built in. MEDIUM: SVN revision rather than a release; could be scored as part of linux.
