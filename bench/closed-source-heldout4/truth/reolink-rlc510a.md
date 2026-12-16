# Ground truth: reolink-rlc510a

- Product: Reolink RLC-510A 5MP PoE bullet IP camera (board IPC_MS1NA45MP, SigmaStar SSC377/Infinity6C "Maruko", ARMv7), firmware v3.0.0.4348_2411261176
- Layout: RLC_510A_241126.zip holds a PDF guide and IPC_MS1NA45MP.4348_2411261176.RLC-510A.5MP.REOLINK.pak (24,045,100 bytes). The .pak is a Reolink container: magic 13 59 72 32, then 0x40-byte section records (name, version, start, length): cis @0x69c (SigmaStar CIS), uboot @0x12849c (SigmaStar IPL + xz U-Boot at +0xc0040), kernel @0x36849c (uImage, xz), rootfs @0x52d62c (squashfs 4.0 xz, 177 files, 362 symlinks) and app @0xeb362c (squashfs 4.0 xz, 223 files, mounted at /mnt/app). Paths are relative to the rootfs with the app squashfs placed at mnt/app; '<pak>#offset' entries are raw regions of the .pak. Not encrypted.
- Scan target: IPC_MS1NA45MP.4348_2411261176.RLC-510A.5MP.REOLINK.pak (inside the vendor zip RLC_510A_241126.zip)
- No package database in the image: versions come from banners, module info, file names and build paths.
- The webpack bundle js/chunk-vendors.f6c21088.js also carries browserify crypto/buffer polyfills that are not individually named in the bytes; they are not listed.

Summary: 44 third-party components, 2 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### reolink-ipc-firmware @ v3.0.0.4348_2411261176  (vendor, program, confidence high)
- Files: `mnt/app/device`, `mnt/app/netserver`, `mnt/app/netclient`, `mnt/app/cgiserver.cgi`, `mnt/app/router`, `mnt/app/recorder`, `mnt/app/rtsp`, `mnt/app/onvif`, `mnt/app/cloud`, `mnt/app/push`, `mnt/app/alarmcenter`, `mnt/app/factory`, `mnt/app/ftp`, `mnt/app/upgrade`, `mnt/app/update`, `mnt/app/do_before_app`, `mnt/app/ip_client`, `mnt/app/random_ip`, `mnt/app/rpctool`, `mnt/app/watchdog_monitor_start`, `mnt/app/libbase.so`, `mnt/app/libbchpc.so`, `mnt/app/libnetpublic.so`, `mnt/app/libp2p.so`, `mnt/app/libp2pc.so`, `mnt/app/libStorageFileManager.so`, `mnt/app/libstreambuffer.so`, `mnt/app/dvr.xml`, `mnt/app/enc.xml`, `mnt/app/version.json`, `mnt/app/version_file`, `etc/init.d/rcS`, `etc/init.d/start_app`, `etc/init.d/net_init.sh`, `etc/init.d/serial_check.sh`, `usr/sbin/ddns/ddnsrc`, `usr/share/wifiscripts/up.sh`
- Version basis: mnt/app/version.json 'board IPC_MS1NA45MP', 'main_ver 4348_2411261176', app 'ver v3.0.0.4348_2411261176'; mnt/app/version_file '4348_2411261176'; file name IPC_MS1NA45MP.4348_2411261176.RLC-510A.5MP.REOLINK.pak; build paths /home/xd/ipc/v26/ipc_20230322_V26 and cbb/lib/MSTAR377 in the binaries. Reolink-written daemons, CGI server, ONVIF/RTSP front ends, P2P/cloud/push clients, their libraries, config XML and rootfs init/DDNS/Wi-Fi scripts

### reolink-web-ui @ 1.0.286-pre-12  (vendor, web-asset, confidence high)
- Files: `mnt/app/www/index.html.org`, `mnt/app/www/js/accountLogin.39d3478f.js`, `mnt/app/www/css/accountLogin.dd424260.css`, `mnt/app/www/js/CGI-API.js`, `mnt/app/www/js/BcH5Player.js`, `mnt/app/www/js/ControllerMain.js`, `mnt/app/www/js/myScript.js`, `mnt/app/www/js/PlayerPreview.js`, `mnt/app/www/css/index.css`
- Version basis: mnt/app/www/js/accountLogin.39d3478f.js 'VUE_APP_VERSION:"1.0.286-pre-12"'; Reolink Vue web client and legacy JS player/controllers

### linux @ 5.10.61  (third-party, kernel, confidence high)
- Files: `IPC_MS1NA45MP.4348_2411261176.RLC-510A.5MP.REOLINK.pak#0x36849c`, `config/modules/5.10/fat.ko`, `config/modules/5.10/vfat.ko`, `config/modules/5.10/nfs.ko`, `config/modules/5.10/sunrpc.ko`, `config/modules/5.10/ntfs.ko`, `config/modules/5.10/mmc_core.ko`, `config/modules/5.10/usb-storage.ko`, `lib/modules/usb_ko/usbcore.ko`, `lib/modules/usb_ko/ehci-hcd.ko`, `lib/modules/wifi/cfg80211.ko`, `lib/modules/wifi/rfkill.ko`, `lib/modules/wifi/firmware_class.ko`
- Version basis: kernel uImage (name 'MVX4##I6C#g#######KL_LX510##[BR:', xz payload) 'Linux version 5.10.61 (xyy@ubuntu) (arm-sigmastar-linux-uclibcgnueabihf-9.1.0-gcc (crosstool-NG 1.24.0) 9.1.0 ...) #6 PREEMPT'; all modules 'vermagic=5.10.61 preempt mod_unload ARMv7 thumb2 p2v8'
- Note: SigmaStar vendor kernel tree (sstar,* / infinity drivers). In-tree modules (fat, vfat, msdos, ntfs, nfs*, lockd, grace, sunrpc, mmc_*, usb*, scsi_mod, sd_mod, cfg80211, rfkill, firmware_class, crypto helpers) are folded here.

### u-boot @ 2015.01  (third-party, firmware-blob, confidence high)
- Files: `IPC_MS1NA45MP.4348_2411261176.RLC-510A.5MP.REOLINK.pak#0x1e84dc`, `etc/fw_printenv`
- Version basis: xz stream at uboot section +0xc0040 (pak offset 0x1e84dc) 'U-Boot 2015.01 (Sep 09 2024 - 09:53:26)', 'SigmaStar # ' prompt; etc/fw_printenv is the U-Boot env tool ('fw_printenv/fw_setenv, a command line interface to U-Boot environment'), no version of its own
- Note: SigmaStar-patched U-Boot. The pak uboot section (0x12849c) starts with the SigmaStar IPL; U-Boot proper is the xz stream.

### sigmastar-ipl @ not stated in image  (third-party, firmware-blob, confidence medium)
- Files: `IPC_MS1NA45MP.4348_2411261176.RLC-510A.5MP.REOLINK.pak#0x69c`, `IPC_MS1NA45MP.4348_2411261176.RLC-510A.5MP.REOLINK.pak#0x12849c`
- Version basis: pak 'cis' section begins 'MSTARSEMIUSFDCIS' (SigmaStar SPI-NAND CIS/partition info) and the 'uboot' section begins 'IPL_' with 'IPL_CUST' (SigmaStar initial program loader); version.json gives only internal build numbers (cis 5892, uboot 10533)

### sigmastar-mi-sdk @ not stated in image  (third-party, shared-lib, confidence high)
- Files: `config/lib/libmi_sys.so`, `config/lib/libmi_isp.so`, `config/lib/libmi_venc.so`, `config/lib/libmi_ai.so`, `config/lib/libmi_ao.so`, `config/lib/libmi_ipu.so`, `config/lib/libmi_ive.so`, `config/lib/libmi_vdf.so`, `config/lib/libispalgo.so`, `config/lib/libcus3a.so`, `config/lib/libcam_os_wrapper.so`, `config/lib/libAEC_LINUX.so`, `config/lib/libAPC_LINUX.so`, `config/lib/libMD_LINUX.so`, `config/lib/libOD_LINUX.so`, `config/lib/libADAS_LINUX.so`, `config/lib/libg711.so`, `config/lib/libg726.so`, `config/lib/libfbc_decode.so`, `config/modules/5.10/mi_all.ko`, `config/modules/5.10/OS05A10_MIPI.ko`, `config/modules/5.10/sc5239_MIPI.ko`, `config/modules/5.10/phy-sstar-u2phy.ko`, `config/modules/5.10/kdrv_sdmmc.ko`, `config/modules/5.10/drv_ms_cus_srcfg.ko`, `config/venc_fw/chagall.bin`, `config/dla/ppvd.img`, `config/iqfile/isp_api.xml`, `customer/riu_r`, `customer/sstarBandWidth`, `customer/io_check_maruko`
- Version basis: 'Sigmastar Module mi_sys version: project_commit.37fc3a2 sdk_commit.3ed7737 mhal_commit.6a8e4b0 build_time.20230321192440' (libmi_sys.so, libispalgo.so, libcus3a.so); mi_all.ko 'author=SigmaStar', build path '_i6c_cn_ipc_stable_linux_tiny/sdk'; no release number stated
- Note: Chipset SDK for the SigmaStar Infinity6C / SSC377 (Maruko) SoC: MI user libraries, mi_all.ko, mhal, sensor drivers (OS04A10/OS05A10/OS05B10/SC450AI/SC5239), ISP/3A, audio and video-analytics algorithm libraries, IQ tables, DLA models, VENC firmware and riu/bandwidth debug tools. Individual sub-libraries are not listed separately.

### busybox @ 1.31.1  (third-party, executable, confidence high)
- Files: `bin/busybox`
- Version basis: 'BusyBox v1.31.1 (2023-03-06 14:41:56 CST)' and 'udhcp 1.31.1' in bin/busybox

### uclibc-ng @ 1.0.31  (third-party, shared-lib, confidence high)
- Files: `lib/libuClibc-1.0.31.so`, `lib/ld-uClibc-1.0.31.so`, `lib/libthread_db-1.0.31.so`
- Version basis: file names libuClibc-1.0.31.so / ld-uClibc-1.0.31.so / libthread_db-1.0.31.so (libc.so.0, ld-uClibc.so.1 symlinks); toolchain arm-sigmastar-linux-uclibcgnueabihf

### gcc @ 9.1.0  (third-party, shared-lib, confidence high)
- Files: `lib/libstdc++.so.6.0.26`, `lib/libgcc_s.so.1`, `lib/libatomic.so.1.2.0`
- Version basis: 'GCC: (crosstool-NG 1.24.0) 9.1.0' in the runtime libraries; libstdc++.so.6.0.26 is the GCC 9 libstdc++ (GLIBCXX_3.4.26); libatomic.so.1.2.0

### mbedtls @ 2.28.9  (third-party, shared-lib, confidence high)
- Files: `lib/libmbedcrypto.so`, `lib/libmbedtls.so`, `lib/libmbedx509.so`
- Version basis: 'Mbed TLS 2.28.9' in lib/libmbedcrypto.so; libmbedtls.so/libmbedx509.so from the same build (NEEDED libmbedcrypto.so)

### openssl @ 3.3.2  (third-party, shared-lib, confidence high)
- Files: `mnt/app/libcrypto.so`, `mnt/app/libssl.so`
- Version basis: 'OpenSSL 3.3.2 3 Sep 2024' in mnt/app/libcrypto.so; libssl.so has OPENSSL_3.3.0 symbol versions; nginx 'built with OpenSSL 3.3.2 3 Sep 2024'

### live555 @ 2022.10.01  (third-party, shared-lib, confidence medium)
- Files: `lib/liblive555.so`
- Version basis: lib/liblive555.so: version string '2022.10.01' (liveMedia library version) next to live555/LiveMedia/*.cpp source paths

### nginx @ 1.22.1  (third-party, executable, confidence high)
- Files: `mnt/app/nginx`, `mnt/app/nginx_conf/conf/nginx.conf`, `mnt/app/nginx_conf/conf/mime.types`
- Version basis: 'nginx/1.22.1' in mnt/app/nginx; configure arguments embedded in the binary

### zlib @ 1.2.8  (third-party, static, confidence high)
- Files: `mnt/app/nginx`
- Version basis: 'deflate 1.2.8 Copyright 1995-2013 Jean-loup Gailly and Mark Adler' in mnt/app/nginx; configure '--with-zlib=.../thirdParty/zlib-1.2.8/source'

### pcre @ 8.20  (third-party, static, confidence medium)
- Files: `mnt/app/nginx`
- Version basis: nginx configure '--with-pcre=/home/lzq/nginx_all/nginx_20220602_v5/thirdParty/pcre-8.20/'; pcre_compile/pcre_exec/pcre_study symbols and 'PCRE JIT support' in mnt/app/nginx; the PCRE banner itself is not present

### nginx-http-flv-module @ 1.2.10  (third-party, static, confidence high)
- Files: `mnt/app/nginx`
- Version basis: 'http_flv_version":"1.2.10"' and '<nginx_http_flv_version>1.2.10' in mnt/app/nginx; configure '--add-module=./nginx-http-flv-module-master'

### spawn-fcgi @ 1.6.3  (third-party, executable, confidence high)
- Files: `mnt/app/spawn-fcgi`
- Version basis: 'spawn-fcgi v1.6.3' in mnt/app/spawn-fcgi

### fcgi @ not stated in image  (third-party, static, confidence medium)
- Files: `mnt/app/cgiserver.cgi`
- Version basis: 'fcgiapp.c' source name and FCGI_* strings in mnt/app/cgiserver.cgi (FastCGI developer kit libfcgi); no version

### miniupnpc @ 1.6  (third-party, executable, confidence high)
- Files: `mnt/app/upnpc`
- Version basis: user agent 'MiniUPnPc/1.6' in mnt/app/upnpc

### gsoap @ 2.8  (third-party, static, confidence medium)
- Files: `mnt/app/onvif`
- Version basis: 'gSOAP/2.8' server header and soap_serve_request/soap_bind/soap_match_tag in mnt/app/onvif; patch level not stated

### jsoncpp @ not stated in image  (third-party, static, confidence high)
- Files: `mnt/app/cgiserver.cgi`, `mnt/app/netserver`, `mnt/app/router`, `mnt/app/cloud`, `mnt/app/push`, `mnt/app/factory`, `mnt/app/upgrade`
- Version basis: Json::Value / Json::Reader / Json::StyledWriter C++ symbols in the listed binaries; no version string

### tinyxml @ not stated in image  (third-party, static, confidence high)
- Files: `mnt/app/device`, `mnt/app/netserver`, `mnt/app/cgiserver.cgi`, `mnt/app/router`, `mnt/app/onvif`, `mnt/app/recorder`, `mnt/app/rtsp`, `mnt/app/libnetpublic.so`, `mnt/app/alarmcenter`
- Version basis: TiXmlDocument/TiXmlElement symbols and source names tinyxml/src/tinyxml.cpp, tinyxml/src/tinyxmlparser.c in the listed binaries; nginx configure '--with-tinyxml=.../libtinyxml'; no version

### fdk-aac @ not stated in image  (third-party, static, confidence medium)
- Files: `mnt/app/device`
- Version basis: mnt/app/device: library-info titles 'AAC Encoder' and 'FDK Tools', aacEncOpen calls ('aacEncOpen error', 'init fdk handle error'); no version

### speexdsp @ not stated in image  (third-party, static, confidence medium)
- Files: `mnt/app/device`
- Version basis: mnt/app/device: 'Unknown speex_echo_ctl request: ' (speexdsp echo canceller message); no version

### cjson @ not stated in image  (third-party, static, confidence high)
- Files: `config/modules/5.10/mi_all.ko`
- Version basis: cJSON_Parse/cJSON_GetObjectItem/cJSON_CreateObjectReference/cJSON_CreateStringArray symbols in config/modules/5.10/mi_all.ko; no version

### parted @ 3.3  (third-party, executable, confidence high)
- Files: `sbin/parted`, `sbin/partprobe`
- Version basis: 'GNU Parted 3.3' in sbin/parted; sbin/partprobe statically carries libparted (same strings)

### e2fsprogs @ 1.45.4  (third-party, static, confidence high)
- Files: `sbin/partprobe`, `sbin/parted`
- Version basis: source path '/home/ypy/open/e2fsprogs-1.45.4/e2fsprogs-1.45.4/lib/uuid' and uuid_generate in sbin/partprobe (libuuid, static); sbin/parted also calls uuid_generate

### mtd-utils @ 1.4.8  (third-party, executable, confidence high)
- Files: `usr/sbin/ubiformat`
- Version basis: 'ubiformat version 1.4.8 - a tool to format ...' and 'mtd-utils-d37fcc0' in usr/sbin/ubiformat

### rtl88x2cu @ 5.12.1  (third-party, kernel-module, confidence high)
- Files: `lib/modules/wifi/wifi_8812ko/wlan.ko`
- Version basis: modinfo 'version=v5.12.1-12-g21bffd1.20201116_beta', 'description=Realtek Wireless Lan Driver'; source path rtl88x2CU_WiFi_linux_v5.12.1-14-ge3f808d.20201214_COEX20200922-1e1e

### mt7663-gen4m-driver @ not stated in image  (third-party, kernel-module, confidence high)
- Files: `lib/modules/wifi/wifi_7663ko/wlan.ko`
- Version basis: source path 'wlan_driver/gen4m-refs_heads_neptune-mp-mt7663.mp-1827' and mt7663* functions in wlan.ko; 'license=Dual BSD/GPL'; branch name only, no release version

### mt7663-firmware @ not stated in image  (third-party, firmware-blob, confidence high)
- Files: `lib/firmware/WIFI_RAM_CODE_MT7663.bin`, `lib/firmware/mt7663_patch_e2_hdr.bin`, `lib/firmware/EEPROM_MT7663.bin`
- Version basis: WIFI_RAM_CODE_MT7663.bin build tag 't-neptune-mp-mt7663.mp-1827-GEN4M_MT7663_PC-20210611152101'; only a build stamp, no release version

### ca-certificates @ 2024-09-24  (third-party, data, confidence high)
- Files: `mnt/app/cacert.pem`
- Version basis: mnt/app/cacert.pem '## Certificate data from Mozilla as of: Tue Sep 24 03:12:04 2024 GMT' (curl caextract bundle)

### jquery @ 3.6.0  (third-party, web-asset, confidence high)
- Files: `mnt/app/www/js/libs/jquery.min.js`, `mnt/app/www/js/chunk-vendors.f6c21088.js`
- Version basis: js/libs/jquery.min.js 'var b="3.6.0"'; chunk-vendors banner 'jQuery JavaScript Library v3.6.0' (includes Sizzle 2.3.6)

### jquery-ui @ 1.11.4  (third-party, web-asset, confidence high)
- Files: `mnt/app/www/js/libs/jquery-ui.js`
- Version basis: widget definitions 'version:"1.11.4"' in js/libs/jquery-ui.js

### bootstrap @ 4.6.1  (third-party, web-asset, confidence high)
- Files: `mnt/app/www/js/libs/bootstrap.min.js`, `mnt/app/www/css/bootstrap.min.css`
- Version basis: js/libs/bootstrap.min.js 'VERSION ... return"4.6.1"'; css/bootstrap.min.css banner 'Bootstrap v3.2.0' (with normalize.css v3.0.1)

### flv.js @ 1.5.0  (third-party, web-asset, confidence high)
- Files: `mnt/app/www/js/libs/flv.min.js`
- Version basis: js/libs/flv.min.js version getter returning "1.5.0"

### vue @ 2.6.12  (third-party, web-asset, confidence high)
- Files: `mnt/app/www/js/chunk-vendors.f6c21088.js`
- Version basis: chunk-vendors 'Vue.js v2.6.12' banner, 'version="2.6.12"'

### vuex @ 3.6.0  (third-party, web-asset, confidence high)
- Files: `mnt/app/www/js/chunk-vendors.f6c21088.js`
- Version basis: chunk-vendors 'vuex v3.6.0' banner, Store 'version:"3.6.0"'

### vue-router @ 3.4.9  (third-party, web-asset, confidence high)
- Files: `mnt/app/www/js/chunk-vendors.f6c21088.js`
- Version basis: chunk-vendors 'install=ut,ye.version="3.4.9",ye.isNavigationFailure'

### vue-i18n @ 8.22.3  (third-party, web-asset, confidence medium)
- Files: `mnt/app/www/js/chunk-vendors.f6c21088.js`
- Version basis: chunk-vendors 'At.version="8.22.3"' next to Intl.NumberFormat handling

### core-js @ 3.8.2  (third-party, web-asset, confidence high)
- Files: `mnt/app/www/js/chunk-vendors.f6c21088.js`
- Version basis: chunk-vendors shared 'versions' entry 'version:"3.8.2",mode:...'

### underscore @ 1.8.3  (third-party, web-asset, confidence high)
- Files: `mnt/app/www/js/chunk-vendors.f6c21088.js`
- Version basis: chunk-vendors banner 'Underscore 1.8.3'

### crypto-js @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `mnt/app/www/js/chunk-vendors.f6c21088.js`
- Version basis: chunk-vendors: CryptoJS module layout (lib.BlockCipherMode, mode.CFB, MD5) and the RIPEMD-160 notice '(c) 2012 by Cedric Mesnil'; no version

### es6-promise @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `mnt/app/www/js/libs/es6-promise.js`
- Version basis: file name js/libs/es6-promise.js and Promise polyfill code; no version

### gldatepicker @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `mnt/app/www/js/libs/glDatePicker.min.js`, `mnt/app/www/css/glDatePicker.default.css`
- Version basis: '$.fn.glDatePicker' plugin in js/libs/glDatePicker.min.js; no version

### uuidv4 @ not stated in image  (third-party, web-asset, confidence medium)
- Files: `mnt/app/www/js/libs/uuidv4.min.js`
- Version basis: UMD global 'uuidv4' in js/libs/uuidv4.min.js; no version
