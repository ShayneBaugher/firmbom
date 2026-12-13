# Ground truth: draytek-vigor2862

- Product: DrayTek Vigor2862 VDSL2 router, DrayOS 3 (MIPS, Lantiq/Intel GRX330)
- Layout: Vendor zip with two images of the same build: v2862_std_39914.all (22784380 B) and .rst (same RTOS, differing tail; not used). .all: 0x100-byte header (u32 BE 0x00fc8468 = offset of the web part; '3.9.9.14_STD' @0x20, '3.9.9.14_RC1_STD' @0x40), MIPS BE boot stub @0x100, marker a55aa55a + total 0x00fc31e1 @0x5278, then the DrayOS RTOS as 452 chunks [u32 LE length][LZ4 raw block, 64 KiB out] from @0x5284 to 0xfc8461 (29585612 B decompressed, one blob: kernel, network stack, apps, drivers). At 0xfc8468 the web part: u32 BE sizes 0x005f24e4/0x005f24d8, then the same LZ4 chunk chain from @0xfc8474 (120 chunks, 7807972 B) holding a 'PFS/1.0' DrayFS table (1449 entries: 32-byte name, stamp, offset, size; data base 0xf91c); 826 of the files are themselves wrapped as [aa1d7f50][u32 LE len][LZ4 block]. Trailer 'DrayTekImageMD5' + md5 at the end. No Linux, no filesystem besides DrayFS. Offsets 'rtos+0x..' below are in the decompressed RTOS.
- Location convention: `v2862_std_39914.all#drayos-lz4(@0x5284)` is the decompressed RTOS chunk chain starting at that offset; `v2862_std_39914.all#drayfs-lz4(@0xfc8474)/V2000/...` is a file inside the decompressed DrayFS (file itself LZ4-wrapped when it starts aa1d7f50).
- Unpack scripts: D:/firmbom-work/heldout2-corpus/scripts/draytek-vigor2862/ (unlz4_chain.py, unpfs.py, decfiles.py).

Summary: 31 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### draytek-vigor2862-firmware @ 3.9.9.14  (vendor, image, confidence high)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`, `v2862_std_39914.all#drayfs-lz4(@0xfc8474)`
- Version basis: image header '3.9.9.14_STD' @0x20 and '3.9.9.14_RC1_STD' @0x40, model 'v2862' @0x18; vendor file name v2862_std_39914; RTOS build paths '/home/ken/draytek/drayos_V385/drayos/...', 'Copyright (c) 1998-2000 by DrayTek Corp.' (rtos+0x114ef14), DrayFS V2000/SYSINFO.TXT 'Vigor2862 Series ... DrayTek Corp.'

### openssl @ 1.0.1j  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: 'Big Number part of OpenSSL 1.0.1j 15 Oct 2014' (rtos+0x115ecbc), 'OpenSSL 1.0.1j 15 Oct 2014' (rtos+0x146fb74), SSLv3/TLSv1/EVP/PEM/SHA-256/SHA-512/Diffie-Hellman 'part of OpenSSL 1.0.1j' strings; source paths '.../drayos/crypto/bn/bn_lib.c', 'crypto/evp/e_aes.c'

### sqlite @ 3.50.2  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: source id '2025-06-28 14:00:48 2af157d77fb1304a74176eaee7fbc7c7e932d946bf25325e9c26c91db19e3079' (rtos+0x14727ac, the SQLite 3.50.2 check-in) and version string '3.50.2' (rtos+0x11475e0); 'sqlite_master', 'sqlite_source_id', 'misuse at line %d of [%.10s]'

### sqlcipher @ 3.4.0  (third-party, static-embedded, confidence medium)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: 'cipher_version' followed by '3.4.0' (rtos+0x146f594/0x146f5a4), 'PRAGMA cipher command is deprecated', "SELECT sqlcipher_export('encrypted');" (rtos+0x146f328), 'cipher_provider_version', 'cipher_default_kdf_iter'
- Note: the stated SQLCipher 3.4.0 sits on top of SQLite 3.50.2 (a combination upstream never shipped): DrayTek ported the codec; version taken as stated

### libtomcrypt @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: error strings 'LibTomCrypt: Too short padding' (rtos+0x157f8f0), 'LibTomCrypt: Invalid signature EB structure', 'LibTomCrypt: Invalid signature PS (BT=01)'; no release stated

### lz4 @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: 'LZ4_compressHC compress error %d!!' (rtos+0x1406978), 'ovpn_lz4_decompress', 'Web file lz4 decompress fial'; the image itself and the DrayFS files are LZ4 raw blocks; no release stated

### lzo @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: ' lzo compression fail %d' (rtos+0x14108d0), '_FS_init: lzo decompress failed !!!' (rtos+0x1462474), OpenVPN 'comp-lzo' handling; no LZO library banner or release

### osip2 @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: source path '../../../osip2/osip_message_to_str.c' (rtos+0x15b3720) and GNU oSIP API names 'osip_dialog_reinvite_with_authentication' (rtos+0x1178aa8), 'osip_nist_execute', 'osip_message_parse'; no release stated

### gmp @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: GMP source names '../mpz/iset_ui.c' (rtos+0x154a358), '../mpn/divrem.c', '../mpz/powm.c' in the IKE code; no release stated

### openssh @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: OpenSSH compat.c peer list 'OpenSSH-2.0*,OpenSSH-2.1*,OpenSSH_2.1*,OpenSSH_2.2*' ... 'OpenSSH_3.2*,...,OpenSSH_3.5*' (rtos+0x14397b8) and 'kexdh_server: BN_new for shared_secret failed' (rtos+0x143a8b4) in the SSH server; old OpenSSH-derived code, no release of its own stated

### hostapd @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: hostapd RADIUS/EAP server function names 'hostapd_config_read_eap_user' (rtos+0x1185e84), 'radius_server_read_clients', 'eap_server_register_methods' (rtos+0x13a0e48), 'eap_peap_process_phase2', 'eap_sm_Policy_getNextMethod'; no release stated

### qca-wifi @ 10.4-2.4.3.1008.673  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: build path '.../drayos/wireless/drivers/qca11ac_10.4-2.4.3.1008.673/v2862.O/../qca-wifi/offload/wlan/lmac_offload_if/ol_if_ath.c' (rtos+0x1585a3c) and version string '10.4-2.4.3.1008.673' (rtos+0x15a7334) after 'Copyright (c) 2001-2007 Atheros Communications' (ath_dev, ath_dfs, ath_tx99)

### rtl8192cd @ 3.3  (third-party, static-embedded, confidence medium)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: build path '.../drayos/wireless/drivers/rtl8192cd_20150511-3.3/v2862.O/../OUTSRC/phydm_RaInfo.c' (rtos+0x1419d38); 'Realtek WLAN driver' + '2015-05-11-v12' (rtos+0x1411bd0/0x1411be4); rtl8192cd_* function names

### lantiq-dsl-cpe-api @ 4.16.6.5  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: '@(#)DSL CPE API V4.16.6.5' (rtos+0x152e368) beside 'Lantiq CPE API Driver version: %s'

### lantiq-dsl-cpe-control @ 4.16.6.5  (third-party, static-embedded, confidence medium)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: source path '../dsl_cpe_control-4.16.6.5/dsl_cpe_debug_dray.c' (rtos+0x153002c) and 'dsl_cpe_control' command table

### lantiq-drv-mei-cpe @ 1.4.8.5  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: '@(#)Lantiq (VRX) DSL CPE MEI driver, version 1.4.8.5' (rtos+0x117a310); 'MEI_DRV: ...' messages

### lantiq-drv-tapi @ 4.10.7.5  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: '@(#)TAPI, Version 4.10.7.5' (rtos+0x1394568) and source path '../drv_tapi_4_10_7_5/drv_tapi_stream.c' (rtos+0x155d848)

### lantiq-drv-vmmc @ 1.15.1.6  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: '@(#)Lantiq VMMC device driver, version 1.15.1.6' (rtos+0x1395a48), '../drv_vmmc_1_15_1_6/drv_vmmc_init.c' (rtos+0x155f230), '%s, (c) 2006-2014 Lantiq Deutschland GmbH'

### lantiq-gsw-switch-api @ 2.0.1  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: 'LTQ ETH SWITCH API, Version %s.' followed by '2.0.1' (rtos+0x14efb2d/0x14efb50); '../net/ethernet/lantiq/switch-api/ltq_ethsw_init.c'; 'LTQ ETH SWITCH API for GSWITCH Platform' + '2.0.1' (rtos+0x16f1560)

### lantiq-ppa @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: source paths '../net/lantiq_ppa/ppa_api/ppa_api_core.c' (rtos+0x14f7045), '../net/lantiq_ppa/platform/xrx330/...', 'PPA API --- failed in register_chrdev'; no release stated

### lantiq-deu @ 2.0.0  (third-party, static-embedded, confidence medium)
- Files: `v2862_std_39914.all#drayos-lz4(@0x5284)`
- Version basis: 'Lantiq DEU driver version %s ' followed by '2.0.0' (rtos+0x1500481/0x15004a4); '../crypto/lantiq_deu/ltqmips_aes.c'

### jquery @ 3.4.1  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayfs-lz4(@0xfc8474)/V2000/JS/jquery.min.js`
- Version basis: header '/*! jQuery v3.4.1 | (c) JS Foundation and other contributors | jquery.org/license */'

### jqplot @ 1.0.4r1121  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayfs-lz4(@0xfc8474)/V2000/jqplot/jqplot.min.js`, `v2862_std_39914.all#drayfs-lz4(@0xfc8474)/V2000/jqplot/p/`
- Version basis: header 'jqPlot  Pure JavaScript plotting plugin using jQuery  Version: 1.0.4r1121  Copyright (c) 2009-2011 Chris Leonello' in jqplot.min.js and the 30 plugin files under jqplot/p/

### excanvas @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `v2862_std_39914.all#drayfs-lz4(@0xfc8474)/V2000/jqplot/excanvas.min.js`
- Version basis: jqPlot-distributed excanvas.min.js: ExplorerCanvas code ('G_vmlCanvasManager') under a jqPlot header 'Version: @VERSION' (placeholder, no release)

### angularjs @ 1.2.32  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayfs-lz4(@0xfc8474)/V2000/JS/gettext.min.js`
- Version basis: minified AngularJS error URL 'http://errors.angularjs.org/1.2.32/' at the start of gettext.min.js (bundled with DrayTek's gettext code); no banner

### msdropdown @ 3.5.2  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayfs-lz4(@0xfc8474)/V2000/JS/jquery.dd.js`
- Version basis: 'msBeautify={version:{msDropdown:'3.5.2'},author:"Marghoob Suleman"' in jquery.dd.js

### normalize.css @ 3.0.0  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayfs-lz4(@0xfc8474)/V2000/CSS/simple-follow.css`
- Version basis: header '/*! normalize.css v3.0.0 | MIT License | git.io/normalize */'

### javascript-infovis-toolkit @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `v2862_std_39914.all#drayfs-lz4(@0xfc8474)/V2000/JS/jit-yc.jar`
- Version basis: jit-yc.jar is a (YUI-compressed) JavaScript file, not a jar: banner 'Copyright (c) 2011 Sencha Inc. - Author: Nicolas Garcia Belmonte (http://philogb.github.com/)' and the '$jit' namespace; no release stated

### properjavardp @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayfs-lz4(@0xfc8474)/V2000/rdp.jar`
- Version basis: rdp.jar (DrayTek-signed applet): 109 classes 'com/elusiva/rdp/...', Main-Class com.elusiva.rdp.Rdesktop, strings 'properJavaRDP', 'Java RDP version '; release only formed at run time

### log4j @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayfs-lz4(@0xfc8474)/V2000/rdp.jar`
- Version basis: 94 classes under org/apache/log4j/ (LogManager, PropertyConfigurator, ...) inside rdp.jar, used by properJavaRDP ('--log4j_config=FILE'); log4j 1.x API, no release stated (no pom.properties)

### java-getopt @ 1.0.11  (third-party, static-embedded, confidence medium)
- Files: `v2862_std_39914.all#drayfs-lz4(@0xfc8474)/V2000/rdp.jar`
- Version basis: gnu/getopt/ in rdp.jar with README 'This is a Java port of the GNU getopt functions' and ChangeLog whose newest entry is 'For release 1.0.11 (2005/02/19)'

### tightvnc-java-viewer @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `v2862_std_39914.all#drayfs-lz4(@0xfc8474)/V2000/vnc.jar`
- Version basis: vnc.jar: classes VncViewer, RfbProto, VncCanvas with strings 'TightVNC Options', 'TightVNC Clipboard', 'Enabling TightVNC protocol extensions'; no release stated
