# reolink-rlc510a: sorting of firmbom's errors (held-out set 4, h4-main run)

Inputs: score.json `reolink-rlc510a` (8 false identities, 2 wrong versions, 0 unsupported), firmbom
`ho2-runs\h4-main\reolink-rlc510a\sbom.cdx.json`, truth `reolink-rlc510a.cdx.json`/`.md`, image `x\root` (rootfs with the
app squashfs at `mnt/app`). Paths below are relative to `x\root`. Offsets are file offsets.

| List | Item | Category | Truth entry | Evidence |
|---|---|---|---|---|
| false | kmod-wlan@v5.12.1-12-g21bffd1.20201116_beta | naming | rtl88x2cu @ 5.12.1 (missed) | `lib/modules/wifi/wifi_8812ko/wlan.ko` modinfo `version=v5.12.1-12-g21bffd1.20201116_beta`, `author=Realtek Semiconductor Corp.`. The build paths `/home/d/wifi/rtl88x2CU_WiFi_linux_v5.12.1-14-ge3f808d.20201214_.../core/rtw_cmd.c` start at 0x10a90d. firmbom named the driver after the generic module name `wlan` (from name=wlan), so it did not match the truth rtl88x2cu, which is counted as missed. The version is correct: 5.12.1 plus a git describe suffix. Deriving the name from the source path or description (rtl88x2cu, "Realtek Wireless Lan Driver") would match. |
| false | mbedtls@- | firmbom-error | (mbedtls @ 2.28.9 already matched on lib/libmbed*.so) | The occurrence is `mnt/app/libbchpc.so`. All 72 `mbedtls_*` names in its dynsym are **undefined** (imports such as mbedtls_ssl_init and mbedtls_ctr_drbg_seed); the only defined one is the source name `hpc_mbedtls.cpp`. Its NEEDED list is libstdc++, libgcc_s and libc; the symbols resolve at run time from the process's libmbedtls. The signature `mbedtls` (markers `mbedtls_`, `mbedtls_ssl_handshake`) fired on imported symbol names, not on embedded code. This is both a wrong identity location and a versionless twin of the real mbedtls. |
| false | lz4@1.9.3 | truth-gap | (none) | lz4 is statically linked in the vendor binaries `mnt/app/device` and `mnt/app/router`. NEEDED has no liblz4, there is no liblz4 on disk, and there are no lz4 dynsyms (the binaries are stripped). Evidence: LZ4_VERSION_STRING '1.9.3' sits next to the LZ4 decompress offset tables (device @0x29100c, router @0xab518), and vendor code calls the lz4frame API (`can't create LZ4F context : %s` in device @0x26d423, router @0xa4590 and recorder @0x57d26). The truth should add lz4 1.9.3, files mnt/app/device and mnt/app/router, and mnt/app/recorder if confirmed. firmbom's `embedded_in = libhal` is an odd label but the occurrences are right. |
| false | ntpclient@- | truth-gap | (none) | ntpclient code (Larry Doolittle's ntpclient.c and phaselock.c) is statically in `mnt/app/device`: `LI=%d  VN=%d  Mode=%d  Stratum=%d  Poll=%d  Precision=%d` @0x28e5aa, ` day   second     elapsed    stall     skew  dispersion  freq` @0x28e6fd, `Ooops.  pack_len=%d`, `find_shift %f %f -> %f` @0x28e79a, `found maxseg vs. save_min inconsistency` @0x28e8a0. The image states no version. The truth should add ntpclient @ not stated, file mnt/app/device. |
| false | zbar@- | truth-gap | (none) | The ZBar library is statically in `mnt/app/device` (no libzbar in NEEDED or on disk). Evidence: `_zbar_get_error_code`/`_zbar_error_string` @0x28ef68, `zbar/refcnt.h` and the symbology names `EAN-13 ... QR-Code CODE-128` @0x28eff0 to 0x28f06c, `zbar/image.c` and `zbar_symbol_xml` @0x28f108, `zbar barcode reader` @0x28f414. The caller is the vendor's `modules/qrcode/src/qrcode.cpp` (QR-code setup). The image states no version. The truth should add zbar @ not stated, file mnt/app/device. |
| false | mediatek-wifi_ram_code_mt7663-firmware@7663mp1827 | naming | mt7663-firmware @ not stated (missed) | `lib/firmware/WIFI_RAM_CODE_MT7663.bin` has the build tag `t-neptune-mp-mt7663.mp-1827-GEN4M_MT7663_PC-20210611152101` @0x6c0c8 and the header `7663mp1827` + `20210611152342` @0x6c1bb. firmbom names it `mediatek-wifi_ram_code_mt7663-firmware`, so it does not match the truth's `mt7663-firmware` (no alias). Its "version" 7663mp1827 is a branch/build tag, which the truth deliberately treats as no release; if the names matched, the scorer would list it as unsupported_version. The naming scheme is firmbom-side: family + file stem. |
| false | normalize.css@3.0.1 | naming | bootstrap @ 4.6.1 (part of it) | The banner `normalize.css v3.0.1` is inside `mnt/app/www/css/bootstrap.min.css` (Bootstrap v3.2.0 CSS). The truth's bootstrap entry records it ("with normalize.css v3.0.1") as part of bootstrap. firmbom set `embedded_in = bootstrap` but not `part_of`, so the scorer's part rule does not apply. |
| false | sizzle@2.3.6 | naming | jquery @ 3.6.0 (part of it) | The banner `Sizzle CSS Selector Engine v2.3.6` is inside `mnt/app/www/js/chunk-vendors.f6c21088.js`, inside the jQuery 3.6.0 build. The truth's jquery entry says "includes Sizzle 2.3.6". firmbom gave `embedded_in = chunk-vendors...js`, not `part_of = jquery`. |
| wrong_version | pcre@8.20 -> pcre@- | version-unread | pcre 8.20 | **The image states it in the nginx binary:** configure arguments in `mnt/app/nginx` @0x8a867 `--with-pcre=/home/lzq/nginx_all/nginx_20220602_v5/thirdParty/pcre-8.20/`. firmbom's code fingerprint narrowed to a single wrong candidate, 8.12 (`possible_versions = 8.12`, margin 0.17). It withheld that version, which was correct, but it does not read the nginx `--with-pcre=` path, and it does not read `--with-zlib=.../zlib-1.2.8` either (zlib already matched by its banner). |
| wrong_version | live555@2022.10.01 -> liblive555@- | version-unread (and naming) | live555 2022.10.01 | **The binary states it:** `lib/liblive555.so` @0x507c6 has '2022.10.01' (LIVEMEDIA_LIBRARY_VERSION_STRING) next to `BC Streaming Media v20221001`. firmbom has no live555 identification. It emitted the file as an unattributed group named `liblive555` (confidence 0.04), and the scorer paired it through the truth file list. |

## Counts

| Category | false | wrong_version | Total |
|---|---|---|---|
| firmbom-error | 1 (mbedtls@- from imports) | 0 | 1 |
| truth-gap | 3 (lz4, ntpclient, zbar) | 0 | 3 |
| naming | 4 (kmod-wlan, mediatek mt7663 fw, normalize.css, sizzle) | 0 (live555 also has a naming side) | 4 |
| duplicate | 0 (mbedtls@- is also a versionless twin; counted as firmbom-error) | 0 | 0 |
| version-unread | - | 2 (pcre: nginx configure path; live555: version string in liblive555.so) | 2 |
| vendor / unclear | 0 | 0 | 0 |

## firmbom-error patterns that look general (most important first)

1. **Signatures fire on imported symbol names.** The mbedtls signature matched libbchpc.so, whose `mbedtls_*` symbols
   are all undefined dynsyms. Any marker that is an API symbol name should count only when it is a defined symbol, or
   when it is in .rodata or .text and not .dynstr. Every image with a vendor library that calls a shared library would
   hit this.
2. **Kernel modules and firmware blobs are named after generic file or module names.** `wlan.ko` became kmod-wlan
   (in this image there are two different `wlan.ko` files, Realtek and MediaTek), and the MT7663 RAM code became
   `mediatek-wifi_ram_code_mt7663-firmware`. The project name is in the bytes: rtl88x2CU in source paths, "Realtek
   Wireless Lan Driver"; mt7663 in the build tag. Prefer those, and emit a branch or build tag as a version only when
   it is a release. This pattern caused two missed truth entries here.
3. **Bundled sub-libraries are emitted as separate identities without `part_of`.** Examples are Sizzle inside jQuery
   and normalize.css inside the Bootstrap CSS. firmbom already records `embedded_in`; it should set `part_of` to the
   host library when the host is a known component that ships the sub-library (jQuery always includes Sizzle;
   Bootstrap 3 CSS always includes normalize.css).
4. **Build-configuration strings in binaries are not read for embedded-library versions.** nginx's embedded configure
   line names `pcre-8.20` and `zlib-1.2.8` source directories. Other images with nginx or lighttpd built with
   `--with-pcre=`, `--with-zlib=` or `--with-openssl=` would hit this.
5. **No live555 identification.** liblive555.so carries a release string and LiveMedia source paths, but firmbom has
   only an unattributed group. This is a signature gap for a common camera component.

Not firmbom errors: lz4 1.9.3, ntpclient and zbar are all really statically linked in the vendor's `device` binary
(lz4 also in router). The truth should add them.
