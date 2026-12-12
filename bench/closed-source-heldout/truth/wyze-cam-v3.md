# Ground truth: wyze-cam-v3

- Product: Wyze Cam v3 firmware 4.36.11.8391 (Ingenic T31, Linux 3.10.14, uClibc)
- Layout: jz_fw header (0x40) / uImage LZMA kernel at 0x40 (Linux 3.10.14__isvp_swan_1.0__) / squashfs xz at 0x1f0040 (system root: busybox, uClibc, thirdlib/) / squashfs xz at 0x5c0040 (app: iCamera, drivers, libwyze*). Paths below are 'squashfs(@offset)/path'.

Summary: 17 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### wyze-cam-v3-app @ 4.36.11.8391  (vendor, program, confidence high)
- Files: `demo_wcv3.bin#squashfs(@0x5c0040)/bin`, `demo_wcv3.bin#squashfs(@0x5c0040)/lib`, `demo_wcv3.bin#squashfs(@0x5c0040)/init`, `demo_wcv3.bin#squashfs(@0x5c0040)/etc`
- Version basis: app.ver 'appver=4.36.11.8391' (bin/app.ver and usr/app.ver), gitsha e2e7033dbd; vendor binaries iCamera, sinker, iotclient, assis, libwyze*.so

### linux @ 3.10.14  (third-party, image, confidence high)
- Files: `demo_wcv3.bin#kernel-lzma(@0x80)`, `demo_wcv3.bin#squashfs(@0x5c0040)/driver`, `demo_wcv3.bin#squashfs(@0x1f0040)/lib/modules`
- Version basis: 'Linux version 3.10.14__isvp_swan_1.0__ (...gcc version 4.7.2 (Ingenic r2.3.3 2016.12))' in the decompressed kernel; modules directory lib/modules/3.10.14__isvp_swan_1.0__

### busybox @ 1.34.1  (third-party, program, confidence high)
- Files: `demo_wcv3.bin#squashfs(@0x1f0040)/bin/busybox`
- Version basis: 'BusyBox v1.34.1 (2022-10-13 21:36:53 PDT)' in bin/busybox (applets as symlinks)

### uclibc @ 0.9.33.2  (third-party, shared-lib, confidence high)
- Files: `demo_wcv3.bin#squashfs(@0x1f0040)/lib/libuClibc-0.9.33.2.so`, `demo_wcv3.bin#squashfs(@0x1f0040)/lib/ld-uClibc-0.9.33.2.so`
- Version basis: library file names lib*-0.9.33.2.so (SONAME libc.so.0)

### wpa_supplicant @ 2.10  (third-party, program, confidence high)
- Files: `demo_wcv3.bin#squashfs(@0x1f0040)/bin/wpa_supplicant`, `demo_wcv3.bin#squashfs(@0x1f0040)/bin/wpa_cli`
- Version basis: 'wpa_supplicant v2.10' in bin/wpa_supplicant

### iperf @ 2.0.2  (third-party, program, confidence high)
- Files: `demo_wcv3.bin#squashfs(@0x1f0040)/usr/bin/iperf`
- Version basis: 'iperf version 2.0.2 (03 May 2005) pthreads'

### curl @ 7.85.0  (third-party, shared-lib, confidence high)
- Files: `demo_wcv3.bin#squashfs(@0x1f0040)/thirdlib/libcurl.so.4.8.0`
- Version basis: 'libcurl/7.85.0' in thirdlib/libcurl.so.4.8.0

### openssl @ 1.1.1g  (third-party, shared-lib, confidence high)
- Files: `demo_wcv3.bin#squashfs(@0x1f0040)/thirdlib/libcrypto.so.1.1`, `demo_wcv3.bin#squashfs(@0x1f0040)/thirdlib/libssl.so.1.1`
- Version basis: 'OpenSSL 1.1.1g  21 Apr 2020' in thirdlib/libcrypto.so.1.1

### libnl @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `demo_wcv3.bin#squashfs(@0x1f0040)/thirdlib/libnl-3.so.200.21.0`, `demo_wcv3.bin#squashfs(@0x1f0040)/thirdlib/libnl-genl-3.so.200.21.0`
- Version basis: SONAME libnl-3.so.200 / libnl-genl-3.so.200; symbol versions up to libnl_3_2_26, release not stated

### gcc @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `demo_wcv3.bin#squashfs(@0x1f0040)/lib/libstdc++.so.6.0.17`, `demo_wcv3.bin#squashfs(@0x1f0040)/lib/libgcc_s.so.1`
- Version basis: libstdc++.so.6.0.17 (GLIBCXX_3.4.17) and libgcc_s.so.1 runtime of the Ingenic gcc 4.7.2 toolchain; no release string in the libs

### exfat-nofuse @ 1.2.9  (third-party, kernel-module, confidence medium)
- Files: `demo_wcv3.bin#squashfs(@0x5c0040)/driver/exfat.ko`
- Version basis: modinfo version '1.2.9', source path '.../platform_t31_sdk/driver/exfat-nofuse/exfat_blkdev.c'

### exfat-utils @ 1.3.0  (third-party, program, confidence medium)
- Files: `demo_wcv3.bin#squashfs(@0x5c0040)/bin/mkexfatfs`, `demo_wcv3.bin#squashfs(@0x5c0040)/bin/mkfs.exfat`
- Version basis: mkexfatfs: 'Copyright (C) 2011-2018  Andrew Nayenko' and '1.3.0'

### rtl8189ftv @ 4.3.24.7_21113.20170208  (third-party, kernel-module, confidence high)
- Files: `demo_wcv3.bin#squashfs(@0x5c0040)/driver/rtl8189ftv.ko`
- Version basis: module string 'v4.3.24.7_21113.20170208.nova.1.02' (Realtek RTL8189FTV Wi-Fi driver)

### atbm603x @ not stated in image  (third-party, kernel-module, confidence medium)
- Files: `demo_wcv3.bin#squashfs(@0x5c0040)/driver/atbm603x_wifi_sdio.ko`
- Version basis: Altobeam ATBM603x Wi-Fi SDIO driver module (symbols atbm_ioctl_*); no version string

### cjson @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `demo_wcv3.bin#squashfs(@0x5c0040)/lib/libcjson.so.1`, `demo_wcv3.bin#squashfs(@0x5c0040)/lib/libcjson.so`
- Version basis: libcjson.so.1 exporting cJSON_Version; no release string readable

### amazon-kinesis-video-streams-producer-c @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `demo_wcv3.bin#squashfs(@0x5c0040)/lib/libcproducer.so`
- Version basis: build path '/home/runner/work/wyzecam-rootfs/.../producer-c/src/producer-c/src/source/CallbacksProvider.c'; amazonaws.com endpoints

### webrtc-audio-processing @ not stated in image  (third-party, shared-lib, confidence medium)
- Files: `demo_wcv3.bin#squashfs(@0x5c0040)/lib/libaudioProcess.so`
- Version basis: symbols _ZN6webrtc19AudioProcessingImpl..., EchoCancellationImpl::get_aec_version

### alsa-lib @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `demo_wcv3.bin#squashfs(@0x5c0040)/lib/alsa`, `demo_wcv3.bin#squashfs(@0x5c0040)/bin/audiocardprocess`
- Version basis: alsa-lib configuration tree lib/alsa/{alsa.conf,cards,pcm} and 'ctl_ext: Plugin version mismatch' in audiocardprocess; release not stated
