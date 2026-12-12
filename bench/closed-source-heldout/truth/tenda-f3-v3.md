# Ground truth: tenda-f3-v3

- Product: Tenda F3 v3.0 router (eCos, Realtek)
- Layout: RTK0 container, 2.79 MB LZMA stream at 0x2834 holding one MIPS eCos image (no IPv6 daemons, no cJSON in this build).

Summary: 6 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### tenda-f3v3-firmware @ V12.01.01.55  (vendor, image, confidence high)
- Files: `US_F3V3.0re_V12.01.01.55_multi_TDE01.bin#rtk0-lzma(@0x2834)`
- Version basis: string 'softWare ... V12.01.01.55 ... multi ... softVersion' in the web handler data; build path /home/work/workspace/ECOSV2.0_RTK_F3_multi/...

### ecos @ 3.0  (third-party, static-embedded, confidence high)
- Files: `US_F3V3.0re_V12.01.01.55_multi_TDE01.bin#rtk0-lzma(@0x2834)`
- Version basis: build paths '.../ecos-work/../ecos-3.0/packages/devs/eth/rltk/819x/switch/v3_0/src/swNic_poll.c'; 'eCos Release: %d.%d.%d'

### openssl @ 0.9.8b  (third-party, static-embedded, confidence high)
- Files: `US_F3V3.0re_V12.01.01.55_multi_TDE01.bin#rtk0-lzma(@0x2834)`
- Version basis: 'Big Number part of OpenSSL 0.9.8b-fips 04 May 2006' (and SHA1, SHA-256, MD4, DES, libdes)

### inadyn @ 1.96.2  (third-party, static-embedded, confidence high)
- Files: `US_F3V3.0re_V12.01.01.55_multi_TDE01.bin#rtk0-lzma(@0x2834)`
- Version basis: 'User-Agent: inadyn/1.96.2 inarcis2002@hotpop.com'

### respond.js @ 1.4.2  (third-party, static-embedded, confidence high)
- Files: `US_F3V3.0re_V12.01.01.55_multi_TDE01.bin#rtk0-lzma(@0x2834)`
- Version basis: '/*! Respond.js v1.4.2: min/max-width media query polyfill * Copyright 2013 Scott Jehl'

### html5shiv @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `US_F3V3.0re_V12.01.01.55_multi_TDE01.bin#rtk0-lzma(@0x2834)`
- Version basis: web asset './js/libs/html5shiv.min.js'; no version in the minified file

### goahead @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `US_F3V3.0re_V12.01.01.55_multi_TDE01.bin#rtk0-lzma(@0x2834)`
- Version basis: HTTP header string 'GoAhead-Webs'; no release stated
