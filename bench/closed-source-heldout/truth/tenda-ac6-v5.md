# Ground truth: tenda-ac6-v5

- Product: Tenda AC6 v5.0 router (eCos, Realtek RTL8197F)
- Layout: RTK0 container (Realtek 'cs6c' segment header at 0x1c), 5.47 MB LZMA stream at 0x2834 (props 5d, dict 0x800000) holding a single MIPS eCos image (kernel, apps and the web UI in one blob; no filesystem, no Linux).

Summary: 7 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### tenda-ac6v5-firmware @ V02.03.01.109  (vendor, image, confidence high)
- Files: `US_AC6V5.0re_V02.03.01.109_multi_TDE01.bin#rtk0-lzma(@0x2834)`
- Version basis: strings 'V02.03.01.109', 'hard version:%s' / 'soft version:%s' in the decompressed image; build path /home/work/workspace/ECOSV2.0_11AC_TRUNK/userSpace/prod/...

### ecos @ 3.0  (third-party, static-embedded, confidence high)
- Files: `US_AC6V5.0re_V02.03.01.109_multi_TDE01.bin#rtk0-lzma(@0x2834)`
- Version basis: build paths '.../ecos-work/../ecos-3.0/packages/net/bsd_tcpip/v3_0/src/...' and 'ecos-3.0/packages/devs/eth/rltk/...'; 'eCos Release: %d.%d.%d' format string

### openssl @ 0.9.8b  (third-party, static-embedded, confidence high)
- Files: `US_AC6V5.0re_V02.03.01.109_multi_TDE01.bin#rtk0-lzma(@0x2834)`
- Version basis: 'Big Number part of OpenSSL 0.9.8b-fips 04 May 2006' (and DH, SHA1, SHA-256, MD4, DES, libdes variants)

### inadyn @ 1.96.2  (third-party, static-embedded, confidence high)
- Files: `US_AC6V5.0re_V02.03.01.109_multi_TDE01.bin#rtk0-lzma(@0x2834)`
- Version basis: 'User-Agent: inadyn/1.96.2 inarcis2002@hotpop.com' (DDNS client)

### respond.js @ 1.4.2  (third-party, static-embedded, confidence high)
- Files: `US_AC6V5.0re_V02.03.01.109_multi_TDE01.bin#rtk0-lzma(@0x2834)`
- Version basis: web asset header '/*! Respond.js v1.4.2: min/max-width media query polyfill * Copyright 2013 Scott Jehl'

### html5shiv @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `US_AC6V5.0re_V02.03.01.109_multi_TDE01.bin#rtk0-lzma(@0x2834)`
- Version basis: web asset reference './js/libs/html5shiv.min.js' and minified body ('_html5shiv'); no version in the minified file

### goahead @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `US_AC6V5.0re_V02.03.01.109_multi_TDE01.bin#rtk0-lzma(@0x2834)`
- Version basis: HTTP header string 'GoAhead-Webs' (embedded web server); no release stated

### cjson @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `US_AC6V5.0re_V02.03.01.109_multi_TDE01.bin#rtk0-lzma(@0x2834)`
- Version basis: source path '.../app_parse/src/cjson_wan.c' and 'cJSON_Ext.c', cJSON API names; no release stated
