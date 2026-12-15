# Held-out set 2: notes

Truth changes after scanning: none.

## Truth gaps found after scanning (2026-12-14, not applied)

The set became tuned-on on 2026-12-14 (see README). These were found while fixing its misses. Each was checked
against the image bytes. They are recorded here and not yet applied to the truth files; applying one needs
`adjudicate.py` with the image evidence.

- fritzbox-7590: vue 2.6.12 and vuex 3.1.1 (licence banners in `vendor.js.LICENSE.txt`, code in `vendor.js`);
  vue-router 3.0.6; chart.js 4.4.4, @kurkle/color 0.3.2, paj-md5 2.2 (banners in the files); nanopb in
  `libbb.so`/`bbpd` (`pb_*` symbols, "invalid wire_type"); cJSON built into `udpst`; jansson built into
  `psupportd` (`jsonp_*`, "maximum parsing depth reached"); drv_dsl_cpe_api.ko ("@(#)DSL CPE API V4.21.6.4-pd1")
  and drv_mei_cpe.ko ("MEI driver, version 1.9.3.1").
- asustor-adm: react-is 16.13.1 (licence banner), sizzle 1.0 (bundled in Prototype 1.7), gson 2.1
  (`ARC.jar/libs/gson-2.1.jar`). libwebsockets: the library states 4.5.8; the truth's 4.5 is the build directory.
- draytek-vigor2862: openssl 0.9.7m (five "OpenSSL 0.9.7m" strings) and zlib 1.1.3 ("inflate 1.1.3 Copyright")
  inside DraySSLTunnel.exe; javascript-infovis-toolkit states `$jit.version="2.0.1"` (truth: not stated). The
  DraySSLTunnel and driver-installer entries are DrayTek's own Windows programs (vendor class).

- draytek-vigor2862, likely truth error: libtomcrypt rests on 'LibTomCrypt: Too short padding' and the EB/PS
  signature messages, which hostap's internal TLS (src/tls/pkcs1.c) also carries; DrayOS ships hostapd. The rule
  that read them was removed after it named hostap code in dlink-dir859's libwpa_common.so.
