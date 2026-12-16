# Held-out set 4: truth notes after scanning

Truth gaps and corrections found after firmbom was run, with the image evidence. While the set is held-out, gaps are
recorded here and NOT applied to the truth files. The per-item evidence (file, offset, string) is in `sort/<image>.md`.

## Truth gaps (component present in the image, missing from the truth)

- **advantech-icr320x**: json-c, statically linked in the vendor's usr/bin/cbox ("json-c aborts with error: %s"
  @0x7d580; no json-c library on disk). libmnl, statically linked in sbin/ip and sbin/tc (55 mnl_* names in
  their dynamic string tables; they link only libdl and libc). The assessor's "no mnl_* code in any ELF" was wrong.
- **reolink-rlc510a**: lz4 1.9.3, ntpclient and zbar, statically linked in the vendor's mnt/app/device (lz4 also
  in router, "1.9.3" beside its tables).
- **trendnet-tew827dru**: inside the UPX-packed usr/trl-client/trl-client (LZMA, 5 blocks; unpacked independently
  with the standard library): OpenSSL 1.0.2p ("OpenSSL 1.0.2p  14 Aug 2018"), curl 7.61.0 ("libcurl/7.61.0"),
  zlib 1.2.11 ("inflate 1.2.11"), c-ares 1.14.0. Also jquery-ui 1.8.16
  (usr/share/transmission/web/javascript/jquery/jqueryui-1.8.16.min.js) and netfilter layer7 2.21 (xt_layer7.ko
  `version=2.21`).
- **wago-pfc-750-8x0x**: nanopb in libsparkplug_b.so; protobuf-c 1.3.3 bundled in usr/bin/sudo (@0x98684, beside
  "protobuf-c.c"); zlib copied into pppdump. Versions: bash is 4.4.23 in the binary ("Bash version 4.4.23(1)";
  4.4.18 is the opkg package version); ncurses states 6.2.20200212 (should be a version alternative of 6.2).
- **terramaster-f2-210** (56 false IDs + 3 versions; see sort/terramaster-f2-210.md):
  - usr/sbin/dgconsole is frpc 0.30.0 renamed (Go buildinfo `path github.com/fatedier/frp/cmd/frpc` @0x4fd3c4,
    "frp0.30.0" @0x4e1a25), with its 21 Go modules.
  - Bundled copies: Heimdal and ldb in Samba, PCRE in GLib, expat 2.1.0 in Python, zlib 1.2.3 in the wininst-*.exe
    stubs, libev in libverto, Oniguruma 6.3.0 in PHP, linenoise and lua-cjson 2.1.0 in redis.
  - Web libraries named in the assessor notes but not listed: normalize.css, Sizzle, jquery-mousewheel 3.1.3,
    underscore 1.3.3, swfobject 2.2, vue-i18n 8.6.0, is-buffer, swiper 4.4.2, excanvas.
  - In the parts the truth left out: dropbear 2015.67, libtirpc 0.2.3 and hdparm 9.48 in the tmp/firmware_*.img
    initramfs; mnt/bootdev/php7-all.tar is not a pure repeat of the root (its nginx has nginx-rtmp-module and its
    vue.min.js is 2.6.11).
  - sbin/nasips (UPX) holds go-sqlite3 v1.10.0 and SQLite 3.25.2 per firmbom's unpacking: NOT re-checked
    independently (no UPX unpacker in the lane), so not a confirmed gap.
  - Versions: nut is 2.7.4 (libupsclient.pc), zlog 1.2.12 (libzlog.so.1.2), email 3.2.3-git (usr/bin/email).
  - Aliases the truth lacks: gst-plugins-base's list stops after 8 of its gst1-*-rtk / libgst1*-rtk packages;
    ffmpeg needs libavformat, linux-backports needs compat.

None of these is applied while the set is held-out.
