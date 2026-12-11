# Independent audit of the reference (2026-12-10)

The truth files were built by the same agent that tuned firmbom on them. To measure that bias, a second assessor built truth for three images **blind**: it never saw the reference or firmbom output, and froze its files (SHA-256) before opening the reference. Its files are kept outside the repository; this note and the entries in ADJUDICATION.md record what changed.

| image | blind | reference | matched | same version on matched |
|---|---|---|---|---|
| tplink-wr841n-v14 | 27 | 29 | 25 | 22 / 25 |
| dlink-dir859 | 46 | 42 | 36 | 31 / 36 |
| dlink-dcs932l | 22 | 22 | 18 | 12 / 18 |

No two stated versions disagreed. Every version difference was the reference stating a release that the blind side left empty. Each of those was re-checked in the image and the reference held: short version strings, a 3-character release beside its format, a DWARF build path, a `%d` constant. The reference also held on every component the blind side missed: U-Boot 1.1.3, noip2 2.1.3, nsbbox applets, normalize.css, linux-uvc r209 and others.

## Accepted (re-checked in the image, then added through adjudicate.py)

- **dlink-dir859, web assets, all from the file headers:** jquery-cookie 1.4.1, jquery-ui-touch-punch 0.2.2, stylish-select 0.4.9, jquery-selectbox 0.2, jsaes 0.1, paj-md5 2.2 (md5.js and hmac_md5.js), json2 2011-10-19. RGraph and ExplorerCanvas state no release. jquery.ui.selectable.js joined jquery-ui 1.10.4.
- **dlink-dir859, l7-filter:** the xt_layer7 match is built into the kernel, the iptables-multi binary carries the layer7 extension, and the pattern files are in etc/l7-protocols/.
- **dlink-dcs932l, statically linked libraries.** Both were confirmed as defined symbols in .dynsym, with no shared library of either in the image.
  - libxml (early 1.x-era API, vendor `_R` variants) in sbin/ucp and sbin/udev.
  - MatrixSSL (185 matrixSsl/ps symbols) in bin/alphapd.
- **tplink-wr841n-v14:** crypto-js, which states no release.
- **EEPROM calibration blobs** (etc/MT7628_*.bin, etc_ro/wlan/RT5350_*.bin) were added as files of the Wi-Fi driver that loads them, not as components of their own.

## Rejected

- **libevent in mydlink/signalc.** It has libevent's API names (event_base_new, bufferevent_*), but its internals are a vendor layer: event_internal_pool_*, event_pkt_*, bufferevent_internal_evbuffer_*. It also has none of libevent's backends, evmap or log strings.
- **ALSA 1.0.14rc3** in the DCS-932L kernel. This is the in-tree ALSA of Linux 2.6.21 and belongs to the linux component. The bench lists only out-of-tree kernel code separately.
- **mt_wifi "4.1.0.0" as weak evidence.** RTMPAPQueryInformation loads the string (relocation `$LC133` at +0x2bc to .rodata.str1.4+0xbd0 = "4.1.0.0") for strlen, then snprintf(…, "%s", …): it is the driver-version query. The version and its high confidence stand.

Effect on the score: the reference grew from 735 to 748 third-party components. Before the matching firmbom changes, the r8 scans found 735/748 (the 13 additions missed). Versions stayed exact, with no false IDs and no vendor files uncovered.
