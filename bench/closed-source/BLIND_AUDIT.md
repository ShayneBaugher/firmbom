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

## Second round: what firmbom then reported beyond the reference

The firmbom changes above made it report further components on the other images. Each was re-checked in the image before it was added (ADJUDICATION.md):

- **asus-rt-ac68u:** protobuf-c 1.0.2 in usr/sbin/dcd, and a second static protobuf-c in bin/booster that states no release; Boost 1.69.0 in usr/sbin/ookla (Boost.Regex's `re_detail_106900`); a static bzip2 1.0.6 in usr/lib/libasusnatnl.so; Paul Johnston's md5.js 1.1 in www/md5.js.
- **netgear-r7000:** Boost 1.69.0 in usr/sbin/ookla; l7-filter in the l7_filter.ko QoS module.
- **mikrotik-ros-mipsbe:** md5.js 1.1 in the hotspot pages.

The reference is now 755 third-party components. The `blind3` scans find 755/755 with every version exact and no vendor file uncovered. The 29 remaining false identities are all ESP-IDF's internal modules on esp-at-c3, which are still waiting on a decision about how to report them.

Four false identities were fixed along the way, not by changing the reference:

- a versionless Boost read from compiled-in templates beside a versioned Boost in the same files;
- lld2d's mapper client usr/sbin/lld2c, which now joins lld2d 1.2;
- a partial libtasn1 fingerprint on Debian's libksba.so.
