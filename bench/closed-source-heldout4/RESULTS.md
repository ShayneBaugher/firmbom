# Held-out set 4: results

## After the bulletproof round (TUNED-ON, not a held-out measure)

`detect/bulletproof` 076c5928: 551/603 third-party found (was 530), version errors 16 (was 81), false identities 300
(was 235). The false-identity rise is a scorer artefact: about 164 WAGO vendor packages are now read from the opkg
database and the truth lumps them into one vendor component; real third-party false names on WAGO fell from 15 to 6.
Per image: keba 5/5, nabucasa 3/4, reolink 29/44, terramaster 220/230, trendnet 86/101, advantech 66/73, wago 142/146.

## First run (held-out measure)

firmbom at main 2865b3b3 (the commit that added this truth; no firmbom code changed since 16350891), scanned
2026-12-16 with no known-file packs, `-f all`, at Idle priority. Every scan exited 4 (incomplete: unidentified
bytes left), which is expected.

| image | recall | version | false IDs | vendor files covered |
|---|---|---|---|---|
| advantech-icr320x | 66/73 (90%) | 76% | 6 | 87% |
| keba-kecontact-p30c | 0/5 (0%) | 100% | 0 | 100% |
| nabucasa-zbt2 | 1/4 (25%) | 100% | 0 | 0% |
| reolink-rlc510a | 27/44 (61%) | 93% | 8 | 2% |
| terramaster-f2-210 | 218/230 (95%) | 91% | 146 | 85% |
| trendnet-tew827dru | 83/101 (82%) | 95% | 60 | 84% |
| wago-pfc-750-8x0x | 135/146 (92%) | 71% | 15 | 90% |
| **total** | **530/603 (87.9%)** | 81 version errors | 235 | 67/215 vendor files uncovered |

For comparison, held-out set 3's first run was 357/432 (82.6%).

Reading:
- The Linux images with a package database (TerraMaster, WAGO, TRENDnet, Advantech's licence files) are found at
  82-95%. Their version errors (WAGO 71%, Advantech 76%) and false identities (TerraMaster 146, TRENDnet 60) are
  not yet sorted into firmbom errors and truth gaps; set 3's 256 turned out mostly vendor packages and truth gaps.
- The two microcontroller images are where firmbom is weakest: KEBA's FreeRTOS/lwIP/nanopb/micro-ecc/TivaWare and
  the ZBT-2's EmberZNet/RAIL/Mbed TLS are almost all missed (1 of 9).
- Reolink: 27/44, and its vendor files are 2% covered (the SigmaStar SDK and the .pak container).

### The errors by cause (sorted 2026-12-16, read-only: nothing changed)

Every false identity and version error was checked against the image bytes (`sort/<image>.md`, one row per item
with file, offset and string). The two MCU images have none.

False identities (235):

| cause | advantech | reolink | terramaster | trendnet | wago | total |
|---|---|---|---|---|---|---|
| truth gap (really in the image) | 2 | 3 | 56 | 6 | 3 | **70** |
| naming / grouping (same thing, other name) | 0 | 4 | 33 | 31 | 2 | **70** |
| duplicate of a matched component | 4 | 0 | 29 | 2 | 4 | **39** |
| vendor's own package | 0 | 0 | 14 | 21 | 0 | **35** |
| **firmbom error** | 0 | 1 | 14 | 0 | 6 | **21** |

Version errors (81: 72 wrong, 9 unsupported):

| cause | total |
|---|---|
| version unread: found, but no version given although the image states one | **66** |
| firmbom error (wrong version) | **9** |
| truth gap (the image states another version) | 5 |
| naming | 1 |

So of 235 false identities, 21 (9%) are firmbom naming something that is not there; 140 are the same thing under
another name or a second copy, 35 vendor packages, 70 real third-party code the truth lacks. The real version
problem is unread versions (66), not wrong ones (9).

Patterns behind them, most items first (general, not image-specific):

1. **Versions not read** (66): the opkg database at PTXdist's `usr/share/opkg/status` (named in etc/opkg/opkg.conf;
   22 WAGO items, would hit every PTXdist image); `usr/share/license/firmware/<name>-<version>.txt` licence-file
   names (12 Advantech); banners of web libraries grouped by folder (11 TerraMaster); a version next to a name
   already found, build/configure paths (`--with-pcre=.../pcre-8.20/`, `BUILD/libpwquality-1.4.5/`), versioned
   library file names; opkg parent versions not given to nested children.
2. **Naming and grouping** (70): vendor-feed package names not mapped to the project (`cameo-<x>`, `mtk-<x>`),
   opkg sub-packages and toolchain packages emitted on their own (gst1-*-rtk, libpthread, mtd), kernel modules and
   firmware named generically (kmod-wlan, mediatek-wifi_ram_code_*), bundled sub-libraries without part_of
   (Sizzle in jQuery, normalize.css in Bootstrap).
3. **Duplicates** (39): unversioned twins from a second detector beside the versioned component (glibc@-, kmod-*
   from .ko beside the opkg package), the same package from root and initramfs copies.
4. **firmbom errors** (21 false + 9 versions): a bundled library's or neighbour's version given to the host
   (sudo 1.3.3 = protobuf-c, vue 3.4.3 = vue-router, libtasn1 3.4.8 = GnuTLS); lookup tables read as code (grub
   0.5-0.97 from libmagic's database, libvorbis 1.0-1.2.0 from MediaInfo's encoder table, one component per
   candidate version); versions from comments and warnings (barebox, syslog-ng); signatures on imported symbols
   (mbedtls in libbchpc.so) and on code shared with a sibling (hostapd on wpa_supplicant, libfcgi on PHP);
   template placeholders as an identity (`%D@%C` from an unexpanded openwrt_release); iproute2 snapshot tag as the
   version; opkg packaging numbers as upstream versions; weak fingerprints kept (libidn2 on libre2).

The set stays held-out until a fix is made from these results; record it here when that happens.
