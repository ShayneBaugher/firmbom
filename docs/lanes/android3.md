# Lane: android3 (u3/android)

Round 3 remainder of the Android / Linux OTA / update formats. New handlers start with `and3_`; the zip and tar
based ones derive from the ordinary archive handlers and run first at priority 70, only when they have something to
add (otherwise the ordinary handler takes the file, as before). The old format labels (`zip`, `tar`, `vendor-boot`)
are kept; new information sits next to the old keys in the format information.

## Census (what already worked, built with reference tools in WSL, scanned before any change)

| input | before this round |
|---|---|
| `.img.lz4` (LZ4 frame and legacy), `ramdisk.img` (lz4-legacy cpio) | opened (compression handlers) |
| Mender artifact (`mender-artifact write rootfs-image`, gzip) | opened as tar, nothing said about it |
| Yocto `.wic` (GPT disk, also `.wic.bz2`, `.wic.xz`) | opened as a plain GPT disk |
| `.ipk` (ar form and the old tar.gz form) | opened (ar / gzip + tar, control and data members) |
| APEX / CAPEX / XAPK / AAB / APK | opened as zip with `archive_kind`; nothing about signatures or manifests |
| fastboot `flashall` / factory zips | opened as plain zips |
| vendor_boot v4 | opened; bootconfig emitted as a blob, ramdisk table without types |
| ChromeOS kernel partition (`CHROMEOS` keyblock) | not recognised |
| f2fs compressed files | listed as `unsupported-compression`, not decoded |
| Android Automotive emulator image (arm64, API 34): `system.img` (GPT with vbmeta + super), `vendor.img`, `ramdisk.img`, `encryptionkey.img`, `kernel-ranchu` | opened end to end (GPT, AVB footer, ext4, lz4-legacy cpio, gzip kernel) |

## What was added

| handler (name) | file | what it does |
|---|---|---|
| `android-zip` (fmt `zip`) | `and3_zip.py` | APK Signature Scheme v2 / v3 / v3.1 blocks: pairs named, signer certificates emitted as `apk-signing-block/*.der` (SHA-256, subject, validity recorded), signature algorithms, SDK range, v3 attributes; **content digest recomputed** (1 MiB chunk digests over entries, central directory and the end record with its directory offset replaced) and each **signature verified** under the signer key (with `cryptography`; "not checked" when absent); MISMATCH is a warning. APEX manifest facts (name, version, version name, native libraries, key hash), CAPEX named, OTA `META-INF/com/android/metadata` (full or incremental, post/pre build, devices), fastboot `android-info.txt` (board and bootloader requirements, images, scripts, factory or flashall) |
| `bootconfig-initrd` | `and3_boot.py` | the bootconfig footer on an initrd (`size`, `checksum`, `#BOOTCONFIG\n`): checksum verified, the ramdisk emitted as `initrd` (opened as usual), the text emitted and parsed (nesting, `+=`, `:=`, value lists, flags, quotes, limits) |
| `vendor-boot-details` (fmt `vendor-boot`) | `and3_boot.py` | the ordinary vendor_boot extraction plus ramdisk-table entry type (platform, recovery, dlkm) and board ids, and the bootconfig section parsed into entries |
| `chromeos-kernel` | `and3_cros.py` | Chrome OS kernel partition: keyblock, preamble, body split into `kernel`, `config` (command line, recorded), `params.bin`, `bootloader.bin`, `vmlinuz_header.bin`; x86 `vmlinuz` rebuilt when its setup header agrees; checks: keyblock SHA-512 hash, preamble signature and body signature under the keyblock's data key (own RSA PKCS#1 v1.5 check); keyblock signature named (root key not in the image) |
| `mender-artifact` (fmt `mender`) | `and3_mender.py` | artifact name, device types, payload types, format version; manifest SHA-256 lines checked against `version`, the header archive and every payload file (hashed from the decompressed inner tar; gzip, xz/lzma, zstd); signature named, not verified (key not in the artifact) |
| `f2fs` (existing) | `f2fs.py` | compressed files decoded cluster by cluster: LZ4, LZO, Zstandard; the inode and every address block hold whole clusters (`api` / `apb`), a cluster must decode to exactly cluster size |

## Verified how

* **APK blocks**: 5 APKs signed with the distro `apksigner` (RSA-2048 v2 only, v3 only, v1+v2+v3, EC P-256 v2+v3, and
  small fixtures): content digests and signatures verify; the certificate SHA-256 equals `apksigner verify
  --print-certs` for the public F-Droid release APK (12.7 MB, several digest chunks), whose v2 and v3 signers verify.
  On the Android Automotive emulator image (below) 13 APKs and one APEX, all v2+v3, verify. Tampering with an entry
  byte gives a content-digest MISMATCH with the signature still verified; flipping a signature byte gives a signature
  MISMATCH.
* **bootconfig**: the kernel's own `tools/bootconfig` (built from the Linux tree) applied a config to an initrd; the
  parsed entries equal `bootconfig -l` of the same file, and a tricky configuration (nesting, `;`, `+=`, `:=`, value
  lists over lines, bare keys) equals the tool's listing line by line. Syntax errors the tool reports are errors here.
* **vendor_boot**: `mkbootimg.py` (AOSP) `--header_version 4` with two typed fragments and a bootconfig; the values
  equal `unpack_bootimg.py`.
* **ChromeOS**: `futility vbutil_kernel --pack/--verify` (vboot_reference built from source): data key SHA-1, versions,
  load address, body size, command line equal `--verify`; both signatures verify; a real distribution bzImage (14.9 MB)
  packed the same way was rebuilt byte for byte (apart from the signature the package appends). x86 and arm layouts.
  Fuzzed 120 s: clean.
* **Mender**: `mender-artifact` 3.x writes (gzip, lzma, none, signed); payload hash equals `mender-artifact read`.
* **f2fs compression**: images made by `sload.f2fs -c` from f2fs-tools built from the upstream repository (the
  distro package is built without compression): LZ4 (cluster 4 and 16 blocks) and LZO, 12 MB and 5.7 MB files that use
  the address blocks, text, random, mixed, zero, odd-sized and tiny files: every extracted file equals the SHA-256 of
  the source tree. `fsck.f2fs` is clean on the images.

## Fuzzing

`python -m bench fuzz`: `chromeos-kernel` 120 s, no finding; `android-zip` 120 s, one "hang" that is the harness's own
`mkdir` of its work directory on a saturated disk (the input scans in 2.4 s alone); `bootconfig-initrd` 30 s, 14.6k
executions, no finding. The harness spends 8+ minutes indexing corpus G for seeds on this loaded machine, so
`vendor-boot-details`, `mender-artifact` and the f2fs change were not run through it; instead a seeded mutation script
(not committed: bit flips, truncation, extreme 4-byte values, header and footer byte changes) scanned 100 mutants of each
of the bootconfig initrd, vendor_boot, Mender, ChromeOS x86 and signed APK fixtures: no exception, no input over 10 s
(the one slow input scans in 3 s alone). The hostile cases of the f2fs clusters are unit tests.

## Not verified on a real sample

* f2fs **Zstandard** and **LZO-RLE** clusters (the `sload.f2fs` of that release does not write them; the Zstandard
  path is the library call plus the exact-length rule). The f2fs compress checksum flag is not checked.
* OTA `metadata` parsing (key=value lines) is tested on synthetic documents only; no OTA package was downloaded.
* APK v3.1 (rotation) blocks: parsed by the v3 path, no sample.
* Chrome OS **ARM FIT** kernels and `--bootloader` less kernels: the arm image used a stand-in blob.

## Closed by design (named, not opened)

* APK Signature Scheme **v4** (`.idsig`): no magic, separate file; not recognised. Verity-chunked content digests
  (id 3) are named and not recomputed.
* Mender / ChromeOS keyblock **signatures**: made with keys that are not in the image.
* f2fs **encrypted** inodes (unchanged): named in warnings; no key.

## Not done, and why

* **VABC / snapshot COW** images: they live in `/data` staging, not in firmware images; no sample.
* **imgdiff / `.patch.dat`**: `blockimg.py` (outside the lane) already names incremental block OTAs; an `IMGDIFF2`
  probe needs the AOSP source layout, which could not be fetched in this session (the googlesource path moved).
* **Tizen / webOS (`.epk`)**: no public layout checked; the plain containers (tar, ext4, wic) open already.
* **Qualcomm `rawprogram` + `sparsechunk` sets, fastboot sibling files**: need an engine hook that hands a handler its
  sibling files (outside the lane, see below).
* AGL / GENIVI: Yocto images are wic/ext4/squashfs/erofs plus `.ipk`, `.rpm` or `.deb`: all of these open (census).

## Needs outside the lane

1. `docs/FORMATS.md`: list `android-zip`, `bootconfig-initrd`, `vendor-boot-details`, `chromeos-kernel`,
   `mender-artifact` and the f2fs compression support.
2. `partitions.py`: `vendor-boot` (priority 60) is now shadowed by `vendor-boot-details` (70) and can be folded in.
3. `archives.py`: `Zip` still sets `archive_kind`; `android-zip` adds `apk_signing`, `apex`, `ota_package` and
   `fastboot`. A detector could use `apk_signing.signers[].certificates[].sha256` (signer identity) and
   `apk_signing.signers[].checks` (repackaged APKs).
4. Sibling-file hook in the engine for `sparsechunk.N` and `rawprogram*.xml` sets.
5. The fuzz harness: `bench fuzz` reports a "hang" when its own `mkdir` of the work directory is slow on a loaded
   disk (seen again on `android-zip`; the input scans in 2.4 s alone).

## Sources

APK signing: https://source.android.com/docs/security/features/apksigning/v2 and `/v3`; APEX manifest:
`system/apex/proto/apex_manifest.proto`; OTA metadata: `build/make/tools/releasetools/ota_utils.py`; fastboot
`android-info.txt`: AOSP `fastboot` sources; bootconfig: Linux `Documentation/admin-guide/bootconfig.rst`,
`tools/bootconfig/main.c`; vendor_boot: https://source.android.com/docs/core/architecture/bootloader/vendor-boot-partitions;
vboot: https://chromium.googlesource.com/chromiumos/platform/vboot_reference/ (`firmware/2lib/include/2struct.h`,
`futility/kernel_blob.h`); Mender: https://docs.mender.io/artifact-creation/mender-artifact-format; f2fs compression:
Linux `fs/f2fs/f2fs.h` and `Documentation/filesystems/f2fs.rst`.

## Downloads (all under `D:\firmbom-work\u3\dl\android`)

AOSP `system/tools/mkbootimg` archive, vboot_reference archive (built `futility`), the Linux tree subset for
`tools/bootconfig`, f2fs-tools (built), the F-Droid APK (https://f-droid.org/F-Droid.apk), the Android Automotive
arm64 API 34 emulator system image from `dl.google.com/android/repository/sys-img/android-automotive/`
(1.3 GB, used for the census; scan work directories deleted).
