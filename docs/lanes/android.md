# Lane: android (u2/android)

New handlers all start with `and_` and supersede the readers in `partitions.py` by priority (70 against 60); the old
handlers stay in place and still handle what the new ones decline. The old `fmt` labels are kept so nothing
downstream changes name; every old metadata key is kept too, new information sits next to it.

## What was added

| handler (name) | fmt | what it does |
|---|---|---|
| `and_avb.py` `avb-vbmeta` | `avb-vbmeta` | `AVB0` blobs (vbmeta.img, vbmeta_system, ...): header, descriptors (property, hashtree, hash, kernel cmdline, chain partition), public key (emitted as `public_key.bin`, SHA-1 recorded), authentication hash and RSA signature checked against the embedded key |
| `and_avb.py` `avb-footer` | any | an image with an `AVBf` footer in its last 64 bytes (boot, dtbo, system, vendor, ...): the original image is emitted (so ext4/erofs/f2fs/boot open as before) plus `vbmeta.img`; the hash descriptor and the dm-verity hash tree are recomputed and compared (`checks`: verified / MISMATCH / not checked); the tree and FEC bytes are named in the metadata, not copied |
| `and_dtbo.py` `dt-table` | `dt-table` | `dtbo.img` / `dtb.img` (magic 0xd7b7ab1e): one `dtbo_NN.dtb` per entry, with id, rev, custom words, model and compatible |
| `and_payload.py` `android-payload` | `android-ota` | `payload.bin` (CrAU v2): own protobuf reader; full partitions are rebuilt (REPLACE, REPLACE_BZ, REPLACE_XZ, ZERO, DISCARD), every operation hash and the partition hash are checked, a partition that fails is not emitted; incremental partitions stay closed with a reason naming the base they need (the `old_partition_info` hash); closed partitions keep an `android-ota-closed` entry so the metadata survives |
| `and_super.py` `android-lp` | `android-super` | dynamic partitions: geometry and every metadata slot (and the backup copies), a partition is emitted once if its extents are the same across slots, otherwise as `<name>.slotN.img`; `super_empty.img` (metadata only) is named and listed; retrofit and truncated partitions closed with a reason |
| `and_boot.py` `android-boot-image` | `android-boot` | boot and recovery images, headers v0-v4, and `init_boot` (no kernel): kernel, ramdisk, second, recovery_dtbo, dtb, the v4 `boot_signature`; `extra_cmdline`, load addresses, header-id SHA-1 recomputed (`id_verified`, information only) |
| `and_sparse.py` `android-sparse-image` | `android-sparse` | simg: CRC32 chunks and the header image checksum checked, chunk summary, the data of one file of a split image lands at its offset (`sparse_starts_with_skip_blocks`), expansion bounded against a tiny file claiming terabytes of DONT_CARE |

## How each was checked

Independent data (not made by this code): LineageOS 23.2 `beyond1lte` (block-based OTA zip, 1.17 GB, plus its
`boot.img`, `recovery.img`, `dtbo.img`, `dtb.img`, `vbmeta.img`, `super_empty.img`) and LineageOS 22.2 `sargo`
(A/B payload OTA zip, 1.13 GB, plus images). Reference tools: `avbtool.py`, `mkbootimg.py`, `unpack_bootimg.py`,
`mkdtboimg.py`, `simg2img`/`img2simg`/`simg2simg` (Ubuntu android-sdk-libsparse), `mkfs.erofs`/`fsck.erofs`,
`protoc` with `update_metadata.proto`.

* **payload.bin of the sargo OTA**: all 18 partitions rebuilt, `operation_hashes_checked` equals the operation count and
  `verified: true` for each (abl, aop, boot, cmnlib, cmnlib64, devcfg, dtbo, hyp, keymaster, modem, product, qupfw,
  system, system_ext, tz, vendor, xbl, xbl_config) plus `vbmeta`. Inside: boot (v2) with kernel/ramdisk/dtb, dtbo with its ten
  device trees, system/product/system_ext/vendor opened as ext4 behind their AVB footers, the vbmeta public key. The scan
  made 124,183 nodes and took 98 minutes on a loaded machine (`D:\firmbom-work\u2\dl\android\scan_sargo.out`).
* **Block-based OTA zip of beyond1lte** (`blockimg.py` via the zip handler, not changed here): odm, product, system, system_ext and vendor were rebuilt from `*.new.dat.br` + `transfer.list` (2.5 GB product, 1.1 GB system), each opened behind its AVB footer by `avb-footer`; boot, dtb, dtbo, recovery, vbmeta in the zip are read by the new handlers. 31,879 nodes, 118 minutes on a loaded machine (`scan_b1lte.out`). One defect seen: the carvers also cut `@0x...zip` / `.zip` pieces out of the raw brotli streams of `*.new.dat.br` (noise nodes, some with zip warnings); that is in the carving rules of the engine, outside this lane.
* **AVB**: the RSA-4096 signature of the real `vbmeta.img` verifies; the boot hash descriptor of the real `boot.img`
  verifies; the sha1/sha256 hash tree of an `avbtool`-built ext4 verifies (the digest slot is the next power of two,
  20-byte SHA-1 digests sit in 32-byte slots; this was the one thing the first version got wrong).
* **dtbo.img / dtb.img** of beyond1lte (9 entries) match `mkdtboimg.py dump`.
* **super_empty.img** of the real release is reproduced byte for byte by the test builder (4644 bytes); the handler reads
  it. A full super image with data was not available (no `lpmake` build), so multi-slot reading is verified on
  synthetic images only. Not verified on a real sample: slot-differing extents, retrofit.
* **boot images**: beyond1lte `boot.img` and `recovery.img` (v1) recompute the same header id; sargo `boot.img` (v2)
  does not (`id_verified: false`; its AVB hash descriptor does verify, so the image is intact: the id of that build
  was not made by `mkbootimg`'s rule, which has been recorded as information and not as a warning).
  The v0, v1, v4 (with GKI boot signature) and init_boot images were built with `mkbootimg.py` and compared with
  `unpack_bootimg.py`. Not verified on a real sample: header v3/v4 images from a vendor build, vendor_boot.
* **sparse**: `img2simg` / `simg2simg` output expanded to the same bytes as `simg2img`. Not verified on a real vendor
  `sparsechunk` set.
* **erofs** (`erofs.py`, unchanged): 19 images built by `mkfs.erofs` (plain, lz4, lz4hc, lzma, deflate, 16k/64k
  clusters, fragments, all-fragments, dedupe, legacy-compress, ztailpacking-type packing, 2k blocks, chunked files,
  forced compact/extended inodes, uid/gid, uuid, no xattrs) were compared file by file (SHA-256) with `fsck.erofs
  --extract`: 1,513 regular files each, no mismatch, no gap found (except 1k blocks, where `fsck.erofs` itself
  refuses the image). The one "extra" file in the forced-compact image is a 200-character file name that the Windows
  reference extraction could not write; symlinks could not be compared on the Windows side.

## Closed by design (named, not opened)

* Incremental OTA payloads (delta operations: SOURCE_COPY, SOURCE_BSDIFF, PUFFDIFF, ...): the partition needs the
  previous build; the reason names the base hash it needs.
* Partitions whose operation or partition hash does not verify: not emitted, the metadata says which operation.
* Retrofit dynamic partitions (extents on other block devices) and extents beyond the end of the file.
* `.sparsechunk.N` sets: each file is expanded on its own (see below).

## Fuzzing

`python -m bench fuzz <handler> --seconds 120 --seed 1` on `avb-vbmeta`, `avb-footer`, `dt-table`, `android-payload`,
`android-lp`, `android-boot-image`, `android-sparse-image`: no crash, no memory finding. The first runs of
`avb-vbmeta` and `avb-footer` reported "hang" findings inside the harness's own `mkdir` of its work directory while
other jobs were saturating the disk; both inputs scan in under 2 s alone, and a re-run of `avb-vbmeta` was clean.
`android-lp` needed seeds, so `acme_super_ab.img` and `acme_super_empty.img` were committed as fixtures.

## Not done, and why

* Block-based OTA (`*.new.dat[.br]`, `transfer.list`): rebuilt by `blockimg.py` through the zip handler in
  `archives.py`, both outside this lane. See "Needs outside the lane".
* `.img.lz4`, ChromeOS kernel/rootfs, Tizen/webOS, `.swu`, Mender, wic, ipk/opkg, deb variants, APK v2/v3 signing
  blocks, APEX/CAPEX/XAPK/AAB, vendor_boot extras (bootconfig), the old dm-verity metadata (magic 0xb001b001), f2fs
  variants: not worked on in this pass; the existing handlers were not modified.

## Needs outside the lane

1. `archives.py` / `blockimg.py`: `.new.dat.xz`, split `.new.dat.N`, incremental OTA (`patch.dat`) closed with a reason
   that names the base build; sparse sets (`sparsechunk.0..N`) need a hook that hands a handler its sibling files so the
   parts can be merged into one image.
2. `docs/FORMATS.md`: the coordinator should list the seven new handler names above under sparse, boot, vendor_boot,
   super, payload (ota), AVB and DT table.
3. `partitions.py`: the superseded `android-sparse`, `android-boot`, `android-vendor-boot`, `android-super` and
   `android-ota` handlers are still registered at priority 60 and can be removed once these are accepted.
4. Codec lane: the zstd frames carved out of the beyond1lte kernel are labelled `data`.
