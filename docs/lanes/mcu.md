# Lane notes: MCU, RTOS and boot flash (`unpack/mcu`)

Sources are cited in each module's docstring. Reference tools and samples were fetched to `D:\firmbom-work\ux\dl\mcu`
(not in the repository). Fixture build commands are in `tests/fixtures/codecs/README.md` and `tests/fixtures/mcu/README.md`.

## 1. Small codecs (`src/firmbom/extract/codecs/`)

Every module has `decompress(data, max_out, ...) -> bytes`, raises `CodecError` (a `ValueError`) on invalid input,
raises `OutputLimit` (a `CodecError`) when `max_out` would be passed and never returns more than `max_out` bytes. None
of these streams carries a checksum, so a caller accepts the output only when something outside the codec agrees:
a length the container states, a checksum, or a validated inner format.

| Module | Codec | Verified against | Notes |
|---|---|---|---|
| `fastlz` | FastLZ level 1 and 2 | reference compressor output, 6 cases per level | level is read from the block's first byte |
| `lzf` | liblzf bare stream; `decode_blocks` for the `lzf` tool's `ZV` framing | liblzf 3.6 output; the `ZV` framing is not verified against the tool | |
| `lzjb` | LZJB (ZFS, illumos) | OpenZFS compressor, 6 cases | pass `out_size` when the container states it (the format has no end marker) |
| `quicklz` | QuickLZ 1.5 levels 1, 2, 3 | reference output, 6 cases per level | rebuilds the level 1/2 hash tables as the reference does; streaming-buffer blocks need `history` |
| `lzss` | Okumura LZSS (4096 / 18 / 2 / fill 0x20) and a parameterised variant (`Params`) | **a re-implementation** of the encoder, not Okumura's program | the variant is tested only with a hand-built stream |
| `heatshrink` | heatshrink; `decompress_guess` tries 28 common (window, lookahead) pairs and returns the first the caller's check accepts | reference compressor, 6 parameter pairs x 5 cases | strict mode rejects a match before the start of the data |
| `lz4block` | LZ4 block format | Ubuntu liblz4 1.9.4 | `compression.py` only had the frame and legacy formats; `erofs.py` and `squashfs_legacy.py` keep private block decoders |

Which formats call which codec: `handlers/mcu_codecs.py` calls `quicklz` (qpress) and `lzf` (`ZV` files);
`handlers/mcu_cbfs.py` calls `lz4block` (inside its own LZ4 frame reader) and the standard library for LZMA. `fastlz`,
`lzjb`, `lzss` and `heatshrink` have no caller in this lane: they exist for handlers of other lanes whose containers say
which codec they use.

Only containers with a real header get a handler (`handlers/mcu_codecs.py`):

- **qpress** (`qpress10`): opened. The adler32 of every packet and the chunk size are checked; verified on `quicklz.c.qz`
  from the QuickLZ distribution (written by the qpress tool) and on stored-packet archives built by a different writer.
- **lzf block files** (`ZV\0` / `ZV\1`): opened when each compressed block decodes to exactly its stated length.
  The framing was written from liblzf's `lzf.c`; not verified against a file made by the `lzf` tool.

Not carved (too weak to find in unknown data): bare heatshrink, FastLZ, LZF, LZJB, LZSS, LZ4 blocks, QuickLZ blocks
(one flag byte and two sizes), which is why they are libraries for handlers that know what they hold.

## 2. Flash images and file systems

Status words: **opened** = files extracted and compared with a reference tool's output; **named** = recognised and labelled,
contents read by another handler; **model** = tested only on images built from the published layout, not on a device dump.

| Format | Module | Status | Reference used |
|---|---|---|---|
| UF2 | `mcu_uf2` | opened: one image per family and address, container files, MD5 region checked, tags to meta | Microsoft `uf2conv.py` output; its own UF2-to-bin result is the oracle |
| SPIFFS | `mcu_spiffs` | opened: page, block, name and metadata sizes found from the structure; ESP partitions only (see below) | `mkspiffs` (links pellepl/spiffs) and ESP-IDF `spiffsgen.py`; page 256/512, block 4096/8192, name 32/64 |
| ESP-IDF wear levelling | `mcu_wl` | opened: unwrapped to the FAT volume, whose files are read; rotation is a **model** of `updateWL()`, not a device dump | ESP-IDF `wl_fatfsgen.py` |
| LittleFS v1 | `mcu_littlefs1` | opened | files written by the v1.7.2 reference library at block sizes 512 and 1024 |
| coreboot CBFS | `mcu_cbfs` | opened: LZMA and LZ4 files decompressed and size-checked, hash attributes checked, stage header and master header kept; ZSTD only when `zstandard` is installed | images written by coreboot's `cbfstool` (x86 with master header, arm headerless) |
| Intel flash descriptor | `mcu_ifd` | opened: regions written as `flashregion_<n>_<name>.bin`; descriptors are synthetic (no vendor image) | coreboot `ifdtool -x` over the same images |
| VxWorks dosFs | `mcu_vxworks` | named (OEM `VXDOS` / `VXEXT`), read through the FAT reader; **model** (a patched `mkfs.fat` volume) | none: no real dosFs dump available |
| JFFS2 / squashfs behind OOB | `nand_oob` (extended) | opened by de-interleaving; ECC not checked, bad blocks not skipped | `mkfs.jffs2` and `mksquashfs`, OOB areas inserted by the test |

Not done, with reasons:

- **TrueFFS, rawFs, VxWorks ROM file systems (romfs, memfs)**: no public on-disk layout, so no handler (see the docstring of
  `mcu_vxworks`).
- **YAFFS2 behind OOB**: nothing to add. `fs_b.py` already reads yaffs2 with the spare area after every chunk; no `mkyaffs2image`
  was available to build a new image.
- **Real nandsim**: the WSL kernel has no `nandsim` module, so the OOB layouts were produced by inserting pseudo-random OOB bytes
  into images from the real mkfs tools. Real controller OOB layouts (ECC positions, bad block markers) were not exercised.
- **SPIFFS and the wear-levelling layer have no magic number**, so the engine cannot probe them. They are reached only through
  `mcu_images.EspPartitionTable` (partition subtype 0x82 and 0x81). A raw SPIFFS or wear-levelled FAT dump outside an ESP
  partition table is not opened. An engine hook for magic-less probes (a list of "try these handlers on any unknown blob of
  a plausible size") would be needed; that is outside this lane.
- **FAT volumes with a blank type string** (`fs_b._fat_bpb` requires `FAT` at offset 54) are rejected; FatFs and mkfs.fat write it.
- The `ZV` framing of `lzf`, and the LZSS reference (a re-implementation, see section 1), are not verified against the real tools.