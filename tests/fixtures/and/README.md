# Fixtures for the Android lane (tests/test_and_*.py)

All images are made of invented content ("acme"). Built in WSL (Ubuntu 24.04) with AOSP host tools downloaded from
android.googlesource.com (`external/avb` `avbtool.py` 1.3.0, `system/tools/mkbootimg` `mkbootimg.py` and
`unpack_bootimg.py`, `system/libufdt` `mkdtboimg.py`, `system/update_engine` `update_metadata.proto`), e2fsprogs 1.47,
`dtc`, `protoc` 3.21, and a throw-away RSA-2048 test key made by `openssl genrsa`. The expected values in the tests
are what the AOSP tools themselves printed for these files (`avbtool info_image`, `unpack_bootimg.py`,
`mkdtboimg.py dump`). Build scripts: `D:\firmbom-work\u2\dl\android\scripts\fix_*.sh`.

| file | how it was built |
|---|---|
| `avb_ext4_hashtree.img` (256 KiB) | `mke2fs -t ext4 -O ^has_journal -b 1024 -d tree -L acmesys img 160k`, then `avbtool add_hashtree_footer --partition_size 262144 --partition_name system --hash_algorithm sha256 --salt 0a1b2c3d --algorithm SHA256_RSA2048 --do_not_generate_fec --prop com.android.build.system.os_version:14 --prop com.android.build.system.security_patch:2026-11-05` |
| `acme_boot_plain.img` (20 KiB) | `mkbootimg.py --header_version 2 --dtb tiny.dtb --kernel kernel.bin --ramdisk ramdisk.cpio.gz --pagesize 4096 --os_version 14.0.0 --os_patch_level 2026-11 --cmdline "console=ttyS0 androidboot.hardware=acme"`; kernel.bin is 6 KiB of seeded pseudo-random bytes, the ramdisk a gzip'd newc archive of a small tree, tiny.dtb a hand-written empty device tree |
| `avb_boot_hash.img` (96 KiB) | the boot image above with `avbtool add_hash_footer --partition_size 98304 --partition_name boot --hash_algorithm sha256 --salt aabbccdd --prop com.android.build.boot.os_version:14` |
| `avb_vbmeta_chain.img` (4 KiB) | `avbtool make_vbmeta_image --algorithm SHA256_RSA2048 --rollback_index 5 --padding_size 4096 --include_descriptors_from_image avb_boot_hash.img --chain_partition vendor:2:pub.bin --prop com.android.build.vendor.security_patch:2026-10-05 --kernel_cmdline 'root=/dev/vda ro'` |
| `acme_dtbo.img` (592 B) | two overlay trees compiled by `dtc -@ -I dts -O dtb` from invented sources, packed by `mkdtboimg.py create --page_size=2048` |
| `acme_payload.bin` (17 KiB) | written by `mkpayload.py` (kept here) with `update_metadata.proto` compiled by `protoc`: a full `system` partition (REPLACE, REPLACE_XZ, ZERO, REPLACE_BZ operations with SHA-256 hashes), an incremental `vendor` partition (SOURCE_COPY), a dynamic-partition group, VABC settings and an APEX entry |
| `acme_boot_v0.img` | `mkbootimg.py --header_version 0 --second second.bin --pagesize 2048 --base 0x10000000 --kernel_offset 0x8000 --ramdisk_offset 0x1000000 --board acmeboard --os_version 9.0.0 --os_patch_level 2025-06` with a 640-character command line (the part past 512 bytes goes to `extra_cmdline`) |
| `acme_recovery_v1.img` | `mkbootimg.py --header_version 1 --recovery_dtbo acme_dtbo.img --pagesize 2048 --os_version 10.0.0 --os_patch_level 2026-01` |
| `acme_boot_v4.img` | `mkbootimg.py --header_version 4 --kernel --ramdisk --gki_signing_algorithm SHA256_RSA2048 --gki_signing_key <test key>` (a 4096-byte boot signature) |
| `acme_init_boot_v4.img` | `mkbootimg.py --header_version 4 --ramdisk ramdisk.cpio.gz` (no kernel: an init_boot image) |
| `acme_super_ab.img` (128 KiB), `acme_super_empty.img` (4.4 KiB) | written by the `lp_image` builder of `test_and_super.py` (script `mk_super_fx.py`): a two-slot virtual-A/B super with system_a, system_b and vendor_a, and a metadata-only image like `lpmake --metadata-only` writes |
| `sparse_fill.img`, `sparse_dontcare.img`, `sparse_crc_ok.img`, `sparse_crc_bad.img`, `sparse_split.0`, `sparse_split.1` | a 14-block (56 KiB) seeded source image through `img2simg` (zero runs as FILL), then rewritten so all-zero FILL chunks are DONT_CARE; the CRC variants append a CRC32 chunk (of the whole source; the `bad` one is off by one bit); the split pair is `simg2simg` with a 14000-byte limit. `simg2img` expanded each (the pair together) to the source whose SHA-256 is in `test_and_sparse.py` |

The LP builder (`lp_image` in `test_and_super.py`)
reproduces, byte for byte, the `super_empty.img` of a real LineageOS release written by `lpmake`. Real release
images (boot, recovery, vbmeta, dtbo, super_empty, full OTA zips) were used for checking and are not committed.
