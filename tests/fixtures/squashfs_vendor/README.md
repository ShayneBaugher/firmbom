# squashfs_vendor fixtures

No vendor SquashFS image is committed here.

- Image tests (`tests/test_squashfs_vendor.py`, `test_vendor_magic_*`) take the real mksquashfs 3.4 images in
  `tests/fixtures/squashfs_legacy/` (`sq31-le-zlib.sqsh`, `sq31-be-zlib.sqsh`, built and described in that
  directory's MANIFEST.json) and rewrite only the four magic bytes to a vendor magic, in a temporary directory.
- The vendor LZMA block (5-byte header: properties byte, 32-bit dictionary size, raw LZMA1 stream without a
  size field) is tested with streams encoded by liblzma through Python's `lzma` module. The layout was measured
  on the metadata blocks of a vendor image (shsq, 3.0, little-endian, props 0x5d, 64 KiB dictionary); that image
  is not copied into the repository.

Why no writer-built vendor image: a squashfs 3.x writer with the vendor LZMA layout could not be built here
(no old squashfs-tools 3.x or sasquatch source was available offline). If one is built later, add the image
with the tool, version, and command written in this file.
