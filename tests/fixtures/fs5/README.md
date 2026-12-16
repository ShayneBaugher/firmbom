# fs5 fixtures

Round 5 file system lane. Fixtures are small (each < 300 KB).

## squashfs_v2_nonstandard.* / squashfs_v3_nonstandard.* (6 files)

Copied unchanged from the MIT-licensed onekey-sec/unblob repository, `tests/integration/filesystem/squashfs/
squashfs_v2_nonstandard/little_endian/__input__/` and `.../squashfs_v3_nonstandard/little_endian/__input__/` (file
name = directory + "." + original name). These are SquashFS 2.0, 2.1 and 3.0 images in the little-endian vendor
variant with the magic `zlqs`. Expected contents (SHA-256 of apple1-4.txt, or apple.txt and cherry.txt) are the files
unblob's own `__output__` directories hold for the same inputs; `tests/test_fs5_squashfs_zlqs.py` lists them.
