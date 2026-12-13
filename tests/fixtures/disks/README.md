Fixtures for the disk / filesystem handlers. Every file is gzip-compressed (the images are mostly zeros).

All come from the dfvfs test data (https://github.com/log2timeline/dfvfs/tree/main/test_data, Apache-2.0):

- hfsplus.raw.gz          HFS+ volume (a_directory, a_link, passwords.txt, a resource-fork-only file)
- hfsplus_zlib.dmg.gz     UDIF image with zlib chunks around a GPT disk holding an HFS+ volume
- hfsplus.sparseimage.gz  Apple sparse image ("sprs") around a GPT disk holding an HFS+ volume
- apm.dmg.gz              Apple Partition Map disk (raw, not UDIF) holding an HFS+ volume
- hfs.raw.gz              classic HFS volume (reported, not read)
- apfs.raw.gz             APFS container

Each is below the 64 KB fixture limit. The larger dfvfs NTFS and VHDX images were used for manual scans only.
