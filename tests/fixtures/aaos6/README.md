# Fixtures of round 6, lane u6/aaos

| File | How it was made |
|---|---|
| `ext2-512k.img.gz` | e2fsprogs 1.47.0 in WSL: `mke2fs -q -t ext2 -d d -L ACMEROOT -U 11111111-2222-3333-4444-555555555555 -E hash_seed=11111111-2222-3333-4444-555555555555 root.ext2 512K` (one file, `hello.txt`), then `gzip -9n`. An ext2 volume of 524,288 bytes; the tests append a hash-tree-like tail. |
| `geoid-tile.pb` | `system/framework/framework-res.apk/assets/geoid_height_map/tile-1.pb` from the public Android Automotive 14 x86_64 emulator system image (AOSP asset, 12,244 bytes): a protobuf message holding a JPEG (offset 6, 11,617 bytes) and a PNG (offset 11,626, 618 bytes). |
