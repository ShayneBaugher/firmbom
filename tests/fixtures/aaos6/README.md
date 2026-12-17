# Fixtures of round 6, lane u6/aaos

| File | How it was made |
|---|---|
| `ext2-512k.img.gz` | e2fsprogs 1.47.0 in WSL: `mke2fs -q -t ext2 -d d -L ACMEROOT -U 11111111-2222-3333-4444-555555555555 -E hash_seed=11111111-2222-3333-4444-555555555555 root.ext2 512K` (one file, `hello.txt`), then `gzip -9n`. An ext2 volume of 524,288 bytes; the tests append a hash-tree-like tail. |
