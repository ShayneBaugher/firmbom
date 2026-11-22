# fs_a fixtures

Small filesystem images used by `tests/test_fs_a.py`. All were built in the WSL distro `binsbom`
(Windows `D:` is `/mnt/d`) with squashfs-tools 4.6.1, e2fsprogs 1.47.0, cramfs-tools (`mkfs.cramfs`)
and genromfs 0.5.2.

Source tree (created in `/root/fsa-src`, not kept here):

```
hello.txt            "hello from fs_a\n"
dir/nested.txt       "nested file content\n"
dir/deep/leaf.txt    "leaf\n"
link    -> hello.txt  (symlink)
dirlink -> dir/deep   (symlink to a directory; must not be followed)
```

Build script (run as root in WSL):

```bash
set -e
SRC=/root/fsa-src
OUT=/mnt/d/firmbom/tests/fixtures/fs_a
rm -rf "$SRC"
mkdir -p "$SRC/dir/deep"
printf 'hello from fs_a\n' > "$SRC/hello.txt"
printf 'nested file content\n' > "$SRC/dir/nested.txt"
printf 'leaf\n' > "$SRC/dir/deep/leaf.txt"
ln -s hello.txt "$SRC/link"
ln -s dir/deep "$SRC/dirlink"
mkdir -p "$OUT"
rm -f "$OUT"/*.sqsh "$OUT"/*.img "$OUT"/*.cramfs "$OUT"/*.romfs
mksquashfs "$SRC" "$OUT/squashfs-gzip.sqsh" -comp gzip -noappend -all-root -b 4096 -no-xattrs -quiet
mksquashfs "$SRC" "$OUT/squashfs-xz.sqsh"   -comp xz   -noappend -all-root -b 4096 -no-xattrs -quiet
mksquashfs "$SRC" "$OUT/squashfs-zstd.sqsh" -comp zstd -noappend -all-root -b 4096 -no-xattrs -quiet
mkfs.ext4 -q -F -b 1024 -O ^has_journal -d "$SRC" "$OUT/ext4.img" 256k
mke2fs -q -F -t ext2 -b 1024 -d "$SRC" "$OUT/ext2.img" 256k
mkfs.cramfs "$SRC" "$OUT/cramfs.cramfs" >/dev/null
genromfs -d "$SRC" -f "$OUT/romfs.romfs" -V fsa
```

Second ext2 image, for the indirect-block path (the file needs a single indirect block):

```bash
set -e
SRC=/root/fsa-indirect-src
OUT=/mnt/d/firmbom/tests/fixtures/fs_a
rm -rf "$SRC"
mkdir -p "$SRC"
printf 'hello from fs_a\n' > "$SRC/hello.txt"
yes abcdefghij | head -c 102400 > "$SRC/big.bin"
rm -f "$OUT/ext2-indirect.img"
mke2fs -q -F -t ext2 -b 4096 -d "$SRC" "$OUT/ext2-indirect.img" 256k
```

Run the blocks in WSL as root (`wsl -d binsbom -u root -- bash <script>`), each script with the
paths above.

Not covered by fixtures: big-endian squashfs, squashfs v3, lzo-compressed squashfs (needs python-lzo,
not installed in the venv), cramfs direct-pointer blocks, ext images with a journal, ext double and
triple indirect blocks (would not fit the 300 KB fixture limit).

- `emptydirs.sqsh`: mksquashfs (gzip, -all-root, times 0) of a tree with empty directories `a_empty`, `c_empty`, `d/z_empty` before and between populated ones (`b/one.txt`, `b/inner/two.txt`, `d/three.txt`); regression for loop detection keyed on the listing position.
