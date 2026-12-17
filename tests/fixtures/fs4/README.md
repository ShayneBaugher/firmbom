# fs4 fixtures (round 4, file systems)

All fixtures are small (each < 300 KB). Source trees contain invented names only. Volumes are written by the Linux
kernel drivers, not by firmbom: an Ubuntu 24.04 kernel (6.8.0-155-generic) with its filesystem modules is booted in
`qemu-system-x86_64` (TCG) with a busybox initramfs, the image made with the reference `mkfs.*` tool is attached as
a virtio disk, mounted, filled from a source tree and unmounted. The expected tree is the manifest of the source tree
(`path kind sha256-or-target`, `-` for directories and FIFOs), made from the tree itself, not from firmbom.
Scripts (not committed): `D:\firmbom-work\u4\dl\fs\vm\` (`vmfill.sh`, `mknilfs.sh`, `mkgen.sh`), `mktree.py`, `cmp.py`.

## NILFS2 (`tests/test_fs4_nilfs2.py`)

| file | how |
|---|---|
| `nilfs2_mini.img.gz` | `mkfs.nilfs2 -q -f -b 1024 -B 64 -L firmnmini` (nilfs-utils 2.2.9) on a 4 MiB file, then mounted by the kernel: a first source tree is copied in and synced, removed, then a second tree (different content, same shape) is copied in. The image therefore holds four checkpoints and stale logs; the newest tree is the expected one. gzip of the raw 4 MiB image |
| `nilfs2_mini.manifest` | manifest of the second tree: 82 entries (nested directories, a 60-entry directory, files of 0, 1, 1023, 4096, 4097, 6144, 7173, 20000 bytes, a sparse file with a 30 000-byte hole, a 100-character name, a non-ASCII name, short and 150-byte symlinks, a FIFO) |

The same recipe on a 96 MiB image with 1 KiB blocks, 3000 small files and a 20 MiB file (three-level B-tree, several
DAT palloc groups) and on a 64 MiB image with 4 KiB blocks gave zero differences; those images stay in
`D:\firmbom-work\u4\dl\fs\img\` (too large to commit).

## JFS (`tests/test_fs4_jfs.py`)

| file | how |
|---|---|
| `jfs_mini.img.gz` | `mkfs.jfs -q -L firmjmini` (jfsutils 1.1.15) on a 16 MiB file, mounted by the kernel with `-o iocharset=utf8` (names are stored as UTF-16): the first source tree is copied in, removed, then the second tree (same recipe as NILFS2: 82 entries) is copied in. gzip of the raw 16 MiB image |
| `jfs_mini.manifest` | manifest of the second tree (the same shape as `nilfs2_mini.manifest`, different content) |

The same recipe on a 128 MiB image with 3000 small files and a 20 MiB file (multi-level dtree, several inode groups)
gave zero differences; that image stays in `D:\firmbom-work\u4\dl\fs\img\`.

## ext4 fscrypt (`tests/test_fs4_ext_crypt.py`)

| file | how |
|---|---|
| `ext4_fscrypt.img.gz` | `mkfs.ext4 -F -O encrypt,^has_journal -b 1024` on a 16 MiB file, mounted by the kernel; a static helper (`D:\firmbom-work\u4\dl\fs\c\fscrypt_fill.c`: `FS_IOC_ADD_ENCRYPTION_KEY` with a fixed 64-byte test key, v2 policy AES-256-XTS / AES-256-CTS on `/secret`) creates `/secret/payroll.txt`, `/secret/keys.bin`, `/secret/nested/inner.txt`, a symlink and a plain `/plain.txt`. The file names and contents in `/secret` are ciphertext on the image |

## UDF 2.50 (`tests/test_fs4_udf.py`)

| file | how |
|---|---|
| `udf_umeta.img.gz` | UDF 2.50 volume with a metadata partition (file entries, directories and the file set descriptor in a metadata file, file data in the physical partition), written by `D:\firmbom-work\u4\dl\fs\mkudf.py meta` (our own minimal writer: mkudffs cannot write a volume with a metadata partition on a file) |
| `udf_uvat.img.gz` | UDF 2.50 write-once volume with a virtual partition: an empty `mkudffs --media-type=bdr --udfrev=2.50` image, the tree appended and a new VAT written as the last block by `mkudf.py vat` (the template's old root stays in the table as a stale entry) |
| `udf_mini.manifest` | the source tree (`mktree.py`, 82 entries); expected tree for both images |

Independent check: the Linux 6.8 udf driver (read-only mount, in the throwaway VM, `vm/vmread.sh`) read both images to a tree
identical to the source (`cmptree.py`: 82 = 82, 0 differences). A first attempt had the kernel reject directory entries whose
descriptor CRC length lacked the 4-byte padding, which is how the writer was corrected.

## WIM with LZMS (`tests/test_fs4_wim_lzms.py`)

| file | how |
|---|---|
| `wim_lzms.wim` | `wimlib-imagex capture TREE img.wim Acme --compress=LZMS` (1.14.4; 128 KiB LZMS chunks), TREE = the 82-entry mktree tree plus `code/` (x86-like call/lea patterns, a 16-bit ramp for delta matches, text, zeros, random bytes) and 5 symlinks stored as reparse points |
| `wim_lzms_solid.wim` | the same tree with `--solid` (version 3584, one solid LZMS resource, 64 MiB chunks) |
| `wim_lzms.manifest` | what `wimlib-imagex extract` writes for the solid image (the oracle; the two images hold the same tree) |

Besides the fixtures, a 15 MB set of real x86-64 programs and libraries (not committed) was captured both ways (`--solid`, and
`--compress=LZMS --chunk-size=32K`); every stream of the non-solid image matched its SHA-1 from the lookup table and the solid
image's tree matched wimlib's extraction, which exercises the x86 call filter that the small images barely touch.
