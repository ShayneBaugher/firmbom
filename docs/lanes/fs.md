# Lane fs: file systems and disk images (branch unpack/fs)

Notes for the coordinator to fold into `docs/FORMATS.md`. Reference images live outside the repository in
`D:\firmbom-work\ux\dl\fs\` (xfs, minix, reiser, ... with their `sh/` build scripts).

## How the references were made

* WSL distro `binsbom` (Ubuntu 24.04): xfsprogs 6.6, jfsutils, reiserfsprogs, nilfs-tools, util-linux 2.39 (`mkfs.minix`).
* The WSL kernel (6.18) can loop-mount XFS v5 only. For every other file system the image is formatted on the host
  and then populated by the **stock Ubuntu 6.8 kernel under QEMU (TCG)**: a tiny initramfs (busybox, the file system's
  module, a tar of the source tree) mounts the image on `/dev/vda`, extracts the tar as root and powers off
  (`sh/vmpop.sh`). So the file system's own Linux driver wrote every reference image, and the manifest of each is the
  source tree's own `sha256` list, never firmbom output.
* Fixtures whose logical size is large (XFS: mkfs.xfs refuses less than 300 MB) are packed as sparse runs
  (`*.spk.xz`); tests read them through an in-memory image (`tests/test_fs_sparse.py`) and call the handler directly.

## XFS (`handlers/fs_xfs.py`): opened

v4 and v5 (CRC) file systems, any block / sector / inode / directory-block size; local, extents and b-tree data forks;
short-form, block, leaf and node directories (read from the data blocks); inline and remote symlinks (v5 `XSLM`
headers); sparse files and unwritten extents; devices and FIFOs as `other`. Inodes are located arithmetically from
their number, so the inode b-trees are not read. Probe: superblock field consistency (block/sector/inode log2
relations, AG geometry, root inode inside the AGs, v5 superblock CRC-32C as a flag), AGF and AGI magics, and AG number 0
of the AGI so that a secondary superblock copy inside an image is not mistaken for a volume.

Verified: `xfs-fx5` (v5, 4096-byte blocks) and `xfs-fx4` (v4, 1 KiB blocks, 4 KiB directory blocks) match their source
trees entry for entry (hashes, link targets, kinds). The 310 MB reference images `v5`, `v5b` (2 KiB blocks, 8 KiB
directory blocks), `v4a`, `v4b` (no ftype) were also checked through the whole engine: 2,654 entries, 0 differences
each, covering btree-format files (60 extents), node-format directories (2,500 entries), 840-byte remote symlinks.

Closed or not read: realtime volumes and files (reported), external log devices, directory v1 (pre-1996, not detected),
extended attributes, reflink sharing (shared extents read normally), `metadir` hidden trees. Metadata CRCs other than
the superblock's are not checked; the v3 inode's stored inode number must match.

## Minix (`handlers/fs_minix.py`): opened

v1 (14 and 30 character names), v2 (14, 30) and v3 (60), little endian; direct, indirect, double and (v2/v3) triple
indirect zones; holes; devices / FIFOs as `other`; symlinks. Layout: Linux `include/uapi/linux/minix_fs.h`
structures (read, not copied). Probe validates the magic, bitmap sizes against inode / zone counts, and that the
first data zone follows the inode table; `carvable = False` (two-byte magics). Big-endian volumes (byte-swapped
superblock that passes the same checks) are named and reported closed (`minix-big-endian`), not read. A file whose size
exceeds what its pointer levels can address is reported (`bad-size`), not zero-filled.

Verified: `minix-v1-n14`, `minix-v2-n30`, `minix-v3-n60` (kernel-written) match the source tree (124 entries, 0
differences each); empty `mkfs.minix` images of all five variants probe and list. Not verified on a real sample:
big-endian (no tool writes it), log_zone_size > 0 (mkfs.minix cannot make it).

## ReiserFS 3.5 / 3.6 (`handlers/fs_reiserfs.py`): opened

Whole-tree walk (internal and leaf nodes), stat items v1 and v2, directory items (visible entries), direct and indirect
items, tails, holes, symlinks, devices. Superblock at 64 KiB or 8 KiB; `ReIsErFs` / `ReIsEr2Fs` / `ReIsEr3Fs`. The
journal is not replayed. A damaged non-root node is skipped with a warning; the rest is still extracted.

Verified: `reiserfs-3.6` (kernel-written, 524 entries incl. a 450-file directory and 840-byte symlinks) matches the source tree, 0 differences. 3.5 format: opened on an empty mkreiserfs volume only; the Ubuntu 6.8
driver refused to mount the mkreiserfs 3.5 image, so v1 stat data, v1 keys and old directory items on real files are
**not verified on a real sample**. Does not read: 3.5 journal relocation (`ReIsEr3Fs` volumes with an external journal
are read as far as the data device allows), extended attributes (`.reiserfs_priv` is listed as an ordinary directory).