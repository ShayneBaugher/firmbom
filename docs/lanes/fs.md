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
