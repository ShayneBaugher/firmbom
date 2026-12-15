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
## Named but closed (`handlers/fs_named.py`)

One `other` entry (`<kind>-volume`), one warning with the reason, and the header's own facts in the container meta.

| Format | Probe | Meta reported | Reason |
|---|---|---|---|
| LUKS1 / LUKS2 (and the `SKUL` backup header) | `LUKS\xba\xbe`, version 1 or 2; v1: text cipher / mode / hash fields, key size in {128..512 bit}; v2: header size a power of two 16 KiB..4 MiB, JSON area parsed | cipher, hash, key bits, payload offset, active keyslots, uuid; v2: label, sector size, keyslot count, KDF types | encrypted: needs the passphrase or key |
| bcachefs | 16-byte bcachefs magic at 4096+24, major version, device count, power-of-two block size | version (major.minor), min version, devices, label, uuid, block size | no reader for the b-tree / journal layout |
| ZFS | uberblock magic (both byte orders) in any of the 128 label slots, label-0 nvlist (XDR) must name the pool | pool name, on-disk version, state, txg, pool guid, ashift, byte order, hostname | no DMU / ZAP reader |
| JFS | `JFS1` at 32768, block / physical block size relations | version, block size, size | not read (named, see below) |
| NILFS2 | magic 0x3434 at 1024+6, revision 2, **superblock CRC checked** | revision, block size, label, segments | not read (named, see below) |
| AXFS | `0x48A0E4CD` + "Advanced XIP FS" | signature | no stable public layout |

Verified on tool-made images: LUKS1 and LUKS2 (cryptsetup 2.7), bcachefs (bcachefs-tools, version 1.3), JFS (jfsutils),
NILFS2 (nilfs-tools), and a real ZFS pool image from OpenZFS's own test data (`unclean_export.dat.bz2`, public,
tests/zfs-tests/.../zpool_import/blockfiles). **Not verified on a real sample:** AXFS (no tool, no image: synthetic
header only), LUKS1 with a non-default cipher, ZFS big-endian pools.
## Disk and forensic images

References for this section are made from one 12 MiB ext4 (`mke2fs -t ext4 -O ^has_journal -d <tree>`; its sha256 is
the ground truth), converted by each format's own tool. Each handler emits the raw disk (`disk.raw`) or partition
(`partition.raw`), which the existing partition-table and file-system readers continue into; the tests compare that
raw's sha256 with the source and one test follows it through the engine to the ext4 files.

### Partclone (`handlers/disk_partclone.py`): opened

Image version 0002 with bit bitmaps (partclone 0.3.27 `partclone.extfs`, `partclone.fat32`). Header CRC, bitmap CRC
and every block-group CRC are checked (`~zlib.crc32`); a failing or cut-off group is emitted as zeros and reported
(first 3 warnings plus a count). Verified: rebuilt partition sha256 equals the source for ext4 and FAT32, and the ext4
files are listed through the engine. Named closed: other bitmap modes (`partclone-unsupported`). Not handled: image
version 0001 (no sample; the header differs and it is not detected, so such files stay unknown). Compressed partclone
streams (`.pcl.gz`, `.zst`) are opened by the generic decompressors first.
### QED (`handlers/disk_qed.py`): opened

Spec: QEMU `docs/interop/qed_spec.txt`. L1 / L2 tables, zero clusters, backing-file and need-check flags reported,
unknown incompatible features named (`qed-unsupported`). Verified: `qemu-img convert -O qed` with 64 KiB clusters
(table 4) and 4 KiB clusters (table 4): rebuilt raw sha256 equals the source ext4. Not verified: images with a real
backing file.

### Parallels (`handlers/disk_parallels.py`): opened

`WithouFreSpacExt` (BAT in clusters) verified with `qemu-img convert -O parallels` (sha256 of the rebuilt raw equals
the source). `WithoutFreeSpace` (BAT in sectors) is implemented from QEMU's parallels driver behaviour and tested on a
synthetic image only: **not verified on a real sample**. A bundle (`.hdd` directory with `DiskDescriptor.xml` and several
`.hds` extents) is not joined: each extent expands on its own (the descriptor is not read) and a short BAT is reported.
### EWF / E01 (`handlers/disk_ewf.py`): opened (first segment)

Spec: libewf "Expert Witness Compression Format" notes. Section chain with Adler-32 descriptors, volume/disk
geometry, table chunk offsets (compressed bit 31, base offset), stored chunks with Adler-32, zlib chunks, case
metadata from `header`/`header2`, stored MD5 compared with the rebuilt image. Verified with ewfacquire output: encase6
deflate:best and deflate:fast single-segment E01 (sha256 of rebuilt raw equals the source, MD5 verified) and a 3-segment
uncompressed SMART set. Multi-segment sets are NOT joined: the first segment rebuilds only the chunks it holds and says
the other segments are needed; a later segment alone, EWF2 (Ex01) and L01 are named (`ewf-*`). Not verified on real
EnCase-written images or the EWF-X / FTK variants.
### CHD v5 (`handlers/disk_chd.py`): opened (zlib, lzma, huff, uncompressed)

Layout from MAME `chd.h` / libchdr docs; the compressed-map Huffman (16 symbols, RLE tree import) and the `huff` hunk
tree were worked out and checked against chdman output (the `huff` small-tree layout is: symbol 0 length (3 bits),
first coded index (3 bits + 1), 3-bit lengths with 7 = stop; symbol 0 of the small tree repeats the previous length).
Verified with `chdman createhd` (0.264): `-c none/zlib/lzma/huff`, and `-c lzma,zlib,huff` (mixed codecs per hunk plus
self-referencing hunks); rebuilt raw sha256 equals the source and the header SHA-1 verifies (chdman writes no SHA-1 for
uncompressed CHDs, so none is checked there). Named closed (`chd-unsupported`): flac, zstd, the cd* codecs (CD
images), CHDs needing a parent, and any CHD whose codec list I could not decode: the default `createhd` set includes
flac, so default-compressed CHDs are named, not opened. Version 1-4 CHDs are not detected. Hunks that cannot be decoded
are emitted as zeros with a warning.
### CSO / ZSO (`handlers/disk_cso.py`): opened, NOT verified against another tool's files

CISO header, index with the plain-block bit and `align` shift, raw deflate (CSO) and LZ4 blocks (ZSO, own decoder).
No reference writer (ciso, maxcso) was available, so the fixtures come from `fixtures/fs2/build/mkcso.py`, written from
the format description; the ZSO blocks it writes were decoded independently with the `lz4` library, and CSO blocks are
plain deflate. Output `disc.iso`. Damaged or missing blocks are zeroed and reported.
### Proxmox VMA (`handlers/disk_vma.py`): opened, NOT verified against a real vzdump file

Layout taken from the pve-qemu patch that adds `vma.h` and the reader/writer (downloaded from git.proxmox.com into
`dl/fs/spec`, not committed). Header MD5, blob table, device records, config files (`config/<name>`), extent MD5 and uuid,
masks of 4 KiB blocks per 64 KiB cluster; each device becomes `<name>.raw`. Fixtures come from `build/mkvma.py` (own
writer from the same source); no `vma` tool is available here. VMA has no data checksums, so a flipped data byte
is not noticed. `.vma.lzo` and `.vma.zst` need the generic decompressors (lzo is not supported by them here).
### NRG and MDS (`handlers/fs_optical.py`): named only

NRG (tail signature `NER5` / `NERO`, chunk list with ETN2/ETNF track entries) and MDS (`MEDIA DESCRIPTOR`) are named
with their facts (track count, first track mode, medium, sessions) and not expanded. NRG layout is from public notes
(nrg2iso/libmirage); no Nero-written image was available (`nrg2iso` exists in apt but only converts, it does not
write), and the pre-gap offset of the first data track could not be verified, so a shifted file system would be the
risk of opening. Tests use hand-built NRG bytes. MDS needs its companion `.mdf` (raw sectors without a signature).
## Fuzzing and what is left

`python -m bench fuzz <handler>` finds no seeds for these formats (its corpus is raw files, ours are xz-packed fixtures), so
`fixtures/fs2/build/fuzzfs.py` mutates the committed fixtures in memory (1-3 blocks, half of them in the first 8 blocks,
5% truncation) and probes and extracts with a 64 MiB budget; findings are any exception other than NotThisFormat /
LimitExceeded, runs over 20 s, and unsafe paths. 100 s (reiserfs 70 s, fs_named 25 s per format), seed 1: xfs, minix
(earlier runs), reiserfs 32 runs, fs_named 55k to 72k runs per format, partclone 403, qed 285, parallels 434, ewf 275,
chd multi 223 and huff 30 (pure-Python Huffman is slow), cso 47 / 146, vma 856 runs: 0 findings. `bench fuzz xfs` itself ran
374,646 executions with no finding but matched 0 seeds, so it proves little.

Not done: the WIM LZMS decoder (needs the adaptive range-coder probability tables and slot tables of the LZMS format;
they are not in a public spec I could read here and I did not take them from wimlib's source), JFS and NILFS2 readers
(both only named in `fs_named.py`), AXFS (named, synthetic only), MDF (no signature), CHD flac/zstd.