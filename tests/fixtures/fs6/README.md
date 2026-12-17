# fs6 fixtures

| file | how it was built |
|---|---|
| `hfsx.img.xz` | 8 MiB HFS+ volume: `mkfs.hfsplus -v AcmeVol` (hfsprogs 540.1), then populated by the Ubuntu 6.8.0-155 kernel's own `hfsplus` driver under QEMU/TCG (`mkhfsx.sh`): files and a symlink from a source tree, then `setfattr` of `user.*` and `osx.*` attributes on files and directories. The guest's `getfattr -d -m - -e hex` listing agreed with the values below. The driver stores `osx.NAME` as the attribute `NAME`. |
| `hfsx.manifest.json` | SHA-256 of every data file (from the source tree) and of every attribute value (from the `setfattr` arguments), keyed by the member path firmbom must produce. Written by the build, never by firmbom. |

The Linux driver cannot write resource forks or fork-type attributes (inline attributes only), so those are tested on
volumes built in code (`tests/test_fs6_hfsplus.py`) and, for resource forks, on the macOS-written
`tests/fixtures/disks/hfsplus.raw.gz`.

| `lvmset_pv1.img.xz`, `lvmset_pv2.img.xz`, `lvmset_pv3.img.xz` | `mklvmset.sh` (lvm2 2.03.16, loop devices, device-mapper): three 8 MiB PVs of group `vgset` (64 KiB extents): `span12` 12 MiB linear over PV 1 and PV 2 (ext2 holding `fill.bin` 7.4 MB and `tail.bin` 500 KB, so data crosses the end of PV 1), `stripe12` 2 MiB with 2 stripes of 64 KiB (ext2, `rnd.bin` 1.2 MB), `only3` 1 MiB on PV 3. The expected SHA-256 of each volume (in `test_fs6_lvmset.py`) is `dd` of `/dev/vgset/<lv>` read through device-mapper by the script. |
| `lvmset_head.bin` | `FBLVMSET` envelope (firmbom's own) around the first 100 KiB of PV 1 and PV 2: label and metadata, no data extents. Fuzz seed. |

| `zfs_pool_a.img.xz`, `zfs_pool_b.img.xz`, `zfs_pool_c.img.xz` | `mkzfs.sh` (zfsutils-linux 2.2.2 from Ubuntu noble for the tools; the Ubuntu 6.8.0-155 kernel's `zfs.ko` in QEMU/TCG for the writes): `zpool create -o ashift=12 -O compression=lz4` on a 64 MiB file, data sets `tank/off` (compression=off) and `tank/gz` (gzip-9) in pool a; `tank/lzjb`, `tank/zle`, `tank/zstd` in pool b; `tank/sha` (checksum=sha256) and `tank/nested/inner` in pool c, each populated with the same source tree by `tar` through the ZPL, then `zpool export`. |
| `zfs_tree.json` | The source tree (kind and SHA-256 / link target per path), written from the tree itself by the build. |
| `zfs_rnd_head.hex` | First 64 bytes of the source tree's `rnd.bin` (incompressible, stored raw), to find a stored copy in the image. |

| `zfs_label.bin` | The first 256 KiB (label 0) of `zfs_pool_a`: fuzz seed for the label and uberblock path (the pool's data lies past 4 MiB, beyond the fuzz tool's seed size). |
