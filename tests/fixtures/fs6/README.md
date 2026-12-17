# fs6 fixtures

| file | how it was built |
|---|---|
| `hfsx.img.xz` | 8 MiB HFS+ volume: `mkfs.hfsplus -v AcmeVol` (hfsprogs 540.1), then populated by the Ubuntu 6.8.0-155 kernel's own `hfsplus` driver under QEMU/TCG (`mkhfsx.sh`): files and a symlink from a source tree, then `setfattr` of `user.*` and `osx.*` attributes on files and directories. The guest's `getfattr -d -m - -e hex` listing agreed with the values below. The driver stores `osx.NAME` as the attribute `NAME`. |
| `hfsx.manifest.json` | SHA-256 of every data file (from the source tree) and of every attribute value (from the `setfattr` arguments), keyed by the member path firmbom must produce. Written by the build, never by firmbom. |

The Linux driver cannot write resource forks or fork-type attributes (inline attributes only), so those are tested on
volumes built in code (`tests/test_fs6_hfsplus.py`) and, for resource forks, on the macOS-written
`tests/fixtures/disks/hfsplus.raw.gz`.
