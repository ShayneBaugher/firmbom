# Lane fs6: file system remainder, round 6 (branch u6/fs)

Notes for the coordinator to fold into `docs/FORMATS.md`. Fixtures: `tests/fixtures/fs6/README.md`.

## HFS+ extended attributes and resource forks (`handlers/hfsplus.py`): opened

* Attributes B-tree (TN1150): inline records (0x10) and fork records (0x20, with 0x30 continuation records keyed by the
  first block they map) become members `<path>#xattr/<name>` (directories and symlinks too; the volume root's are
  `#xattr/<name>`). `com.apple.decmpfs` stays internal. Names have `/` and NUL replaced by `_`. Extents of a fork attribute
  that do not cover its size are warned about.
* A non-empty resource fork becomes `<path>#rsrc`, except when decmpfs consumed it (types 4, 8, 10, 12).
* Finder info (catalog record) is not an attribute and is not emitted.
* Verified: volume written by the Ubuntu 6.8 `hfsplus` driver (inline `user.*` / `osx.*` attributes on files, directories,
  an empty value, a 3000-byte value): every member's SHA-256 equals the value passed to `setfattr` (the guest's
  `getfattr` listing agreed). The Linux driver writes no resource forks or fork attributes: those are covered by volumes
  built in code (fork attribute with a continuation record, resource forks over one and two blocks, damaged attribute
  tree) and, for resource forks, by the macOS-written `disks/hfsplus.raw.gz` (every `#rsrc` member's size equals the fork's
  logical size). **Fork-type attributes and resource-fork bytes are not verified against a macOS-written volume.**
