# EROFS fixtures

Built in the WSL distro `binsbom` with erofs-utils 1.7.1 (`mkfs.erofs`). Source tree:

- `hello.txt` ("hello erofs\n")
- `dir/nested.txt` ("nested file\n")
- `dir/sub/` (empty directory)
- `big.txt` (600 lines `line NNNNN lorem ipsum dolor sit amet\n`, 22800 bytes)
- `link` -> `hello.txt` (symlink)

Commands (`-T0` fixes timestamps so the images are reproducible; script: `D:\firmbom-work\mkerofs.sh`):

```
mkfs.erofs -T0 plain.erofs  <src>            # FLAT_PLAIN / FLAT_INLINE layouts, 4 KiB blocks
mkfs.erofs -T0 -zlz4 lz4.erofs  <src>       # z_erofs LZ4 (compressed layouts)
mkfs.erofs -T0 -zlz4hc lz4hc.erofs <src>     # z_erofs LZ4HC
```

All three are fully decoded by the tests (`big.txt` is compressed in the `lz4*` images).

## z_erofs layout fixtures (`z-*.erofs`)

A second source tree (seeded random text and bytes; SHA-256 of every file in `z-manifest.txt`):
`tiny`, `bin/text` (40,000 B text), `bin/rand` (9,000 B random), `lib/mixed` (text + random + text),
`lib/sub/zeros` (30,000 zero bytes), `lib/sub/dup` (a repeated block). Script:
`D:\firmbom-work\erofs\genfix.sh`; every image passes `fsck.erofs`.

```
mkfs.erofs -T0 --all-root -U<fixed> -zlz4hc -C16384 -Eztailpacking   z-lz4hc-big-ztail.erofs  # big pclusters, inline tail
mkfs.erofs ... -zlz4hc -Efragments,dedupe   z-frag-dedupe.erofs    # tail fragments, partial refs, interlaced plain
mkfs.erofs ... -zlz4 -Eall-fragments        z-allfrag.erofs        # whole files in the packed inode
mkfs.erofs ... -zlzma -C32768 -Eztailpacking z-lzma.erofs          # MicroLZMA
mkfs.erofs ... -zdeflate                    z-deflate.erofs        # raw DEFLATE
mkfs.erofs ... -zlz4 -Elegacy-compress      z-legacy.erofs         # full (8-byte) lcluster indexes
```
