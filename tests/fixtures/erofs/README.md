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

`plain.erofs` is fully decoded by the tests. The compressed variants exercise the
`erofs-compressed-unsupported` path: small files are stored uncompressed, `big.txt` is compressed.
