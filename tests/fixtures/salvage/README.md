# Salvage fixtures

Built in WSL (Debian, mkfs.erofs and squashfs-tools) from the invented tree
`etc/acme.conf` and `usr/share/README`, all mtimes 1700000000:

    mkfs.erofs -T 1700000000 -U 3a8f0a64-2f61-4f60-9d5c-0d6a0c1e0009 erofs_small.img tree
    mksquashfs tree squashfs_small.img -comp gzip -noappend -all-root -all-time 1700000000 -mkfs-time 1700000000 -no-xattrs

File hashes (sha256): etc/acme.conf 449e4361...90, usr/share/README f6bfc387...b5 (full values in the tests).
Tests derive every variant (headers, byte swaps, altered magics, truncation) from these in Python.
