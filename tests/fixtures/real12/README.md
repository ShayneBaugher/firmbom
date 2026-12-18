# Fixtures for `tests/test_real12_named.py`

Real files, unchanged (the named leaves are checked against what the producing tools wrote):

| File | Source |
|---|---|
| `kmod-modules.builtin.bin` | `usr/lib/modules/6.12.117+deb13-armmp/modules.builtin.bin` from the Debian stable armhf netboot installer `initrd.gz` (`https://deb.debian.org/debian/dists/stable/main/installer-armhf/current/images/netboot/netboot.tar.gz`), written by kmod `depmod` |
| `keyring-trixie-stable.pgp` | `usr/share/keyrings/debian-archive-trixie-stable.pgp` from the same initrd (a public archive signing key, binary OpenPGP) |
| `terminfo-linux` | `usr/share/terminfo/l/linux` from the same initrd (ncurses compiled terminfo, with an extended block) |
| `terminfo-screen.xterm-256color` | `/usr/share/terminfo/s/screen.xterm-256color` of Ubuntu 24.04 `ncurses-base` 6.4+20240113 (extended block whose string-offset count is one less than the capacity: the case that needed care) |
| `ld.so.cache` | `/etc/ld.so.cache` written by `ldconfig` of Ubuntu 24.04 `libc-bin` 2.39 (new format with the extension block) |
| `cirrus-spk-prot.bin` | `cirrus/cs35l41-dsp1-spk-prot.bin` of the Alpine 3.x `modloop-lts` (linux-firmware, zstd-decompressed): a `WMDR` coefficient file (`https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/netboot/modloop-lts`) |
| `cirrus-misc.wmfw` | `cirrus/cs35l56-b0-dsp1-misc-10280c63-spkid0.wmfw` from the same modloop (linux-firmware, zstd-decompressed): a `WMFW` DSP firmware |
