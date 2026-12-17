# real4 fixtures

- `tftpboot.scr` (796 bytes): the U-Boot script image `debian-installer/armhf/tftpboot.scr` cut unchanged from the
  public Debian `netboot.tar.gz` for armhf
  (`https://deb.debian.org/debian/dists/stable/main/installer-armhf/current/images/netboot/netboot.tar.gz`, fetched
  2026-12-16). Legacy uImage header, type 6 (script), compression byte 1, payload = be32 length, be32 0, script text.
- `acme-none.scr`: built with u-boot-tools `mkimage -A arm -O linux -T script -C none -n acme-boot -d acme.txt` (script: three lines starting `echo hello from acme`).
- `pei-small.te` (1,536 bytes; section data at PointerToRawData - StrippedSize + 40): a UEFI Terse Executable (a PEI module, AArch64) cut unchanged from the firmware volume of
  `QEMU_EFI.fd` in the Ubuntu 24.04 `qemu-efi-aarch64` 2024.02-2ubuntu0.10 package (EDK2, BSD-2-Clause-Patent;
  the TE with the fewest bytes found by searching the volume for the `VZ` signature at the start of a file section).
- `OVMF_VARS_4M.ms.fd.gz` (gzip of the unchanged 540,672-byte file): the NVRAM variable store with Secure Boot keys of the
  Ubuntu 24.04 `ovmf` 2024.02-2ubuntu0.10 package (`/usr/share/OVMF/OVMF_VARS_4M.ms.fd`, EDK2 BSD-2-Clause-Patent).
  Independent view: `virt-fw-vars -i OVMF_VARS_4M.ms.fd --output-json` (python package `virt-firmware`) lists 30 variables
  (db 7636 bytes, dbx 76, KEK 3936, PK 870, certdb, boot entries ...); the handler emits the same 30 by name and size.
- `ext4-xattr-symlink.img.gz` (gzip of a 4 MiB image): built stand-in for the Tizen `hal.img` finding (the real image is
  108 MB). `mkfs.ext4 -b 1024 -I 128 -O ^has_journal -d root x.img` (e2fsprogs 1.47.0) over a tree with `lib/libreal.so.1`,
  the symlinks `lib/libreal.so -> libreal.so.1` and `lib/other.so` (54-byte target), and a `trusted.smack` extended
  attribute on the first two (`os.setxattr(..., follow_symlinks=False)`); 128-byte inodes force the attribute into an
  external block, so the fast symlink's `i_blocks` is 2 (`debugfs stat`: "File ACL: 49", "Fast link dest").
- `ascii-200k.zst` (166 KB): `zstd -19` (zstd 1.5.5) of 200,000 printable ASCII bytes from `random.Random(7)` choosing
  among bytes 33..126 (the test regenerates the plain text). Its first block is 128 KiB of plain text compressed to
  more than 64 KiB, as in the first frame of an Ubuntu Core `initrd.img` (a 25 MiB frame whose first block is 69,014
  bytes), which the probe's 64 KiB input could not decode.
