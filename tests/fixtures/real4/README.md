# real4 fixtures

- `tftpboot.scr` (796 bytes): the U-Boot script image `debian-installer/armhf/tftpboot.scr` cut unchanged from the
  public Debian `netboot.tar.gz` for armhf
  (`https://deb.debian.org/debian/dists/stable/main/installer-armhf/current/images/netboot/netboot.tar.gz`, fetched
  2026-12-16). Legacy uImage header, type 6 (script), compression byte 1, payload = be32 length, be32 0, script text.
- `acme-none.scr`: built with u-boot-tools `mkimage -A arm -O linux -T script -C none -n acme-boot -d acme.txt` (script: three lines starting `echo hello from acme`).
- `pei-small.te` (1,496 bytes): a UEFI Terse Executable (a PEI module, AArch64) cut unchanged from the firmware volume of
  `QEMU_EFI.fd` in the Ubuntu 24.04 `qemu-efi-aarch64` 2024.02-2ubuntu0.10 package (EDK2, BSD-2-Clause-Patent;
  the TE with the fewest bytes found by searching the volume for the `VZ` signature at the start of a file section).
