# Round 10 fixtures (lane u10/real)

All three come from OpenWrt 25.12.6 images (downloads.openwrt.org, public releases), extracted by firmbom itself.

* `arm64-image-head.bin`: the first 8 KiB of `kernel8.img` (the 12.9 MB uncompressed arm64 kernel) of
  `openwrt-25.12.6-bcm27xx-bcm2711-rpi-4-squashfs-factory.img.gz`, partition 1 (FAT). Only the 64-byte header matters
  to the probe; the image_size field (13,303,808) is the kernel's own effective size, larger than this truncation.
* `regulatory.db`: `/lib/firmware/regulatory.db` (6,332 bytes, wireless-regdb, version 20, 182 countries) of the same
  image's squashfs root.
* `uimage-empty.bin`: `kernel/initrd.buffalo` (64 bytes: a U-Boot legacy header named "OpenWrt fake ramdisk", data size 0)
  of `openwrt-25.12.6-mvebu-cortexa9-buffalo_ls220de-squashfs-sysupgrade.bin`.

The RISC-V `Image` header has no fixture from a real kernel (the only public RISC-V kernels met this round start with
the EFI stub's `MZ` and are PE files); the tests build the header from `Documentation/arch/riscv/boot-image-header.rst`.
