# Round 9 fixtures

* `swap4k.img.gz`, `swap64k.img.gz`: Linux swap areas made with util-linux `mkswap` (Debian, WSL):
  `truncate -s 1M swap4k.img; mkswap -L fbswap -U 11111111-2222-4333-8444-555555555555 swap4k.img` and
  `truncate -s 2M swap64k.img; mkswap -p 65536 -L big64 -U aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee swap64k.img`,
  then `gzip -9`. `blkid -p` on the 64 KiB area reports LABEL=big64 and the UUID above.
* `hybrid.iso.gz`: a hybrid ISO (MBR + GPT whose second partition is the El Torito image inside the ISO), built in WSL
  with xorriso 1.5.6 and isolinux's `isohdpfx.bin`: a tree of `.RELEASE`, `apks/pkg.txt` (20 KB of base64 random text,
  sha256 475591fde7877430fc7ea0fb8d3ed171bb72a704537507561003698ab6b730a8), `boot/note.txt` ("hello") and
  `boot/efi.img` (1440 KiB FAT12 from mkfs.vfat), then
  `xorriso -as mkisofs -o hybrid.iso -J -R -V HYB -isohybrid-mbr /usr/lib/ISOLINUX/isohdpfx.bin -e boot/efi.img -no-emul-boot -isohybrid-gpt-basdat root`
  and `gzip -9`. `xorriso -report_system_area` lists MBR partitions 1 (type 0x00, whole volume) and 2 (0xef, `/boot/efi.img`).
