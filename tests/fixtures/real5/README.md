# Fixtures of round 5, lane u5/real

Built or cut from public data; nothing private. All small.

| File | How it was made |
|---|---|
| `fat-with-tail.img.gz` | Debian `dosfstools` 4.2 / `mtools` 4.0.43 in WSL: `truncate -s 8000K t.img; mkfs.vfat -n ACMESEED t.img; mcopy -i t.img hello.txt ::HELLO.TXT; truncate -s 8016K t.img`, then `gzip -9n`. A FAT volume of 8,192,000 bytes followed by 16,384 bytes of partition rounding. |
| `fat16-empty.img.gz` | `truncate -s 32M e.img; mkfs.vfat -F 16 -n EFI-SYSTEM e.img` (nothing copied in), `gzip -9n`. |
| `cros-fw-vblock.bin` | 4,396 bytes at 0x200000 of `bios-elm.ro-8438-140-0.rw-8438-257-0.bin`, the firmware image inside `chromeos-firmwareupdate` of the public Chrome OS recovery image `chromeos_16503.76.0_elm_recovery_stable-channel` (dl.google.com, list in `recovery.json`). A signed keyblock and firmware preamble (public key only). |
