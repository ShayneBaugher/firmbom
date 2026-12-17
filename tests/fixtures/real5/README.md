# Fixtures of round 5, lane u5/real

Built or cut from public data; nothing private. All small.

| File | How it was made |
|---|---|
| `fat-with-tail.img.gz` | Debian `dosfstools` 4.2 / `mtools` 4.0.43 in WSL: `truncate -s 8000K t.img; mkfs.vfat -n ACMESEED t.img; mcopy -i t.img hello.txt ::HELLO.TXT; truncate -s 8016K t.img`, then `gzip -9n`. A FAT volume of 8,192,000 bytes followed by 16,384 bytes of partition rounding. |
| `fat16-empty.img.gz` | `truncate -s 32M e.img; mkfs.vfat -F 16 -n EFI-SYSTEM e.img` (nothing copied in), `gzip -9n`. |
| `cros-fw-vblock.bin` | 4,396 bytes at 0x200000 of `bios-elm.ro-8438-140-0.rw-8438-257-0.bin`, the firmware image inside `chromeos-firmwareupdate` of the public Chrome OS recovery image `chromeos_16503.76.0_elm_recovery_stable-channel` (dl.google.com, list in `recovery.json`). A signed keyblock and firmware preamble (public key only). |
| `pei-x64.te` | The 2,408-byte x64 TE module `E039988B-0F21-4D95-AE34-C469B10E13F8.te` from the PEI firmware volume of a public Intel-platform firmware capsule (fwupd/LVFS, `Express-PTL-R3.1_10310-Firmware.cab`, ROM inside). |
| `fmp-auth-head.bin` | The first 2,833 bytes (monotonic count, WIN_CERTIFICATE_UEFI_GUID and its PKCS#7 signature) of the firmware image inside `ec.cap` of the public fwupd/LVFS embedded-controller update `GN100_ecfw_fused_3.13.7.cab`; the firmware itself is not kept. `openssl asn1parse -inform DER` reads the cut signature (bytes 32..2833) as PKCS#7 signedData. |
| `me-pchc.cpd` | The 8,192-byte `PCHC` code partition of the Intel ME 16.1 update capsule `Lenovo-T15pP15vGen3-ConsumerMEFirmware-16.1.43.2953.cab` (public fwupd/LVFS; partition located by the capsule's own flash partition table). Its manifest version (16.1.0.1014) is the one the handler must read. |
