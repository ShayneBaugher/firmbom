# Closed-source held-out set 3

Seven publicly downloadable, closed-source firmware images that firmbom had never been run on or tuned against when
the truth was built. Same method and format as `bench/closed-source`, `bench/closed-source-heldout` and
`bench/closed-source-heldout2` (CycloneDX truth with `truth:*` properties, scored by
`bench/closed-source/evaluate.py`). No vendor or product line overlaps the earlier sets.

**Status: tuned-on since 2026-12-15** (the set 3 detection round; see RESULTS.md). Truth for every image was
committed before firmbom was run on it. Its first run (357 on main, 358 with the set 2 round, of 432) is the
held-out measure.

## The held-out rule

- **No firmbom code or data may be changed because of these images** while they are used as held-out. A fix made
  from their misses makes them tuned-on: record them as such.
- Each truth file was written, from the image bytes alone (firmbom was not run, imported or read), and committed
  **before** firmbom was run on that image.
- A truth entry may be changed afterwards only on re-checked image evidence, logged in `NOTES.md` with that
  evidence, never because of what firmbom reports. While the set is held-out, a truth gap found after scanning is
  recorded in `NOTES.md`, not applied.

## Images

| image | what | kind |
|---|---|---|
| teltonika-rut241 | Teltonika RUT241, RutOS 00.07.24.10 | Linux 5.15.200, MIPS (uImage LZMA kernel + squashfs xz, OpenWrt opkg metadata) |
| linksys-mx4200 | Linksys Velop MX4200 1.0.13.216903 | Linux 4.4.60, Qualcomm IPQ807x (FIT gzip kernel + UBI with squashfs rootfs) |
| zyxel-nas326 | Zyxel NAS326 V5.21(AAZF.18)C0 | Linux 3.10.39 NAS (zip; 'SIG' container: gzip kernel with built-in cpio initramfs + gzip ext2 sysdisk) |
| mennekes-amtron-pro | MENNEKES AMTRON Professional ECU 5.33.11-21500 | EVSE, Buildroot Linux 4.14.181 (Debian .deb with nested .debs, mostly static uClibc-ng binaries) |
| mennekes-amtron-4you | MENNEKES AMTRON 4You 2023.21.11528 | EVSE, bare Cortex-M MCU image (Kostal update header), vendor code only |
| moxa-mgate-mb3170 | Moxa MGate MB3170 v4.7 | industrial Modbus gateway, Moxa RTOS ('*FRM' header, uncompressed ARM image + web pages) |
| smlight-slzb06 | SMLIGHT SLZB-06 SLZB-OS 3.4.7 | ESP32 app image (ESP-IDF 5.5.4, Arduino, gzip web assets) |

Candidates considered and not used:

- Ubisys S1-R/S2 and H1 Zigbee OTA files (downloaded, 249,598 and 182,526 bytes): payload encrypted (entropy 8.0,
  no strings).
- Digi XBee3 Zigbee 100B (downloaded, XB3-24Z_100B.zip, 2,908,308 bytes): the GBL starts with an encryption-init
  tag and every image file is encrypted.
- GoPro HERO (2018) 01.10.00 (downloaded, UPDATE.zip, 48,225,910 bytes): a 105 MB multi-OS Ambarella container
  (ThreadX RTOS part plus Linux with UBI/squashfs); not assessed, to keep every truth in the set complete.
- Ledvance Zigbee OTA (only encrypted files offered), Schneider EVlink (download server returns 403), KEBA
  KeContact P30 and ABB Terra AC (no direct public file; app-only updates), Sony XAV head units (site refuses
  automated access), Reolink and Amcrest (no direct link / sign-up gated), GL.iNet (download centre not fetchable),
  Nordic Thingy:91 (vendor already in the tuned closed-source set), MENNEKES HCC3 (same vendor, very large).

## Truth notes

- Built by assessor scripts kept outside the repository (`D:\firmbom-work\heldout3-corpus\scripts`), one spec per
  image; the `.md` beside each truth file lists the evidence per component.
- teltonika-rut241: versions from the opkg control files (upstream version without the `-<pkgrelease>` suffix;
  git snapshots kept as `YYYY-MM-DD-hash`).
- mennekes-amtron-pro and zyxel-nas326 have no package database: components come from banners, SONAMEs and
  library error strings in the binaries. mennekes-amtron-pro is an update package, not a full root file system.
- mennekes-amtron-4you holds only the vendor entry: no third-party name, banner or version is present in the
  bytes. A scanner that names third-party code there should be checked against the image.
- Proprietary third-party code is left out (Qualcomm/Tuxera/Ookla binaries on the MX4200, Twonky Server and
  Tuxera NTFS on the NAS326); open-source code statically inside such binaries is listed.
- Where an image ships two versions of one component (OpenSSL 3.0.9 and 1.1.1k, mosquitto 2.0.10 and 1.6.9,
  Boost 1.65.0 and 1.47.0, several jQuery copies), the truth has one entry with the others in
  `truth:version_alternatives`.

## Files

- `corpus.json` - URL, size, SHA-256 and scan target of each image.
- `truth/<image>.cdx.json` and `.md` - the truth SBOMs and assessor notes.
- `NOTES.md` - truth changes and gaps after scanning (none unless listed).

Score: `python bench\closed-source\evaluate.py SCANS --truth bench\closed-source-heldout3\truth -v`
(`SCANS/<image>/sbom.cdx.json`).
