# Closed-source held-out set 6

Seven publicly downloadable, closed-source firmware images that firmbom had never been run on or tuned against when
the truth was built. Same method and format as `bench/closed-source` and held-out sets 1-5 (CycloneDX truth with
`truth:*` properties, scored by `bench/closed-source/evaluate.py`). Every vendor is new to the bench: none appears in
sets 1-5, the closed-source bench, the crawl sample used by the 10x10 rule waves, or any tuning round.

**Status: HELD-OUT.** Truth committed 2026-12-17, before any firmbom run on these images.

## The held-out rule

- **No firmbom code or data may be changed because of these images** while they are used as held-out. A fix made
  from their misses makes them tuned-on: record them as such, here and in RESULTS.md.
- Each truth file was written from the image bytes alone (firmbom was not run, imported or read), by a separate
  assessor per image, and committed **before** firmbom was run on that image.
- A truth entry may be changed afterwards only on re-checked image evidence, logged in `NOTES.md` with that
  evidence, never because of what firmbom reports. While the set is held-out, a truth gap found after scanning is
  recorded in `NOTES.md`, not applied.

## Images

| image | what | kind | third-party (versioned) / vendor |
|---|---|---|---|
| keenetic-kn1010 | Keenetic Giga KN-1010 router, KeeneticOS 4.03.C.6.3-9 | Linux 4.9, MediaTek MT7621 MIPS, musl (uImage LZMA kernel + squashfs xz; no package database) | 72 (52) / 3 |
| milesight-ms-c-e | Milesight MS-Cxxxx-xxE network camera, 61.8.0.5-r6 | Linux 4.19.91, Novatek NA51055 ARMv7, Buildroot 2019.05.2 (zip of a raw NAND dump: UBI, UBIFS) | 79 (51) / 3 |
| insys-ebw | INSYS icom EBW industrial router, 2.12.22 (Monitoring 2.6.3) | Linux 3.4.108 and 2.6.39.4, Atmel AT91 ARM (zip: nested uImage, squashfs, xz cpio initramfs) | 40 (26) / 1 |
| wd-mycloud-ex2ultra | Western Digital My Cloud EX2 Ultra NAS, My Cloud OS 5 5.28.105 | Linux 4.14.22, Marvell Armada ARMv7 (WD section table: uImage xz kernel, gzip ext2 ramdisk, squashfs xz rootfs) | 329 (276) / 6 |
| frsky-x20 | FrSky Tandem X20 RC transmitter, ETHOS 26.2.1 (FCC) | Cortex-M7, FreeRTOS, stripped C++ (zip: raw firmware.bin) | 9 (1) / 1 |
| solarlog-base-6.4.3 | Solar-Log Base PV data logger and energy manager, 6.4.3 build 178 | Linux, NXP i.MX6UL (gzip + signature trailer; record stream XORed with 0xd3 holding two raw UBIFS images) | 88 (86) / 1 |
| fanvil-x5u | Fanvil X5U Pro IP phone, 2.12.26.4 | Linux 4.9.84, SigmaStar SSD21x, glibc 2.30 (Fanvil container: xz kernel, three squashfs trees) | 87 (55) / 3 |

704 third-party components, 547 with a stated version; 18 vendor components.

Candidates considered and not used (reason): Robustel R2120 and Milesight UR35 routers (encrypted payloads),
Weidmueller (HTTP 403), Westermo, Hirschmann and HMS Ewon (registration), TOTOLINK (login), Wavlink (no direct URL),
Mobotix (form-gated), Buffalo LinkStation (licence tick-box, expiring signed URL), Inovelli and Zigbee OTA files (under
2 MB), Garmin (no stable vendor URL). Each lane's notes list more.

## Truth notes

- Built by assessor scripts kept outside the repository (`D:\firmbom-work\heldout6-corpus\<image>\scripts`), one
  spec per image; the `.md` beside each truth file lists the evidence per component.
- Paths are relative to the extracted root file system(s) as each `.md` describes (INSYS: `root_ebw/` and
  `root_ebwL/` for the two variants; Fanvil: the three squashfs trees merged as on the device).
- Where a package list and the binary disagree, the binary's stated version is the truth and the list's is a
  `truth:version_alternatives` entry. Two copies of one component (a shared library plus a static copy inside a
  vendor program) are one entry with both paths: Fanvil OpenSSL 3.5.7 (static 1.1.1n in 3cxsbc as an alternative),
  glibc and expat; Milesight FFmpeg (shared libraries plus a decoder.wasm).
- Solar-Log ships its own package list (`legal_notices.json`); entries that rest only on it are medium confidence.
- Not assessed (each truth's `.md` says more): INSYS's Monitoring 2.6.3 payload (OpenSSL-encrypted), FrSky's code
  region (no readable strings: CMSIS, HAL, USB, crypto unnamed), Solar-Log's bare-metal MCU images, Milesight's AI
  models and kernel internals, Keenetic's bundled npm packages inside `main.*.js`, WD's geodb and embedded Go data.
- Static libraries without a release string are listed without a version: a scanner that names a version for them
  should be checked against the image.

## Files

- `corpus.json` - URL, size, SHA-256 and scan target of each image.
- `truth/<image>.cdx.json` and `.md` - the truth SBOMs and assessor notes.
- `NOTES.md` - truth changes and gaps after scanning (none unless listed).

Score: `python bench\closed-source\evaluate.py SCANS --truth bench\closed-source-heldout6\truth -v`
(`SCANS/<image>/sbom.cdx.json`).
