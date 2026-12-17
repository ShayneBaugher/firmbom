# Closed-source held-out set 4

Seven publicly downloadable, closed-source firmware images that firmbom had never been run on or tuned against when
the truth was built. Same method and format as `bench/closed-source` and held-out sets 1-3 (CycloneDX truth with
`truth:*` properties, scored by `bench/closed-source/evaluate.py`). No vendor or product line overlaps the earlier
sets.

**Status: TUNED-ON as of the 2026-12-16 bulletproof round (branch `detect/bulletproof`).** The truth was committed
before any firmbom run (held-out measure: 530/603, see RESULTS.md); the round then fixed detection from the sort
results, so these seven images no longer measure generalisation. A fresh held-out set 5 is needed.

## The held-out rule

- **No firmbom code or data may be changed because of these images** while they are used as held-out. A fix made
  from their misses makes them tuned-on: record them as such, here and in RESULTS.md.
- Each truth file was written from the image bytes alone (firmbom was not run, imported or read), and committed
  **before** firmbom was run on that image.
- A truth entry may be changed afterwards only on re-checked image evidence, logged in `NOTES.md` with that
  evidence, never because of what firmbom reports. While the set is held-out, a truth gap found after scanning is
  recorded in `NOTES.md`, not applied.

## Images

| image | what | kind | third-party (versioned) / vendor |
|---|---|---|---|
| trendnet-tew827dru | TRENDnet TEW-827DRU v2, 2.11B01 | Linux 3.10.14, MediaTek MT7621 (uImage LZMA kernel + squashfs xz; QSDK/OpenWrt opkg database) | 101 (94) / 1 |
| reolink-rlc510a | Reolink RLC-510A camera, v3.0.0.4348 | Linux 5.10.61, SigmaStar SSC377 (Reolink .pak: loaders, xz U-Boot, kernel, two squashfs) | 44 (30) / 2 |
| advantech-icr320x | Advantech ICR-320x router, 6.6.2 | Linux 6.1.175, TI AM335x (gzip tar: JFFS2 rootfs + signature; licence files per component) | 73 (71) / 1 |
| wago-pfc-750-8x0x | WAGO PFC100/PFC200 G1, 03.10.08(22) | Linux 5.15.19-rt, PTXdist (zip .wup: RAUC bundle squashfs, root.tar.gz, opkg database; CODESYS) | 146 (142) / 1 |
| keba-kecontact-p30c | KEBA KeContact P30 c-series, 3.11.84 | TI TM4C129 Cortex-M, FreeRTOS (raw flash image) | 5 (0) / 1 |
| nabucasa-zbt2 | Nabu Casa ZBT-2 Zigbee NCP, 7.5.1.0 | Silicon Labs EFR32MG24, bare metal (unencrypted GBL3) | 4 (2) / 1 |
| terramaster-f2-210 | TerraMaster F2-210 TOS 4.2.07 | Linux 4.4.18 arm64, Realtek RTD129x (xz tar of the root file system; OpenWrt 15.05.1 opkg database) | 230 (212) / 1 |

603 third-party components, 551 with a stated version.

Candidates considered and not used (reason): Axis (download behind a login and licence page), Vivotek (bot
challenge), Hanwha Vision and Foscam (OpenSSL-encrypted images), Phoenix Contact CHARX (HTTP 403), go-e, Wallbox,
Easee (no public firmware file), Fronius (firewall; the one link found is 404), SMA (no direct link), Victron device
firmware (login), KEBA P30 x-series and M20 (OpenPGP-encrypted or password-protected), WAGO PFC200 G2 (larger image
of the same vendor), QNAP (encrypted).

## Truth notes

- Built by assessor scripts kept outside the repository (`D:\firmbom-work\heldout4-corpus\<image>\scripts`), one
  spec per image; the `.md` beside each truth file lists the evidence per component.
- Paths are relative to the extracted root file system; raw regions are `<file>#offset`. WAGO's boot loaders are
  relative to the RAUC bundle root; Reolink's app partition is placed at `mnt/app`.
- Where the package database and the binary disagree, the binary's stated version is the truth and the database's
  is a `truth:version_alternatives` entry (WAGO glibc 2.30 vs 2.23; TerraMaster inadyn 2.7 vs 2.3.1, medium).
- Repackaged projects keep their upstream identity (TerraMaster's syscontrol is sysstat 11.1.5).
- Not assessed (each truth's `.md` says more): UPX-packed executables (TRENDnet trl-client, six TerraMaster vendor
  tools), TerraMaster's per-file encrypted PHP, LZO kernel payloads of WAGO, Go modules beyond the runtime, the
  SigmaStar SDK's sub-libraries (one entry), kernel built-ins beyond linux itself.
- Static libraries without a release string (KEBA's FreeRTOS, lwIP, nanopb; ZBT-2's RAIL, Mbed TLS) are listed
  without a version: a scanner that names a version for them should be checked against the image.
- nabucasa-zbt2: the download's SHA-256 was re-taken from the file and checked against the vendor release
  manifest's SHA3-256 (corpus.json).

## Files

- `corpus.json` - URL, size, SHA-256 and scan target of each image.
- `truth/<image>.cdx.json` and `.md` - the truth SBOMs and assessor notes.
- `NOTES.md` - truth changes and gaps after scanning (none unless listed).

Score: `python bench\closed-source\evaluate.py SCANS --truth bench\closed-source-heldout4\truth -v`
(`SCANS/<image>/sbom.cdx.json`).
