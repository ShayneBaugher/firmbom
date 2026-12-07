# Closed-source vendor firmware bench

Thirteen publicly downloadable, closed-source firmware images, each assessed by hand into a "truth" SBOM, and a
scorer that compares a firmbom scan against it. Unlike the open-source benches (whose truth comes from the build
system), nothing here ships a build manifest: the truth is what a reviewer could establish from the image itself,
with the evidence for every entry written down.

| image | what | kind |
|---|---|---|
| asus-rt-ac68u | ASUS RT-AC68U router 3.0.0.4.386_40558 | Linux (Broadcom, 2.6.36) |
| netgear-r7000 | NETGEAR R7000 router 1.0.11.136 | Linux (Broadcom, 2.6.36) |
| tplink-wr841n-v14 | TP-Link TL-WR841N v14 (US) 260521 | Linux (MediaTek) |
| dlink-dir859 | D-Link DIR-859 A1 1.03B04 | Linux (Qualcomm Atheros) |
| dlink-dcs932l | D-Link DCS-932L B1 IP camera 2.18.01 | Linux (Ralink, 2.6.21) |
| ubnt-er-x | Ubiquiti EdgeRouter X, EdgeOS 2.0.9-hotfix.7 | Linux (Debian 9 based, 4.14) |
| mikrotik-ros-mipsbe | MikroTik RouterOS 7.16.2 system package (mipsbe) | Linux (5.6) |
| esp-at-c3 | Espressif ESP-AT 3.3.0.0 for ESP32-C3 | RTOS (ESP-IDF / FreeRTOS) |
| zstack-cc2652p | TI CC2652P Z-Stack coordinator 20240710 | bare metal / TI-RTOS |
| nordic-s140 | Nordic S140 SoftDevice 6.1.1 | bare metal |
| rpi-start4 | Raspberry Pi VideoCore start4.elf | RTOS (ThreadX) |
| rpi-bootcode | Raspberry Pi bootcode.bin | bare metal |
| cypress-43455 | Cypress/Infineon CYW43455 Wi-Fi firmware | RTOS |

## Files

- `corpus.json` — download URL, SHA-256 and scan target of every image.
- `fetch.py DEST` — downloads the corpus (checking hashes) and extracts each scan target.
- `truth/<image>.cdx.json` — the truth SBOM (CycloneDX). Each component carries `truth:` properties:
  `class` (`third-party` or `vendor`), `files`, `version_basis` (the evidence), `confidence`, and where needed
  `aliases`, `version_alternatives`, `detectable=false` (present, but nothing in the image shows it) and
  `version_detectable=false` (the release is not stated in the image).
  Paths are relative to the image's root file system; `outer!/inner` is a file inside an archive,
  `npk:FileContainer/<path>` a file of a RouterOS package outside its SquashFS, and `file#region` a part of a
  file (`boot/kernel#initrd.cpio.xz(@0x169ea4)/init`: a file in the stream at that offset of the file).
- `truth/<image>.md` — the assessor's notes for the image.
- `ADJUDICATION.md` — every change made to the assessors' truth after scanning, each with the evidence from the
  image that settled it. Disagreements were settled by looking at the image, never by what firmbom reported.
- `adjudicate.py` — applies one change (or a `--batch FILE.json` of them) to a truth file and logs it in
  `ADJUDICATION.md`.
- `evaluate.py SCANS_DIR --truth truth [-v]` — scores scans (`SCANS_DIR/<image>/*.cdx.json`) against the truth.
- `show.py`, `sigq.py` — lookup aids for adjudication.

## Scores

`evaluate.py` reports per image:

- **recall** — third-party components of the truth that firmbom names (by name, purl name, CPE product or alias);
- **version** — of those with a stated release, the share where firmbom's version is the truth's (or an
  accepted alternative);
- **false IDs** — components firmbom reports that are in neither the third-party nor the vendor truth
  (unattributed groups of the image's own code are not counted);
- **vendor** — the share of the vendor components' files that some firmbom component lists.

Closed-source vendor code without public identity (a router maker's own daemons) is expected to appear as
unattributed groups, not as named components; naming it is a false identity.

## Current result

All 13 images: 735 of 735 third-party components found, every stated release exact, no false identities,
and every vendor file listed by some component. MikroTik's co-processor firmware in `/etc` (RouterBOOT `.fwf`
images, PoE/fan controller `.stm32`, `.samd20`, `.atflash`, `stm8_hw_monitor.bin`) is reported as an
unattributed firmware group, each file recognised as code for its CPU (MIPS, Cortex-M behind a 64-byte header,
AVR, STM8). rpi-bootcode has no third-party component.

Caveat: the truth was built by the same agent that tuned firmbom against it (with every post-scan change
justified by image evidence in `ADJUDICATION.md`), so these scores measure agreement with a careful manual
assessment, not an independent audit.
