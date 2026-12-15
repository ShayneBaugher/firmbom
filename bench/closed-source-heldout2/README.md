# Closed-source held-out set 2

Six publicly downloadable, closed-source firmware images that firmbom had never been run on or tuned against when
the truth was built. Same method and format as `bench/closed-source` and `bench/closed-source-heldout` (CycloneDX
truth with `truth:*` properties, scored by `bench/closed-source/evaluate.py`). It replaces the first held-out set,
whose five images became tuned-on on 2026-12-13 (see `bench/closed-source-heldout/README.md`).

**Status: tuned-on since 2026-12-14.** By the maintainer's decision, detection was then fixed from these images'
misses (signatures, kernel module naming, web libraries, RTOS SDKs, salvage of a file system decoded from a
damaged stream). They are no longer held-out evidence for anything. The held-out role passed to
`bench/closed-source-heldout3`. See `RESULTS.md` (fourth run) and `NOTES.md`.

**Earlier status: unpacking-tuned since 2026-12-13.** After the first scoring run, unpackers were written for the five
containers firmbom could not open (script header + appended tar, embedded ELF in a vendor wrapper, repeating-key XOR,
DrayTek LZ4 chunks and PFS, Zigbee OTA/EBL, and a gzip stream whose trailer check fails). No signature, naming or
version change was made from these images, so the misses behind those containers are still held-out evidence for
detection; their unpacking no longer is. See `RESULTS.md`.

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
| fritzbox-7590 | AVM FRITZ!Box 7590, FRITZ!OS 08.51 | Linux 4.9.337, MIPS (tar: AVM EVA kernel + squashfs xz) |
| draytek-vigor2862 | DrayTek Vigor2862 3.9.9.14 STD | DrayOS 3 RTOS (LZ4 chunked RTOS + DrayFS web files) |
| asustor-adm | ASUSTOR ADM 5.1.5.RNU1, ARM64RT2 | Linux 5.10.107 NAS (sh header + tar: Image, xz cpio initramfs, builtin.tgz) |
| unifi-protect-cv22 | Ubiquiti UniFi Protect camera 5.6.25, Ambarella CV22 | Linux 5.4.215 (16-byte XOR obfuscation, Ambarella partitions, gzip ext4 rootfs whose stream fails its CRC) |
| tradfri-gateway | IKEA TRADFRI gateway 1.21.57 | Broadcom WICED, ThreadX/NetX Duo (signed ELF) |
| tradfri-bulb-cws | IKEA TRADFRI colour bulb 2.3.093 | Silicon Labs EFR32, EmberZNet (Zigbee OTA around an EBL) |

Candidates considered and not used: Schneider Modicon M340 (no verifiable direct link), ESP32-C6 ESP-AT (too close
to the tuned ESP32-C3 image), Axis cameras (login required), several vendors whose download pages could not be
fetched.

## Truth notes

- Built by assessor scripts kept outside the repository (`D:\firmbom-work\heldout2-corpus\scripts`), one spec per
  image; the `.md` beside each truth file lists the evidence per component.
- unifi-protect-cv22: the rootfs gzip stream does not decode cleanly, so the rootfs was read with a tolerant ext4
  reader; its file paths are less certain than its versions, and the web asset folders were not recovered.
- Proprietary third-party code (Paragon UFSD, Realtek/Ambarella media SDKs, EvoStream, codec libraries) is left out
  of the truth.

## Files

- `corpus.json` - URL, size, SHA-256 and scan target of each image.
- `truth/<image>.cdx.json` and `.md` - the truth SBOMs and assessor notes.
- `NOTES.md` - truth changes and gaps after scanning (none unless listed).
- `RESULTS.md` - the scoring run(s).

Score: `python bench\closed-source\evaluate.py SCANS --truth bench\closed-source-heldout2\truth -v`
(`SCANS/<image>/sbom.cdx.json`).
