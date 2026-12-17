# Round 7, lane u7/auto: public automotive and embedded images and samples

Method as in `real4.md` / `real5.md` / `aaos6.md`: download public images and samples, scan each with this worktree's
`src` using an extraction-only run (`Extractor.scan`, tree written), read `unextracted`, `limits_hit`, `carve_failures`,
`errors` and every `data`/unknown leaf, and classify each one as bug, missing format, or closed by design. Nothing
downloaded is committed; fixtures are copies of small MIT-licensed files (`tests/fixtures/auto7/README.md`).

## Items scanned

| Item | Source | Size | Result |
|---|---|---|---|
| `cogu/autosar` (Python AUTOSAR library) with its demo system and `examples/xml` | GitHub master archive | 4.4 MB (zip) | 343 nodes; 25 ARXML files reported "not extracted" (finding 1) |
| `eerimoq/bincopy` (S-record, Intel HEX, TI-TXT, ELF, binary samples) | GitHub master archive | 0.9 MB | 194 nodes; 5 limits "transform search stopped after 6 full passes" on raw Cortex-M images (finding 2) |
| `python-intelhex/intelhex` | GitHub master archive | 0.1 MB | 62 nodes, nothing open |
| `mercedes-benz/odxtools` (ODX-D/C/V, PDX packages) | GitHub master archive | 0.7 MB | 510 nodes, 20 `odx-doc`, 2 `pdx`, nothing open |
| `cantools/cantools` (DBC, KCD, SYM, ARXML, CDD, LDF test files) | GitHub master archive | 1.3 MB | 552 nodes; 3 ARXML and 1 KCD skeleton files reported "not extracted" (finding 3) |
| candleLight 2.0 firmware (STM32 CAN adapters: `.bin`) | github.com/candle-usb/candleLight_fw release | 29 KB (7z) | opens; 7 raw Cortex-M `.bin` stay `data` (finding 5) |
| OCI layout and docker-save archives of `ghcr.io/eclipse-kuksa/kuksa-databroker` (5 layers) and `docker.io/library/alpine:3.20` (1 layer), written by `D:\firmbom-work\u7\dl\auto\ocipull.py` from the registry's own manifest and blobs | ghcr.io, registry-1.docker.io (anonymous pull) | 3-8 MB | all layers open as tar members, 0 unextracted (finding 6) |
| AGL salmon 19.0.4 `agl-ivi-demo-flutter-raspberrypi5.wic.xz` | archive.automotivelinux.org | 862 MB (xz), 8.31 GiB | NOT finished: refused at the default 8 GiB file limit (finding 4); a rerun with 16 GiB opened the GPT and the 8.8 GB ext4 root (110 k inodes) but the disk-bound shared machine did 1,000 files per 20 minutes, so it was stopped at 18,462 files; no classification |
| GrapheneOS `sunfish` (Pixel 4a, Android 15, Qualcomm) full A/B OTA zip, `payload.bin` | releases.grapheneos.org | 1.02 GB | extraction only, nesting depth capped at 3, 331 s: all 18 partitions rebuilt, every operation hash and every partition hash verified (finding 7) |
| AGL salmon 19.0.4 small pieces: x86-64 `bzImage`, rpi5 `Image`, `u-boot.bin`, `boot.scr`, dtb and dtbo, `grub-efi`, `systemd-boot`, `linuxx64.efi.stub`, both `initramfs-netboot-image` ext4.gz | archive.automotivelinux.org | 0.3-30 MB each | all open or are leaves by design; `u-boot.bin` raw bootloader; `bzImage` opens to `vmlinux` (probe cap on the 40 MB vmlinux recorded, as before); arm64 `Image` is a PE-stub kernel leaf; the two initramfs (635 nodes) open |

## Findings

| # | Region | Class | Disposition |
|---|---|---|---|
| 1 | ARXML files that hold only data types, constants, port interfaces, platform types or system descriptions (no software component, no BSW module): `NotThisFormat: no software components or modules` was recorded as an extraction error and an unextracted container (25 of 38 ARXML files of one project) | bug | fixed (`auto2_calib.py`): the elements that sit directly in a package's `ELEMENTS` list are listed in `components.txt` as `KIND<TAB>/package/name`, counted in `arxml_items`, and `arxml_definitions_only` is set. Checked against `xml.etree` on the two fixtures (same kinds and counts) |
| 2 | Raw Cortex-M images of 12-18 KB: after the byte-swapped and bit-reversed copies of the 12 KB head showed a 4-byte magic of a boot-parameter format, six whole-file passes were spent and `transform search stopped after 6 full passes` was recorded as a limit (5 files in one repository) | bug | fixed (`salvage/steps.py`): a file no larger than the transform sample (40 KiB) is transformed in one small write; its attempts do not count against `MAX_VERIFY` (every attempt is still validated by a probe, so nothing is accepted without a format check). The constant `CHEAP_SIZE` is monkeypatched to 0 in `test_transform_pass_cap_is_recorded` |
| 3 | A complete ARXML document with a root and no element in any package, or a KCD with a `NetworkDefinition` and no `Message`: recorded as unextracted | bug (skeleton files are valid) | fixed: `opened_empty` (the flag the engine already accepts for empty volumes and vbmeta). A cut document (no `</AUTOSAR>`) is still "not this format" |
| 4 | An 8.31 GiB `.wic.xz`: the xz stream is refused at the default `max_file_bytes` (8 GiB), then the 862 MB of compressed bytes are carved for 600 s (the probe-time limit) and the file ends as one unexplained high-entropy region | limit by design, needs a coordinator decision | not changed (the limit is in `extract/base.py` and `cli/scan.py`, outside this lane). Real Yocto `.wic` images of an 8-16 GiB disk are common; the CLI has no flag for `max_file_bytes`. Suggest: raise the default to 16 GiB (the container limit is already 16 GiB), or add `--max-file-gib`. See also "Not done" |
| 5 | Raw Cortex-M `.bin` firmware (CAN adapters, `candleLight_fw`; the `bincopy` ELF-derived `.bin` files; bare S-record segments) | closed by design | raw vector table + code, no container; the same decision as `real5.md` |
| 6 | OCI image layouts and `docker save` archives: each layer is a `tar`/`gzip` member and opens; layers are separate sibling trees (no overlay merge, whiteout entries `.wh.*` stay as files) | opened; merge is analysis | the analyzer (`analyze/detectors/containers.py`) maps layers to the image's manifest. Not an extraction defect |

| 7 | Android 15 A/B full OTA (`payload.bin`, version 2, dynamic partitions, VABC, 27 APEX entries): never checked on a recent Pixel payload | verified, no change | 18 partitions (`abl`, `aop`, `boot`, `modem`, `product`, `system`, `system_ext`, `vendor`, `xbl`, ...; 593 MB-1.2 GB each for the dynamic ones): `operation_hashes_checked` equals `operations` for each, `verified` true for each (the payload's own SHA-256 of the whole partition), `closed` empty. Qualcomm firmware partitions open as `qcom-mbn` (8 images) with ELF segments; the signed `cert_chain.bin` and the segments of `hyp`, `aop`, `keymaster`, `modem` are data (vendor-signed, no public layout: closed by design) |
| 8 | `max_depth` | not a finding | the OTA run used depth 3 on purpose: the 15 containers at that depth (`system.img`, `vendor.img`, `product.img`, `system_ext.img`, `boot.img`, `dtbo.img`, five `vbmeta`, `modem.b21`, two UEFI volumes) are reported as "maximum nesting depth reached" and nothing else |

## Not done

- The AGL flutter rpi5 `.wic` was not classified (see the table). Its decompressed size (8.31 GiB) is only 0.31 GiB over
  `max_file_bytes`; the scan needs that limit raised and, on this machine, many hours.
- Incremental OTA payloads were not scanned (GrapheneOS publishes none for this device and build; the handler names such
  partitions "closed: needs the base build" as in `android.md`).
- Autoware and Apollo images were not pulled: their layers are multi-gigabyte. The same layouts were checked with the
  two small images above (OCI layout with a manifest list resolved to one manifest, and `docker save`).
- No ELISA, Zephyr or AUTOSAR classic ECU binary was found as a public prebuilt image. The AUTOSAR material scanned is
  source and ARXML (the Python library repository and its examples), Intel HEX and S-record test files from two libraries.
- ODX-F: no public `.odx-f` / `.pdx` with flash data was found besides the `odxtools` examples (no flash data there).
- Cuttlefish automotive images: the build server needs a browser session; not downloaded.
- `bench fuzz arxml` was started and stopped after 35 minutes without output (the corpus index rebuild on a saturated
  disk; the brief forbids spending machine time there). Instead 3,554 mutation cases of the two ARXML fixtures and a KCD
  (truncation, byte damage, deletions, inserted unbalanced `ELEMENTS`/`AR-PACKAGE` tags) ran through the extractor with no
  exception.

## Suggestions for the coordinator (outside this lane's scope)

- `extract/base.py` / `cli/scan.py`: `max_file_bytes` is 8 GiB with no CLI flag. A real automotive `.wic` is 8-16 GiB when
  decompressed. Raise the default to 16 GiB (the container limit already is) or add `--max-file-gib`.
- `extract/engine.py`: when a stream decompressor (`xz`, `gzip`, `zstd`, `bzip2`) fails only because of a size limit, the
  whole compressed file is then carved for up to `max_probe_seconds` (600 s measured on the 862 MB `.xz`) and ends as one
  unexplained region. The stream's own end is known (the xz index states 8,926,736,384 bytes); the carve could be skipped,
  and the unextracted reason should name the limit instead of "handler produced no entries".
- A 100 k-file ext4 root takes hours on a loaded disk because every file is one `open` plus carve probes; the speed lane's
  one-open-per-leaf change is the right direction.

## Added or changed

- `extract/handlers/auto2_calib.py`: definitions-only and empty ARXML.
- `extract/handlers/auto3_candb.py`: KCD with no message is opened empty.
- `extract/salvage/steps.py`: small-file transform attempts do not use the pass budget.
- Tests: `tests/test_auto7_arxml.py` (7 tests); fixtures `tests/fixtures/auto7/`. Two existing tests changed to match:
  `tests/test_auto2_calib.py::test_arxml_without_components_and_truncation` (the empty skeleton is now opened empty) and
  `tests/test_salvage_transforms.py::test_transform_pass_cap_is_recorded` (one `monkeypatch` line, see finding 2). Both are
  outside this lane's `tests/test_auto7_*` scope; the coordinator should accept the two edits.
