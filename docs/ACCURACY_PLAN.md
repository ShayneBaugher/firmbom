# firmbom: detection and accuracy plan (status)

Measured against independent truth where one exists. Numbers are from the runs listed in each row; none is a held-out
result unless it says so.

## Measurement

| Truth | What it measures | Latest |
|---|---|---|
| Distro images with the package database removed (Debian, Ubuntu, Alpine, Arch, Void, OpenWrt feed) | strings-only detection and versions | Debian 334/360 ok, Ubuntu 314/435, x86 feed 1920/2528, Alpine 2708/4156, Arch 857/1325, Void 647/1093 |
| Liteon Series 2 image vs Cybellum SBOM (326 components) | real vendor firmware, components and CVEs | strict recall 0.887, precision 0.81 (understated), F1 0.846; userland CVEs match (openssl 19/19, curl 16/17, mbedtls 25/26) |
| Closed-source bench, 13 vendor images (hand-built truth) | closed firmware | EdgeRouter X 0.979 recall / 0.864 precision; ASUS 0.782 / 0.32; Netgear 0.757 / 0.27; DIR-859 0.60 (was 0.02: LZMA squashfs after an LZMA kernel stream, both now read) |

`firmbom compare` scores one-to-one (precision, recall, F1, exact and prefix versions, CPE/purl agreement) with CI floors
(`--min-*`) and a stable `--partition tune|heldout` split. `tests/test_accuracy_gate.py` gates a known image in CI.

## Done

- Silent losses: patch-letter versions (1.1.1b), failed carves reported, carved zip/tar/cpio measured, gzip members and bad
  trailers, lzop validated and measured (the Liteon rootfs), small-dictionary LZMA, legacy squashfs recognised and reported.
- Vendor squashfs: LZMA1 blocks (compression 2, both the 13-byte and the 5-byte-plus-raw framing; PySquashfsImage has no
  LZMA decoder) and formats that follow a compressed stream in the same file are found; found by unpacking the DIR-859
  image the bench scored at 0.02.
- squashfs 1.x, 2.x and 3.x, both byte orders, in pure Python (`extract/handlers/squashfs_legacy.py`). No such image
  existed in any corpus, so the layouts were checked against an independent reader: images from `tests/sq_writer.py`
  are extracted byte for byte by `sasquatch` in all 20 combinations of version, byte order, large inodes and
  multi-block tables, and firmbom's reader returns the same content. Not yet seen on a vendor-built image.
- Completeness: `completeness` and `carve_failures` in `scan.json`, packed (UPX) and high-entropy data reported, an image
  that is mostly opaque is not "complete".
- Identification: lockfiles (Cargo, poetry, Pipfile, yarn, pnpm, composer, Gemfile, go vendor), JS libraries by file name
  and version constant, vdex dex files, NAND dumps with OOB (UBI), SPDX 3, PolarSSL and udhcp, sentence-valued modinfo
  versions dropped, evidence-ordered merging with a confidence margin, CPE fixes (SQLite numeric, `_p2`, five sibling
  projects).
- Vulnerabilities: CNA criteria for unanalysed CVEs, `target_sw` filter, kernel VEX only from the same kernel and never over
  a shipped module, Alpine gap lookup, AlmaLinux and Rocky trackers with rpmvercmp, Yocto cve-check and Buildroot
  `IGNORE_CVES` and patch files (`vex-patches`), `--fail-on-unrated`.

- Git-snapshot package versions (OpenWrt "2022-01-16-cff80b4f-3") keep their identity; the CPE takes the one release the
  files state, so NVD ranges apply (Liteon: hostapd/wpa_supplicant CVEs 0 -> 4).

- Backports stated inside a finished image: CVEs named in `changelog.Debian.gz` and RPM changelogs resolve
  upstream-version findings where no distribution tracker decides (Debian check: 2824 of 2828 claims agree with the
  tracker; RPM changelogs are covered by code but not yet checked on a real image). Patches no changelog names still need
  `vex-patches` and a build tree.

## Closed without building, with the measurement behind it

| Item | Why |
|---|---|
| Per-file pooled evidence merge | upper bound measured on Liteon, ASUS, Netgear, EdgeRouter X, DIR-859: the right version was among the rejected ones 3 times, all the git-snapshot case fixed above |
| Symbol-set identification | 62% of shared libraries Debian and Ubuntu both ship export identical symbols, so it would narrow a minority to ranges, not versions |

## Ongoing (no end state)

Detection misses on individual images: many are vendor groupings with no name in the image; the others need a signature
built from that image's strings. Old-squashfs reading is checked against an independent reader but has not yet met a
vendor-built image.
