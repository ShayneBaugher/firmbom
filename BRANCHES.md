# Branches

`main` is the only branch. Work happens on short-lived branches from `main`, each in its own worktree under
`D:\firmbom-work\`, merged back within a day (see `D:\firmbom-work\plan-20261211\PLAN-MERGE-GATE-FOCUS.md`).
`git branch --no-merged main` must show nothing that is not listed here.

| Branch | Owner | Purpose | Status (2026-12-13) |
|---|---|---|---|
| `main` | all | the trunk | |
| `fix/tables-hostapd` → `fix/rtos-sigs` → `fix/unpackers`, `integrate/stack-20261213` | detection and accuracy review session | naming tables, RTOS signatures, unpackers; held-out sets 1 and 2 | unpushed stack |
| `fix/b-misnames` | detection and accuracy review session | held-out rescan record at 9b08bbd4 (measurement only) | 1 commit ahead |
| `plan/format-coverage`, `fmt/compress-rar`, `fmt/disks`, `fmt/installers`, `fmt/mobile`, `fmt/vendor-fw` | format-coverage round | archive, disk, installer, mobile and vendor-firmware formats | merged to `main` 2026-12-16 |
| `plan/scan-arch` | (unrecorded) | scan info: architectures by word size and byte order | 1 commit ahead |
| `chore/followups-20261213` | agent round of 2026-12-13 | signature scan speed, timing test, cluster-name corrections, corpus D scorer | waiting to push |
| `fix/esp8266-followups` | agent round of 2026-12-13 | ESP8266 image formats and SDK-bundled library versions | merged to `main` 2026-12-16 |
| `rehearsal/packs-unify-main` | agent round of 2026-12-13 | packs/unify + main merge rehearsal; corpus A pack runs (`eb821d13-loo`, `eb821d13-packs`) | measurement only, not to merge |
| `measure/packs-vendor` | agent round of 2026-12-13 | closed-source bench scanned with every pack installed | measurement only |
| `kb/scale` | knowledge-base build | fully merged; its worktree `D:\firmbom-work\kb` stays while the `packs\kb2` build started from it runs | merged |
| `refactor/architecture` | architecture session | the architecture rework (`docs/plans/ARCHITECTURE_PLAN.md`): `core/`, layers, labeler split, rule shards | in progress; pushes small steps to `main` |
| `unpack/auto`, `unpack/mcu`, `unpack/fs`, `unpack/archive`, `unpack/salvage` | unpack-anything round (`D:\firmbom-work\plan-20261215\PLAN-UNPACK-ANYTHING.md`) | automotive flash, MCU/RTOS flash, file systems and disk images, archives and updates, odd headers and salvage | merged to `main` 2026-12-15 |
| `u2/auto`, `u2/soc`, `u2/android`, `u2/codec`, `u2/harden` | bulletproof-extraction round 2 (`D:\firmbom-work\plan-20261215\PLAN-ROUND2.md`) | automotive containers, SoC boot and vendor images, Android/OTA/update formats, codecs and archive variants, hardening and differential testing | merged to `main` 2026-12-16 |
| `u3/engine`, `u3/soc`, `u3/android`, `u3/auto`, `u3/fs`, `u3/codec` | bulletproof-extraction round 3 (`D:\firmbom-work\plan-20261215\PLAN-ROUND3.md`) | magicless formats and typed-data gaps, remaining SoC images, Android/OTA remainder, automotive remainder, file systems and disk images, codecs and fuzz seed coverage | merged to `main` 2026-12-16 |
| `u4/engine`, `u4/fs`, `u4/codec`, `u4/real`, `u4/harden` | bulletproof-extraction round 4 (`D:\firmbom-work\plan-20261215\PLAN-ROUND4.md`) | engine hooks, file system readers, codecs and delta formats, real public images, differential and fuzz pass | merged to `main` 2026-12-16 |
| `u5/engine`, `u5/fs`, `u5/codec`, `u5/real`, `u5/harden` | bulletproof-extraction round 5 (`D:\firmbom-work\plan-20261215\PLAN-ROUND5.md`) | engine hooks, file system readers, codecs and delta formats, real public images, differential and fuzz pass | merged to `main` 2026-12-16 |
| `u5/engine` | `src/firmbom/extract/engine.py`, `src/firmbom/extract/unmask.py`, `src/firmbom/extract/salvage/*`, `src/firmbom/extract/base.py`, `src/firmbom/extract/handlers/eng5_*`, `src/firmbom/extract/handlers/eng4_*`, `src/firmbom/extract/handlers/rar.py`, `src/firmbom/extract/handlers/arc_split.py`, `src/firmbom/extract/handlers/disk_ewf.py`, `tests/test_eng5_*`, `tests/fixtures/eng5/*`, `src/firmbom/extract/handlers/arc_ostree.py`, `src/firmbom/extract/handlers/archives.py`, `src/firmbom/extract/handlers/boot.py`, `src/firmbom/extract/handlers/eng3_*`, `tests/test_eng4_*`, `tests/test_eng3_*`, `tests/test_salvage_*`, `tests/fixtures/eng4/*`, `docs/lanes/engine5.md` |
| `u5/fs` | `src/firmbom/extract/handlers/fs5_*`, `src/firmbom/extract/handlers/fs4_*`, `src/firmbom/extract/handlers/fs3_*`, `src/firmbom/extract/handlers/fs_*`, `src/firmbom/extract/handlers/disk_*`, `src/firmbom/extract/handlers/wim.py`, `src/firmbom/extract/handlers/unread_fs.py`, `src/firmbom/extract/handlers/apfs.py`, `src/firmbom/extract/handlers/udf*`, `tests/test_fs5_*`, `tests/fixtures/fs5/*`, `tests/test_fs4_*`, `tests/test_fs3_*`, `tests/test_fs_*`, `tests/fixtures/fs4/*`, `docs/lanes/fs4.md` |
| `u5/codec` | `src/firmbom/extract/codecs/*`, `src/firmbom/extract/handlers/cod5_*`, `tests/test_cod5_*`, `tests/fixtures/cod5/*`, `src/firmbom/extract/handlers/cod4_*`, `src/firmbom/extract/handlers/cod3_*`, `src/firmbom/extract/handlers/cod_*`, `src/firmbom/extract/handlers/compression.py`, `src/firmbom/extract/handlers/compress_extra.py`, `src/firmbom/extract/handlers/legacy_archives.py`, `src/firmbom/extract/handlers/arc_*`, `tests/test_cod4_*`, `tests/test_cod3_*`, `tests/test_cod_*`, `tests/fixtures/cod4/*`, `docs/lanes/codec5.md` |
| `u5/real` | `src/firmbom/extract/*`, `tests/test_real5_*`, `tests/fixtures/real5/*`, `docs/lanes/real5.md` |
| `u5/harden` | `src/firmbom/extract/*`, `bench/fuzzall/*`, `bench/fuzz.py`, `bench/odd/*`, `tests/test_hard_*`, `tests/fixtures/hard/*`, `docs/lanes/harden5.md` |
| `u6/aaos`, `u6/fs`, `u6/codec`, `u6/real`, `u6/harden` | bulletproof-extraction round 6 (`D:\firmbom-work\plan-20261215\PLAN-ROUND6.md`) | engine hooks, file system readers, codecs and delta formats, real public images, differential and fuzz pass | in progress |
| `u6/aaos` | `src/firmbom/extract/*`, `tests/test_aaos6_*`, `tests/fixtures/aaos6/*`, `docs/lanes/aaos6.md` |
| `u6/fs` | `src/firmbom/extract/handlers/hfsplus.py`, `src/firmbom/extract/handlers/fs6_*`, `src/firmbom/extract/handlers/fs4_*`, `src/firmbom/extract/handlers/fs3_*`, `src/firmbom/extract/handlers/fs_*`, `src/firmbom/extract/handlers/disk_*`, `src/firmbom/extract/handlers/wim.py`, `src/firmbom/extract/handlers/unread_fs.py`, `src/firmbom/extract/handlers/apfs.py`, `src/firmbom/extract/handlers/udf*`, `tests/test_fs6_*`, `tests/fixtures/fs6/*`, `tests/test_fs4_*`, `tests/test_fs3_*`, `tests/test_fs_*`, `tests/fixtures/fs4/*`, `docs/lanes/fs4.md` |
| `u6/codec` | `src/firmbom/extract/codecs/*`, `src/firmbom/extract/handlers/cod6_*`, `tests/test_cod6_*`, `tests/fixtures/cod6/*`, `src/firmbom/extract/handlers/cod4_*`, `src/firmbom/extract/handlers/cod3_*`, `src/firmbom/extract/handlers/cod_*`, `src/firmbom/extract/handlers/compression.py`, `src/firmbom/extract/handlers/compress_extra.py`, `src/firmbom/extract/handlers/legacy_archives.py`, `src/firmbom/extract/handlers/arc_*`, `tests/test_cod4_*`, `tests/test_cod3_*`, `tests/test_cod_*`, `tests/fixtures/cod4/*`, `docs/lanes/codec6.md` |
| `u6/real` | `src/firmbom/extract/*`, `tests/test_real6_*`, `tests/fixtures/real6/*`, `docs/lanes/real6.md` |
| `u6/harden` | `src/firmbom/extract/*`, `bench/fuzzall/*`, `bench/fuzz.py`, `bench/odd/*`, `tests/test_hard_*`, `tests/fixtures/hard/*`, `docs/lanes/harden6.md` |

## Scopes

A branch listed here may change only the paths its scope names (`docs/RULES.md`, rule C6); `tools/gate.py` checks
it before a push. Lane kinds and their usual scopes are in `docs/RULES.md`, "Lane scopes". A branch with no row
here is not checked.

| Branch | Scope |
|---|---|
| `rules/yara-round` | `src/firmbom/data/rules/*`, `rules-candidates/*`, `src/firmbom/data/aliases.json`, `tests/test_yara_rules.py`, `docs/YARA_RULES.md` |
| `unpack/auto` | `src/firmbom/extract/handlers/vbf.py`, `src/firmbom/extract/handlers/odx.py`, `src/firmbom/extract/handlers/boot.py`, `src/firmbom/extract/handlers/auto_*`, `src/firmbom/extract/flashimage.py`, `tests/test_vbf*`, `tests/test_odx*`, `tests/test_auto_*`, `tests/fixtures/auto/*`, `docs/lanes/auto.md` |
| `unpack/mcu` | `src/firmbom/extract/codecs/*`, `src/firmbom/extract/handlers/mcu_*`, `src/firmbom/extract/handlers/littlefs.py`, `src/firmbom/extract/handlers/nand_oob.py`, `tests/test_mcu_*`, `tests/test_codecs*`, `tests/fixtures/mcu/*`, `tests/fixtures/codecs/*`, `docs/lanes/mcu.md` |
| `unpack/fs` | `src/firmbom/extract/handlers/fs_*`, `src/firmbom/extract/handlers/disk_*`, `src/firmbom/extract/handlers/wim.py`, `src/firmbom/extract/handlers/unread_fs.py`, `src/firmbom/extract/handlers/vmdisk.py`, `tests/test_fs_*`, `tests/test_disk_*`, `tests/fixtures/fs2/*`, `docs/lanes/fs.md` |
| `unpack/archive` | `src/firmbom/extract/handlers/arc_*`, `src/firmbom/extract/handlers/legacy_archives.py`, `src/firmbom/extract/handlers/compress_extra.py`, `tests/test_arc_*`, `tests/fixtures/arc/*`, `docs/lanes/archive.md` |
| `unpack/salvage` | `src/firmbom/extract/engine.py`, `src/firmbom/extract/unmask.py`, `src/firmbom/extract/salvage/*`, `tests/test_salvage_*`, `tests/fixtures/salvage/*`, `bench/odd/*`, `docs/lanes/salvage.md` |
| `u2/auto` | `src/firmbom/extract/handlers/auto2_*`, `src/firmbom/extract/handlers/vbf.py`, `src/firmbom/extract/handlers/odx.py`, `src/firmbom/extract/handlers/auto_*`, `src/firmbom/extract/flashimage.py`, `tests/test_auto2_*`, `tests/test_vbf*`, `tests/test_odx*`, `tests/test_auto_*`, `tests/fixtures/auto2/*`, `docs/lanes/auto2.md` |
| `u2/soc` | `src/firmbom/extract/handlers/soc_*`, `src/firmbom/extract/handlers/qnx*`, `src/firmbom/extract/handlers/vendor_images.py`, `src/firmbom/extract/handlers/boot_containers.py`, `tests/test_soc_*`, `tests/fixtures/soc/*`, `docs/lanes/soc.md` |
| `u2/android` | `src/firmbom/extract/handlers/and_*`, `src/firmbom/extract/handlers/boot.py`, `src/firmbom/extract/handlers/cdex.py`, `src/firmbom/extract/handlers/erofs.py`, `src/firmbom/extract/handlers/f2fs.py`, `tests/test_and_*`, `tests/fixtures/and/*`, `docs/lanes/android.md` |
| `u2/codec` | `src/firmbom/extract/codecs/*`, `src/firmbom/extract/handlers/cod_*`, `src/firmbom/extract/handlers/compression.py`, `src/firmbom/extract/handlers/compress_extra.py`, `src/firmbom/extract/handlers/archives.py`, `src/firmbom/extract/handlers/legacy_archives.py`, `src/firmbom/extract/handlers/arc_*`, `src/firmbom/extract/handlers/cab.py`, `src/firmbom/extract/handlers/sevenzip.py`, `src/firmbom/extract/handlers/rar.py`, `tests/test_cod_*`, `tests/test_codecs*`, `tests/test_arc_*`, `tests/fixtures/cod/*`, `tests/fixtures/codecs/*`, `tests/fixtures/arc/*`, `docs/lanes/codec.md` |
| `u2/harden` | `src/firmbom/extract/handlers/*`, `src/firmbom/extract/salvage/*`, `src/firmbom/extract/engine.py`, `src/firmbom/extract/unmask.py`, `tests/test_hard_*`, `tests/fixtures/hard/*`, `bench/fuzzall/*`, `bench/odd/*`, `docs/lanes/harden.md` |
| `u3/engine` | `src/firmbom/extract/engine.py`, `src/firmbom/extract/unmask.py`, `src/firmbom/extract/salvage/*`, `src/firmbom/extract/handlers/eng3_*`, `tests/test_eng3_*`, `tests/test_salvage_*`, `tests/fixtures/eng3/*`, `bench/odd/*`, `docs/lanes/engine3.md` |
| `u3/soc` | `src/firmbom/extract/handlers/soc3_*`, `src/firmbom/extract/handlers/qnx*`, `src/firmbom/extract/handlers/vendor_images.py`, `tests/test_soc3_*`, `tests/fixtures/soc3/*`, `docs/lanes/soc3.md` |
| `u3/android` | `src/firmbom/extract/handlers/and3_*`, `src/firmbom/extract/handlers/and_*`, `src/firmbom/extract/handlers/boot.py`, `src/firmbom/extract/handlers/erofs.py`, `src/firmbom/extract/handlers/f2fs.py`, `tests/test_and3_*`, `tests/test_and_*`, `tests/fixtures/and3/*`, `docs/lanes/android3.md` |
| `u3/auto` | `src/firmbom/extract/handlers/auto3_*`, `src/firmbom/extract/handlers/auto2_*`, `src/firmbom/extract/handlers/vbf.py`, `src/firmbom/extract/handlers/odx.py`, `src/firmbom/extract/handlers/boot.py`, `src/firmbom/extract/flashimage.py`, `tests/test_auto3_*`, `tests/test_auto2_*`, `tests/fixtures/auto3/*`, `docs/lanes/auto3.md` |
| `u3/fs` | `src/firmbom/extract/handlers/fs3_*`, `src/firmbom/extract/handlers/fs_*`, `src/firmbom/extract/handlers/disk_*`, `src/firmbom/extract/handlers/squashfs*`, `src/firmbom/extract/handlers/yaffs*`, `src/firmbom/extract/handlers/unread_fs.py`, `src/firmbom/extract/handlers/wim.py`, `tests/test_fs3_*`, `tests/test_fs_*`, `tests/test_squashfs*`, `tests/fixtures/fs3/*`, `docs/lanes/fs3.md` |
| `u3/codec` | `src/firmbom/extract/codecs/*`, `src/firmbom/extract/handlers/cod3_*`, `src/firmbom/extract/handlers/cod_*`, `src/firmbom/extract/handlers/compression.py`, `src/firmbom/extract/handlers/compress_extra.py`, `src/firmbom/extract/handlers/archives.py`, `src/firmbom/extract/handlers/legacy_archives.py`, `src/firmbom/extract/handlers/arc_*`, `src/firmbom/extract/handlers/*`, `bench/fuzzall/*`, `tests/test_cod3_*`, `tests/test_cod_*`, `tests/test_hard_*`, `tests/fixtures/cod3/*`, `tests/fixtures/hard/*`, `docs/lanes/codec3.md` |
| `u4/engine` | `src/firmbom/extract/engine.py`, `src/firmbom/extract/unmask.py`, `src/firmbom/extract/salvage/*`, `src/firmbom/extract/base.py`, `src/firmbom/extract/handlers/eng5_*`, `src/firmbom/extract/handlers/eng4_*`, `src/firmbom/extract/handlers/rar.py`, `src/firmbom/extract/handlers/arc_split.py`, `src/firmbom/extract/handlers/disk_ewf.py`, `tests/test_eng5_*`, `tests/fixtures/eng5/*`, `src/firmbom/extract/handlers/arc_ostree.py`, `src/firmbom/extract/handlers/archives.py`, `src/firmbom/extract/handlers/boot.py`, `src/firmbom/extract/handlers/eng3_*`, `tests/test_eng4_*`, `tests/test_eng3_*`, `tests/test_salvage_*`, `tests/fixtures/eng4/*`, `docs/lanes/engine4.md` |
| `u4/fs` | `src/firmbom/extract/handlers/fs4_*`, `src/firmbom/extract/handlers/fs3_*`, `src/firmbom/extract/handlers/fs_*`, `src/firmbom/extract/handlers/disk_*`, `src/firmbom/extract/handlers/wim.py`, `src/firmbom/extract/handlers/unread_fs.py`, `src/firmbom/extract/handlers/apfs.py`, `src/firmbom/extract/handlers/udf*`, `tests/test_fs5_*`, `tests/fixtures/fs5/*`, `tests/test_fs4_*`, `tests/test_fs3_*`, `tests/test_fs_*`, `tests/fixtures/fs4/*`, `docs/lanes/fs4.md` |
| `u4/codec` | `src/firmbom/extract/codecs/*`, `src/firmbom/extract/handlers/cod5_*`, `tests/test_cod5_*`, `tests/fixtures/cod5/*`, `src/firmbom/extract/handlers/cod4_*`, `src/firmbom/extract/handlers/cod3_*`, `src/firmbom/extract/handlers/cod_*`, `src/firmbom/extract/handlers/compression.py`, `src/firmbom/extract/handlers/compress_extra.py`, `src/firmbom/extract/handlers/legacy_archives.py`, `src/firmbom/extract/handlers/arc_*`, `tests/test_cod4_*`, `tests/test_cod3_*`, `tests/test_cod_*`, `tests/fixtures/cod4/*`, `docs/lanes/codec4.md` |
| `u4/real` | `src/firmbom/extract/*`, `tests/test_real4_*`, `tests/fixtures/real4/*`, `docs/lanes/real4.md` |
| `u4/harden` | `src/firmbom/extract/*`, `bench/fuzzall/*`, `bench/fuzz.py`, `bench/odd/*`, `tests/test_hard_*`, `tests/fixtures/hard/*`, `docs/lanes/harden.md` |

## Consolidation of 2026-12-11

Every branch was merged into `main` through `integrate/all-20261211`, except two that were archived:

| Archived branch | Why not merged |
|---|---|
| `architecture/firmbom-refactor` | 3 commits from 2026-12-06, 314 behind `main`, 98 uncommitted files; superseded by the work merged since |
| `continuous/hardening-and-refactor` | its app/super/QNX work was replayed into `main` earlier |

Every branch head of that day is kept as a local tag `archive/20261211/<branch>` (not pushed). A bundle of the
whole repository and patch files of the uncommitted work are in `D:\firmbom-work\backups\20261211\`.
