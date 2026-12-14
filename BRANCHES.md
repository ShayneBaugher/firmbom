# Branches

`main` is the only branch. Work happens on short-lived branches from `main`, each in its own worktree under
`D:\firmbom-work\`, merged back within a day (see `D:\firmbom-work\plan-20261211\PLAN-MERGE-GATE-FOCUS.md`).
`git branch --no-merged main` must show nothing that is not listed here.

| Branch | Owner | Purpose | Status (2026-12-13) |
|---|---|---|---|
| `main` | all | the trunk | |
| `fix/tables-hostapd` → `fix/rtos-sigs` → `fix/unpackers`, `integrate/stack-20261213` | detection and accuracy review session | naming tables, RTOS signatures, unpackers; held-out sets 1 and 2 | unpushed stack |
| `fix/b-misnames` | detection and accuracy review session | held-out rescan record at 9b08bbd4 (measurement only) | 1 commit ahead |
| `plan/format-coverage`, `fmt/compress-rar`, `fmt/disks`, `fmt/installers`, `fmt/mobile`, `fmt/vendor-fw` | format-coverage round | archive, disk, installer, mobile and vendor-firmware formats | in progress |
| `plan/scan-arch` | (unrecorded) | scan info: architectures by word size and byte order | 1 commit ahead |
| `chore/followups-20261213` | agent round of 2026-12-13 | signature scan speed, timing test, cluster-name corrections, corpus D scorer | waiting to push |
| `fix/esp8266-followups` | agent round of 2026-12-13 | ESP8266 image formats and SDK-bundled library versions | in progress |
| `rehearsal/packs-unify-main` | agent round of 2026-12-13 | packs/unify + main merge rehearsal; corpus A pack runs (`eb821d13-loo`, `eb821d13-packs`) | measurement only, not to merge |
| `measure/packs-vendor` | agent round of 2026-12-13 | closed-source bench scanned with every pack installed | measurement only |
| `kb/scale` | knowledge-base build | fully merged; its worktree `D:\firmbom-work\kb` stays while the `packs\kb2` build started from it runs | merged |
| `refactor/architecture` | architecture session | the architecture rework (`docs/plans/ARCHITECTURE_PLAN.md`): `core/`, layers, labeler split, rule shards | in progress; pushes small steps to `main` |

## Scopes

A branch listed here may change only the paths its scope names (`docs/RULES.md`, rule C6); `tools/gate.py` checks
it before a push. Lane kinds and their usual scopes are in `docs/RULES.md`, "Lane scopes". A branch with no row
here is not checked.

| Branch | Scope |
|---|---|
| `rules/yara-round` | `src/firmbom/data/rules/*`, `rules-candidates/*`, `src/firmbom/data/aliases.json`, `tests/test_yara_rules.py`, `docs/YARA_RULES.md` |

## Consolidation of 2026-12-11

Every branch was merged into `main` through `integrate/all-20261211`, except two that were archived:

| Archived branch | Why not merged |
|---|---|
| `architecture/firmbom-refactor` | 3 commits from 2026-12-06, 314 behind `main`, 98 uncommitted files; superseded by the work merged since |
| `continuous/hardening-and-refactor` | its app/super/QNX work was replayed into `main` earlier |

Every branch head of that day is kept as a local tag `archive/20261211/<branch>` (not pushed). A bundle of the
whole repository and patch files of the uncommitted work are in `D:\firmbom-work\backups\20261211\`.
