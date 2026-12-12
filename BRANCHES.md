# Branches

`main` is the only branch. Work happens on short-lived branches from `main`, each in its own worktree under
`D:\firmbom-work\`, merged back within a day (see `D:\firmbom-work\plan-20261211\PLAN-MERGE-GATE-FOCUS.md`).
`git branch --no-merged main` must show nothing that is not listed here.

| Branch | Owner | Purpose | Status (2026-12-11) |
|---|---|---|---|
| `main` | all | the trunk | consolidated 2026-12-11 |

## Consolidation of 2026-12-11

Every branch was merged into `main` through `integrate/all-20261211`, except two that were archived:

| Archived branch | Why not merged |
|---|---|
| `architecture/firmbom-refactor` | 3 commits from 2026-12-06, 314 behind `main`, 98 uncommitted files; superseded by the work merged since |
| `continuous/hardening-and-refactor` | its app/super/QNX work was replayed into `main` earlier |

Every branch head of that day is kept as a local tag `archive/20261211/<branch>` (not pushed). A bundle of the
whole repository and patch files of the uncommitted work are in `D:\firmbom-work\backups\20261211\`.
