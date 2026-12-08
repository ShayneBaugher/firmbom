# Branches

`main` moves only through a passing gate (see `bench/README.md`). Every other branch is listed here with its
owner and purpose; `git branch --no-merged main` must show nothing that is not in this table.

| Branch | Owner | Purpose | Status (2026-12-07) |
|---|---|---|---|
| `plan/to5` | plan-to-5 session | The plan to bring every review area to 5 (`D:\firmbom-work\review-20261207\PLAN-TO-5.md`) | active, worktree `D:\firmbom-work\to5` |
| `accuracy-plan` | SBOM session in `D:\firmbom` | accuracy work | active in another session; not touched by plan/to5 |
| `accuracy/closed-source-gt` | SBOM session | closed-source ground truth | owned elsewhere |
| `applicability` | earlier applicability goal | branch applicability (unmerged, `D:\firmbom-work\applic`) | to be rebased into plan/to5 Phase 4 |
| `continuous/hardening-and-refactor` | earlier continuous run | 858 commits ahead, 419 behind main; its app/super/QNX work was replayed into main | archive after checking nothing else is missing |
| `dev` | earlier SBOM goal | 6 commits ahead | owned elsewhere |
| `architecture/firmbom-refactor` | architecture review | 3 commits ahead | input to Phase 2 (compose restructure) |
