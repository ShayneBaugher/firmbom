# firmbom: notes for coding agents

Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/RULES.md](docs/RULES.md) before changing code.

## Where things go

- A format: `src/firmbom/extract/handlers/<name>.py` (`HANDLERS`). A detector: `src/firmbom/analyze/detectors/<name>.py`
  (`DETECTORS`). A product, alias, CPE or release table: a data file under `src/firmbom/data/`, never code.
- Shared helpers come from `firmbom.core`. Never import `compose` from `analyze`/`extract`, `output` from `analyze`,
  or another package's `_private` names: `tests/test_architecture.py` fails.
- A new top-level module needs a group in `GROUPS` in `tests/test_architecture.py`.
- No file over 1,500 lines, no function over 150 (`tests/test_size_ratchet.py`).

## How to work

- Branch from `main` in a worktree under `D:\firmbom-work\`, stay in the scope your `BRANCHES.md` row declares,
  merge within a day, rebase on `origin/main`, never force-push.
- A move and a behaviour change never share a commit. A `refactor:` commit must pass
  `python tools/refactor_check.py --base HEAD~1` (identical outputs).
- A behaviour change gets a test that failed before it, and a rescore of the affected corpus plus the
  closed-source bench (`docs/CONTRIBUTING.md`, "The gates"). Recall up with wrong rate up is not merged.
- Truth files never come from firmbom output. Held-out splits are for gate runs only.
- Never edit a worktree's `src` while a scan or score that imports it runs.
- Run Python with `-I` on untrusted firmware; tests with `PYTHONPATH=<worktree>\src`.
- No private names (customers, private images) in commits.
