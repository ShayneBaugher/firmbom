# Round 8 fixtures (u8/real)

- `sample.pack`, `sample.idx`: a three-commit repository (files `docs/readme.md`, `run.sh` (executable), `src/lib/big.txt`
  (400 lines, edited in each commit, stored as OFS deltas), `src/link.c` (symlink to `main.c`), `src/main.c`), built in WSL
  with git 2.43.0 (Debian): `git init; git commit` x3, then `git gc --aggressive --prune=now`; the pack and its index
  are copied unchanged from `.git/objects/pack`. `git verify-pack -v` reported 17 non-delta objects and 3 delta objects
  of chain length 1. Tree at HEAD from `git ls-tree -r HEAD` (blob ids in the test).
