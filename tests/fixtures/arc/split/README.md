# Split-archive fixtures

Payloads (invented Acme names): `acme.bin`, `lib.so` (seeded pseudo-random bytes, `random.Random(7)`: 30000 and 25000
bytes; `random.Random(9)`: 90000 and 40000 bytes for the spanned zip), `readme.txt` (a repeated line).

Built in WSL (Debian, p7zip 16.02, Info-ZIP zip 3.0, GNU coreutils split 9.4):

| Files | Command |
|---|---|
| `acme.7z.001-003` | `7z a -v20k acme.7z .` (in the payload directory) |
| `acme.tar.gz.part-aa..ac` | `tar czf acme.tar.gz .` then `split -b 20000 acme.tar.gz acme.tar.gz.part-` |
| `acme.zip.001-003` | `zip -r acme.zip .` then `split -b 20000 -d --suffix-length=3 --numeric-suffixes=1 acme.zip acme.zip.` |
| `acme-split.z01`, `acme-split.zip` | `zip -r -s 64k acme-split.zip .` (a spanned zip: 2 disks) |

SHA-256 of the payload files are in `tests/test_arc_split.py`.
