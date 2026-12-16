# Fixtures of the engine lane, round 5

## `r5.part01.rar` .. `r5.part04.rar` and `r4.part01.rar` .. `r4.part04.rar`

Real multi-volume RAR5 sets made with RAR 7.00 (Debian `rar` package, WSL) from three files made by a Python script
(`random.Random(7)`):

| file | content | SHA-256 |
|---|---|---|
| `alpha.txt` | `"line %d acme widget table\n" % i` for i in range(3000) | `19517f75543c18c6d423d656f920e9ebc9b11b44d21bd8b77f6c4e5d6cb9b505` |
| `beta.bin` | 30,000 bytes from `random.Random(7)` (incompressible) | `fb2ec9e9c25b77d97abe743e3e0c42d88086e69ba4fb40097645a3c2fa962e5b` |
| `gamma.cfg` | `"key=value\n"` * 2000 | `6d0a919308f915f3b90248be1d1a723b3dece4c001bfe5fa345f3700beffa9ac` |

```
rar a -y -ma5 -v9k -ep1 r5.rar alpha.txt beta.bin gamma.cfg          # r5: not solid
rar a -y -ma5 -v9k -vn -s -ep1 r4.rar alpha.txt beta.bin gamma.cfg   # r4: solid
```

(The `r4` name is only a label: RAR 7 cannot write RAR 4 archives and ignores `-vn` for RAR5, so both sets are RAR5 with
`.partNN.rar` names; `r4` is the solid one.) `rar t` reports every volume of both sets OK. `beta.bin` crosses the
boundary of volumes 1 and 2 (non-solid set) and the files of the solid set run through all four volumes. The volumes
are 9,216 bytes each, the last 3,676 / 3,864.

The old-style names (`X.rar X.r00 X.r01`) are tested with the libarchive volumes in `tests/fixtures/rar/` renamed.
