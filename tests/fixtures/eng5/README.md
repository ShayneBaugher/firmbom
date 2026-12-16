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

## `r5.rarset`

The envelope of firmbom's own member hook (`handlers/eng5_rarset.py`) around the four `r5.part0N.rar` volumes: `FBRARSET`,
u32 version 1, u32 count 4, four u64 lengths, the volumes byte for byte. Built with a few lines of Python (`struct`), it is
here as a seed for `bench fuzz rar-volume-set` (the fuzzer takes seeds from fixtures whose magic a handler claims).

## `aavmf_pe.efi`, `aavmf_te.te`

Two modules cut from `QEMU_EFI.fd` of Ubuntu 24.04's `qemu-efi-aarch64` 2024.02-2ubuntu0.10 (`apt-get download
qemu-efi-aarch64`, `dpkg-deb -x`, then `firmbom scan` and copy of the members): `HighMemDxe.efi` (PE32+, 12,288 bytes) and
`Tcg2ConfigPei.te` (TE, 1,536 bytes). EDK II (BSD-2-Clause-Patent) build output. The expected facts in
`test_eng5_pefacts.py` were compared with `pefile` 2024.8.26 over all 99 PE modules of this image and all 127 PE modules
of OVMF.fd / OVMF_CODE_4M.fd (same package set): entry point, image base and size, subsystem, time stamp, section names and
debug path agree for every one. The TE has no second reader to compare with; its section data offset (`PointerToRawData -
(StrippedSize - 40)`) was checked by the instruction at the entry point (`stp x29, x30, [sp, #-16]!`) and the first
base-relocation block landing there.
