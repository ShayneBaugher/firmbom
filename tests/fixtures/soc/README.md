# SoC boot and vendor image fixtures (lane `u2/soc`)

All sample files are unmodified copies of public firmware from Debian packages (downloaded 2026-12-15 from
`https://deb.debian.org/debian/pool/...`). Hashes are SHA-256 prefixes of the file.

## qcom/

Qualcomm secure-boot ELF images, from `firmware-qcom-soc_20250410-2_all.deb` (linux-firmware `qcom/`, redistributable
under its `LICENSE.qcom`):

| file | origin in the package | header version | size |
|---|---|---|---|
| `v3_zap.mbn` | `qcom/sdm845/a630_zap.mbn` | 3 (SHA-256 table, 40-byte header) | 14,256 |
| `v6_zap.mbn` | `qcom/qcm2290/a702_zap.mbn` | 6 (SHA-384 table, 168-byte header) | 13,804 |
| `v7_zap.mbn` | the 12,088-byte `*_zap.mbn` under `qcom/x1e80100/` | 7 (SHA-384 table, metadata blocks) | 12,088 |

The symlinks inside the package were resolved with `cp -rL` in WSL; the bytes are the package's. The independent check is
the hash table inside each image: every program segment digest equals SHA-256/384 computed over the segment bytes by
Python's `hashlib`, which only holds if the header layout is read correctly. The same check passes on all 65 ELF images
of the package (versions 3, 5, 6 and 7); see `docs/lanes/soc.md`.
