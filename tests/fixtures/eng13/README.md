# Fixtures for the round 13 engine lane (tests/test_eng13_*.py)

Invented content ("acme"). Built in WSL (Ubuntu 24.04, python3 3.12, protobuf 4.21) with AOSP sources downloaded from
android.googlesource.com: `external/bsdiff` (main, built with `make bsdiff bspatch CXXFLAGS="-std=c++17 -O2 -fPIC -w"`
against libbz2, libbrotli, libdivsufsort) and `system/update_engine/scripts/update_metadata_pb2.py`.

| file | how it was built |
|---|---|
| `acme_base_system.img` (64 KiB) | `mkdelta.py`: 16 blocks of 4 KiB, seeded text and pseudo-random blocks (SHA-256 `cb769ec7...b42a`) |
| `acme_delta_payload.bin` (5.6 KiB) | `python3 mkdelta.py OUTDIR <update_engine/scripts> <aosp-bsdiff>`: an incremental payload, minor version 7, one `system` partition against the base above: SOURCE_COPY x2 (one with a hole extent), SOURCE_BSDIFF (`bsdiff --format legacy`, `BSDIFF40`), BROTLI_BSDIFF (`--format bsdf2 --type brotli`), SOURCE_BSDIFF (`--format bsdf2 --type bz2`), REPLACE, ZERO; every blob and source with its SHA-256. The script also applies each bsdiff operation with AOSP `bspatch` and asserts the result equals the new image (SHA-256 `9bf6f37e...f073`, not committed: the test compares the hash). |
