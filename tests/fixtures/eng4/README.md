# Fixtures of the engine round-4 lane (invented content only)

| file | how it was built |
|---|---|
| `acme_source.img` (156 KiB, 39 blocks of 4096) | written by a seeded Python script: random runs, zero runs, a repeated 32-bit word (`0xA5A5A5A5`), random again, zeros, random, zeros, random |
| `acme_sparsechunk.0`, `.1`, `.2` | `img2simg acme_source.img full.simg` then `simg2simg full.simg part 30000` (Debian `android-sdk-libsparse-utils`, WSL): three sparse files, each a sparse image of all 39 blocks with the data of its slice (part 0: blocks 0-15, part 1: 16-34, part 2: 35-38). `simg2img part.0 part.1 part.2 out.img` gave an image identical (`cmp`) to `acme_source.img` |

The Firehose `rawprogram0.xml` of `tests/test_eng4_sparseset.py` is written in the test (invented labels and sizes); the parts above
stand in for `system_1.img` ... `system_3.img`.
