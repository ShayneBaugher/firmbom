# tests/fixtures/auto2

Fixtures for the second automotive round. Everything is invented data (Acme strings), made by the reference tool named
below, not by firmbom. Reference tools ran inside WSL (Ubuntu 24.04 packages `srecord 1.64-4.1build1`,
`binutils-arm-none-eabi`, `gcc-arm-none-eabi`).

| File | How it was made |
|---|---|
| `in.bin` | 360 bytes: 200 bytes `(i*7+3)&0xFF`, then `"Acme boot 1.2.3 "` x10 |
| `in2.bin` | 168 bytes: `"Acme cal data "` x12 |
| `s16.s19` | `srec_cat in.bin -binary -offset 0x100 in2.bin -binary -offset 0x400 -o s16.s19 -Motorola -address-length=2` |
| `s24.s19` | `srec_cat in.bin -binary -offset 0x1000 in2.bin -binary -offset 0x20100 -o s24.s19 -Motorola -address-length=3` |
| `s32.s37` | `srec_cat in.bin -binary -offset 0x1000 in2.bin -binary -offset 0x80000100 -o s32.s37 -Motorola -address-length=4` |
| `lin.hex` | `srec_cat in.bin -binary -offset 0x1000 in2.bin -binary -offset 0x40100 -o lin.hex -Intel` (extended linear address record) |
| `ti2.txt` | `srec_cat in.bin -binary -offset 0x1000 in2.bin -binary -offset 0x1200 -o ti2.txt -Texas_Instruments_TeXT` (TI-TXT) |
