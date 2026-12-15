# tests/fixtures/auto

Fixtures for the automotive-flash lane. Everything is invented data (Acme strings), made by the reference tool named
below, not by firmbom.

| File | How it was made |
|---|---|
| `in.bin` | 200 bytes `(i*7+3)&0xFF`, then `"Acme boot 1.2.3 "` x10 (360 bytes) |
| `in2.bin` | `"Acme cal data "` x12 (168 bytes) |
| `std.tek` | `srec_cat in.bin -binary -offset 0x1000 in2.bin -binary -offset 0x1200 -o std.tek -Tektronix` (SRecord 1.64, Ubuntu 24.04 package `srecord 1.64-4.1build1`) |
| `ext.tek` | `srec_cat in.bin -binary -offset 0x1000 in2.bin -binary -offset 0x2000100 -o ext.tek -Tektronix_Extended` |
| `ref.hex` | same inputs as `std.tek`, `-o ref.hex -Intel` |
| `ref.s19` | same inputs as `std.tek`, `-o ref.s19 -Motorola` |
