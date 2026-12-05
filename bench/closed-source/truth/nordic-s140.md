# nordic-s140 — s140_nrf52_6.1.1_softdevice.hex

Converted with `work\assess-D\hex2bin.py`. Segments: 0x00000000–0x00000AFF (MBR), 0x00001000–0x00025DE7 (SoftDevice).

## Components

- **nordic-softdevice-s140 6.1.1** (third-party, firmware-blob): SoftDevice info structure at 0x3000 (SD base 0x1000 + 0x2000):
  `2c ff ff ff | db e5 b1 51 | 00 60 02 00 | b6 00 ff ff | 8c 00 00 00 | 69 91 5b 00 | 93 5f fe ed ...`
  = info size 0x2C, magic 0x51B1E5DB, SD size 0x26000, FWID 0x00B6, SD ID 0x8C (=140), version 0x005B9169 = 6001001 => 6.1.1, unique string 935ffeeda0843c73f87462145e06c0cb72f21360.
- **nordic-mbr** (third-party, firmware-blob, no version): 0x0–0xAFF: vector table (SP 0x20000400, reset 0xA81) and interrupt forwarding code. The MBR binary contains no version field or string, so no version is recorded.

No ASCII strings of interest (only code noise); no other third-party code identifiable (compiler runtime helpers only).

## Medium-confidence items
None.
