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
| `mcu.elf` | `arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -Os -nostdlib -ffreestanding -T mcu.ld mcu.c -o mcu.elf` (GCC 13.2.1 `15:13.2.rel1-2` / GNU ld 2.42): vectors, `.text`, `.rodata` at 0x08000000, a `.cal` section at 0x08008000, `.data` running at 0x20000000 but loaded at 0x08008014. `mcu.c` and `mcu.ld` (both kept here) are a 6-line program and its linker script holding the strings `Acme mcu boot 2.4.1 build 77` and `ACME-CAL-TABLE-0001`; the linker script puts FLASH at 0x08000000 (64 KiB), RAM at 0x20000000. |
| `mcu.bin` | `arm-none-eabi-objcopy -O binary mcu.elf mcu.bin`: the reference view of the same ELF (0x08000000 up, gaps zero-filled; firmbom fills gaps with 0xFF, so only the bytes of real segments are compared) |
| `hosteddyn` | `gcc -Os h.c -o hosteddyn` with `int main(){return 3;}`: a hosted dynamic program, must NOT become a flash image |
| `somersault.pdx` | Downloaded unchanged from <https://github.com/mercedes-benz/odxtools/blob/main/examples/somersault.pdx> (odxtools, MIT licence; an invented ECU database, no vehicle data): catalogue `index.xml` plus one `.odx-d`, one `.odx-c` and five `.odx-cs`. Reference view: `odxtools list somersault.pdx` (odxtools 11, `pip install odxtools` in WSL) lists the four layers `somersault_protocol`, `somersault_base_variant`, `somersault_lazy`, `somersault_assiduous`. |
| `ok.swu`, `badhash.swu` | SWUpdate packages written with GNU cpio 2.15 (`printf 'sw-description\nrootfs.img\napp.bin\n' \| cpio -o -H newc`): `rootfs.img` = `"Acme rootfs 1.2.3 "` x200, `app.bin` = bytes `(i*13+5)&255`, i < 3000; the `sha256` values of `sw-description` come from `sha256sum` (`rootfs.img` 9e88fcaf...1ecd, `app.bin` 79377de5...1d22). In `badhash.swu` the `app.bin` digest is replaced by zeros. |
| `tuf_root.json`, `tuf_targets.json`, `tuf_snapshot.json`, `tuf_timestamp.json` | Downloaded unchanged from `tests/repository_data/repository/metadata/` of <https://github.com/theupdateframework/python-tuf> (Apache-2.0 / MIT, test repository with example target files; no vehicle data). |
| `engine_ecu.a2l` | Downloaded unchanged from <https://github.com/christoph2/pyA2L/blob/master/examples/engine_ecu.a2l> (pyA2L, LGPL-3.0; the ASAP2 specification's own example, invented names). |
| `composition.arxml`, `timer.arxml` | Downloaded unchanged from `examples/demo_system/arxml_export/output/` of <https://github.com/cogu/autosar> (MIT; AUTOSAR R4.0 demo system, invented names). |
| `acme.mf4` | Written with `asammdf 8.8.35` (pip, in WSL): `MDF(version="4.10")`, one 10-sample signal `Acme_Speed`, attachments `engine_ecu.a2l` (zlib-compressed, `compression=True`) and `note.txt` (`b"Acme raw note " * 40`, stored). asammdf reads them back as 12869 and 560 bytes. |
