# rpi-start4 — Raspberry Pi start4.elf (firmware 1.20240529)

`file`: ELF 32-bit LSB executable, Broadcom VideoCore III, statically linked, stripped. Linked with "MetaWare Linker v5.6.19" (toolchain, not a component).

## Build identity
`VC_BUILD_ID_USER: dom`, `VC_BUILD_ID_TIME: May 24 2024 15:30:04`, `VC_BUILD_ID_VARIANT: start`, `VC_BUILD_ID_BRANCH: bcm2711_2`, `VC_BUILD_ID_PLATFORM: raspberrypi_linux`, `VC_BUILD_ID_VERSION: 4942b7633c0ff1af1ee95a51a33b56a9dae47529 (clean)` (file off 0x19afbc–0x19b094).

## Components

- **raspberrypi-videocore-firmware** (vendor) version = build hash above. Covers VCOS, VCHIQ, MMAL/RIL, OpenMAX IL glue, hardware codec drivers (`codecs/image/jpeghw/...`, H.264/HEVC power), config.txt/dtoverlay/FDT parser (`cp parse_fdt_node ...` — own implementation, no libfdt identifiers such as `FDT_ERR_*`), and the Broadcom AVS library (`[3.1.0.0] 7211`, `AVSLIB_*`) which has no public identity and is folded here.
- **threadx G5.3.5.2** (third-party, static-embedded): `Copyright (c) 1996-2009 Express Logic Inc. * ThreadX/SMP VideoCore Version G5.3.5.2 (SP1) SN: 3009-115-1301 *` (off 0x205f04); `vcfw/rtos/threadx/rtos_threadx.c`, `_tx_thread_created_ptr`.
- **libpng 1.2.12** (third-party): libpng 1.2-series messages (`Application was compiled with png.h from libpng-%.20s`, `Application  is  running with png.c from libpng-%.20s`, `Incompatible libpng version in application and library`, `Potential overflow in png_zalloc()`, `png_write_info was never called before png_write_row.`). The 16-byte `png_digit` table "0123456789ABCDEF" is immediately followed by the zero-padded 18-byte array "1.2.12" (= `png_libpng_ver`, off 0x1f15fc); "1.2.12" literals also sit beside png struct-creation/app code (0x145a58, 0x146db0, next to "Error: out of memory for row pointers").
- **zlib 1.2.11** (third-party): zlib message table (`incorrect header check`, `invalid block type`, `invalid distance too far back`, `need dictionary`, `stream end`, `insufficient memory`, `buffer error`, `incompatible version`). `ZLIB_VERSION` literal "1.2.11" sits in the literal pool of png_create_read_struct between "zlib version error" and "Unknown zlib error" (the inflateInit() argument, off 0x1456a8), and next to the kernel/armstub and dt-blob loader strings (0x111380, 0x1405c0), plus .rdata 0x1f0730.

Note on the 1.2.11/1.2.12 split: both libraries use 1.2.x numbers here. The assignment above follows the code context of each literal (inflateInit argument => zlib; png_libpng_ver array after png_digit and PNG_LIBPNG_VER_STRING arguments => libpng). All seven occurrences are consistent with this assignment.

## Medium-confidence items
None (see note above for the reasoning behind the zlib/libpng version split).
