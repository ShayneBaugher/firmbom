# Ground truth: frsky-x20

- Product: FrSky Tandem X20 radio transmitter, FrSky ETHOS 26.2.1 (FCC build, STM32H7 class Cortex-M7, FreeRTOS)
- Layout: X20-FCC.zip (GitHub release FrSkyRC/ETHOS-Feedback-Community 26.2.1) holds firmware.bin (8707456 bytes, raw Cortex-M image: vector table at 0, Thumb-2 code 0x1000-0x150000, UI string and C++ type-info rodata 0x150000-0x1b0000, bitmap/font assets 0x1b0000-0x840000, Lua/qrcodegen/md4c/newlib/libstdc++ rodata 0x840000-0x84dd80) plus i18n/*.i18n translation tables. No file system; paths are relative to the zip contents, raw regions are firmware.bin#offset.

Summary: 9 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### lua @ 5.4  (third-party, static, confidence high)
- Files: `firmware.bin#0x846265`, `firmware.bin#0x8458f2`, `firmware.bin#0x844dd5`
- Version basis: Lua runtime _VERSION string 'Lua 5.4' at 0x8458f2 (only major.minor stated; minor release not stated); core/library error messages ('version mismatch: app. needs %f, Lua core provides %f', 'attempt to yield across a C-call boundary', setcstacklimit, 'Lua warning: ') at 0x844dd5-0x846f00 match Lua 5.4.x; ETHOS Lua scripting engine, statically linked

### freertos @ not stated in image  (third-party, static, confidence medium)
- Files: `firmware.bin#0x1533d5`
- Version basis: string '%06u FreeRTOS malloc failed!' at 0x1533d5 (vendor malloc-failure hook naming FreeRTOS as the RTOS); kernel version string not present in the image

### stb_image @ not stated in image  (third-party, static, confidence high)
- Files: `firmware.bin#0x162af8`, `firmware.bin#0x162ac0`
- Version basis: assert path string '.../src/thirdparty/libopenui/src/thirdparty/stb/stb_image.h' at 0x162af8 plus stbi__* function-name strings ('stbi__jpeg_huff_decode', 'stbi__create_png_image_raw', 'bad png sig', 'bad zlib header') at 0x162ac0-0x1632c8; stb_image has no version string in the binary

### qrcodegen @ not stated in image  (third-party, static, confidence high)
- Files: `firmware.bin#0x844302`, `firmware.bin#0x844b11`
- Version basis: Nayuki QR Code generator: assert path 'src/thirdparty/qrcodegen/qrcodegen.c' at 0x844302 and its function-name strings (qrcodegen_encodeSegmentsAdvanced, qrcodegen_makeAlphanumeric, reedSolomonComputeDivisor, getPenaltyScore) at 0x844b11-0x844cd3; no version string

### md4c @ not stated in image  (third-party, static, confidence medium)
- Files: `firmware.bin#0x846d23`, `firmware.bin#0x846d48`
- Version basis: markdown parser strings 'Aborted from text() callback.', 'Aborted from enter_span()/leave_span()/enter_block()/leave_block() callback.', 'Unsupported abi_version.', '![CDATA[', HTML block tag list (blockquote, colgroup, noframes, ...) and autolink schemes at 0x846d23-0x847000; no version string

### newlib @ not stated in image  (third-party, static, confidence high)
- Files: `firmware.bin#0x84bd7c`, `firmware.bin#0x84c8e1`, `firmware.bin#0x84c97a`
- Version basis: assert paths '/mnt/workspace/workspace/GCC-10-pipeline/jenkins-GCC-10-pipeline-338_20211018_1634516203/src/newlib/newlib/libc/{time/gmtime.c,time/lcltime.c,stdlib/gdtoa-gethex.c,stdlib/mprec.c}' at 0x84bd7c-0x84c97a, newlib errno table (0x84bf73-0x84c5ee), 'REENT malloc succeeded', 'Balloc succeeded'; toolchain build id 20211018 is the Arm GNU toolchain 10 pipeline; newlib release number not stated

### libstdc++ @ not stated in image  (third-party, static, confidence high)
- Files: `firmware.bin#0x849421`, `firmware.bin#0x8491e8`, `firmware.bin#0x8493b8`
- Version basis: libstdc++ runtime strings 'basic_string::_M_create', 'basic_string::_M_replace_aux', 'N10__cxxabiv117__class_type_infoE', 'St9type_info' and the libstdc++ message 'not enough space for format expansion (Please submit full bug report at https://gcc.gnu.org/bugs/):' at 0x8491e8-0x849500; GCC release not stated (toolchain id GCC-10-pipeline 20211018)

### libopenui @ not stated in image  (third-party, static, confidence medium)
- Files: `firmware.bin#0x162af8`, `firmware.bin#0x1620d4`
- Version basis: UI toolkit vendored under 'src/thirdparty/libopenui' (path at 0x162af8, which also holds the bundled stb); C++ namespace 'ui' types (N2ui5Table4LineE, N2ui9MultiMenuE, N2ui5TableE at 0x1620d4-0x175574) are its widget classes; no version string

### fatfs @ not stated in image  (third-party, static, confidence medium)
- Files: `firmware.bin#0x846d8a`
- Version basis: 'FAT32   ' filesystem-type string at 0x846d8a (the FAT32 BS_FilSysType literal used by the FAT file system driver / mkfs) with SD card strings 'SD:/audio', 'SD read error' (0x1537f0, 0x844224); FatFs is inferred, no FatFs banner or version string present

### ethos @ 26.2.1  (vendor, firmware, confidence high)
- Files: `firmware.bin`, `i18n/de.i18n`, `i18n/cn.i18n`, `i18n/cs.i18n`, `i18n/es.i18n`, `i18n/fr.i18n`, `i18n/he.i18n`, `i18n/it.i18n`, `i18n/ja.i18n`, `i18n/nl.i18n`, `i18n/no.i18n`, `i18n/pb.i18n`, `i18n/pl.i18n`, `i18n/pt.i18n`, `i18n/ru.i18n`, `i18n/sk.i18n`, `i18n/th.i18n`, `i18n/tr.i18n`
- Version basis: banner 'Ethos X20 26.2.1 FCC  #d8efee19' at 0x848d7a and '26.2.1' at 0x19842e; FrSky USB descriptors ('FrSky X20 Joystick', 'FrSky X20 Interface') at 0x848b64; build date 'Dec  9 2026, 19:16:48' at 0x848c77; vendor C++ UI, mixer, telemetry (S.Port, CRSF, FBUS, Ghost, Multimodule), bootloader-flash and Lua API code; translation files
