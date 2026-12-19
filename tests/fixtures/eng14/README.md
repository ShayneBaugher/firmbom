# Fixtures for the round 14 engine lane (tests/test_eng14_trailing.py)

Invented content ("acme"). Built in WSL (Ubuntu 24.04) by `mkref.sh` in this directory from `acme.c` and `acme2.c` with
clang 18.1.3 (`--target=x86_64-apple-macos11`, `--target=wasm32 -nostdlib`, `--target=i386-pc-windows-msvc`), lld 18
(`ld64.lld-18`, `wasm-ld-18`), `llvm-lipo-18`, mingw-w64 gcc (`x86_64-w64-mingw32-gcc`), GNU `ar` and `llvm-ar-18
--format=darwin`, GNU tar 1.35 (`--format=ustar`).

| file | what |
|---|---|
| `acme_x64.o` | Mach-O 64-bit x86_64 object (`clang -O1 -c acme.c`) |
| `acme_x64.macho` | linked x86_64 executable (`ld64.lld -undefined dynamic_lookup -e _main`) |
| `acme_fat.macho` | universal file of the x86_64 and an arm64 executable (`llvm-lipo -create`) |
| `acme.wasm`, `acme_wasm.o` | linked WebAssembly module (`wasm-ld --no-entry --export-all`) and the relocatable object |
| `acme_x64.coff.obj` | AMD64 COFF object (`x86_64-w64-mingw32-gcc -O1 -c`) |
| `acme_i386.coff.obj` | i386 COFF object (`clang --target=i386-pc-windows-msvc -O1 -c`) |
| `acme_short.a`, `acme_long.a`, `acme_darwin.a` | `ar rcs` archives of the objects (short names, GNU long names, Darwin layout) |
| `tail.tar` | USTAR archive of two text files, appended behind the others by the tests |

The extent of each file equals its length. A wider check (54 files: other targets, `-g`, section splitting, chained fixups,
dylibs, fat64, universal static library, shared-memory wasm, MSVC and mingw COFF with CodeView and DWARF) was run in WSL
with the same tools (`D:\firmbom-work\u14\dl\engine\scripts\mkref2.sh`); those files are not committed.
