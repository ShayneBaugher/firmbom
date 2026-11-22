# binfmt fixtures

Small binaries used by `tests/test_binfmt.py`. Built in the WSL distro `binsbom` (gcc 13.3,
aarch64/mips cross gcc, binutils). All files are under 20 KB. Rebuild with the commands below
(`/mnt/d` is `D:`; the working copy lives in `D:\firmbom-work\binfmt-src`).

| file | what it tests | how it was built |
|---|---|---|
| `libtiny.so.1` | soname, versioned exports (TINY_1.0), build-id, banner string | `gcc -shared -fPIC -O1 -Wl,-soname,libtiny.so.1 -Wl,--version-script=tiny.map -Wl,--build-id=sha1 -o libtiny.so.1 tiny.c` |
| `tinyexe` | NEEDED libtiny + libc, RUNPATH `$ORIGIN`, interp, GLIBC version needs, symtab, ABI tag | `gcc -O1 -o tinyexe main.c -L. -l:libtiny.so.1 -Wl,-rpath,'$ORIGIN' -Wl,--build-id=sha1` |
| `tinyexe_stripped` | no `.symtab` | `strip -o tinyexe_stripped tinyexe` |
| `pkgexe` | `.note.package` FDO packaging note (type 0xcafe1a7e, JSON payload) | copy of tinyexe + `objcopy --add-section .note.package=note.bin` (note.bin written by a short Python script: namesz 4 `FDO\0`, type 0xcafe1a7e, NUL-terminated JSON) |
| `mipsbe32` | ELF32 big-endian MIPS | `mips-linux-gnu-gcc -nostdlib -static -o mipsbe32 start.c` (`void _start(void){for(;;){}}`) |
| `arm64min` | aarch64 machine id | `aarch64-linux-gnu-gcc -nostdlib -static -o arm64min start.c` |
| `x64min` | plain static x86_64 with no optional metadata | `gcc -nostdlib -static -o x64min start.c` |
| `fixmod.ko` | Linux kernel module: `.modinfo` + `.gnu.linkonce.this_module` | `gcc -c -O1 -ffreestanding -fno-stack-protector -o kmod.o kmod.c`, then `objcopy --add-section .modinfo=modinfo.bin --add-section .gnu.linkonce.this_module=this_module.bin kmod.o fixmod.ko` (modinfo.bin is NUL-separated `key=value`) |
| `goexe` | Go buildinfo, inline format (go1.18+ layout), 3 deps incl. a `=>` replace | synthetic: `x64min` + `objcopy --add-section .go.buildinfo=gobuild.bin`. gobuild.bin = 14-byte magic `\xff Go buildinf:`, ptrsize 8, flags 2, 16 pad bytes, uvarint+`go1.21.5`, uvarint+modinfo (16-byte prefix, tab-separated `path`/`mod`/`dep`/`=>`/`build` lines, 16-byte suffix). A real Go hello world is about 1.5 MB, too large for the repo. |
| `rustexe` | cargo-auditable `.dep-v0` (zlib-compressed JSON) | synthetic: `x64min` + `objcopy --add-section .dep-v0=dep.bin`; dep.bin = `zlib.compress(json)` with a `packages` list |
| `libzver.so.1` | shared library defining version nodes `ZLIB_1.2.0` and `ZLIB_1.2.12` (not zlib: two trivial functions) | `gcc -shared -fPIC -O2 -s -Wl,--version-script=z.map -Wl,-soname,libz.so.1 -Wl,--build-id=none -o libzver.so.1 z.c`; z.map = `ZLIB_1.2.0 { global: zfirst; local: *; }; ZLIB_1.2.12 { global: zlater; } ZLIB_1.2.0;` (script: `D:\firmbom-work\tmp\mkverlib.sh`) |

Full script: `D:\firmbom-work\binfmt-src\build.sh` (run with
`wsl -d binsbom -u root -- bash /mnt/d/firmbom-work/binfmt-src/build.sh`).
The `ld: warning: cannot find entry symbol __start` lines are expected for the `-nostdlib` files.
