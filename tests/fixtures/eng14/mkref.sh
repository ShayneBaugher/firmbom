set -e
cd /mnt/d/firmbom-work/u14/dl/engine/ref
cat > acme.c <<'EOF'
int acme_counter = 41;
const char acme_banner[] = "Acme widget runtime 3.1";
int acme_add(int a, int b) { return a + b + acme_counter; }
int main(void) { return acme_add(1, 2); }
EOF
cat > acme2.c <<'EOF'
int acme_two(int x) { return x * 2 + 7; }
EOF
# Mach-O object (x86_64) and linked executables (x86_64, arm64) with lld, then a fat file
clang-18 --target=x86_64-apple-macos11 -O1 -c acme.c -o acme_x64.o
clang-18 --target=x86_64-apple-macos11 -O1 -c acme2.c -o acme2_x64.o
ld64.lld-18 -arch x86_64 -platform_version macos 11.0 11.0 -undefined dynamic_lookup -e _main acme_x64.o acme2_x64.o -o acme_x64.macho 2>&1 || true
clang-18 --target=arm64-apple-macos11 -O1 -c acme.c -o acme_a64.o
ld64.lld-18 -arch arm64 -platform_version macos 11.0 11.0 -undefined dynamic_lookup -e _main acme_a64.o -o acme_a64.macho 2>&1 || true
llvm-lipo-18 -create acme_x64.macho acme_a64.macho -output acme_fat.macho 2>&1 || true
# WASM module (linked) and relocatable object
clang-18 --target=wasm32 -O1 -nostdlib -c acme.c -o acme_wasm.o
wasm-ld-18 --no-entry --export-all acme_wasm.o -o acme.wasm
# COFF objects (x64 and i386) from mingw
x86_64-w64-mingw32-gcc -O1 -c acme.c -o acme_x64.coff.obj
clang-18 --target=i386-pc-windows-msvc -O1 -c acme.c -o acme_i386.coff.obj
# ar archives: GNU short names, GNU long names, BSD style from llvm-ar
ar rcs acme_short.a acme_x64.o acme2_x64.o
cp /mnt/d/firmbom-work/u14/dl/engine/ref/acme_x64.o /mnt/d/firmbom-work/u14/dl/engine/ref/a_very_long_member_name_for_the_acme_library.o
ar rcs acme_long.a a_very_long_member_name_for_the_acme_library.o acme2_x64.o
llvm-ar-18 --format=darwin rcs acme_darwin.a acme_x64.o acme2_x64.o
# a tar payload to put behind them
mkdir -p tarsrc && printf 'first file of the appended archive\n%.0s' $(seq 1 30) > tarsrc/one.txt && printf 'second file\n%.0s' $(seq 1 40) > tarsrc/two.txt
tar --format=ustar -cf tail.tar -C tarsrc one.txt two.txt
ls -la
file acme_x64.o acme_x64.macho acme_a64.macho acme_fat.macho acme.wasm acme_wasm.o acme_x64.coff.obj acme_i386.coff.obj acme_short.a acme_long.a acme_darwin.a || true
