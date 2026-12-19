# Round 14, lane u14/engine: `--base`, more trailing extents, named leaves

## 1. `--base`: where the base image of a delta payload may be

`firmbom scan IMAGE --base PATH ...` (repeatable) names files, or directories of files, that may hold the base image for the
delta operations of an Android `payload.bin` (round 13: `eng13_payloaddelta.py`). Before, only a payload scanned as the input
file itself looked at the files beside it; a payload inside an OTA zip, or found by a directory scan, could not be given its
base. Now:

* `salvage/siblings.py` (the `_siblings` code of the engine moved here: `Extractor._siblings` stays as a one-line wrapper,
  the eng4/eng5 tests call it) also holds `base_files(paths)`: a file is itself, a directory is the plain files directly in it
  (not below it, no links, at most 4,096), as absolute sorted paths.
* `Extractor(..., base_paths=[...])`; when the argument is absent the `FIRMBOM_BASE` environment variable
  (`os.pathsep`-separated) is read. The command line sets that variable (`cli/scan.py::_set_bases`; a missing path is exit
  status 2), so isolated workers and the wrappers of `scan()` need no new parameter. A `Limits` field would be the cleaner
  channel, but `Limits` lives in `extract/base.py` and `pipeline/config.py`, which are outside this lane's scope.
* The engine appends the `--base` paths to `match.info["siblings"]` for the handlers named in `salvage.siblings.BASE_HANDLERS`
  (`android-payload` only), at any depth. `and_payload.py` was not touched: it already joins `Path(src).parent / name`, and an
  absolute name stays absolute. The base is still accepted only when its SHA-256 over `old_partition_info.size` bytes equals
  `old_partition_info.hash` (`eng13_payloaddelta.find_base`; its ranking now uses the file's own name, not the whole path).
  At most 64 candidates are hashed, as before.

Verified: `tests/test_eng14_base.py` (9): a base file for a payload inside a zip; a directory with a wrong-hash file, notes and
a sub-directory (not entered); no `--base` stays closed with the old reason; a right-size wrong-hash base is not used ("1
hashed"); a directory scan; the environment channel; the command line end to end (`cli.main(["scan", ... "--base", ...])`
rebuilds the partition, without `--base` it stays closed, a missing path is status 2). The rebuilt partition equals the
round-13 reference (SHA-256 `9bf6f37e...`, made with AOSP `bsdiff`/`bspatch`). A real incremental OTA package was not tried
(hundreds of MB, and its base image is also needed).

## 2. Trailing containers: Mach-O, WebAssembly, COFF objects, and chains

`salvage/trailing_ext.py` adds the extent rules; `trailing.EXTENTS` gets `macho`, `macho-fat`, `wasm`, `coff` (the leaf formats
`identify.py` already gives them). The engine hook is unchanged: a leaf with no handler match at 0, whose format is in
`EXTENTS`, whose extent leaves at least 64 bytes behind it, and behind which (after up to 4,095 zero bytes) the engine
recognises a carvable container, or another executable whose own extent fits, gets that member carved (`@0x..`); the host
keeps its `fmt`, stays a leaf and gets `meta["trailing_container"]`.

* Mach-O thin (`mach-o/loader.h`, `nlist.h`, `reloc.h`): header + load commands, every segment (`fileoff + filesize`, 32 and 64
  bit, both byte orders), section relocations, symbol and string tables, `LC_DYSYMTAB` tables, dyld info blobs, linkedit data
  commands (code signature, function starts, exports trie, chained fixups, data in code, ...). Load commands must be at
  least 8 bytes, 4-aligned and inside `sizeofcmds`; at most 65,536 commands, 4 MiB of commands.
* Mach-O universal (`mach-o/fat.h`): the architecture table (`fat_arch` and `fat_arch_64`) and the end of every slice; every
  slice must start with a Mach-O magic or `!<arch>\n` (a universal static library); `align` at most 30. Java class files
  (same magic) are refused.
* WebAssembly (core spec, binary modules): the header (version 1) and the sections up to the first byte that is no section
  header: id at most 13, u32 LEB128 size that fits, the standard order of non-custom sections (type, import, function, table,
  memory, tag, global, export, start, element, data count, code, data); custom sections anywhere.
* COFF object (Microsoft PE/COFF): section raw data, relocations (also the extended count of `IMAGE_SCN_LNK_NRELOC_OVFL`),
  line numbers, symbol table and string table; machines i386, AMD64, ARM, ARMNT, ARM64, Thumb, IA64. TI COFF is not read
  (another layout); it keeps no extent.
* `trailing.tail_match` also recognises one of these four behind an executable; `trailing.find` now follows the chain (a member
  that ends before the file does may be followed by another, at most 16): before, only the first member was carved and what
  followed it became a recorded gap of the host (ELF + ELF + tar left the tar unexplained). The `ar` case needed no new rule:
  the `ar` handler states its length, so the existing rule for a format at 0 with a tail carves the tail (tested for GNU
  short names, GNU long names and the Darwin layout).

Verified on independent data: reference files were built in WSL with clang 18.1.3 / lld 18 (`ld64.lld`, `wasm-ld`),
`llvm-lipo` 18 and mingw-w64 gcc: 54 files (Mach-O objects and linked executables and dylibs for x86_64, arm64, armv7, i386,
arm64_32, simulator targets with and without `-g`, section/function splitting, `-S`, chained fixups; universal files incl.
`-fat64` and a universal static library; WebAssembly objects and linked and shared-memory modules; COFF objects for x64, i386,
arm64, armv7 and mingw with CodeView and DWARF). For every one the computed extent equals the file's length (0 mismatches;
`fat64` is checked on its own because `identify.py` does not name it). `tests/test_eng14_trailing.py` (45) commits
seven of them (`tests/fixtures/eng14`, README, 100 KB): the extent equals the length; a tar behind each is a member at the
right offset; zero padding; noise behind is left alone; an unchanged file is unchanged; wasm + Mach-O, Mach-O + COFF + tar;
`ar`; truncated and absurd headers, fat64, a slice that is no Mach-O, a class file, random bytes behind every magic.

Byte identity: every file of `tests/fixtures` between 4 bytes and 3 MB that is not a document (1,148 files) was scanned with
the round-13 tree and with this one (`sha256` over every node, all fields); and the 32 ELF/PE/DTB/DEX/Mach-O/ar/wasm/payload/
terminfo fixtures plus 44 Windows executables from `System32` separately. Result: 1,144 of 1,148 files have the same node hash, 76 of 76 in the second set. The four that differ
(`tests/fixtures/hard/seeds/{cso,parallels,qed,vma}/*.bin.gz`) differ between two runs of the *round-13* tree as well: see 4.
**The closed-source bench (767/767) was not run**: its images are not on this machine and the brief forbids the bench; the
coordinator runs it. The rule can fire only on a Mach-O/wasm/COFF leaf with no handler match whose headers end 64 or more
bytes before the file does and with a recognised container exactly there.

## 3. Named leaves: no transform or stream search

A file whose own layout validated as a named leaf (`Handler.named_leaf`: terminfo entries, kmod indexes, `ld.so.cache`, keyrings,
firmware headers) was still searched by the salvage steps: `_salvage_steps` ran the byte-swap/bit-reverse/XOR transform
search and the raw LZMA/deflate stream search on it. Two effects, both fixed in `Extractor._salvage_steps`:

* A terminfo entry whose string table holds bytes that, swapped in pairs, make a zip (the bench had two such terminfo files)
  got a child `@0x0.byteswap`, `extracted` became true and the named leaf was not attached (it is attached only to a leaf that
  stays unextracted). Now a named leaf is not tried with transforms: the file is the named leaf and has no members.
* A small named file (at most 8 KiB) whose bytes decode as raw deflate from many offsets stopped at the 24-decode cap and
  added the "stream search stopped after 24 decodes (on N small file(s) ...)" limits entry, once per image with thousands
  of terminfo files. A named file of at most 8 KiB is no longer stream-searched; a larger named file (a firmware header)
  still is.

Reproduced with `tests/test_eng14_named.py` (5): a terminfo entry with a byte-swapped zip in its string table (before: five
nodes, after: one node with `named_leaf`), a table that is a raw deflate stream at 160 offsets (before: the limits entry,
after: none), the same table unnamed (the entry is still reported), the transform search itself unchanged (a swapped zip
behind an unknown header is still found), and the two real terminfo fixtures.

## 4. A library object's address in a warning (determinism)

Scanning the same file twice with the round-13 tree gave different node hashes for four fuzz seeds: the `ext4` library's
exception text carries the address of an object (`<ext4.extent.ExtentHeader object at 0x0000022E151C2CA0> magic bytes do not
match!`), and a handler's warning is stored as it is. `salvage.siblings.stable()` removes ` object at 0x...` from handler
warnings where the engine receives them (`_extract_into`, one line); the warning keeps its words. The fix belongs in the
ext handler (fs lane), but the engine is the one place every handler's warnings pass. Tested in `test_eng14_named.py`.

## Not done / not verified

* Closed-source bench not run (see above).
* `Limits.base` / `ScanConfig`: the option travels through the environment because `extract/base.py` and `pipeline/` are out
  of scope. A function that calls `cli.main` several times in one process keeps `FIRMBOM_BASE` set (tests use
  `monkeypatch.setenv`).
* A Mach-O fat file with a 64-bit table is not named by `identify.leaf_format` (`0xcafebabf` is not in its list), so a tail
  behind one is not looked for; the extent function is tested directly.
* TI COFF and Mach-O files in a fileset (`LC_FILESET_ENTRY`) have no extent beyond their segments.
* No new handler, so no `bench fuzz` run; the extents are covered by the random-bytes test above (400 cases x 4 formats).
