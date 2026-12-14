# firmbom design

firmbom turns any embedded firmware image (Linux, Android, QNX, AUTOSAR ECU flash, RTOS, bare metal) into an
SBOM (CycloneDX 1.6 and SPDX 2.3) listing open-source **and** proprietary components, each with evidence.

Pipeline: `extract` → `analyze` (facts + detectors) → `compose` (merge, attribute files, classify origin) → `output`.

## Ground rules (apply to every module)

1. **Never crash on input.** Hostile, truncated, or odd data must produce a warning or an empty result, never an
   uncaught exception. Assume every length/offset field in a header is a lie: bounds-check before reading,
   cap loops, cap allocations (never `bytes(n)` or `f.read(n)` with an unchecked `n` from the file).
2. **No writes outside the context.** Handlers write output only via `ExtractContext.add_file/add_dir/
   add_symlink/add_other` (src/firmbom/extract/base.py). Never create files under the source tree or use
   names from the image as host paths. `ctx.tempdir()` is available for libraries that need a real file.
3. **Pure Python first.** Runs on Windows, Linux and macOS. External tools (`unsquashfs`, `sasquatch`,
   `7z`, ...) may be used only as an optional fallback when found on PATH (`shutil.which`), never required.
4. **Evidence for every claim.** A detector's `Candidate` carries `Evidence` with the method, the virtual
   path where it was seen and, when there is one, the exact text observed (`quote`).
5. **Generic, not bespoke.** Detection code is per *format* or per *metadata kind* (package DB, ELF note,
   version resource ...). Knowledge about specific products lives in data (`src/firmbom/data/*.json`).
   Format semantics (how an ecosystem orders versions, how a framework lays out its files) is code; product
   mappings (names, aliases, patterns, thresholds for a particular project) belong in reviewed, versioned data.
   Some ecosystem and framework rules still live in `compose/compose.py`; moving reusable ones to data is open work.

## Extraction contract (src/firmbom/extract)

- `Handler` subclass per format, listed in the module's `HANDLERS = [...]`.
  - `name`: unique id; `magics`: list of `(offset_of_magic_within_format, magic_bytes)` used for identification
    at offset 0 and for carving inside unknown blobs.
  - `probe(f, offset, size) -> Match | None`: validate the header *strongly* (checksums, sane fields); carving
    calls it at every magic hit in raw blobs, so false positives must be rare. Return
    `self.match(offset, length_or_None, **info)`; the engine passes `match` back to `extract`.
  - `extract(src: Path, offset: int, length: int | None, ctx, match)`: read `src` from `offset` (at most
    `length` bytes) and emit entries through `ctx`. Raise `NotThisFormat` if it turns out not to be the format.
    Set `ctx.consumed` to the real byte length if known. Use `ctx.warn()` for recoverable problems; keep going.
  - `is_filesystem=True` when children form a rooted tree (filesystems, tar, cpio, zip).
  - `isolate=True` when the handler uses a third-party parser (runs in a child process with a timeout).
  - `carvable=False` for formats that must only be recognised at offset 0.
- `ctx.meta[...]` may record format facts (partition names, Android image header fields, QNX build info);
  they end up in `node.meta["format_info"]` and detectors can read them.

## Analysis contract (src/firmbom/analyze)

- `ScanView` (view.py): `files()`, `leaf_files()`, `read(node, n)`, `fs_roots` (list of `FsRoot`, each a
  filesystem with path lookup `get('/etc/os-release')`, `read`, `text`, `glob('/usr/lib/opkg/info/*.control')`,
  `listdir`, symlink-aware).
- `FactCache` (facts.py): per-blob cached `elf(node)`, `pe(node)`, `macho(node)`, `strings(node, offset, length)`.
- Detectors: modules in `analyze/detectors/`, each exposing `DETECTORS = [fn]`, `fn(view, facts) -> list[Candidate]`.

## Model (src/firmbom/model.py)

`Candidate(name, version, type, supplier, origin, licenses, purl_type, namespace, cpe, files, evidence,
properties, group_key, owns_files)`. `origin` is `open-source`, `proprietary` or `unknown`.

## Tests

`pytest` under `tests/`. Small fixtures (< 300 KB each) go in `tests/fixtures/<format>/` with a
`README.md` saying how they were built. Fixture builders that need Linux tools run in the WSL distro
`binsbom` (`wsl -d binsbom -u root -- ...`, Windows D: is `/mnt/d`). Tests must also include hostile
inputs: truncated files, corrupted headers, absurd length fields, and must finish quickly.
