# Round 9, lane u9/engine: named leaves and small engine items

## 1. Named leaf: a name without opening

`Handler.named_leaf = True` (`extract/base.py`) marks a handler that identifies a raw image by its own layout and never
extracts. The engine (`Engine._named_leaf`, `_process`) tries such handlers at offset 0 of a file that no other handler
identified (after the magic, tail-magic and zero-probe tests), reading the head already open for identification and
not charging the probe budget. A match does not change how the node is processed (salvage, carving, stream and
transform search run exactly as for `data`); when the node ends not extracted and its format is still `data` or unset,
it gets `node.fmt = <format>` and `node.meta["named_leaf"] = {handler, format, ...match info}`. Because the node is not
`extracted`, `analyze/view.py::leaf_files()` still offers it to every detector that scans leaves (signature scan, crypto
algorithms, firmware meta, soc boot ...). A named-leaf handler has no magic, `carvable = False` and no `zero_probe`, so
neither carving nor the magicless-format salvage step offers it any other offset. `Handler.extract` raises
`NotThisFormat`.

### `cortexm-image` (`handlers/real9_cortexm.py`)

The strict vector-table rule from `real8.md`: 256 B to 16 MiB; word 0 word-aligned in 0x10000000-0x3FFFFFFF; words 7-10
zero; words 1-3 (reset, NMI, HardFault) non-zero and at least one more of words 4-6 and 11-15 non-zero; every non-zero
handler word has bit 0 set; all within one 16 MiB window, span below the file size. Match info: `initial_sp`,
`reset_vector`, `handlers` (count), `handler_span`, `load_window`.

Verified:
* Real data: the 7 STM32 `.bin` files of `candleLight_fw` v2.0 (github.com/candle-usb/candleLight_fw release `v2.0`,
  29 KB 7z; 31-393 KB each, Cortex-M0 and M4) are all named, `extracted` false, in `leaf_files()`. Downloaded to
  `D:\firmbom-work\u9\dl\engine\candle`, not committed (GPL).
* Independent producer: two images built with `arm-none-eabi-gcc 13.2.1` (Cortex-M0 and M4, 732 and 728 B), committed in
  `tests/fixtures/eng9/` with the build commands (README there).
* Hostile: 9 near misses (SP outside SRAM / unaligned, a reserved word set, reset zero, only the three required
  handlers, ARM-state handler, handlers 16 MiB apart, span beyond the file, 128-byte file) stay `data`; 300 random heads,
  zeros, 0xFF and a deflate stream do not match; the probe reads offset 0 only.
* Tests: `tests/test_eng9_named.py`.

Not fuzzed with `bench fuzz`: the handler has no extractor and its probe is a 64-byte `struct` read with fixed rules;
the random-head test (300 cases) and the near-miss table cover it. Not verified: big-endian or Cortex-R/ARM7 images
(different tables, out of the rule).

## 2. `--oci-merged-view`

`cli/scan.py::_cmd_scan` sets `Limits.oci_merged_view` when `args.oci_merged_view` is true. **Outside this lane's scope:**
the option must be declared in `cli/__init__.py::_add_scan`; the coordinator needs to add

    s.add_argument("--oci-merged-view", action="store_true",
                   help="docker/OCI image archives: also list the merged root file system under merged/<n>/ (layers stay)")

The test (`test_the_oci_merged_view_flag_sets_the_limit`) sets the attribute the option would set, so it passes before
and after that line is added.

## 3. Speculative stream decodes on the work allowance

`salvage/streams.py::WorkClock` replaces the base wall deadline of `try_streams` (raw LZMA, raw deflate): the container
work allowance of `Limits.allowance(size - offset)` (CPU seconds plus I/O at the nominal rate; time waiting for a busy
disk is not counted) under the wall ceiling of three times that allowance. `decode_lzma` and `decode_deflate` accept a
`WorkClock` (or a monotonic time, as before). The clock is read at most every 0.25 s. Deterministic output is unchanged:
the clock only decides whether a limit is hit.

Tests: waiting does not spend the allowance, CPU does, the allowance grows with the source up to the ceiling, a decode
stops when the clock is over. Existing salvage, stream, carve and eng3-5 suites pass (213 passed).
