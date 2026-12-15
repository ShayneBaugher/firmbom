# Lane notes: MCU, RTOS and boot flash (`unpack/mcu`)

Sources are cited in each module's docstring. Reference tools and samples were fetched to `D:\firmbom-work\ux\dl\mcu`
(not in the repository). Fixture build commands are in `tests/fixtures/codecs/README.md` and `tests/fixtures/mcu/README.md`.

## 1. Small codecs (`src/firmbom/extract/codecs/`)

Every module has `decompress(data, max_out, ...) -> bytes`, raises `CodecError` (a `ValueError`) on invalid input,
raises `OutputLimit` (a `CodecError`) when `max_out` would be passed and never returns more than `max_out` bytes. None
of these streams carries a checksum, so a caller accepts the output only when something outside the codec agrees:
a length the container states, a checksum, or a validated inner format.

| Module | Codec | Verified against | Notes |
|---|---|---|---|
| `fastlz` | FastLZ level 1 and 2 | reference compressor output, 6 cases per level | level is read from the block's first byte |
| `lzf` | liblzf bare stream; `decode_blocks` for the `lzf` tool's `ZV` framing | liblzf 3.6 output; the `ZV` framing is not verified against the tool | |
| `lzjb` | LZJB (ZFS, illumos) | OpenZFS compressor, 6 cases | pass `out_size` when the container states it (the format has no end marker) |
| `quicklz` | QuickLZ 1.5 levels 1, 2, 3 | reference output, 6 cases per level | rebuilds the level 1/2 hash tables as the reference does; streaming-buffer blocks need `history` |
| `lzss` | Okumura LZSS (4096 / 18 / 2 / fill 0x20) and a parameterised variant (`Params`) | **a re-implementation** of the encoder, not Okumura's program | the variant is tested only with a hand-built stream |
| `heatshrink` | heatshrink; `decompress_guess` tries 28 common (window, lookahead) pairs and returns the first the caller's check accepts | reference compressor, 6 parameter pairs x 5 cases | strict mode rejects a match before the start of the data |
| `lz4block` | LZ4 block format | Ubuntu liblz4 1.9.4 | `compression.py` only had the frame and legacy formats; `erofs.py` and `squashfs_legacy.py` keep private block decoders |

Which formats call which codec: today `handlers/mcu_codecs.py` calls `quicklz` (qpress) and `lzf` (`ZV` files). The other
codecs are for other handlers (lane 1 may use `lzss`; the MCU handlers below use `heatshrink`, `lz4block` and `lzss` for
CBFS and boot images where the container says which codec).

Only containers with a real header get a handler (`handlers/mcu_codecs.py`):

- **qpress** (`qpress10`): opened. The adler32 of every packet and the chunk size are checked; verified on `quicklz.c.qz`
  from the QuickLZ distribution (written by the qpress tool) and on stored-packet archives built by a different writer.
- **lzf block files** (`ZV\0` / `ZV\1`): opened when each compressed block decodes to exactly its stated length.
  The framing was written from liblzf's `lzf.c`; not verified against a file made by the `lzf` tool.

Not carved (too weak to find in unknown data): bare heatshrink, FastLZ, LZF, LZJB, LZSS, LZ4 blocks, QuickLZ blocks
(one flag byte and two sizes), which is why they are libraries for handlers that know what they hold.
