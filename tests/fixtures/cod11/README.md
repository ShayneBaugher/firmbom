# cod11 fixtures

Built in WSL (Ubuntu 24.04) on 2026-12-18. Scripts are not committed; the commands are below.

## zstd_patch/

* `ref.bin` (142,708 bytes): Python `random.Random(11)`: 900 random lower-case words of 4-10 letters, 18,000 of them drawn
  and joined by spaces (the reference). `new.bin` (not committed, 143,758 bytes, SHA-256
  `761aedade1eba627ac3bd2670150ce4ec4b56a484284a478ab9fef90e0e8b136`, from `sha256sum`) is `ref.bin` with every 1301st
  byte replaced by `#`, 600 bytes `INSERTED-BLOCK-` x40 inserted at offset 5000 and `" appended tail " x30` appended.
* zstd 1.5.5 CLI (`zstd --version`); every frame was read back with `zstd -d --patch-from=ref.bin` and `cmp` equal to `new.bin`:
  * `default.zst`: `zstd --patch-from=ref.bin new.bin -o default.zst` (single segment, content checksum)
  * `long27.zst`: `... --long=27 -19 ...`
  * `wlog18.zst`: `... --zstd=wlog=18 ...`
  * `nocheck.zst`: `... --no-check ...` (no content checksum: named, never opened)
  * `nocs.zst`: `... --no-content-size ...` (window descriptor instead of a stated size)

## sevenzip/

7-Zip 23.01 (`7z` from Ubuntu `7zip`/p7zip), run on `elf.bin` (the first 40,000 bytes of Ubuntu 24.04 `/bin/ls`, SHA-256
`1e52f6ed...c706a`) and `words.txt` (300 lines of 9 words from `random.Random(9)` over alpha..foxtrot, SHA-256
`94ab93e3...d146`; not committed). Each archive passes `7z t`. The first six list the filter after the compressor, so the
filter runs over the compressed stream:

* `lzma-bcj.7z`: `7z a -m0=LZMA -m1=BCJ`; `lzma2-bcj.7z`: `-m0=LZMA2 -m1=BCJ`; `lzma-delta4.7z`: `-m0=LZMA -m1=Delta:4`;
  `bzip2-arm64.7z`: `-m0=BZip2 -m1=ARM64`; `lzma-delta-bcj.7z`: `-m0=LZMA -m1=Delta:2 -m2=BCJ`; `copy-bcj.7z`:
  `-m0=Copy -m1=BCJ`; `deflate-swap4.7z`: `-m0=Deflate -m1=Swap4`; `ppmd-bcj.7z`: `-m0=PPMd -m1=BCJ`
* `bcj-lzma.7z`: `-m0=BCJ -m1=LZMA` (the usual order, kept as a control)

## chm/

* `small.chm` (50,527 bytes): Free Pascal `chmcmd` 3.2.2 (Ubuntu 24.04 `fp-utils`), project of three HTML pages (random words, `random.Random(31)`),
  `image.bin` (6,000 random bytes), `big.txt` (2,800 lines of 12 words) and `index.hhc`; the content is LZX (window 2^16, reset interval 2
  frames, several segments). `sha256.txt` lists the SHA-256 of each file as `extract_chmLib` (libchm 0.40) wrote it; 7-Zip 23.01 also lists the
  members with method LZX. The project files themselves are not committed.
