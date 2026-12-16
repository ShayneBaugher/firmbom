# Fuzz seeds (one directory per handler)

`python -m bench.fuzzall` adds every file here to the seeds of the handler named by the directory (`*.bin` raw,
`*.bin.gz` gzip, used for images with long zero runs). They are inputs the handler's own probe accepts at offset 0
(`tests/test_hard_seeds.py` checks that).

How they were made (deterministic, nothing here is a private image):

* `capture` seeds: the existing test suites were run with `python -m pytest <tests> -p bench.fuzzall.capture
  --capture-dir DIR` (`bench/fuzzall/capture.py` records every region a handler's probe accepts, including images the
  tests build in memory), then `python -m bench.fuzzall.mkseeds DIR... --handlers NAME...` kept the (at most) two
  smallest distinct accepted regions per handler. Their sources are the tests' own builders and the committed
  fixtures of those tests (each built there with the format's tool or a Python builder; see the READMEs next to them).
* `built` seeds (`python -m bench.fuzzall.seedbuild`): `f2fs` (the f2fs test builder with the checkpoint, NAT and main
  areas packed close together), `rar-sfx` (a 4 KiB `MZ` stub + a committed RAR 5 fixture), `inno` (a synthetic Inno
  Setup 6.2.2 installer written from the layout `handlers/inno.py` documents: no compiler exists off Windows).

No seed: `arc_split` (a split archive needs its sibling parts on disk, the fuzzer feeds one file) and `dex-embedded`
(it only matches inside another file, never at offset 0).
