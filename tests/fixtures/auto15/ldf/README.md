# LDF fixtures (round 15)

The 13 `*.ldf` files are the public sample and test description files of `ldfparser` (<https://github.com/c4deszes/ldfparser>,
MIT licence; `examples/lin22.ldf` is `example_lin22.ldf`, the others come from `tests/ldf/`), copied unchanged.

`expected.json` was produced by `ldfparser` 0.2x (`pip install ldfparser` in a Python 3.12 venv) with
`ldfparser.parse_ldf(path)`: per file the signals (name, width, publisher, subscribers), unconditional frames (name, id, publisher,
length, `(offset, signal)` map), signal-encoding converter kinds, signal representation, schedule tables (entry type, frame,
delay in ms), sporadic, event-triggered and diagnostic frames. The test compares firmbom's listings with it.
