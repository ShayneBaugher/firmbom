# fibex fixtures

* `test.xml`, `test_frame_decoding.xml`: FIBEX 3.x files written by canmatrix 1.2 (`canmatrix.formats.dumpp(..., "fibex")`,
  pip, in WSL) from the public canmatrix test databases `tests/files/dbc/test.dbc` and `test_frame_decoding.dbc`
  (https://github.com/ebroecker/canmatrix, BSD-2). `ref.json` is canmatrix's own reading of the source DBC (frame name, id,
  length, extended flag, signal names); the tests compare firmbom's `frames.txt` with it.
* `dlt_nonverbose.xml`: the DLT non-verbose FIBEX example shipped with COVESA dlt-viewer
  (`plugin/examples/nonverboseplugin_configuration.xml`, MPL-2.0, https://github.com/COVESA/dlt-viewer), a hand-written
  file; its counts (1 ECU, 3 application/context pairs, 12 PDUs, 14 signals, 5 frames) were taken by element counting.
