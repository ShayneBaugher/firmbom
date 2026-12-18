# auto12 fixtures (CAN logs)

All files are tiny. Two kinds:

* **Generated** (`acme.blf`, `acme.asc`, `acme.trc`, `acme.log`): written by `gen_logs.py` (this directory) with
  python-can 4.6.1 (`BLFWriter`, `ASCWriter`, `TRCWriter`, `CanutilsLogWriter`) in WSL from one invented message list
  (two channels, standard and 29-bit ids, a remote frame, two CAN FD frames, one error frame; the TRC writer cannot write
  remote, FD or error frames, so that file holds the classic frames only). `gen_logs.py` also reads each file back with
  python-can's own readers and writes `readback.json` (per channel/id counts and lengths): the tests compare firmbom's
  `ids.txt` with it. Command: `python gen_logs.py <outdir> <python-can test data dir>`.
* **Public samples** copied from the python-can repository test data (`test/data/`, LGPL-3.0; https://github.com/hardbyte/python-can):
  `issue_1905.blf`, `logfile.asc`, `test_CanFdMessage64.asc`, `test_CanMessage_V1_0_BUS1.trc`, `test_CanMessage_V2_1.trc`.
  `public_readback.json` is python-can's reading of the same files (the same script).

Known reader difference: for `test_CanFdMessage64.blf` (not copied here) python-can 4.6.1 reports a 0-byte payload while
the object's own `validDataBytes` byte is 64; firmbom reports the stored value.

Independent check of the text readers: can-utils 0.0+ `asc2log` (Debian) converted `acme.asc` to a candump log; firmbom's
candump reader and ASC reader both count the same 49 frames and 1 error frame.
