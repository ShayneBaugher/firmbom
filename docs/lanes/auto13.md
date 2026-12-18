# Lane notes: automotive round 13 (branch `u13/auto`)

Extends [auto12](auto12.md), [auto3](auto3.md), [auto2](auto2.md). Fixtures: `tests/fixtures/auto13/{blf,mdf,dbc,odx}/`.
No vehicle maker is named anywhere. Fuzz: `python -m bench fuzz <handler> --seconds 100-150 --seed 1`.

## Survey (what was open, what has a public layout or sample, what was done)

| Format | Public spec / sample? | Before | Round 13 |
|---|---|---|---|
| BLF: LIN, Ethernet, FlexRay objects, CAN error / overload / FD error 64 | layout of the open `vector_blf` library (python-can reads CAN only) | counted by type number | **summarised** (`auto13_blfbus.py`, hooked into `blf`) |
| MDF 4: data layout, unsorted groups, DZ/DL/HL, unfinalized, start time, history | ASAM block layout as implemented by asammdf | names, attachments, channel list | **structure listing** (`auto13_mdf4.py`, hooked into `mdf4`) |
| DBC: long-name attributes, empty databases, Windows-1252, multiplexing, J1939 | cantools' 90 public test files | messages and signals (short names) | **fixed** in `auto3_candb.py`; compared with cantools on all 90 files |
| ODX-D: service requests and responses | odxtools' public somersault packages | service name and semantic | **request and positive-response prefixes** (`auto2_odx.py`) |
| RAUC bundles (plain, verity), Mender artifacts (gzip, lzma, none, signed, module, provides/depends) | `rauc` 1.11 and `mender-artifact` 3.9 (Debian/Ubuntu archives) | opened | **re-checked, no defect in what they list**; see "Needed outside this lane" |
| DLT v1 | dlt-daemon `tests/testfile*.dlt` (public) | opened | message counts equal `dlt-convert` (105 and 111); unchanged |
| DLT v2 (`DLT\x02` storage header) | `testfile-v2.dlt` (128 bytes) in dlt-daemon master | not recognised (`data`) | **not done**: the only independent reader is dlt-daemon master (dlt-convert 2.18 refuses v2) and the build of the downloaded source was refused by the permission system; layout not implemented unverified |
| ARXML splits, ECUC/BSW, SOME/IP-SD captures | no new public samples looked at | unchanged | not done |
| ODX 2.0 / compressed PDX / ODX-F encryption identifiers | only ODX 2.2 public samples found (odxtools) | unchanged | not done (nothing public to round-trip) |

## What each change does

### `auto13_blfbus.py` (handler `blf`)
Per file: `lin.txt` (channel, id, frames, dlc range, tx, errors), `ethernet.txt` (channel, source, destination, EtherType,
VLAN id, frames, bytes, tx), `flexray.txt` (channel, slot, frames, length range, tx, cycles), `events.txt` (bus, channel,
event kind, count) and `blf_*` totals. Objects read: LIN 11/57 (message v1/v2), 12/60, 14/61, 15/58 (CRC, receive, send errors),
events 13, 16-21, 42, 43, 54, 59, 62-64, 75, 87-89, 105; Ethernet 71, 120, 121 (addresses, EtherType and VLAN id come from the
frame bytes), 102, 103, 114, 122, 123; FlexRay 29, 30, 41, 50, 66, 40, 45, 47-49; CAN error 2, overload 3, FD error 64 104
(the error frames add to `blf_error_frames`). Also: the object walker accepts up to 8 bytes of padding between objects (the
open writer pads some Ethernet objects by 8; it used to stop there).
**Verified** on `vector_blf` 2.4.2 (built from its GitHub master in WSL): a writer program wrote 147 objects (three rounds of
49 types); the library's own reader printed every object; per (channel, id), per (channel, MACs, EtherType, VLAN), per (channel,
slot) and per event kind the counts, length ranges, tx and cycles agree (1,960 objects in the 40-round file as well). python-can
cannot read these types. **Not verified**: files written by a Vector tool (none public); LIN/FlexRay/Ethernet error-object
bodies are not decoded (only channel and kind); `EthernetFrameEx` flags and hardware channel are ignored.

### `auto13_mdf4.py` (handler `mdf4`)
`structure.txt` per channel group: data group, name, flags (vlsd, bus event, plain bus event, remote master, event signal),
record id size, record bytes, declared and data-derived record counts, status, block kinds (DT, DZ, transposed DZt, counts),
stored and data bytes. Facts: start time, HD comment, file history (tool, vendor, version, time), events, master and VLSD channel
counts. Sorted groups divide the data length by the record size; unsorted data groups are walked record by record with their
record ids; DZ blocks are inflated (limit 64 MiB in all) and must equal their declared length (otherwise "not counted");
transposed deflate is un-transposed. Unfinalized files: flag 0x1 (counts stale) is recounted, 0x4 (last DT length) extends the last
DT to the end of the file; the other bits are listed, not repaired (a warning says so).
**Verified** with asammdf 8.8.35: seven hand-built fixtures (plain, DT list, deflate, transposed, unsorted, unsorted + transposed,
unfinalized 0x5) read back by asammdf (cycles, sample counts and sums, start time, comment, history equal); also four files written by
asammdf itself (4.10, 4.20, deflate, transposed, split: record counts and block kinds equal). **Not verified**: VLSD (SD blocks), unfinalized
`##DL` (0x10) and VLSD flags (asammdf did not read my variant consistently), remote-master data (flags only), DV/DI blocks of 4.2.

### `auto3_candb.py` (handler `dbc`)
Long names (`BA_ "SystemSignalLongSymbol"`, `...MessageLongSymbol`, `...NodeLongSymbol`) replace the 32-character short names; a
database with `NS_` and `BS_` and no message is opened empty (`opened_empty`, no `messages.txt`); text is UTF-8 when it decodes as
such, otherwise Windows-1252 (it was Latin-1 only when a `0xFF` byte was present).
**Verified**: cantools 46.0 on all 90 public cantools DBC files: 86 agree on message ids, names, lengths, senders and on every signal's
start, length, byte order, sign, multiplexing, factor, offset and unit; cantools refuses 3 files (invalid frame ids) that firmbom
lists, hides the `VECTOR__INDEPENDENT_SIG_MSG` pseudo message that firmbom lists (`issue_62`), and mis-decodes a literal U+FFFD
(`issue_63`).

### `auto2_odx.py` (handler `odx-doc`)
`services.txt` has two more columns: the constant request bytes (SID, sub-function or identifier, hex) and the constant bytes of
each positive response, joined by `|`. **Verified**: odxtools 11.8 on `somersault.pdx` and `somersault_modified.pdx` (every defined
service: request prefix, semantic, positive response prefix equal). Older tests (`test_auto3_odx.py`) were updated for the two new columns.

## Closed and why
Unchanged from round 12 (FRF, SGO, SMR-F, Caesar, ETFS, OTX, ...), plus: DLT v2 (above), OTX, SOME/IP-SD captures (no public file
format: they are pcap/BLF Ethernet payloads, already listed by EtherType in the BLF `ethernet.txt`).

## Needed outside this lane
* `arc_rauc.py` (scope: `arc_*`): the verity bundle's dm-verity hash tree (4,096 bytes for a 20 KiB payload) is reported as an
  unknown region ("mostly zeros"); `rauc info` gives `Verity Size`, `Verity Hash` and `Verity Salt` (they sit in the CMS content,
  which firmbom already opens as `*.p7s/content.bin`). A tree/root-hash check (sha256, 4 KiB blocks, salt prepended) against those
  values would turn the region into a verified one. `format=crypt` bundles were not built (rauc 1.11 refuses `--recipient`).
* `docs/FORMATS.md`: add handlers' new outputs (`blf` lin/ethernet/flexray/events tables, `mdf4` structure, `dbc` long names and empty
  databases, `odx-doc` service prefixes).
* The fixture README for `tests/fixtures/auto13/odx` could not be written here (the write was refused twice by the permission
  system): provenance is in this note. The files are `somersault.pdx` and `somersault_modified.pdx` from odxtools `examples/` (MIT),
  `odxtools_readback.json` made by `odx_ref.py` (odxtools 11.8, WSL).

## Tests
`test_auto13_blfbus.py` (4), `test_auto13_mdf4.py` (15), `test_auto13_dbc.py` (12), `test_auto13_odx.py` (4).
Fuzz: `blf` 20,526 inputs, `mdf4` 13,681 + 20,999 (two findings fixed: a `##DL` without links, a transposed block with a huge record size),
`dbc` 9,362: no findings after the fixes; `odx-doc` (bench seeds do not match it): 12,995 mutated documents of the test ODX, none failed or
took more than 1.5 s.
