# Lane notes: automotive round 12 (branch `u12/auto`)

Extends [auto](auto.md), [auto2](auto2.md), [auto3](auto3.md), [auto7](auto7.md). Fixtures: `tests/fixtures/auto12/`
(README in each directory says how every file was made). No vehicle maker is named anywhere; the only flash-container name
used is "VBF".

## Survey (what exists, what has a public layout or sample, what was done)

| Format | Public spec / sample? | Handled before | Round 12 |
|---|---|---|---|
| Vector BLF `.blf` (CAN logs) | no vendor spec; layout documented by the open `vector_blf` library and python-can; public samples (python-can tests) | no | **opened**: `auto12_canlog.py` `blf` |
| Vector ASC `.asc` | text grammar; public samples (python-can) | no | **opened**: `can-asc` |
| PEAK TRC `.trc` v1.0-2.1 | PEAK-written; public samples (python-can) | no | **opened**: `can-trc` |
| SocketCAN `candump -L/-l` logs | can-utils man pages/source | no | **opened**: `candump` |
| PEAK Symbol `.sym` 5.0/6.0 | text grammar read by cantools/canmatrix; 21 public samples | no | **opened**: `auto12_sym.py` `peak-sym` |
| ASAM FIBEX `.xml` (`fx:FIBEX`, also DLT non-verbose descriptions) | public schema element names; public DLT sample (dlt-viewer); canmatrix exporter | no | **opened**: `auto12_fibex.py` `fibex` |
| CANdela CDD `.cdd` | no schema; 3 public samples (cantools) | closed (auto3: "no public layout") | **opened (listing)**: `auto12_cdd.py` `cdd`: variants and diagnostic instance qualifiers |
| J1939 DBC | same grammar as DBC | DBC (auto3) | covered (python-can's `logfile.asc` and the DBC handler agree on J1939 ids, no change) |
| MDF 3/4, DBC, KCD, LDF, DLT, A2L, ARXML (Adaptive, ECUC and BSW listed as package elements), DCM | yes | auto2/3/7 | unchanged |
| Intel HEX, S-record, TI-TXT, Tektronix, ELF flash, VBF, ODX-F, PDX | yes | auto, auto2 | unchanged |
| SWUpdate, TUF/Uptane, RAUC, Mender, OSTree, Android A/B | yes | auto2, arc_rauc, and3_mender, arc_ostree, android | unchanged |
| FIT, i.MX/R-Car/TI K3 (`tiboot3`, `tispl` is a FIT)/Qualcomm/Rockchip boot images, QNX IFS | yes | soc*, auto3, qnx | unchanged |
| CCP / XCP / ISO-TP / UDS (ISO 14229, ISO 15765) | bus protocols, no file format | n/a | nothing to extract |
| FRF, SGO, SMR-F, Caesar CBF/CFF contents, flash-job `.cfg`, ETFS, TC3xx/RH850/S32 flash images | no public layout | named/closed or not recognisable (auto, auto3) | unchanged, still closed |
| RT-Thread `.rbl`, `.sbn`, Renesas `.rpk`, NXP `.s32`, Infineon HSM, AUTOSAR "FOTA package" | no layout I could confirm | not probed | unchanged |
| OTX (ISO 13209) test sequences | spec paid, no public sample found | not probed | not done |

## What each addition does

### `auto12_canlog.py` (handlers `blf`, `can-asc`, `can-trc`, `candump`)
Each log is summarised, not replayed: `ids.txt` (channel, id, std/ext, count, data length range, tx count, FD count) and, in
the format info, `*_frames`, `*_error_frames`, `*_fd_frames`, `*_remote_frames`, channels, id count, first/last time.
* **BLF**: 144-byte `LOGG` header (versions, SYSTEMTIME start/stop, declared file size and object count), `LOBJ` objects,
  log containers (stored or zlib, declared inflated size checked, objects that span containers are carried over), CAN
  message (1, 86), error frame (73), CAN FD (100, 101). `blf_file_size` is `verified` or a mismatch (warning); other object
  types are counted by type number (`blf_object_types`), not decoded. A damaged or unknown-method container is skipped with
  a warning; an object larger than the file is refused (found by fuzzing: it allocated 4 GiB).
* **ASC**: `date` + `base hex|dec` + `timestamps` header; classic, `r` remote, `CANFD` and `ErrorFrame` lines; hex or
  decimal ids. A valid header with no frame opens empty.
* **TRC**: `;$FILEVERSION=` 1.1 to 2.1 and the header-less 1.0/1.1 layouts (recognised by two consistent rows); status rows
  (id `FFFFFFFF`) and `RTR`/`RR` rows handled.
* **candump**: `(sec) iface id#data`, `##` FD, `#R` remote, trailing `R`/`T` direction, 29-bit error frames.
Verified on independent readers: python-can 4.6.1 wrote BLF/ASC/TRC/candump files from one message list and read them back
(per channel/id counts and lengths equal, `tests/fixtures/auto12/readback.json`); the same reader on 5 public python-can
sample files (a Vector-tool BLF with a 4-container layout, an ASC with J1939 and FD lines, TRC 1.0 and 2.1) agrees; can-utils
`asc2log` converted the ASC and the candump reader and ASC reader both count the same 49 frames + 1 error frame. One
difference is documented: python-can 4.6.1 reports a 0-byte payload for a CAN FD 64 object whose own `validDataBytes` is 64.
**Not verified**: BLF written by a real Vector tool with LIN/Ethernet/FlexRay objects (counted by type only); candump logs
from the `candump` binary itself (needs a vcan device, not available without a kernel module).

### `auto12_sym.py` (handler `peak-sym`)
`messages.txt` (section, name, id or id range as written, type, length, cycle time, mux), `signals.txt` (message, definition
text), `enums.txt`. Compared with cantools' reading of the 21 public `.sym` files (names, ids, lengths, signal names equal;
ranges are checked as containing cantools' id; files cantools rejects as inconsistent are still listed). A missing `Len`
means 8 in cantools; it is left blank here.

### `auto12_fibex.py` (handler `fibex`)
`ecus.txt`, `dlt_contexts.txt` (ECU, application id, context id, descriptions: the DLT table), `frames.txt` (identifier from
the frame triggerings and signals through PDU instances, following multiplexer static and switched parts), `pdus.txt` (the
description is the DLT non-verbose message text), `signals.txt` (bit length through the coding). Compared with canmatrix's
reading of the source DBC (frame names, ids, lengths, signal names, multiplexed frames included) for three files, and by
element count on the public dlt-viewer non-verbose example. **Not verified** on a FIBEX written by a commercial tool (none
public); element names follow the schema vocabulary seen in these files.

### `auto12_cdd.py` (handler `cdd`)
`variants.txt` and `diag.txt` (variant, class, instance qualifier and name), element counts (services, data objects, DIDs).
No public schema: names come from public samples. The instance qualifiers equal cantools' `db.dids` for the three public
samples (15, 15, 4). The format stays a listing: what a diagnostic instance does is not interpreted.

## Closed and why
Unchanged from earlier rounds (FRF, SGO, SMR-F, Caesar, ETFS, RT-Thread, `.sbn`, `.rpk`, `.s32`, HSM, FOTA, OTX): no public
layout or sample, so naming them would be a guess. VBF compression stays undecoded.

## Fuzzing
`python -m bench fuzz <handler> --seconds 60 --seed 1`: `blf` (found the 4 GiB object-size allocation; fixed, rerun clean,
11,259 inputs), `can-asc` (12,092), `can-trc` (13,787), `candump` (17,506), `peak-sym` (4,321), `fibex` (645, XML-heavy
seeds), `cdd` (475): no findings after the fix.

## Tests
`tests/test_auto12_canlog.py` (8), `test_auto12_sym.py` (4), `test_auto12_fibex.py` (3), `test_auto12_cdd.py` (2).

## Needed outside this lane
`docs/FORMATS.md`: add handlers `blf`, `can-asc`, `can-trc`, `candump`, `peak-sym`, `fibex`, `cdd`; the auto3 line "CDD stays
closed" is now out of date. Nothing else.
