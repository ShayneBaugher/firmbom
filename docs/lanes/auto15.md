# Lane notes: automotive round 15 (branch `u15/auto`)

Extends [auto14](auto14.md), [auto13](auto13.md), [auto12](auto12.md). Fixtures: `tests/fixtures/auto15/{ldf,arxml,hex}/` (README in
each). No vehicle maker is named. Reference readers installed in the WSL venv `D:\firmbom-work\u12\dl\auto\venv`: `ldfparser`,
`intelhex`, `autosar`, `pya2l` (new this round), with `cantools`, `bincopy` and `srec_cat` already present. Public samples cloned
(shallow) from the readers' own repositories: `ldfparser`, `pyA2L`, `cantools`.

## Survey

| Item | Independent reader / sample | Round 15 |
|---|---|---|
| LDF: schedule tables, sporadic / event-triggered / diagnostic frames, signal encodings, frames with no size | `ldfparser` on its 13 sample files | **done** (`auto15_ldf.py`, hooked into `ldf`) |
| ARXML: CAN communication matrix (frames, signals, multiplexed and secured PDUs) | `cantools` on its 15 sample files | **done** (`auto15_arxml.py`, hooked into `arxml`) |
| Intel HEX / S-record / TI-TXT edge cases | `bincopy` + `srec_cat`: 54 generated files (16/24/32-bit addresses, 64 KiB and 16 MiB crossings, top of 4 GiB, sparse, odd lengths, line lengths 7 to 32) | **re-checked, no defect**; fixtures + test added |
| A2L listing | `pya2l` 1.x (Go backend; strict: parses 3 of 17 public files, even after comment stripping) | **re-checked on those 3**: CHARACTERISTIC / MEASUREMENT / AXIS_PTS counts, names, types and addresses equal; no change |
| ARXML ECUC / BSW / SOME/IP service interfaces | `autosar` 0.5 installed; it reads package elements, not the deployment | not done (no independent reader of the deployment values) |
| DBC J1939 / `BA_` rules | cantools, compared on 90 files in round 13 | not revisited |
| MDF 4.2 `##DV`/`##DI` | asammdf 8.8 writes neither | not verified (unchanged) |
| UDS data identifiers in ODX | odxtools 11.8 samples hold none | not done |
| OTA metadata: Android `payload_properties.txt`, `care_map.pb`/`.txt`, TUF roles, SWUpdate variants | the Android zip handler (`and3_zip.py`) is outside this lane's scope; nothing public to compare `care_map.pb` with (no proto in a public reader I could verify) | not done |

## LDF (`auto15_ldf.py`, hook in `auto3_candb.py`)
New listings beside `frames.txt` / `signals.txt`: `schedules.txt` (table, index, entry or command, braces, delay in ms),
`frames_other.txt` (sporadic with members; event-triggered with id, collision table, members; diagnostic with id), `encodings.txt`
(logical/physical/bcd/ascii value counts and the signals bound by `Signal_representation`); counts in the format info
(`ldf_schedule_tables`, `ldf_schedule_entries`, `ldf_sporadic_frames`, ...). Strings are blanked before the section scan, so a
brace inside a text value cannot end a section.
**Defect found and fixed**: a frame written without a size (`Name: 1, CEM { ... }`, LIN 1.3 / 2.0) was dropped silently from
`frames.txt`; ldfparser lists it. It is now listed with the size implied by the identifier range (2, 4 or 8 bytes; shown as
`length=N (by id range)`; ldfparser gives the same values on `lin13.ldf` and `lin20.ldf`). A stated size wins.
**Verified**: `ldfparser` on all 13 of its sample files (LIN 1.3 to 2.2, ISO 17987, J2602, sporadic, encoders, diagnostics): signals
(name, width, publisher), frames (id, length, signal offsets), schedule tables (names, delays, frame names), sporadic / event /
diagnostic frames, encoding names and value counts, representation: all equal (`test_auto15_ldf.py`, 16 cases; fixtures committed).
Not verified: encoding value ranges and texts (only counts), node attributes beyond what was already listed.

## ARXML CAN matrix (`auto15_arxml.py`, hook in `auto2_calib.py`)
`can_frames.txt` (cluster, frame, id, standard|extended, length, PDU, signal count) and `can_signals.txt` (frame, I-SIGNAL name,
start, length, byte order, system-signal name). Resolves references by path through every named element (so PDU triggerings inside
a cluster are reachable); R3 (`TOP-LEVEL-PACKAGES`, `SIGNAL-TO-PDU-MAPPINGS`, `FRAME-TRIGGERINGSS`) and R4 layouts; secured PDUs
resolve to their payload; multiplexed PDUs list the selector once (`<frame>_selector<N>`), the static signals and every dynamic
alternative minus the selector copy; I-SIGNALs that stand for a signal group are skipped; lengths follow the AUTOSAR integer
rule (a leading `0` is octal: `<LENGTH>013</LENGTH>` is 11). DOM parsing goes through `parse_bounded`; documents over 48 MiB, with
a DOCTYPE or entity declaration, or not well-formed are not parsed for the matrix (a warning for the first and last).
**Verified**: `cantools` on its 15 ARXML files. Of the 8 it reads, 7 agree on every message (name, id, extended flag, length) and
every signal (name, start, length, byte order); the 8th (`system-4.2`, secured `Message3`) differs only by the Authenticator and
Freshness signals cantools synthesizes from the secure-communication properties. The 7 it refuses (bad root, namespace, version,
dangling reference, missing compu factors) either fail to parse here as ARXML or list their frames. Not covered: `ecu-extract`
documents (cantools reads them with a second loader), container PDUs (listed with zero signals), senders and scaling.
`test_auto15_arxml.py` (11 cases). Mutation run: 400 random edits of the two system files, no exception, worst scan 2.2 s.

## Hex / S-record / TI-TXT
No code change. 54 files written by `bincopy` and `srec_cat` (see `tests/fixtures/auto15/hex/README.md`): every byte `bincopy`
reads lies at the same address in firmbom's `seg_*.bin` members, and the only extra bytes are the documented 0xFF fill between close
segments (`test_auto15_hex.py`, 54 cases). Not exercised: overlapping records (the writers refuse them), record types 5/6/7 of Intel
files beyond what `test_auto2_hex.py` covers.

## Fuzz
`bench fuzz ldf` (2,551 inputs) and `bench fuzz arxml` (2,090 inputs): no findings. The arxml fuzz seeds hold no CAN cluster, so the
mutation run above is the evidence for `can_matrix`.

## Needed outside this lane
`docs/FORMATS.md`: `ldf` listings (`schedules.txt`, `frames_other.txt`, `encodings.txt`, `length=N (by id range)`), `arxml`
(`can_frames.txt`, `can_signals.txt`). Android OTA `payload_properties.txt` / `care_map.*` would belong in `and3_zip.py`.
