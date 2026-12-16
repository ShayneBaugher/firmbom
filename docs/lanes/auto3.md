# Lane notes: automotive round 3 (branch `u3/auto`)

Extends [auto2.md](auto2.md) and [auto.md](auto.md). Fixtures: `tests/fixtures/auto3/` (README inside, each file with
the tool or URL it came from). Nothing here names a vehicle maker; the only flash-container name used is "VBF".

## Census follow-up

| Format | Used by | Public layout? | Status now |
|---|---|---|---|
| FIT `/images` hashes, `/configurations`, signed FIT | gateways, head units, boards booting U-Boot | yes (U-Boot FIT documentation, devicetree spec) | **opened + checked** (`auto3_fit`): every `hash-*` recomputed, configurations listed, `signature-*` named, not verified (key is in the bootloader) |
| DBC (CAN database) | every CAN tool chain | no vendor spec; de facto text grammar (cantools, canmatrix) | **listed** (`auto3_candb`): messages, signals, nodes |
| KCD (Kayak XML) | open-source CAN tools | yes (project schema) | **listed** |
| LDF (LIN description) | LIN networks | yes (LIN 2.x spec, ISO 17987) | **listed**: master/slaves, signals, frames, NAD/product id |
| MDF 4 channel names | measurement logs | yes (ASAM 4.1 blocks, asammdf) | **listed** (`auto2_calib`, extended): groups, channels, units, sizes |
| MDF 3 | older measurement logs | yes (ASAM 3.3 blocks, asammdf) | **listed** (`auto3_mdf3`) |
| AUTOSAR Adaptive manifests, SOME/IP service instances (in ARXML) | adaptive platform ECUs | yes (schema element names; open Adaptive-AUTOSAR sample manifests) | **listed** (`auto2_calib`, extended) |
| ODX-D services and DTCs | diagnostic databases | yes (ODX 2.2) | **listed** (`auto2_odx`, extended): `services.txt`, `dtcs.txt` |
| AUTOSAR DLT logs `.dlt` | head units, gateways, ADAS ECUs | yes (PRS_Dlt, dlt-daemon) | **listed** (`auto3_dlt`): ECUs, app/context ids, the verbose log text (version strings live there) |
| RAUC `.raucb`, SWUpdate, TUF/Uptane | Linux ECUs | yes | already opened (`arc_rauc`, `auto2_ota`); unchanged |
| OSTree static deltas (`deltas/*/superblock`, parts) | OSTree OTA | yes (OSTree docs) | **not done**: they live inside a repository directory, so the hook is `arc_ostree.checkout_entries`, which is outside this lane's scope (see "Needed outside this lane"). A delta also needs the base commit, so it would be named closed ("needs a base image") |
| STM32 DfuSe | MCU updaters | yes (ST UM0391) | already opened (`mcu_images`) |
| S32K / S32G boot headers | NXP MCUs | NXP documents are behind a login | covered by round-2 `soc_nxp`; nothing new |
| Renesas `.mot` with option bytes | RH850 / RL78 | S-record layout yes; option-byte map is device specific | opened as flash images by `auto2_hex`; option bytes are data at their address, not interpreted |
| CDD (CANdela), `.frf`, `.sgo`, flash-job `.cfg`, `.s37`+`.cal` pairs, TC3xx SBSW, RH850 flash images | tester and MCU vendors | no public layout found | **not recognisable**: no confirmed magic, so no probe can name them without guessing (FRF is an encrypted container: its bytes look random; `.cfg` and `.cal` are vendor-free text with no signature; pairing a hex file and its calibration description is left to the analysers, who already get matching addresses from `symbols.txt`) |

## What each addition does

### `auto3_fit.py` (handler `auto3-fit`, format `fdt-fit`, priority 60 over `boot.py`'s `fdt-fit`)
Same probe and image extraction as before (embedded `data`, external `data-offset` / `data-position`), plus:
* `fit_hash` on each member: every `hash-*` child is recomputed over the stored data (crc32 big-endian value, md5, sha1,
  sha256, sha384, sha512) and reported `verified` / `mismatch` (a mismatch also warns); an unknown algorithm is "not
  checked". Truncated external data is "not checked (data truncated)".
* `configurations.txt` (name, description, compatible, kernel / fdt / ramdisk / loadables / ... references; the default is
  starred), `fit_default_config`, `fit_configurations`, `fit_dangling_refs` (a reference to an image not in `/images`).
* `fit_signatures`: every `signature-*` node under an image or configuration (`algo`, `key-name-hint`, `sign-images`,
  `hashed-nodes`); `fit_signed` is true when the default configuration carries one. Verification is **closed**: the
  public key lives in the bootloader's device tree, not in the file.
* `ctx.consumed` now covers external data, so the data is not carved a second time as an "unexplained" gzip.
Verified on independent data: `mkimage` 2022.01 (u-boot-tools) wrote the hash values; firmbom recomputes them and agrees
(plain, external-data and RSA-signed variants).

### `auto3_candb.py` (handlers `dbc`, `kcd`, `ldf`)
DBC: `VERSION`, `BU_`, `BO_` (29-bit ids recognised by bit 31), `SG_` (start|length, byte order, sign, factor/offset,
min/max, unit, receivers, multiplex marker) into `messages.txt` / `signals.txt`. Compared with cantools 46.0.0 loading the
same file: ids, DLCs, senders, bit positions, orders, signs, scale/offset, ranges, units, receivers agree (cantools drops
the placeholder receiver `Vector__XXX`; firmbom keeps it). Value tables, attributes and comments are not read.
KCD: standard-library XML after refusing any DOCTYPE / ENTITY; buses, nodes, messages (id, format, producers), signals
(offset, length, endianness, unit). Hand-written file only (no public sample, no reference tool run): **not verified on a
real sample**.
LDF: protocol and language version, speed, master, slaves, signals (width, init value incl. byte arrays, publisher,
subscribers), frames (id, publisher, length, signals with bit offsets), node attributes (configured NAD, product id).
Compared with ldfparser (pip): same master, slaves, signals, frames, NADs and product ids.

### `auto2_calib.py` (extended)
* MDF 4: `channels.txt` walks `##DG` -> `##CG` -> `##CN` (cycle guards, bounds checks, damaged blocks warn and stop the
  list): group acquisition name and record count, channel name, unit, channel type, data type, bit count. asammdf 8.8.35
  wrote the sample and its own reader lists the same groups, names, units, types and sizes.
* ARXML: AUTOSAR Adaptive and SOME/IP element kinds added to `components.txt`: `PROVIDED-` / `REQUIRED-SOMEIP-SERVICE-INSTANCE`
  (no SHORT-NAME in the schema, listed as `(unnamed)` with service interface id, instance id, versions, multicast port),
  `NETWORK-ENDPOINT` (IPv4/IPv6), `AP-APPLICATION-ENDPOINT` (port), `ETHERNET-*`, `FUNCTION-GROUP`, `SERVICE-INTERFACE`,
  `ADAPTIVE-APPLICATION-SW-COMPONENT-TYPE`, `PROCESS`, `EXECUTABLE`, `MACHINE`, `DIAGNOSTIC-*-INTERFACE` (DTC number),
  `SUPERVISION-CHECKPOINT` (id). Before, a manifest without software components was reported as not ARXML at all.
  Checked by hand against the four public sample manifests of the open Adaptive-AUTOSAR project (their raw values agree).
  Names such as PROCESS / EXECUTABLE / MACHINE / STARTUP-CONFIG-SET come from the schema's element list and are **not
  verified on a real sample** (the open manifests use none of them).

### `auto3_mdf3.py` (handler `mdf3`)
IDBLOCK/HDBLOCK/DGBLOCK/CGBLOCK/CNBLOCK/CCBLOCK/TXBLOCK chains (32-bit links): channel long or short name, unit, bit offset,
bits, data type, group comment and record count. Verified against asammdf 8.8.35 on an MDF 3.30 file it wrote (including a
channel with a long name). Big-endian files are named only.

### `auto2_odx.py` (extended)
ODX-D documents: `services.txt` (layer, service, SEMANTIC attribute) and `dtcs.txt` (layer, short name, trouble code,
display code). Services equal odxtools' listing of the public `somersault.pdx` sample (own services per layer). DTCs
are checked on a hand-written document only (the sample has none): **not verified on a real file**.

### `auto3_dlt.py` (handler `dlt`)
Storage header + standard header (optional ECU id, session id, timestamp) + extended header (app id, context id, level,
argument count), verbose string / integer / boolean arguments joined into `log.txt`, `apps.txt`, counts and time span.
Non-verbose payloads are counted. `dlt-convert -a` (dlt-tools 2.18.10) prints the same times, ids, levels and text for
the sample. The sample was written by a script from the layout, so a real file from a device logger is **not verified**.

## Closed and why
* FIT signature verification: needs the public key from the bootloader's device tree.
* FRF, SGO, SMR-F, CDD, flash-job `.cfg`, TC3xx SBSW, RH850 flash images: no public layout and no magic to name them by.
* OSTree static deltas: see the census (outside scope; needs a base commit).
* VBF compressed blocks remain closed (auto.md).

## Needed outside this lane
`src/firmbom/extract/handlers/arc_ostree.py` (static delta superblock detection: name the delta and report "needs base
commit"). `docs/FORMATS.md`: add the handlers `auto3-fit`, `dbc`, `kcd`, `ldf`, `mdf3`, `dlt` (the coordinator folds these
notes in).

## Fuzzing
See the final report; the shared seed index makes each `python -m bench fuzz` run slow on a busy machine.

## Tests
`tests/test_auto3_fit.py` (7), `test_auto3_candb.py` (7), `test_auto3_arxml.py` (7: Adaptive manifests, MDF 4, MDF 3),
`test_auto3_odx.py` (3), `test_auto3_dlt.py` (4); the round-2 files `test_auto2_calib.py`, `test_auto2_odx.py` still pass.
