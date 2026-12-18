# Lane notes: automotive round 12 (branch `u12/auto`)

Extends [auto](auto.md), [auto2](auto2.md), [auto3](auto3.md), [auto7](auto7.md). Fixtures: `tests/fixtures/auto12/`
(README inside). No vehicle maker is named anywhere; the only flash-container name used is "VBF".

## Survey (what exists, what has a public layout or sample, what was done)

| Format | Public spec / sample? | Handled before | Round 12 |
|---|---|---|---|
| Vector BLF `.blf` (CAN logs) | no vendor spec; layout documented by the open `vector_blf` library and python-can; public samples in python-can tests | no | **opened** (`auto12_canlog`, `blf`) |
| Vector ASC `.asc` | text grammar; samples in python-can | no | **opened** (`can-asc`) |
| PEAK TRC `.trc` v1.0-2.1 | PEAK writes it; samples in python-can | no | **opened** (`can-trc`) |
| SocketCAN `candump -L/-l` logs | can-utils source/man pages | no | **opened** (`candump`) |
| J1939 DBC | same grammar as DBC | DBC (auto3) | covered (no change) |
| MF4/MDF3, DBC, KCD, LDF, DLT | yes | auto2/auto3 | unchanged |
| A2L, ARXML (incl. Adaptive, ECUC/BSW items listed as package elements), DCM | yes | auto2/3/7 | unchanged |
| Intel HEX, S-record, TI-TXT, Tektronix, ELF flash, VBF, ODX-F, PDX | yes | auto, auto2 | unchanged |
| SWUpdate, TUF/Uptane, RAUC, Mender, OSTree, Android A/B | yes | auto2, arc_rauc, and3_mender, arc_ostree, android | unchanged |
| FIT, i.MX/R-Car/TI K3/Qualcomm/Rockchip boot images, QNX IFS | yes | soc*, auto3 | unchanged |
| CCP / XCP / ISO-TP / UDS (ISO 14229, ISO 15765) | protocols on a bus, not file formats | n/a | nothing to extract |
| CDD (CANdela), FRF, SGO, SMR-F, Caesar CBF/CFF contents, flash-job `.cfg`, ETFS, TC3xx/RH850/S32 flash images | no public layout | named/closed or not recognisable (auto, auto3) | unchanged, still closed |
| RT-Thread `.rbl`, `.sbn`, Renesas `.rpk`, NXP `.s32`, Infineon HSM, AUTOSAR "FOTA package" | no layout I can confirm | not probed | unchanged |
