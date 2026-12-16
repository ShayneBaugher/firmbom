# Lane notes: automotive round 3 (branch `u3/auto`)

Extends [auto2.md](auto2.md) and [auto.md](auto.md). Fixtures: `tests/fixtures/auto3/` (README inside, each file with
the tool that built it). Nothing here names a vehicle maker; the only flash-container name used is "VBF".

## Census follow-up (written before the code; final status in the last column is updated at the end)

| Format | Used by | Public layout? | Status |
|---|---|---|---|
| FIT `/configurations`, signed FIT (`signature-*` nodes, `hash-*` nodes) | gateways, head units, boards booting U-Boot | yes (U-Boot `doc/usage/fit/*`, devicetree spec) | planned: configurations listed, image hashes verified, signatures named (keys not in the file) |
| DBC (CAN database, text) | every CAN tool chain | de facto text grammar (public readers `cantools`, `canmatrix`) | planned: messages, senders, signals listed |
| KCD (Kayak CAN definition, XML) | open-source CAN tools | yes (project schema) | planned |
| CDD (CANdela diagnostic description) | diagnostic tools | no public schema (XML, vendor) | named closed (planned) |
| MDF 4 channel names | measurement logs | yes (ASAM 4.1 blocks, asammdf) | planned: groups and channels listed |
| AUTOSAR Adaptive manifests (execution, service-instance, machine) and SOME/IP deployments in ARXML | adaptive platform ECUs | yes (schema element names) | planned: extension of the ARXML listing |
| ODX-D detail (DIAG-SERVICE, DTC, ECU-VARIANT) | diagnostic databases | yes (ODX 2.2) | planned |
| RAUC `.raucb`, OSTree static deltas, SWUpdate, TUF/Uptane | Linux ECUs | yes | already opened (`arc_rauc`, `arc_ostree`, `auto2_ota`); not re-done |
| STM32 DfuSe | MCU updaters | yes (ST UM0391) | already opened (`mcu_images`); not re-done |
| S-record / Intel HEX with Renesas option bytes | RH850 / RL78 tool chains | hex layout yes; option-byte map is device specific | opened as flash images already; option bytes are just data at their address |
| `.frf`, `.sgo`, `.cfg` flash-job lists, `.s37`+`.cal` pairs, S32K/S32G BOOT_HEADER, TC3xx SBSW, RH850 flash images | tester and MCU vendors | no public layout found | named closed where a magic exists, otherwise not recognisable (see "Closed") |
