# zstack-cc2652p — CC1352P2_CC2652P_launchpad_coordinator_20240710.hex

Converted with `work\assess-D\hex2bin.py` (records type 04 handled). Segments:

| range | content |
|---|---|
| 0x00000000–0x0002BAE4 | vector table (SP 0x20013000, reset 0x25201) + application code/const |
| 0x0002BAE8–0x0002BF37 | init/const tables (function pointer tables, compressed .data init) |
| 0x00057FA8–0x00057FFF | CCFG (customer configuration, data only) |

Start-linear-address record 0x20009F21. ~319 references to 0x1000xxxx (CC26x2 ROM: driverlib ROM_ functions etc.); ROM code is not in the image and is not listed.

Strings are sparse (764 at n>=5); identifying evidence:

- `hardware exception id = %d, pc = 0x%08x (/Users/koenkk/Git/SIMPLELINK-CC13X2-26X2-SDK-ZNP/simplelink_cc13xx_cc26xx_sdk_7_41_00_17/kernel/tirtos7/packages/ti/sysbios/family/arm/m3/Hwi.c:1092)` (0x2ab50) and similar for `Hwi.c:385/1095/377`, `ti/sysbios/runtime/Memory.c:78`; `ti.sysbios.knl.Task.IdleTask` (0x2b6d2).
- TI Drivers: `AESCCM open failed`, `AESECB open failed`, `TRNG open failed`, `Random_seedAutomatic() failed`.
- Z-Stack: Zigbee HA/TC link key `ZigBeeAlliance09` (0x2b914); MT_SYS version record at 0x2B9F0: `02 01 02 07 01 46 D9 34 01` = transportRev 2, product 1 (Z-Stack 3.x.0), majorRel 2, minorRel 7, maintRel 1, revision 0x0134D946 = **20240710**.

## Components

- **z-stack-coordinator 20240710** (vendor): the ZNP coordinator application as built/configured by Koenkk; version = MT revision field (matches file name).
- **simplelink-cc13xx-cc26xx-sdk 7.41.00.17** (third-party): SDK path in assert strings; covers TI Drivers, driverlib flash-resident parts, NV (NVOCMP), RF/power drivers, 15.4 MAC.
- **z-stack** (third-party, no own version): TI Z-Stack Zigbee 3.0 stack + MT/ZNP layer; it is distributed only inside the SimpleLink SDK (7.41.00.17 per path); MT reports release 2.7.1 (an interface/compat number, not a release version).
- **ti-rtos7** (third-party, no own version): TI-RTOS7 kernel (SYS/BIOS) from `kernel/tirtos7` of the same SDK.

## Medium-confidence items
None. Note: z-stack and ti-rtos7 are sub-products of the SDK; their version is the SDK version (7.41.00.17), recorded as `truth:sdk_version` rather than `version` because the image does not give them separate version numbers.
