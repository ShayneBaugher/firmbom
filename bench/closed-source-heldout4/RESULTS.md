# Held-out set 4: results

## First run (held-out measure)

firmbom at main 2865b3b3 (the commit that added this truth; no firmbom code changed since 16350891), scanned
2026-12-16 with no known-file packs, `-f all`, at Idle priority. Every scan exited 4 (incomplete: unidentified
bytes left), which is expected.

| image | recall | version | false IDs | vendor files covered |
|---|---|---|---|---|
| advantech-icr320x | 66/73 (90%) | 76% | 6 | 87% |
| keba-kecontact-p30c | 0/5 (0%) | 100% | 0 | 100% |
| nabucasa-zbt2 | 1/4 (25%) | 100% | 0 | 0% |
| reolink-rlc510a | 27/44 (61%) | 93% | 8 | 2% |
| terramaster-f2-210 | 218/230 (95%) | 91% | 146 | 85% |
| trendnet-tew827dru | 83/101 (82%) | 95% | 60 | 84% |
| wago-pfc-750-8x0x | 135/146 (92%) | 71% | 15 | 90% |
| **total** | **530/603 (87.9%)** | 81 version errors | 235 | 67/215 vendor files uncovered |

For comparison, held-out set 3's first run was 357/432 (82.6%).

Reading:
- The Linux images with a package database (TerraMaster, WAGO, TRENDnet, Advantech's licence files) are found at
  82-95%. Their version errors (WAGO 71%, Advantech 76%) and false identities (TerraMaster 146, TRENDnet 60) are
  not yet sorted into firmbom errors and truth gaps; set 3's 256 turned out mostly vendor packages and truth gaps.
- The two microcontroller images are where firmbom is weakest: KEBA's FreeRTOS/lwIP/nanopb/micro-ecc/TivaWare and
  the ZBT-2's EmberZNet/RAIL/Mbed TLS are almost all missed (1 of 9).
- Reolink: 27/44, and its vendor files are 2% covered (the SigmaStar SDK and the .pak container).

The set stays held-out until a fix is made from these results; record it here when that happens.
