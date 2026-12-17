# fixtures for tests/test_auto7_*.py

* `DataTypes.arxml`, `PortInterfaces.arxml`: copied unchanged from the MIT-licensed `cogu/autosar` repository
  (`examples/demo_system/arxml_export/output/`, downloaded as the GitHub master archive on 2026-12-17). Definitions-only
  AUTOSAR XML (no software component, no module): used to check that such files are opened, not reported as failures.
* `cortexm-gcc.bin`: `tests/files/elf/gcc.bin` of the MIT-licensed `eerimoq/bincopy` repository (master archive, 2026-12-17): a 12,064-byte raw Cortex-M image (`objcopy -O binary` of a gcc build). Before the change a byte-swapped copy of it showed a weak 4-byte magic and the transform search reported `stopped after 6 full passes`.
