# Held-out set 3: notes

Truth changes after scanning: none.

## Truth gaps found after scanning (recorded, not applied, while the set is held-out)

- linksys-mx4200: Apple HomeKit ADK in `usr/bin/WiFiRouter` (HAP platform source names
  `/PAL/HAPPlatformRandomNumber.c`, `/PAL/HAPPlatformMFiHWAuth.c`, `/PAL/HAPPlatformServiceDiscovery.c`).
- linksys-mx4200: Qualcomm's QSDK Wi-Fi driver (qca-wifi). It is proprietary third-party code, which the truth
  leaves out by policy; firmbom reports it.
