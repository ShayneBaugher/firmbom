# Ground truth: mennekes-amtron-4you

- Product: MENNEKES AMTRON 4You 100/300 and AMTRON Compact 2.0(s) wallbox controller (Kostal-built EVSE, Cortex-M MCU), firmware 2023.21.11528 (MENNEKES download page: 2.22)
- Layout: 2023.21.11528-RELEASE.bin = two raw Cortex-M (Thumb-2) images, each starting with a 'Kostal EVSE Update [01.00]' / '2023.21.11528' header followed by a Cortex-M vector table: a small image at 0x0 and the main application at 0x18200. No compression, no file system, 971 printable strings of 5+ characters. No third-party name, banner, version or source path is present: any RTOS, HAL or library code inside cannot be attributed from the bytes, so the truth holds the vendor firmware only.

Summary: 0 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### kostal-evse-firmware @ 2023.21.11528  (vendor, image, confidence high)
- Files: `2023.21.11528-RELEASE.bin`
- Version basis: header 'Kostal EVSE Update [01.00]' with '2023.21.11528' at 0x0 and 0x18200; build tag '2023.21.11528-2025-11-12-13:23:00-RELEASE' (0x55bec), 'Nov 12 2025' (0x49eb0); event log table text '| event |   additional info   | time-stamp |', 'NO SW VERSION WAS RECEIVED, POWERSTACK TIMED OUT' (0x6734f)
- Also stated as: 2023.21.11528-RELEASE

Built before firmbom was run on this image. A scanner that names third-party components here should be checked against the bytes: none could be attributed during assessment (probes for FreeRTOS/embOS/uC-OS/RTX task names, STM32/NXP/Infineon HAL strings, lwIP/mbed TLS messages found nothing).
