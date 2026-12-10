# rpi-bootcode — Raspberry Pi bootcode.bin (firmware 1.20240529)

Raw VideoCore binary, 52476 bytes, first 0x40 bytes zero; 627 strings (n>=4).

## Components

- **raspberrypi-bootcode** (vendor, image): strings "Raspberry Pi Bootcode", "Raspberry Pi Boot", config keys (`start_file`, `fixup_file`, `gpu_mem`, `tryboot_a_b`, `uart_2ndstage`...), file names (`start.elf`, `fixup.dat`, `config.txt`, `autoboot.txt`, `bootsig.bin`, `2ndsig.bin`), USB host/MSD/hub enumeration, USB-Ethernet DHCP/ARP/TFTP boot (`PXEClient:Arch:00000:UNDI:002001`), MBR/GPT ("EFI PART"), FAT32/exFAT parsing. Version: not stated (no build id, hash or date strings in this file); release tag 1.20240529 recorded as external.

No third-party component evidenced: the network, USB and filesystem code carries no library banners, copyright notices or distinctive upstream identifiers.

## Medium-confidence items
None.
