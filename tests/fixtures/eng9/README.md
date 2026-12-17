# eng9 fixtures

Built in WSL (distro binsbom) with Debian's `arm-none-eabi-gcc 13.2.1 (15:13.2.rel1-2)`, from an invented program
(`fw.c`: a vector table, five handlers, a banner string and a 16-entry CRC table; sources are not committed, the
program is trivial) and a linker script placing `.isr_vector` first at 0x08000000, SRAM 0x20000000 + 8K:

    arm-none-eabi-gcc -mcpu=cortex-m0 -mthumb -Os -nostdlib -ffreestanding -Wl,-T,fw.ld -Wl,--gc-sections -o acme-cortex-m0.elf fw.c
    arm-none-eabi-objcopy -O binary acme-cortex-m0.elf acme-cortex-m0.bin      (732 bytes)
    (the same with -mcpu=cortex-m4 -> acme-cortex-m4.bin, 728 bytes)

Each is a raw Cortex-M flash image (vector table plus code), the producer being an independent compiler and linker.
