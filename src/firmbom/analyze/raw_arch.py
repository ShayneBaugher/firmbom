"""CPU architecture of raw (headerless) firmware images, from the structure the CPU itself reads at reset.

A bare-metal image has no ELF header, but its first bytes are fixed by the boot ROM or the core:

- Arm Cortex-M: the vector table — initial stack pointer, then Thumb (odd) handler addresses for Reset, NMI,
  HardFault ... SysTick, then the device's IRQ vectors. ARMv6-M (Cortex-M0/M0+/M23) has no MemManage,
  BusFault, UsageFault or DebugMonitor vectors (zero). NXP LPC parts put a checksum in vector 7.
- Classic Arm (ARM7/ARM9/Cortex-A/R in A32 state): eight exception vectors, each ``ldr pc, [pc, #n]`` or
  ``b <handler>``.
- Infineon AURIX TriCore: the Boot Mode Header (BMHDID ``0xB359``) with the user start address and the
  inverted CRC pair that the boot ROM checks.
- NXP/ST Power Architecture MPC55xx/56xx (e200): the Reset Configuration Half Word (boot identifier ``0x5A``)
  followed by the reset vector; bit 0 of the first byte selects VLE code.

Each recognition requires several independent fields to agree, so random data does not pass.
"""

from __future__ import annotations

import struct

# load addresses of on-chip flash/XIP regions where a vector table at file offset 0 is placed
_CM_BASES = (0x0000_0000, 0x0040_0000, 0x0800_0000, 0x0C00_0000, 0x1000_0000, 0x1A00_0000, 0x1B00_0000,
             0x2000_0000, 0x6000_0000, 0x7000_0000)


def _thumb(h: int, limit: int = 0x8000_0000) -> bool:
    return bool(h & 1) and 0 < h < limit and h != 0xFFFF_FFFF


def cortex_m(data: bytes) -> dict | None:
    if len(data) < 64:
        return None
    w = struct.unpack_from("<16I", data)
    sp, reset = w[0], w[1]
    if not (0x100 <= sp <= 0x8000_0000 and sp % 4 == 0 and _thumb(reset)):
        return None
    if not (_thumb(w[2]) and _thumb(w[3])):
        return None
    near = lambda h: abs((h & ~1) - (reset & ~1)) < 0x0100_0000  # noqa: E731 - handlers live in the same image
    # a handler copied to and run from SRAM below the initial stack (an STM32's SysTick in .ramfunc)
    in_ram = lambda h: 0x2000_0000 <= (h & ~1) < sp  # noqa: E731
    faults = w[4:7]
    if all(f == 0 for f in faults):
        arch = "armv6-m"
    elif all(_thumb(f) and near(f) for f in faults):
        arch = "armv7-m"
    else:
        return None
    lpc_checksum = w[7] != 0 and sum(w[:8]) & 0xFFFF_FFFF == 0
    # reserved vectors are zero, or hold the image's default handler where a vendor's start-up file fills every
    # slot (Silicon Labs: 7-10, vector 7 being SecureFault on ARMv8-M): a handler another vector names too
    filler = {w[i] for i in (2, 3, 4, 5, 6, 11, 12, 14, 15) if _thumb(w[i]) and near(w[i])}
    reserved = (w[8:11] if lpc_checksum else w[7:11])
    if any(r and r not in filler for r in reserved):
        return None  # (vector 7: also the NXP LPC checksum)
    # vector 13 is reserved too; the Silicon Labs bootloader reads the ApplicationProperties_t address from it
    if w[13] and w[13] not in filler and not (w[13] % 4 == 0 and near(w[13]) and w[13] >> 24 == reset >> 24):
        return None
    if not (_thumb(w[11]) and near(w[11])):
        return None  # SVCall
    for i in (12, 14, 15):  # DebugMon, PendSV, SysTick (SysTick and DebugMon may be absent)
        if w[i] and not (_thumb(w[i]) and (near(w[i]) or in_ram(w[i]))):
            return None
    if arch == "armv6-m" and w[12]:
        arch = "armv7-m"  # a DebugMonitor vector with zero fault vectors: a v7-M part whose faults are unused
    if not all(near(h) for h in (w[2], w[3])):
        return None
    irqs = 0
    tail = data[64:64 + 4 * 496]
    for (h,) in struct.iter_unpack("<I", tail[:len(tail) & ~3]):
        if h == 0 or (_thumb(h) and (near(h) or in_ram(h))):
            irqs += 1
        else:
            break
    out = {"architecture": f"arm cortex-m ({arch})", "isa": "thumb", "reset_handler": f"0x{reset & ~1:08x}",
           "initial_sp": f"0x{sp:08x}", "irq_vectors": str(irqs), "boot_structure": "cortex-m vector table"}
    size = len(data)
    base = next((b for b in sorted(_CM_BASES, reverse=True) if b <= (reset & ~1) < b + max(size, 0x1000)), None)
    if base is not None:
        out["load_address"] = f"0x{base:08x}"
    if lpc_checksum:
        out["boot_checksum"] = "nxp-lpc vector checksum"
    return out


def arm_vectors(data: bytes) -> dict | None:
    if len(data) < 32:
        return None
    for endian, label in (("<", "little"), (">", "big")):
        w = struct.unpack_from(endian + "8I", data)

        def is_vec(x: int) -> bool:
            return (x & 0xFFFF_F000) == 0xE59F_F000 or (x & 0xFF00_0000) == 0xEA00_0000

        if is_vec(w[0]) and sum(1 for i in (1, 2, 3, 4, 6, 7) if is_vec(w[i])) >= 5 and w[1:] != w[:-1]:
            return {"architecture": "arm (A32)", "isa": "arm", "endianness": label,
                    "boot_structure": "arm exception vector table"}
    return None


def tricore_bmhd(data: bytes) -> dict | None:
    if len(data) < 32:
        return None
    bmi, bmhdid, stad = struct.unpack_from("<HHI", data)
    if bmhdid != 0xB359 or not 0x8000_0000 <= stad < 0xB000_0000 or stad % 4:
        return None
    w = struct.unpack_from("<8I", data)
    tc3 = (w[2] ^ w[3]) == 0xFFFF_FFFF  # TC3xx: CRCBMHD, CRCBMHD_N
    tc2 = (w[5] ^ w[6]) == 0xFFFF_FFFF  # TC2xx: CRCrange, !CRCrange
    if not (tc3 or tc2):
        return None
    return {"architecture": "tricore (infineon aurix)", "isa": "tricore", "entry_point": f"0x{stad:08x}",
            "boot_structure": f"aurix boot mode header ({'TC3xx' if tc3 else 'TC2xx'} layout)",
            "boot_mode_index": f"0x{bmi:04x}"}


def mpc5xxx_rchw(data: bytes) -> dict | None:
    if len(data) < 8:
        return None
    if data[1] != 0x5A or data[0] & 0x02 or data[0] > 0x0F or data[2:4] not in (b"\x00\x00", b"\xff\xff"):
        return None
    reset = struct.unpack_from(">I", data, 4)[0]
    if not (0 < reset < 0x0100_0000 and reset % 2 == 0):
        return None
    vle = bool(data[0] & 0x01)
    if not vle and reset % 4:
        return None
    return {"architecture": "powerpc e200 (nxp/st mpc55xx/56xx)", "isa": "ppc-vle" if vle else "ppc-booke",
            "endianness": "big", "entry_point": f"0x{reset:08x}", "boot_structure": "reset configuration half word"}


def msp430_vectors(data: bytes, base: int) -> dict | None:
    """TI MSP430: a segment loaded at ``base`` that holds the interrupt vector table at 0xFFE0-0xFFFF (16-bit
    little-endian handler addresses; 0xFFFF for unused vectors) with the reset vector at 0xFFFE pointing at
    even code inside the segment."""
    if not 0 <= base <= 0xFFE0 or base + len(data) < 0x10000:
        return None
    vt = data[0xFFE0 - base:0x10000 - base]
    if len(vt) != 32:
        return None
    vecs = struct.unpack("<16H", vt)
    reset = vecs[-1]
    if reset % 2 or not base <= reset < 0xFFE0:
        return None
    used = [v for v in vecs if v != 0xFFFF]
    if len(used) < 2 or any(v % 2 or not base <= v < 0xFFE0 for v in used):
        return None
    code = data[reset - base:reset - base + 4]
    if code in (b"\xff\xff\xff\xff", b"\x00\x00\x00\x00"):
        return None
    return {"architecture": "msp430", "isa": "msp430", "reset_handler": f"0x{reset:04x}",
            "irq_vectors": str(len(used) - 1), "boot_structure": "msp430 interrupt vector table",
            "load_address": f"0x{base:08x}"}


def avr_vectors(data: bytes) -> dict | None:
    """Microchip/Atmel AVR: flash starts with the interrupt vector table, one ``rjmp`` (1100 kkkk kkkk kkkk,
    relative) per vector on parts up to 8 KiB, or one ``jmp`` (1001 010k kkkk 110k + 16-bit address) on larger
    ones. Unused vectors all jump to the same default handler (avr-libc's __bad_interrupt), so at least ten
    vectors, all landing inside the image, with half or more of them on one target."""
    nwords = len(data) // 2
    if nwords < 32:
        return None
    words = struct.unpack_from(f"<{min(nwords, 256)}H", data)
    targets: list[int] = []
    for i, w in enumerate(words):  # rjmp table
        if w & 0xF000 != 0xC000:
            break
        k = w & 0x0FFF
        targets.append(i + 1 + (k - 0x1000 if k & 0x800 else k))
    kind = "rjmp"
    if len(targets) < 10:
        targets, kind = [], "jmp"
        for i in range(0, len(words) - 1, 2):  # jmp table
            w = words[i]
            if w & 0xFE0E != 0x940C:
                break
            targets.append(((w & 0x01F0) << 13 | (w & 1) << 16 | words[i + 1]))
    n = len(targets)
    if n < 10 or not all((n if kind == "rjmp" else 2 * n) <= t < nwords for t in targets):
        return None
    if max(targets[1:].count(t) for t in set(targets[1:])) < (n - 1) // 2:
        return None
    return {"architecture": "avr", "isa": "avr", "reset_handler": f"0x{targets[0] * 2:04x}",
            "irq_vectors": str(n - 1), "boot_structure": f"avr interrupt vector table ({kind})"}


def stm8_vectors(data: bytes) -> dict | None:
    """ST STM8: flash (from 0x8000) starts with the interrupt vector table, 4-byte entries of the INT opcode
    0x82 and a 24-bit handler address; unused vectors are left at address 0. Sixteen or more such entries in a
    row, the reset entry pointing into flash and every other one at 0 or into flash."""
    if len(data) < 64 or data[0] != 0x82:
        return None
    entries = []
    for i in range(0, min(len(data), 128) - 3, 4):
        if data[i] != 0x82:
            break
        entries.append(int.from_bytes(data[i + 1:i + 4], "big"))
    flash = lambda a: 0x8000 <= a < 0x28000  # noqa: E731
    if len(entries) < 16 or not flash(entries[0]) or not all(a == 0 or flash(a) for a in entries[1:]):
        return None
    if sum(1 for a in entries[1:] if a) < 2:
        return None
    return {"architecture": "stm8", "isa": "stm8", "reset_handler": f"0x{entries[0]:06x}",
            "irq_vectors": str(len(entries) - 1), "boot_structure": "stm8 interrupt vector table"}


_JR_RA = {"big": bytes.fromhex("03e00008"), "little": bytes.fromhex("0800e003")}


def mips_code(data: bytes, minimum: int = 8) -> dict | None:
    """MIPS code without a header: every function returns with ``jr ra`` (0x03E00008), one fixed word at a
    4-byte-aligned position. Eight or more of them do not occur by chance (across seven router images' 5,800
    non-ELF files of 2 KiB or more, none but MikroTik's MIPS boot loader images held more than one)."""
    for label, word in _JR_RA.items():
        n, i = 0, data.find(word)
        while i != -1:
            n += i % 4 == 0
            if n >= minimum:
                return {"architecture": "mips", "isa": "mips", "endianness": label,
                        "boot_structure": "mips code (function returns)"}
            i = data.find(word, i + 1)
    return None


_HEADER_SIZES = (0x10, 0x20, 0x40, 0x80, 0x100, 0x200)


def identify_code(data: bytes, size: int | None = None) -> dict | None:
    """Architecture of a file that holds code for some CPU but no executable format: a raw image (see
    identify_raw), an AVR or STM8 flash image, MIPS code, or one of these behind a vendor header that states
    the length of what follows it (a u32 at offset 4, 8 or 12, either byte order, equal to the file size minus
    the header). An STM8 vector table is distinctive enough to be looked for behind any header of those sizes
    (MikroTik's stm8_hw_monitor.bin: 64 bytes, likely a signature). ``data`` is the file's start (pass the
    whole file for the MIPS check); ``size`` its full size."""
    size = len(data) if size is None else size
    found = identify_raw(data) or avr_vectors(data) or stm8_vectors(data)
    if found:
        return found
    for h in _HEADER_SIZES:
        if h + 64 > len(data):
            break
        found = None
        if any(struct.unpack_from(e + "I", data, o)[0] == size - h for e in "<>" for o in (4, 8, 12)):
            found = identify_raw(data[h:]) or avr_vectors(data[h:])
        found = found or stm8_vectors(data[h:])
        if found:
            return {**found, "header_bytes": str(h)}
    return mips_code(data)


def identify_raw(data: bytes) -> dict | None:
    """Architecture facts of a raw image from its first bytes (pass at least 2 KiB for the IRQ count)."""
    return tricore_bmhd(data) or mpc5xxx_rchw(data) or cortex_m(data) or arm_vectors(data)
