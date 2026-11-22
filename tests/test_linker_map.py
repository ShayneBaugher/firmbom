"""Linker map files name the static libraries (toolchain runtimes included) an image was linked from."""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors.linker_map import classify, map_libraries, map_linker
from firmbom.scan import scan

GNU = """Archive member included to satisfy reference by file (symbol)

/opt/gcc-arm-none-eabi-10.3-2021.10/arm-none-eabi/lib/thumb/v7e-m+fp/hard/libc_nano.a(lib_a-memcpy-stub.o)
                              build/main.o (memcpy)
/opt/gcc-arm-none-eabi-10.3-2021.10/lib/gcc/arm-none-eabi/10.3.1/thumb/v7e-m+fp/hard/libgcc.a(_udivmoddi4.o)
                              build/app.o (__aeabi_uldivmod)
build/libacme_hal.a(acme_uart.o)
                              build/main.o (AcmeUart_Init)

Memory Configuration

Name             Origin             Length             Attributes
FLASH            0x08000000         0x00100000         xr

Linker script and memory map

 .text          0x08000400       0x1c /opt/gcc-arm-none-eabi-10.3-2021.10/arm-none-eabi/lib/thumb/v7e-m+fp/hard/libc_nano.a(lib_a-strlen.o)
 *(.text*)
"""

ARMLINK = """Component: ARM Compiler 5.06 update 6 (build 750) Tool: armlink [4d35ed]

    Image Symbol Table
    0x08000100   0x08000100   0x00000008   Code   RO            1    * !!!main           c_w.l(__main.o)
    0x08000108   0x08000108   0x00000034   Code   RO          160    !!!scatter          c_w.l(__scatter.o)
    0x0800013c   0x0800013c   0x0000001a   Code   RO          100    .text               m_wm.l(sqrt.o)
"""

TI = """TI ARM Linker PC v20.2.5.LTS
******************************************************************************
>> Linked Mon Jan  1 00:00:00 2024

MODULE SUMMARY
       0000034c    00000098     rtsv7M4_T_le_v4SPD16_eabi.lib : memcpy_t2.asm.obj (.text)
       000003e4    00000068                                   : copy_decompress_lzss.c.obj (.text:decompress:lzss:__TI_decompress_lzss)
"""

IAR = """###############################################################################
#
# IAR ELF Linker V8.50.9.278/W32 for ARM                  01/Jan/2024  00:00:00
#
###############################################################################

*******************************************************************************
*** MODULE SUMMARY
***

    Module            ro code  ro data  rw data
    ------            -------  -------  -------
command line/config:
    main.o                 64
dl7M_tlf.a: [2]
    abort.o                 6
    exit.o                  4
rt7M_tl.a: [3]
    ABImemcpy.o           166
m7M_tls.a: [4]
    sqrt.o                 32
"""


def test_gnu_ld_runtimes_and_versions():
    libs = map_libraries(GNU, map_linker(GNU))
    assert map_linker(GNU) == "GNU ld"
    idents = {classify(lib, "GNU ld")["name"]: classify(lib, "GNU ld") for lib in libs}
    assert idents["newlib-nano"]["origin"] == "open-source"
    assert idents["libgcc"]["version"] == "10.3.1"
    assert idents["acme_hal"]["origin"] == "unknown"
    nano = next(v for k, v in libs.items() if k.endswith("libc_nano.a"))
    assert nano == {"lib_a-memcpy-stub.o", "lib_a-strlen.o"}


def test_armlink_ti_iar():
    assert map_linker(ARMLINK) == "armlink (ARM Compiler 5.06 update 6 (build 750))"
    assert {classify(lib, "armlink")["name"] for lib in map_libraries(ARMLINK, "armlink")} == {"arm-compiler-runtime"}
    lk = map_linker(TI)
    assert lk == "TI linker 20.2.5.LTS"
    ti = map_libraries(TI, lk)
    assert ti == {"rtsv7M4_T_le_v4SPD16_eabi.lib": {"memcpy_t2.asm.obj"}}
    assert classify("rtsv7M4_T_le_v4SPD16_eabi.lib", lk)["name"] == "ti-rts"
    lk = map_linker(IAR)
    assert lk == "IAR ILINK 8.50.9.278"
    assert {classify(lib, lk)["name"] for lib in map_libraries(IAR, lk)} == {"iar-dlib-runtime"}


def test_scan_reports_linked_libraries(tmp_path: Path):
    d = tmp_path / "delivery"
    d.mkdir()
    (d / "acme_app.map").write_text(GNU, encoding="utf-8")
    r = scan(d, tmp_path / "w", isolate=False)
    got = {(c.name, c.version) for c in r.components if "firmbom:linker_map" in c.properties}
    assert {("newlib-nano", None), ("libgcc", "10.3.1"), ("acme_hal", None)} <= got, got
    nano = next(c for c in r.components if c.name == "newlib-nano")
    assert nano.properties["firmbom:linked_objects"] == "2" and nano.properties["firmbom:linker"] == "GNU ld"


def test_hostile_map_is_linear():
    import time
    text = "Linker script and memory map\n" + "x" * 2_000_000 + ".a(" + "y" * 300 + "\n" + ("z.lib : " * 50_000)
    t0 = time.perf_counter()
    map_libraries(text, map_linker(text))
    assert time.perf_counter() - t0 < 3.0