"""AUTOSAR Classic BSW module inventory from the symbol table of an unstripped ECU image."""

from __future__ import annotations

import struct
from pathlib import Path

from firmbom.analyze.detectors.autosar_bsw import bsw_modules
from firmbom.scan import scan

STACK = ["EcuM_Init", "EcuM_MainFunction", "EcuM_GetVersionInfo", "EcuM_StartupTwo",
         "CanIf_Init", "CanIf_Transmit", "CanIf_RxIndication", "CanIf_GetVersionInfo",
         "PduR_Init", "PduR_CanIfRxIndication", "PduR_ComTransmit",
         "Dcm_Init", "Dcm_MainFunction", "Dcm_GetSesCtrlType",
         "Can_Init", "Can_Write", "Can_MainFunction_Read",
         "StartOS", "ActivateTask", "TerminateTask", "WaitEvent", "SetEvent", "GetResource",
         "main", "memcpy"]


def _elf(symbols: list[str]) -> bytes:
    """ELF32 ARM relocatable object whose .symtab defines ``symbols`` as global functions in .text."""
    text = b"\x00" * 64
    strtab = b"\x00"
    syms = b"\x00" * 16
    for s in symbols:
        syms += struct.pack("<IIIBBH", len(strtab), 0, 4, 0x12, 0, 1)
        strtab += s.encode() + b"\x00"
    shstr = b"\x00.text\x00.strtab\x00.symtab\x00.shstrtab\x00"
    off_text = 52
    off_str = off_text + len(text)
    off_sym = off_str + len(strtab)
    off_sym += (-off_sym) % 4
    off_shs = off_sym + len(syms)
    off_sh = off_shs + len(shstr)
    off_sh += (-off_sh) % 4
    ehdr = (b"\x7fELF\x01\x01\x01" + b"\x00" * 9
            + struct.pack("<HHIIIIIHHHHHH", 1, 40, 1, 0, 0, off_sh, 0x05000000, 52, 0, 0, 40, 5, 4))
    sh = b"\x00" * 40
    sh += struct.pack("<10I", 1, 1, 6, 0, off_text, len(text), 0, 0, 4, 0)
    sh += struct.pack("<10I", 7, 3, 0, 0, off_str, len(strtab), 0, 0, 1, 0)
    sh += struct.pack("<10I", 15, 2, 0, 0, off_sym, len(syms), 2, 1, 4, 16)
    sh += struct.pack("<10I", 23, 3, 0, 0, off_shs, len(shstr), 0, 0, 1, 0)
    body = ehdr + text + strtab
    body += b"\x00" * (off_sym - len(body)) + syms + shstr
    body += b"\x00" * (off_sh - len(body))
    return body + sh


def test_modules_and_os():
    found, os_api = bsw_modules(STACK)
    assert found == ["Can", "CanIf", "Dcm", "EcuM", "Os", "PduR"]
    assert os_api == 6


def test_mcal_names_alone_are_not_autosar():
    hal = ["Spi_Init", "Spi_Transfer", "Spi_DeInit", "Adc_Init", "Adc_Read", "Adc_Start",
           "Gpt_Init", "Gpt_Start", "Gpt_Stop"]
    assert bsw_modules(hal) == ([], 0)
    # ... unless the drivers report to the Default Error Tracer
    assert bsw_modules(hal + ["Det_ReportError"])[0] == ["Adc", "Gpt", "Spi"]


def test_prefix_without_entry_point_is_not_a_module():
    assert bsw_modules(["Com_Foo", "Com_Bar", "Com_Baz", "EcuM_Init", "EcuM_X", "EcuM_Y"])[0] == ["EcuM"]


def test_scan_reports_bsw_inventory(tmp_path: Path):
    img = tmp_path / "ecu_app.elf"
    img.write_bytes(_elf(STACK))
    r = scan(img, tmp_path / "w", isolate=False)
    comps = [c for c in r.components if "firmbom:autosar_bsw_modules" in c.properties]
    assert comps, [(c.name, c.properties) for c in r.components]
    p = comps[0].properties
    assert p["firmbom:autosar_bsw_modules"] == "Can(80), CanIf(60), Dcm(53), EcuM(10), Os(1), PduR(51)"
    assert "6 services" in p["firmbom:autosar_os_api"]
