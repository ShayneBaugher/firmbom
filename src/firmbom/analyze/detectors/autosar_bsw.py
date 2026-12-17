"""AUTOSAR Classic basic-software (BSW) module inventory from ELF symbol tables.

ECU application images are often delivered unstripped (the debugger and calibration tools need the symbols),
and every AUTOSAR Classic module exports its standardised API under the module's short name: ``CanIf_Init``,
``PduR_CanIfRxIndication``, ``Dcm_MainFunction``, ``NvM_GetVersionInfo``. The modules present (with their
AUTOSAR module ids) say which parts of the stack the ECU integrates: diagnostics (Dcm/Dem), secure onboard
communication (SecOC), crypto (Csm/CryIf/Crypto), memory stack, bus stacks, the MCAL drivers. The OSEK/AUTOSAR
OS API (``StartOS``, ``ActivateTask``, ``WaitEvent``...) identifies the OS kernel.

A module counts when it defines an entry point the specification gives every module (``_Init``,
``_MainFunction*``, ``_GetVersionInfo``, ``_DeInit``) and at least three API symbols. MCAL driver names
(``Spi_Init``, ``Adc_Init``) also occur in non-AUTOSAR vendor HALs, so the stack is reported only when a
service or communication module that exists nowhere else (EcuM, BswM, PduR, Com, Dcm, ...) is present, or the
MCAL drivers report to the Default Error Tracer (``Det_ReportError``).
"""

from __future__ import annotations

import re

from ...model import Candidate, Evidence
from ._util import item

# AUTOSAR Classic short names -> module ids (SWS List of Basic Software Modules)
MODULE_IDS = {
    "Os": 1, "Rte": 2, "EcuM": 10, "FiM": 11, "ComM": 12, "WdgM": 13, "Det": 15, "NvM": 20, "Fee": 21,
    "MemIf": 22, "Nm": 29, "CanNm": 31, "FrNm": 32, "UdpNm": 33, "CanTp": 35, "FrTp": 36, "J1939Tp": 37,
    "Ea": 40, "BswM": 42, "WdgIf": 43, "Com": 50, "PduR": 51, "IpduM": 52, "Dcm": 53, "Dem": 54, "Dlt": 55,
    "SoAd": 56, "CanIf": 60, "FrIf": 61, "LinIf": 62, "LinTrcv": 64, "EthIf": 65, "CanTrcv": 70, "FrTrcv": 71,
    "EthTrcv": 73, "Can": 80, "Fr": 81, "Lin": 82, "Spi": 83, "Eth": 88, "Eep": 90, "Fls": 92, "Gpt": 100,
    "Mcu": 101, "Wdg": 102, "Csm": 110, "CryIf": 112, "Crypto": 114, "Dio": 120, "Pwm": 121, "Icu": 122,
    "Adc": 123, "Port": 124, "Ocu": 125, "CanSM": 140, "LinSM": 141, "FrSM": 142, "EthSM": 143, "SecOC": 150,
    "StbM": 160, "CanTSyn": 161, "EthTSyn": 164, "TcpIp": 170, "Sd": 171, "DoIP": 173, "SomeIpTp": 177,
    "Crc": 201, "E2E": 207, "Xcp": 212, "Dbg": 57, "LdCom": 49, "Cdd": 255,
}
# modules that exist only in an AUTOSAR stack (MCAL driver names also occur in non-AUTOSAR HALs)
STACK_ONLY = {"Rte", "EcuM", "BswM", "ComM", "PduR", "Com", "CanIf", "CanSM", "CanTp", "CanNm", "Dcm", "Dem",
              "NvM", "MemIf", "LinIf", "FrIf", "EthIf", "SoAd", "SecOC", "Csm", "CryIf", "IpduM", "WdgM",
              "StbM", "FiM", "DoIP", "LdCom", "J1939Tp"}
ENTRY = re.compile(r"_(?:Init|DeInit|GetVersionInfo|MainFunction\w*)$")
API = re.compile(r"^(?P<m>[A-Z][A-Za-z0-9]*?)_[A-Z]\w*$")
OS_API = {"StartOS", "ShutdownOS", "ActivateTask", "TerminateTask", "ChainTask", "Schedule", "GetTaskID",
          "GetResource", "ReleaseResource", "SetEvent", "ClearEvent", "WaitEvent", "GetEvent", "SetRelAlarm",
          "SetAbsAlarm", "CancelAlarm", "GetAlarm", "GetActiveApplicationMode", "DisableAllInterrupts",
          "EnableAllInterrupts", "SuspendOSInterrupts", "ResumeOSInterrupts"}
MIN_API = 3


def bsw_modules(symbols) -> tuple[list[str], int]:
    """(AUTOSAR modules whose API the symbol names define, OSEK/AUTOSAR OS API count)."""
    per: dict[str, set[str]] = {}
    for s in symbols:
        m = API.match(s)
        if m and m.group("m") in MODULE_IDS:
            per.setdefault(m.group("m"), set()).add(s)
    names = set(symbols)
    found = sorted(m for m, syms in per.items() if len(syms) >= MIN_API and any(ENTRY.search(x) for x in syms))
    os_api = len(OS_API & names)
    if os_api >= 5 and "Os" not in found:
        found.append("Os")
        found.sort()
    stack = set(found) & STACK_ONLY
    det = any(s.startswith("Det_Report") for s in names)
    if not stack and not (det and len(found) >= 3):
        return [], os_api
    return found, os_api


def detect_autosar_bsw(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for sha, nodes in sorted(view.unique_leaf_files().items()):
        with item(facts, nodes[0].path):
            node = nodes[0]
            if node.fmt != "elf":
                continue
            ef = facts.elf(node) or {}
            syms = set(ef.get("defined_symbols") or ()) | set(ef.get("symbols_sample") or ())
            if len(syms) < MIN_API * 3:
                continue
            found, os_api = bsw_modules(syms)
            if not found:
                continue
            props = {"firmbom:autosar_bsw_modules": ", ".join(f"{m}({MODULE_IDS[m]})" for m in found),
                     "firmbom:autosar_bsw_module_count": str(len(found))}
            if os_api >= 5:
                props["firmbom:autosar_os_api"] = f"OSEK/AUTOSAR OS API ({os_api} services)"
            sample = ", ".join(sorted(s for s in syms if ENTRY.search(s) and API.match(s))[:12])
            out.append(Candidate(
                name="autosar-classic-bsw", version=None, type="framework", supplier=None, origin="proprietary",
                licenses=["LicenseRef-proprietary"], purl_type="generic", files=[n.path for n in nodes],
                owns_files=False, properties=props,
                evidence=[Evidence("autosar:bsw-symbols", f"{len(found)} AUTOSAR Classic BSW modules export their API",
                                   node.path, sample[:200], 0.8)]))
    return out


DETECTORS = [detect_autosar_bsw]
