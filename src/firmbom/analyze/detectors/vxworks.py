"""VxWorks images: kernel, network stack and the services compiled into the image.

A VxWorks image is one statically linked binary (ELF or raw), so what a professional analysis reports about it
comes from the image's own strings: the WIND kernel version beside the VxWorks release ("WIND version 2.13"),
the TCP/IP stack (the Interpeak IPnet/IPCOM stack Wind River ships since VxWorks 6.5, whose TCP and IP code
URGENT/11 concerns, or the older BSD-derived stack), the WDB target agent (a remote debug service on UDP 17185
that must not ship enabled), and the network services started as tasks (telnet, FTP, rlogin, the target shell,
SSH, SNMP, HTTP).

The facts go on the vxworks component (``firmbom:vxworks_*``); IPnet becomes a component of its own.
"""

from __future__ import annotations

import mmap
import re

from ...model import ORIGIN_PROPRIETARY, Candidate, Evidence
from ._util import item

FORMATS = (None, "elf", "data", "firmware")
MIN_SIZE = 64 << 10
MARKERS = ("tRootTask", "tExcTask", "tNetTask", "tShell", "taskSpawn", "WIND version", "usrRoot", "tLogTask",
           "tJobTask", "sysClkRateGet")
WIND = re.compile(r"WIND (?:kernel )?version (?P<v>\d+\.\d+(?:\.\d+)?)")
SR = re.compile(r"VxWorks ?7 ?\(?(?P<sr>SR\d{4})")
IPNET = ("ipnet", "ipcom_", "tNet0", "ipnetd", "ipcom_tickd", "IPCOM", "IPNET")
BSD_NET = ("tNetTask", "usrNetInit", "netLibInit", "bsdSockLib")
WDB = ("tWdbTask", "wdbConfig", "wdbUdpSockIf", "wdbCommIfEnable", "WDB_AGENT")
SERVICES = {"telnet server": ("tTelnetd", "telnetdStart", "ipcom_telnetd"),
            "FTP server": ("tFtpdTask", "ftpdInit", "ipftps"),
            "rlogin server": ("tRlogind", "rlogindInit"),
            "target shell": ("tShell", "shellInit"),
            "SSH server": ("ipssh", "tSshd", "ipssh_server"),
            "SNMP agent": ("tSnmpd", "snmpdInit", "ipsnmp"),
            "HTTP server": ("tHttpd", "httpdInit", "wrhttp"),
            "TFTP server": ("tTftpdTask", "tftpdInit")}


def _mentions_vxworks(view, node) -> bool:
    """A byte search first: string extraction of every large blob costs more than the detector itself."""
    try:
        with open(view.blob_path(node), "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            return mm.find(b"VxWorks") >= 0 or mm.find(b"vxWorks") >= 0
    except (OSError, ValueError):
        return False


def _has(text: str, words) -> list[str]:
    return [w for w in words if w in text]


def vxworks_facts(strings: list[str]) -> dict[str, str] | None:
    text = "\n".join(strings)
    if "VxWorks" not in text and "vxWorks" not in text or len(_has(text, MARKERS)) < 3:
        return None
    props: dict[str, str] = {}
    m = WIND.search(text)
    if m:
        props["firmbom:vxworks_wind_version"] = m.group("v")
    m = SR.search(text)
    if m:
        props["firmbom:vxworks_sr"] = m.group("sr")
    ipnet = _has(text, IPNET)
    if len(ipnet) >= 2:
        props["firmbom:vxworks_network_stack"] = "IPnet (Interpeak/Wind River)"
    elif len(_has(text, BSD_NET)) >= 2:
        props["firmbom:vxworks_network_stack"] = "BSD-derived (pre-6.5 VxWorks network stack)"
    svc = sorted(name for name, words in SERVICES.items() if _has(text, words))
    if svc:
        props["firmbom:vxworks_services"] = ", ".join(svc)
    findings = []
    if _has(text, WDB):
        props["firmbom:vxworks_wdb_agent"] = "present"
        findings.append("WDB target agent compiled in (remote debug service, UDP 17185)")
    if {"telnet server", "rlogin server"} & set(svc):
        findings.append("clear-text remote login service ("
                        + ", ".join(sorted({"telnet server", "rlogin server"} & set(svc))) + ")")
    if findings:
        props["firmbom:vxworks_findings"] = "; ".join(findings)
    return props


def detect_vxworks(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for sha, nodes in sorted(view.unique_leaf_files().items()):
        with item(facts, nodes[0].path):
            node = nodes[0]
            if node.fmt not in FORMATS or (node.size or 0) < MIN_SIZE:
                continue
            if not _mentions_vxworks(view, node):
                continue
            strings = [s for _, s in facts.strings(node)]
            props = vxworks_facts(strings)
            if props is None:
                continue
            paths = [n.path for n in nodes]
            out.append(Candidate(
                name="vxworks", version=None, type="operating-system", supplier="Wind River Systems",
                origin=ORIGIN_PROPRIETARY, licenses=["LicenseRef-proprietary"], purl_type="generic",
                cpe="windriver:vxworks", files=paths, group_key="sig:vxworks", owns_files=False, properties=props,
                evidence=[Evidence("vxworks:image", "VxWorks kernel, network stack and services from the image strings",
                                   node.path, ", ".join(f"{k.split('vxworks_')[1]}={v}" for k, v in props.items())[:200],
                                   0.8)]))
            if props.get("firmbom:vxworks_network_stack", "").startswith("IPnet"):
                out.append(Candidate(
                    name="ipnet", version=None, type="library", supplier="Wind River Systems (Interpeak)",
                    origin=ORIGIN_PROPRIETARY, licenses=["LicenseRef-proprietary"], purl_type="generic",
                    cpe="windriver:ipnet", files=paths, owns_files=False, description="TCP/IP stack",
                    evidence=[Evidence("vxworks:ipnet", "IPnet/IPCOM TCP/IP stack linked into the VxWorks image",
                                       node.path, ", ".join(_has("\n".join(strings), IPNET))[:200], 0.75)]))
    return out


DETECTORS = [detect_vxworks]
