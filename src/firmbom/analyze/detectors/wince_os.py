"""Windows Embedded Compact / Windows CE: the OS's own modules in a B000FF ROM (see extract/handlers/wince.py)
form one Microsoft operating-system component; other modules stay for signatures and unattributed grouping.
"""

from __future__ import annotations

from ...model import ORIGIN_PROPRIETARY, Candidate, Evidence

# Kernel, OAL-facing and core-service modules every CE image is built from (Platform Builder catalog names).
OS_MODULES = {"nk.exe", "kernel.dll", "coredll.dll", "k.coredll.dll", "filesys.dll", "fsdmgr.dll", "device.dll",
              "devmgr.dll", "gwes.dll", "gwes.exe", "services.exe", "servicesd.exe", "udevice.exe", "relfsd.dll",
              "kitl.dll", "kcoredll.dll", "shell.exe", "explorer.exe", "ceddk.dll", "ws2.dll", "winsock.dll",
              "commctrl.dll", "ole32.dll", "oleaut32.dll", "toolhelp.dll", "osaxst0.dll", "osaxst1.dll"}


def detect_wince(view, facts) -> list[Candidate]:
    roms: dict[str, list[str]] = {}
    for n in view.leaf_files():
        if n.meta and n.meta.get("wince_module"):
            roms.setdefault(n.path.rsplit("/", 1)[0], []).append(n.path)
    out = []
    for rom, paths in sorted(roms.items()):
        core = sorted(p for p in paths if p.rsplit("/", 1)[-1].lower() in OS_MODULES)
        if not any(p.rsplit("/", 1)[-1].lower() in ("nk.exe", "kernel.dll", "coredll.dll") for p in core):
            continue
        out.append(Candidate(
            name="windows-embedded-compact", version=None, type="operating-system", supplier="Microsoft",
            origin=ORIGIN_PROPRIETARY, purl_type="generic", files=core, owns_files=True,
            group_key=f"wince:{rom}",
            evidence=[Evidence("fs:wince", f"Windows CE ROM with {len(core)} core OS modules", rom,
                               ", ".join(p.rsplit("/", 1)[-1] for p in core[:6]), 0.9)],
            properties={"firmbom:wince_modules": str(len(paths))}))
    return out


DETECTORS = [detect_wince]
