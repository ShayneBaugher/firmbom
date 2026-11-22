"""CPU microcode updates shipped in the image: BIOS/UEFI firmware volumes, /lib/firmware/intel-ucode.

Each checksum-valid Intel update is a (CPUID, platform flags, revision, date). Updates are reported per
bundle (a directory of loose update files, or one firmware file): one ``intel-microcode`` component whose
version is the newest update date (as Linux intel-microcode packages are versioned), listing every
update as a property. Which revision a CPU runs decides its exposure to CPU vulnerabilities.
"""

from __future__ import annotations

import posixpath
import re

from ...model import Candidate, Evidence
from ..microcode import find_updates

MAX_SCAN = 64 << 20
MAX_LISTED = 300
_HINT = re.compile(r"(?i)(?:^|/)(?:intel-ucode|microcode|ucode)(?:/|[^/]*$)|"
                   r"(?:bios|uefi|ovmf|edk2|coreboot)[^/]*\.(?:fd|rom|bin|cap)$")
_LOOSE_DIR = re.compile(r"(?i)/intel-ucode(?:-with-caveats)?$")


def detect_microcode(view, facts) -> list[Candidate]:
    bundles: dict[str, dict] = {}
    seen: set[str] = set()
    for n in view.leaf_files():
        if not n.sha256 or n.sha256 in seen or not (2048 <= (n.size or 0) <= MAX_SCAN) or n.fmt == "elf":
            continue
        if n.root is not None and not _HINT.search(n.rel or n.path):
            continue  # inside a filesystem only microcode locations and BIOS/UEFI images are scanned
        seen.add(n.sha256)
        try:
            buf = view.read(n, MAX_SCAN)
        except OSError:
            continue
        ups = find_updates(buf)
        if not ups:
            continue
        d = posixpath.dirname(n.path)
        key = d if _LOOSE_DIR.search(d) else n.path
        b = bundles.setdefault(key, {"updates": {}, "files": []})
        b["files"].append(n.path)
        for u in ups:
            b["updates"].setdefault((u["cpuid"], u["platform_flags"], u["revision"]), (u["date"], n.path, u["offset"]))
    out: list[Candidate] = []
    for key in sorted(bundles):
        b = bundles[key]
        ups = sorted(b["updates"].items())
        newest = max(date for date, _p, _o in b["updates"].values())
        listed = "; ".join(f"cpuid 0x{c:05x} pf 0x{pf:x} rev 0x{r:x} {date}" for (c, pf, r), (date, _p, _o) in ups)
        (c0, pf0, r0), (d0, p0, o0) = ups[0]
        out.append(Candidate(
            name="intel-microcode", version=newest.replace("-", ""), type="firmware",
            supplier="Intel Corporation", origin="proprietary", licenses=["LicenseRef-proprietary"],
            purl_type="generic", files=sorted(b["files"]),
            group_key=f"ucode:intel:{key}", owns_files=False,
            evidence=[Evidence("microcode:intel", "checksum-valid Intel microcode update header", f"{p0}#0x{o0:x}",
                               f"cpuid 0x{c0:05x} rev 0x{r0:x} {d0}", 0.95)],
            properties={"firmbom:microcode_updates": str(len(ups)),
                        "firmbom:microcode_list": listed[:MAX_LISTED * 48]},
            description="CPU microcode updates"))
    return out


DETECTORS = [detect_microcode]
