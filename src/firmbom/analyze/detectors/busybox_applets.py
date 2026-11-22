"""BusyBox applets installed in a root filesystem.

Which applets a BusyBox build provides decides which of its vulnerabilities apply (a CVE in ``hush`` or
``udhcpc`` is irrelevant without those applets). The installed applets are the links that point at the
``busybox`` binary (symlinks such as ``/bin/ls -> busybox``, or hard links that share its content). They are
attached to the BusyBox component as ``firmbom:busybox_applets``.
"""

from __future__ import annotations

from ...model import ORIGIN_OSS, Candidate, Evidence

NAMES = ("busybox", "busybox.nosuid", "busybox.suid")


def detect_busybox_applets(view, facts) -> list[Candidate]:
    nodes = view.tree.nodes
    bins: dict[int | None, list] = {}  # per filesystem root: the busybox binaries
    for n in nodes:
        if n.kind == "file" and n.path.rsplit("/", 1)[-1] in NAMES and n.sha256:
            bins.setdefault(n.root, []).append(n)
    if not bins:
        return []
    applets: dict[int | None, set[str]] = {}
    shas = {n.sha256 for lst in bins.values() for n in lst}
    for n in nodes:
        base = n.path.rsplit("/", 1)[-1]
        if n.root not in bins or base in NAMES:
            continue
        if n.kind == "symlink" and n.link_target and n.link_target.rstrip("/").rsplit("/", 1)[-1] in NAMES:
            applets.setdefault(n.root, set()).add(base)
        elif n.kind == "file" and n.sha256 in shas:  # hard links / copies of the binary
            applets.setdefault(n.root, set()).add(base)
    out: list[Candidate] = []
    for root in sorted(applets, key=lambda r: -1 if r is None else r):
        names = sorted(applets[root])
        if not names:
            continue
        files = sorted(n.path for n in bins[root])
        out.append(Candidate(
            name="busybox", version=None, type="application", supplier="BusyBox project", origin=ORIGIN_OSS,
            licenses=["GPL-2.0-only"], cpe="busybox:busybox", purl_type="generic", files=files,
            group_key="sig:busybox", owns_files=False,
            properties={"firmbom:busybox_applets": " ".join(names), "firmbom:busybox_applet_count": str(len(names))},
            evidence=[Evidence("busybox:applet-links", "links to the busybox binary", files[0],
                               f"{len(names)} applets: {' '.join(names[:30])}"[:200], 0.9)]))
    return out


DETECTORS = [detect_busybox_applets]
