"""Linux kernel release from the layout of an image.

The release a kernel is built as is written in several places that a root filesystem and its boot partition keep
apart:

* the module tree ``/lib/modules/<release>/`` (the kernel loads modules from ``$(uname -r)``): the directory name,
  and whether ``modules.dep`` / ``modules.builtin`` / ``modules.order`` sit inside it;
* the boot files named for the release: ``/boot/config-<release>``, ``/boot/System.map-<release>``,
  ``/boot/vmlinuz-<release>`` and ``/boot/vmlinux-<release>``;
* the ``vermagic`` string of every module: the release, then its SMP / preempt / mod_unload flags.

Each distinct release becomes a linux_kernel sighting that states that version, with each place it was read from as
evidence, so the kernel component takes the version when the layout agrees. When the layout names two releases (two
module trees, an old tree beside a new one), each release stays its own sighting and names the others
(firmbom:kernel_release_alternatives): no release is chosen.

A module's vermagic that names a release the module tree and boot files do not is recorded on those kernels
(firmbom:kernel_vermagic_mismatch) rather than as a rival kernel. Where the layout names no release at all, the
vermagic releases are the sightings.
"""

from __future__ import annotations

import re
from collections import Counter

from ...model import ORIGIN_OSS, Candidate, Evidence
from ._util import detection_roots, is_file, item, location

RELEASE = re.compile(r"\d+\.\d+(?:\.\d+)?[\w.+~-]*")
BOOT_FILE = re.compile(r"(config|System\.map|vmlinuz|vmlinux)-(\d+\.\d+(?:\.\d+)?[\w.+~-]*)")
BOOT_METHOD = {"config": "fs:kernel-boot-config", "System.map": "fs:kernel-system-map",
               "vmlinuz": "fs:kernel-image", "vmlinux": "fs:kernel-image"}
MODULE_FILES = ("modules.dep", "modules.builtin", "modules.order")
VERMAGIC_FLAGS = ("SMP", "preempt", "PREEMPT_RT", "mod_unload", "modversions")


def _names(root, path: str) -> list[str]:
    try:
        return sorted(root.listdir(path))
    except Exception:  # noqa: BLE001 - a missing directory says nothing about the release
        return []


def detect_kernel_layout(view, facts) -> list[Candidate]:
    found: dict[str, list[Evidence]] = {}
    seen: set[tuple[str, str]] = set()
    moddir: dict[str, str] = {}
    flags: dict[str, Counter] = {}

    def add(rel: str, method: str, detail: str, where: str, quote: str, conf: float) -> None:
        if (method, where) in seen:
            return
        seen.add((method, where))
        found.setdefault(rel, []).append(Evidence(method=method, detail=detail, location=where,
                                                  quote=quote[:200], confidence=conf))

    for root in detection_roots(view):
        for name in _names(root, "/lib/modules"):
            base = f"/lib/modules/{name}"
            if not RELEASE.fullmatch(name) or is_file(root, base):
                continue
            where = location(root, base)
            present = [f for f in MODULE_FILES if is_file(root, f"{base}/{f}")]
            detail = "module directory" + (f" holding {', '.join(present)}" if present else "")
            add(name, "fs:kernel-module-dir", detail, where, name, 0.7)
            moddir.setdefault(name, where)
        for name in _names(root, "/boot"):
            m = BOOT_FILE.fullmatch(name)
            path = f"/boot/{name}"
            if m and is_file(root, path):
                add(m.group(2), BOOT_METHOD[m.group(1)], f"{m.group(1)} named for the kernel release",
                    location(root, path), name, 0.75)

    # the vermagic of each module: one evidence per distinct string, with the modules that carry it
    count: Counter = Counter()
    first: dict[tuple[str, str], str] = {}
    for _sha, nodes in sorted(view.unique_leaf_files().items()):
        with item(facts, nodes[0].path):
            node = nodes[0]
            if node.fmt != "elf":
                continue
            ef = facts.elf(node) or {}
            if not ef.get("is_kernel_module"):
                continue
            vermagic = str(((ef.get("modinfo") or {}).get("vermagic") or [""])[0])
            toks = vermagic.split()
            if not toks or not RELEASE.fullmatch(toks[0]):
                continue
            key = (toks[0], vermagic)
            count[key] += len(nodes)
            first.setdefault(key, node.path)
    layout = set(found)  # the releases the module trees and boot files name
    mismatch: Counter = Counter()
    for (rel, vermagic), n in sorted(count.items()):
        if layout and rel not in layout:
            mismatch[rel] += n  # a module built for another release than the tree it sits in: a finding
            continue
        fl = " ".join(t for t in vermagic.split()[1:] if t in VERMAGIC_FLAGS) or "none"
        flags.setdefault(rel, Counter())[fl] += n
        add(rel, "elf:vermagic", f"module vermagic of {n} module(s)", first[(rel, vermagic)], vermagic, 0.9)
    mismatch_text = "; ".join(f"{r} ({n} module(s))" for r, n in sorted(mismatch.items()))

    releases = sorted(found)
    out: list[Candidate] = []
    for rel in releases:
        props: dict[str, str] = {}
        if rel in moddir:
            props["firmbom:kernel_module_dir"] = moddir[rel]
        if rel in flags:
            props["firmbom:kernel_vermagic_flags"] = "; ".join(f"{k} ({v})" for k, v in sorted(flags[rel].items()))
        if mismatch_text:
            props["firmbom:kernel_vermagic_mismatch"] = (
                f"module vermagic names {mismatch_text}, not the release the module tree or boot files name")
        if len(releases) > 1:
            props["firmbom:kernel_release_alternatives"] = ", ".join(r for r in releases if r != rel)
            props["firmbom:kernel_release_findings"] = (
                f"the layout names {len(releases)} kernel releases ({', '.join(releases)}); none is chosen")
        out.append(Candidate(
            name="linux_kernel", version=rel, type="operating-system", supplier="kernel.org", origin=ORIGIN_OSS,
            licenses=["GPL-2.0-only"], purl_type="generic", cpe="linux:linux_kernel", files=[],
            group_key="sig:linux_kernel", owns_files=False, properties=props,
            evidence=sorted(found[rel], key=lambda e: (e.method, e.location or ""))))
    return out


DETECTORS = [detect_kernel_layout]
