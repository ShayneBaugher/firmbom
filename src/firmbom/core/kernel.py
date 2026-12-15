"""Linux kernel facts shared by detection and vulnerability matching: which module names the kernel tree builds
(data/kernel_modules.json.xz, written by vulns/kbuild.py). Moved from vulns/kbuild.py unchanged.
"""

from __future__ import annotations

import json
import lzma
import re
from functools import lru_cache

from .data import DATA

_MODULES = DATA / "kernel_modules.json.xz"


def release_key(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


@lru_cache(maxsize=1)
def _module_series() -> dict[tuple[int, ...], frozenset[str]]:
    try:
        raw = json.loads(lzma.decompress(_MODULES.read_bytes()))
    except OSError:
        return {}
    return {release_key(s): frozenset(v) for s, v in raw.items()}


# from 3.x the kernel marks the modules it builds itself (modinfo intree=Y); an older module's name is all there is
INTREE_FLAG_SINCE = (3, 2)


def backported(name: str, kernel_release: str | None) -> bool:
    """Whether a module of this name, built for this kernel release, is a driver the kernel's Makefiles build only
    in later series: a backport of a later driver (wireguard.ko on 4.9 is wireguard-linux-compat; mainline has it
    from 5.6), not the code of the kernel it runs on."""
    series = _module_series()
    rel = release_key(kernel_release or "")
    if not series or not rel:
        return False
    key = name.replace("-", "_")
    below = [s for s in series if s <= rel]
    # the table holds a few series only: a release between the last series without the driver and the first with
    # it (5.6.3 between 4.14 and 5.10, for wireguard, which mainline gained in 5.6) is unknown, so not a backport;
    # one at or below a series that still lacks it is
    return bool(below) and not any(key in series[s] for s in below) and any(
        key in v for s, v in series.items() if s > rel) and any(
        key not in v for s, v in series.items() if s >= rel[:len(s)])


def built_by_tree(name: str, kernel_release: str | None) -> bool:
    """Whether the kernel's Makefiles build a module of this name in this release's series or an earlier one in the
    table, and it is no backport of a later driver: inside that kernel image the driver is the kernel's own code."""
    series = _module_series()
    rel = release_key(kernel_release or "")
    if not series or not rel or backported(name, kernel_release):
        return False
    key = name.replace("-", "_")
    return any(key in v for s, v in series.items() if s <= rel)


def in_kernel_tree(name: str, kernel_release: str | None, intree_flag: bool) -> bool:
    """Whether a module of this name, built for this kernel release (from its vermagic), is the kernel tree's
    own. On kernels that mark their own modules, a marked module whose name the kernel's Makefiles build in
    any series (an unmarked one is out-of-tree; a vendor's own driver built in its tree is marked but named by
    no Makefile);
    older ones by the module names the Makefiles of that series or an earlier one build (2.6.36's pptp.ko is
    the out-of-tree accel-pptp, mainline only from 2.6.37; a pppol2tp.ko kept after 2.6.35 dropped it is still
    the kernel's code)."""
    series = _module_series()
    key = name.replace("-", "_")
    rel = release_key(kernel_release or "")
    if not series:
        return intree_flag
    if not rel:
        return intree_flag or any(key in v for v in series.values())
    below = [s for s in series if s <= rel] or [min(series)]
    if rel >= INTREE_FLAG_SINCE:
        # a vendor building its own drivers in its kernel tree marks them in-tree too (MikroTik's dot1x.ko):
        # the flag counts for a module the kernel's own Makefiles build in some series (a backport such as
        # ntfs3 on a 5.6 kernel included)
        return intree_flag and any(key in v for v in series.values())
    return intree_flag or any(key in series[s] for s in below)
