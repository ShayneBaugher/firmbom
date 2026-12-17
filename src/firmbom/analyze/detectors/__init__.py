"""Component detectors.

Each module exposes ``DETECTORS = [fn, ...]`` where ``fn(view, facts) -> list[Candidate]``.
``view`` is a :class:`firmbom.analyze.view.ScanView`, ``facts`` a
:class:`firmbom.analyze.facts.FactCache`. A detector must never raise for bad
input; the runner records any exception and continues.
"""

from __future__ import annotations

import importlib
import logging
import pkgutil
import time
from typing import Callable

from ...model import Candidate

log = logging.getLogger("firmbom.detect")

IMPORT_ERRORS: dict[str, str] = {}


def detectors() -> list[tuple[str, Callable]]:
    out = []
    for mod in sorted(pkgutil.iter_modules(__path__), key=lambda m: m.name):
        if mod.name.startswith("_"):
            continue
        try:
            m = importlib.import_module(f"{__name__}.{mod.name}")
        except Exception as e:  # noqa: BLE001
            IMPORT_ERRORS[mod.name] = f"{type(e).__name__}: {e}"
            continue
        for fn in getattr(m, "DETECTORS", ()):
            out.append((f"{mod.name}.{fn.__name__}", fn))
    return out


def run_all(view, facts, errors: list[dict], timings: dict[str, float] | None = None) -> list[Candidate]:
    """Every detector's candidates, each made safe for the documents (``_util.well_formed``). A detector records
    the files and records it could not read itself (``_util.item``); what still gets out costs that detector's
    results only."""
    from ._util import record_failure, well_formed

    cands: list[Candidate] = []
    found = detectors()  # imports the modules first, so their import failures are known below
    for name, err in sorted(IMPORT_ERRORS.items()):
        errors.append({"where": f"detector module {name}", "error": err})
    for name, fn in found:
        t0 = time.monotonic()
        try:
            res = [c for c in fn(view, facts) or [] if isinstance(c, Candidate) and c.name]
        except Exception as e:  # noqa: BLE001
            log.exception("detector %s failed", name)
            errors.append({"where": f"detector {name}", "error": f"{type(e).__name__}: {e}"[:500]})
            res = []
        for c in res:
            try:
                if well_formed(c) is not None:
                    cands.append(c)
            except Exception as e:  # noqa: BLE001 - one malformed candidate, not the detector's others
                record_failure(facts, f"detector {name}: candidate", e)
        if timings is not None:
            timings[name] = round(time.monotonic() - t0, 3)
    return cands
