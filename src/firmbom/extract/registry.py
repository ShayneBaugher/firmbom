"""Discovers format handlers. A handler module that fails to import is reported, never fatal."""

from __future__ import annotations

import importlib
import pkgutil
from functools import lru_cache

from .base import Handler

IMPORT_ERRORS: dict[str, str] = {}


@lru_cache(maxsize=1)
def handlers() -> tuple[Handler, ...]:
    from . import handlers as pkg

    found: list[Handler] = []
    for mod in sorted(pkgutil.iter_modules(pkg.__path__), key=lambda m: m.name):
        if mod.name.startswith("_"):
            continue
        try:
            m = importlib.import_module(f"{pkg.__name__}.{mod.name}")
        except Exception as e:  # noqa: BLE001 - a broken optional handler must not break the tool
            IMPORT_ERRORS[mod.name] = f"{type(e).__name__}: {e}"
            continue
        for cls in getattr(m, "HANDLERS", ()):
            try:
                h = cls()
            except Exception as e:  # noqa: BLE001
                IMPORT_ERRORS[f"{mod.name}.{getattr(cls, '__name__', cls)}"] = f"{type(e).__name__}: {e}"
                continue
            if not h.fmt:
                h.fmt = h.name
            found.append(h)
    names = [h.name for h in found]
    dupes = {n for n in names if names.count(n) > 1}
    if dupes:
        raise RuntimeError(f"duplicate handler names: {sorted(dupes)}")
    return tuple(found)


def by_name(name: str) -> Handler:
    for h in handlers():
        if h.name == name:
            return h
    raise KeyError(name)
