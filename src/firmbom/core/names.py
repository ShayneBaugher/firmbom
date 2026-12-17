"""Component names: normalisation, aliases (data/aliases.json) and file-name tests.

Shared by detection, labeling and vulnerability matching. Moved from compose/compose.py unchanged.
"""

from __future__ import annotations

import json
import re

from .data import DATA


def _load_aliases() -> tuple[dict[str, set[str]], dict[str, tuple[str, ...]]]:
    try:
        raw = json.loads((DATA / "aliases.json").read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}, {}
    exact: dict[str, set[str]] = {}
    prefix: dict[str, tuple[str, ...]] = {}
    for k, v in raw.items():
        if k.startswith("_") or not isinstance(v, list):
            continue
        exact[k] = {base_name(a) for a in v if not a.endswith("*")}
        prefix[k] = tuple(a[:-1].lower() for a in v if a.endswith("*"))
    return exact, prefix


def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9+]", "", (s or "").lower())


def base_name(s: str) -> str:
    s = norm(s)
    s = re.sub(r"^lib(?=[a-z0-9]{2})", "", s)
    s = s.rstrip("0123456789") or s  # (norm has already dropped the dots; a regex here is quadratic)
    return s


ALIASES, ALIAS_PREFIXES = _load_aliases()


_GENERIC_NAMES = re.compile(r"^(@0x[0-9a-f]+\..*|decompressed.*|.*\.out|payload|data|seg_[0-9a-f]+\.bin|p\d+-[0-9a-f]+\.img)$", re.I)


def meaningful_name(path: str) -> str:
    """The file name that identifies a file, skipping carved/decompressed wrapper names."""
    parts = path.split("/")
    for p in reversed(parts):
        if p and not _GENERIC_NAMES.match(p):
            return p
    return parts[-1]


def hint_in_name(hint: str, base: str) -> bool:
    """Long hints match as substrings; short ones ("tx", "ip", "ff") only as a whole name token
    (optionally followed by digits), so "context.so" is not ThreadX."""
    hint = hint.strip().lower().strip("_-.")
    if not hint:
        return False
    base = base.lower()
    if len(hint) >= 4:
        return hint in base
    return any(t == hint or (t.startswith(hint) and t[len(hint):].isdigit())
               for t in re.split(r"[^a-z0-9]+", base))
