"""The local vulnerability database, read side: open a built database and read its metadata.

``vulns/dbbuild.py`` downloads the feeds and builds the database. A database whose ``schema`` is not
``SCHEMA_VERSION`` is refused when opened.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "firmbom-vulndb/1"


def open_db(path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(f"file:{Path(path).as_posix()}?mode=ro", uri=True)
    row = con.execute("SELECT value FROM meta WHERE key='schema'").fetchone()
    if not row or row[0] != SCHEMA_VERSION:
        con.close()
        raise ValueError(f"{path}: not a {SCHEMA_VERSION} database")
    return con


def meta(con: sqlite3.Connection) -> dict[str, Any]:
    return dict(con.execute("SELECT key, value FROM meta ORDER BY key").fetchall())


def __getattr__(name: str) -> Any:
    """The building functions (``build``, ``fetch``, ``extend`` ...) moved to ``vulns.dbbuild``; reading them here
    still works. Patch them on ``vulns.dbbuild``."""
    from . import dbbuild
    try:
        return getattr(dbbuild, name)
    except AttributeError:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None
