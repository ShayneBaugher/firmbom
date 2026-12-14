"""Package identities used when comparing documents."""

from __future__ import annotations

import re
from urllib.parse import unquote


def deb_source(value: str) -> tuple[str | None, str | None]:
    """Parse the optional source name and version in a Debian binary record."""
    m = re.fullmatch(r"([a-z0-9][a-z0-9+.-]*)(?:\s+\(([0-9A-Za-z.+:~\-]+)\))?", value.strip())
    return m.groups() if m else (None, None)


def rpm_source(value: str) -> tuple[str | None, str | None, str | None]:
    """Parse an RPM source filename into name, version and release. The tag has no epoch."""
    m = re.fullmatch(r"([A-Za-z0-9_.+%-]+)-([A-Za-z0-9_.+~^]+)-([A-Za-z0-9_.+~^]+)\.(?:no)?src\.rpm",
                     value.strip())
    return m.groups() if m else (None, None, None)


def package_identity(purl: str | None) -> tuple[str, tuple[str, ...]] | None:
    """Return the package type and namespace/name, independent of its version."""
    match = re.fullmatch(r"pkg:([a-z0-9.+-]+)/([^@?#]+)(?:@[^?#]+)?(?:\?[^#]+)?(?:#.+)?", purl or "")
    if not match:
        return None
    kind, path = match.groups()
    parts = tuple(unquote(part) for part in path.split("/"))
    if kind == "pypi":
        parts = (*parts[:-1], re.sub(r"[-_.]+", "-", parts[-1]).lower())
    return kind, parts
