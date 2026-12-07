"""Package identities used when comparing documents."""

from __future__ import annotations

import re
from urllib.parse import unquote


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
