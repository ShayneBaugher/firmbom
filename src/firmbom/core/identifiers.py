"""Identifier helpers shared by vulnerability matching and VEX: package URLs and component hashes.
Moved from vex_io.py unchanged.
"""

from __future__ import annotations

import re
from typing import Any


_HASH_NAMES = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512",
               "sha3256": "SHA3-256", "sha3512": "SHA3-512"}


def hash_alg_name(key: Any) -> str | None:
    return _HASH_NAMES.get(re.sub(r"[^a-z0-9]", "", str(key).lower()))


def norm_hashes(h: Any) -> dict[str, str]:
    """Hashes as {CycloneDX algorithm name: lower-case hex}; a dict or CycloneDX's list of {alg, content}."""
    items = h.items() if isinstance(h, dict) else [(x.get("alg"), x.get("content")) for x in (h or [])
                                                    if isinstance(x, dict)]
    out = {}
    for k, v in items:
        name = hash_alg_name(k)
        if name and isinstance(v, str) and re.fullmatch(r"[0-9a-fA-F]+", v):
            out[name] = v.lower()
    return dict(sorted(out.items()))


def bare_purl(purl: str | None) -> str | None:
    """The package URL without its version: the identity a statement's version is checked against."""
    if not purl:
        return None
    m = re.match(r"^(pkg:[^/]+/[^?#]*?)(?:@[^/?#]*)?((?:\?[^#]*)?(?:#.*)?)$", purl)
    return (m.group(1) + m.group(2)) if m else purl


def purl_version(purl: str | None) -> str | None:
    if not purl:
        return None
    from urllib.parse import unquote
    m = re.match(r"^pkg:[^/]+/([^?#]*)", purl)
    if not m or "@" not in m.group(1):
        return None
    return unquote(m.group(1).rsplit("@", 1)[1]) or None
