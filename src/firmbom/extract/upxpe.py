"""UPX-packed PE32/PE32+ rebuild (placeholder until implemented)."""

from __future__ import annotations

from .upxlib import UpxUnsupported


def unpack_pe(data: bytes, limit: int):
    raise UpxUnsupported("PE unpacking is not implemented")
