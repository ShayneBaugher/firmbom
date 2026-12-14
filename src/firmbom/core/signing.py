"""Loading the PEM signing key that bundles and knowledge packs are signed with. Moved from bundle.py unchanged."""

from __future__ import annotations

from pathlib import Path
from typing import Any


def load_private_key(path: Path) -> Any:
    try:
        from cryptography.hazmat.primitives import serialization
    except ImportError as exc:  # pragma: no cover - cryptography is a declared dependency
        raise RuntimeError("signing needs the cryptography package") from exc
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
