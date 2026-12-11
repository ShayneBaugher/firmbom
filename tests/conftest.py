"""Shared test fixtures."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _private_pack_store(tmp_path, monkeypatch):
    """Every test's default pack store is its own empty directory, never the user's %LOCALAPPDATA% store."""
    monkeypatch.setenv("FIRMBOM_PACK_DIR", str(tmp_path / "pack-store"))
