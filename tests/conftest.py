"""Shared test fixtures."""

from __future__ import annotations

import inspect
import re

import pytest

# a test that asserts on elapsed time: CI runs these alone, after the rest of the suite (marker "timing")
_TIMED = re.compile(r"\b(?:time\.)?(?:monotonic|perf_counter|process_time)\(\)\s*-|\belapsed\b|\bbudget\(")


@pytest.fixture(autouse=True)
def _private_pack_store(tmp_path, monkeypatch):
    """Every test's default pack store is its own empty directory, never the user's %LOCALAPPDATA% store."""
    monkeypatch.setenv("FIRMBOM_PACK_DIR", str(tmp_path / "pack-store"))


def pytest_collection_modifyitems(config, items):
    for item in items:
        fn = getattr(item, "function", None)
        if fn is None or item.get_closest_marker("timing"):
            continue
        try:
            src = inspect.getsource(fn)
        except (OSError, TypeError):
            continue
        if _TIMED.search(src):
            item.add_marker(pytest.mark.timing)
