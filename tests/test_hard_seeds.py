"""Committed fuzz seeds (tests/fixtures/hard/seeds): each is a valid input of the handler it is filed under."""

from __future__ import annotations

import io

import pytest

from bench import fuzz as F
from bench.fuzzall import seedbuild
from bench.fuzzall.driver import SEED_FIXTURES, committed_seeds

NAMES = sorted(p.name for p in SEED_FIXTURES.iterdir() if p.is_dir())


def test_seed_directory_is_not_empty():
    assert len(NAMES) >= 40


@pytest.mark.parametrize("name", NAMES)
def test_seed_is_accepted_by_its_handler(name, tmp_path):
    h = F.resolve_handler(name)
    seeds = committed_seeds(name)
    assert seeds
    for data in seeds:
        if name in F.SET_INPUT:  # matches only a file with a set-like name (the fuzzer writes it the same way)
            p = F.current_file(tmp_path, name)
            p.write_bytes(data)
            with open(p, "rb") as fh:
                m = h.probe(fh, 0, len(data))
        else:
            m = h.probe(io.BytesIO(data), 0, len(data))
        assert m is not None and 0 <= m.offset < len(data), name


@pytest.mark.parametrize("name", ["inno", "rar-sfx"])
def test_built_seed_is_current(name):
    """The committed bytes are what the builder produces (the builders are deterministic)."""
    assert committed_seeds(name) == [seedbuild.BUILDERS[name]()]
