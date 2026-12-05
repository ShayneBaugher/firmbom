"""Deterministic mutation fuzzing of the property-list reader: thousands of damaged copies of valid XML and
binary documents. The reader may return a value or raise ValueError; anything else is a bug."""

from __future__ import annotations

import random
import time

import pytest

from firmbom.analyze.plist import parse_plist
from test_plist import make_bplist, xml

SEED_DOCS = [
    {"CFBundleIdentifier": "com.acme.tracker", "CFBundleShortVersionString": "2.4.1",
     "UIDeviceFamily": [1, 2], "Nested": {"Key": "Zeta", "Count": 7, "On": True}},
    {"Blob": b"\x00\x01\x02" * 5, "Ratio": 0.5, "Names": ["a", "b", "c"]},
]


def _seeds() -> list[bytes]:
    out = [make_bplist(d) for d in SEED_DOCS]
    out.append(xml("<dict><key>CFBundleIdentifier</key><string>com.acme.tracker</string>"
                   "<key>Items</key><array><integer>1</integer><real>2.5</real><true/></array></dict>"))
    return out


def _mutate(rng: random.Random, data: bytes) -> bytes:
    b = bytearray(data)
    for _ in range(rng.randint(1, 4)):
        op = rng.randrange(5)
        if op == 0 and b:  # flip bits
            i = rng.randrange(len(b))
            b[i] ^= 1 << rng.randrange(8)
        elif op == 1 and b:  # overwrite a run with noise
            i = rng.randrange(len(b))
            n = rng.randint(1, 8)
            b[i:i + n] = bytes(rng.randrange(256) for _ in range(n))
        elif op == 2 and b:  # interesting integers over aligned fields (sizes, counts, offsets)
            i = rng.randrange(max(1, len(b) - 8))
            value = rng.choice([0, 1, 0x7F, 0x80, 0xFF, 0xFFFF, 0xFFFFFFFF, 1 << 31, 1 << 63])
            width = rng.choice([1, 2, 4, 8])
            b[i:i + width] = (value & ((1 << (8 * width)) - 1)).to_bytes(width, "big")
        elif op == 3 and b:  # truncate
            del b[rng.randrange(len(b)):]
        else:  # duplicate a tail
            if b:
                cut = rng.randrange(len(b))
                b += b[cut:]
    return bytes(b)


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_damaged_documents_only_raise_value_error(seed):
    rng = random.Random(seed)
    seeds = _seeds()
    started = time.monotonic()
    for i in range(1500):
        case = _mutate(rng, seeds[i % len(seeds)])
        try:
            parse_plist(case)
        except ValueError:
            pass
        except Exception as e:  # noqa: BLE001 - anything but ValueError is the bug this test exists for
            pytest.fail(f"seed {seed} case {i}: {type(e).__name__}: {e}")
    assert time.monotonic() - started < 60  # no case may hang


def test_every_truncation_of_each_seed_is_handled():
    for doc in _seeds():
        for n in range(len(doc)):
            try:
                parse_plist(doc[:n])
            except ValueError:
                pass
