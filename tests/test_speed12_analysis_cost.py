"""Round 12 analysis-cost changes give what the plain code gave: the combined YARA set matches like the rule files one
by one, the string-run patterns have the old spans, the anchor-prefix map is the all-pairs one, and the identity
pre-check of the own-format release reader drops nothing."""

import random
import re

import pytest

from firmbom.analyze import strings as S
from firmbom.analyze.rules import index as ix
from firmbom.analyze.rules import yara as yr
from firmbom.compose.passes import releases as rel


def _db():
    return ix.load_database(None, "")


@pytest.mark.skipif(not yr.available(), reason="yara is not installed")
def test_the_combined_rule_set_matches_like_the_files_one_by_one():
    rs = _db().yara
    assert rs is not None and len(rs.rules) > 10 and len(rs.paths) == len(rs.rules)
    rng = random.Random(7)
    dbus = b"\x00".join([b"dbus-c++: ", b"no default dispatcher set for new connection", b"DBus::Connection::remove_match: %s (%s).", b"16ReturnLaterError"]) + b"\x00"
    samples = [dbus,b"OpenSSL 1.1.1k  25 Mar 2021\x00", b"BusyBox v1.35.0 (2022-01-01)\x00", b"zlib 1.2.11\x00",
               b"curl/7.88.1\x00", b"Dropbear sshd v2022.83\x00", b"GNU C Library (GNU libc) release 2.31\x00"]
    got_any = False
    for k in range(12):
        data = b"".join(rng.randbytes(rng.randrange(0, 3000)) + rng.choice(samples) for _ in range(k % 5 + 1))
        rs._combined = None
        combined = rs.match_data(data)
        assert rs._combined, "the combined set should have compiled"
        rs._combined = False
        plain = rs.match_data(data)
        assert combined == plain
        got_any = got_any or bool(plain)
    assert got_any


@pytest.mark.parametrize("min_len", [1, 2, 3, 4, 7, 16, 17, 40])
def test_string_run_patterns_have_the_old_spans(min_len):
    rng = random.Random(min_len)
    alpha = bytes(range(0x20, 0x7F)) + b"\t"
    old_a = re.compile(rb"[\x20-\x7e\t]{%d,}" % min_len)
    old_w = re.compile(rb"(?:[\x20-\x7e\t]\x00){%d,}" % min_len)
    new_a, new_w = S._patterns(min_len)
    for _ in range(300):
        buf = bytearray()
        while len(buf) < rng.randrange(1, 300):
            k = rng.randrange(1, 14)
            r = rng.random()
            if r < 0.4:
                buf += bytes(rng.choice(alpha) for _ in range(k))
            elif r < 0.8:
                for _ in range(k):
                    buf += bytes([rng.choice(alpha), 0])
            else:
                buf += rng.randbytes(k)
        b = bytes(buf)
        assert [m.span() for m in old_a.finditer(b)] == [m.span() for m in new_a.finditer(b)]
        assert [m.span() for m in old_w.finditer(b)] == [m.span() for m in new_w.finditer(b)]


def test_anchor_prefix_map_equals_the_all_pairs_map():
    db = _db()
    owners: dict[str, list[str]] = {}
    for sig in db.signatures.values():
        for anchor in sig.anchors:
            owners.setdefault(anchor, []).append(sig.id)
    assert len(owners) > 100
    expected = {a: tuple(sorted({sid for b, sids in owners.items() if a.startswith(b) for sid in sids}))
                for a in owners}
    assert db._anchor_ids == expected


def test_the_identity_precheck_drops_nothing(monkeypatch):
    names = ["dconf Editor", "kcalc", "org.kde.kcalc", "https://apps.kde.org/kcalc/", "core-riba-carbons", "://kcalc.svg",
             ":/img/kcalc.png", "KCalc", "kcalc-x", "A scientific calculator", "25.04.2", "v1.2.3", "1.0", "ab", "",
             "https://example.org/other", "prpl-mm-sms", "dconfeditor", "dconf-editor", "Dconf   Editor"]
    rng = random.Random(3)
    for low in ("kcalc", "dconf editor", "riba-carbons", "sms"):
        key = re.sub(r"[^a-z0-9]", "", low)
        for _ in range(200):
            cstrs, pos = [], 0
            for _ in range(rng.randrange(2, 9)):
                s = rng.choice(names)
                cstrs.append((pos, pos + len(s), s))
                pos += len(s) + rng.randrange(1, 12)

            def adjacent(a, b):
                return 0 < b[0] - a[1] <= 8

            for bare in (True, False):
                with_check = rel._identity_releases(low, cstrs, adjacent, bare_name=bare)
                monkeypatch.setattr(rel, "_alnum_lower", lambda s, k=key: k)  # the check passes everything
                without = rel._identity_releases(low, cstrs, adjacent, bare_name=bare)
                monkeypatch.undo()
                assert with_check == without
