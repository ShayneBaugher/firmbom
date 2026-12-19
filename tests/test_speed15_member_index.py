"""Round 15 speed: the member-pattern index returns what the plain loop over every pattern returns."""

import random
import re

from firmbom.compose.inputs import get_database
from firmbom.compose.passes.memberindex import MemberIndex, literal_of, prefix_of
from firmbom.compose.passes.placement import _member_hits, _slash_counts


def _plain(index, parts, plugin_dir):
    hits = []
    tails = {}
    for sig, comps in index:
        own = []
        for rx in sig.members:
            k = _slash_counts(rx)
            if plugin_dir and not k:
                continue
            tail = tails.get(k)
            if tail is None:
                tail = tails[k] = "/".join(parts[-(k + 1):])
            if rx.fullmatch(tail):
                own.append(rx)
        if own:
            hits.append((sig, comps, max(own, key=_slash_counts)))
    return hits


class _Sig:
    def __init__(self, *patterns, flags=0):
        self.members = [re.compile(p, flags) for p in patterns]


def test_literal_and_prefix():
    assert literal_of(re.compile(r"libfoo\.so")) == "libfoo.so"
    assert literal_of(re.compile(r"a/b-c_d")) == "a/b-c_d"
    assert literal_of(re.compile(r"libfoo\.so(?:\.\d+)*")) is None
    assert literal_of(re.compile(r"abc", re.I)) is None
    assert literal_of(re.compile(r"a.c")) is None
    assert prefix_of(re.compile(r"libfoo\.so(?:\.\d+)*")) == "libfoo.so"
    assert prefix_of(re.compile(r"abc?")) == "ab"          # the quantifier applies to the last character
    assert prefix_of(re.compile(r"abc{0,2}")) == "ab"
    assert prefix_of(re.compile(r"abc|def")) == ""         # top-level alternation
    assert prefix_of(re.compile(r"abc(?:d|e)")) == "abc"
    assert prefix_of(re.compile(r"ab[|]c")) == "ab"
    assert prefix_of(re.compile(r"(?i)abc")) == ""
    assert prefix_of(re.compile(r"abc", re.I)) == ""
    assert prefix_of(re.compile(r"\w+x")) == ""


def test_hand_built_index_equals_plain_loop():
    index = [(_Sig(r"foo", r"lib/foo\.so", r"foo(?:bar)?"), ["a"]),
             (_Sig(r"fo+", r"ab|cd", r"x/y/z", r"(?i)Foo"), ["b"]),
             (_Sig(r"foo", r"[a-z]+", r"mod_(?:a|b)\.so", r"mod_.*", flags=0), [])]
    paths = ["foo", "bar/foo", "lib/foo.so", "usr/lib/foo.so", "foobar", "fooo", "ab", "cd", "x/y/z", "q/x/y/z", "FOO",
             "mod_a.so", "mod_b.so", "mod_c.so", "sub/mod_x", "zz"]
    for path in paths:
        parts = path.split("/")
        for plugin_dir in (False, True):
            got = _member_hits(index, parts, plugin_dir)
            assert got == _plain(index, parts, plugin_dir), (path, plugin_dir)


def test_real_database_equals_plain_loop():
    db = get_database()
    index = [(sig, [sid]) for sid, sig in sorted(db.signatures.items()) if sig.members]
    table = MemberIndex(index)
    assert table.literal and table.bucket
    names = []
    for _sig, _ in index:
        for rx in _sig.members:
            lit = literal_of(rx)
            pre = prefix_of(rx)
            if lit is not None:
                names.append(lit)
            elif pre:
                names += [pre, pre + ".so", pre + "x", pre + "1.so.2"]
    rng = random.Random(15)
    names = sorted(set(names))
    sample = names if len(names) < 500 else rng.sample(names, 500)
    dirs = ["", "usr/lib/", "lib/", "usr/lib/x86_64-linux-gnu/", "usr/sbin/", "a/b/"]
    n = 0
    for name in sample:
        path = rng.choice(dirs) + name
        parts = path.split("/")
        for plugin_dir in (False, True):
            assert table.hits(parts, plugin_dir, _slash_counts) == _plain(index, parts, plugin_dir), path
            n += 1
    assert n > 100
