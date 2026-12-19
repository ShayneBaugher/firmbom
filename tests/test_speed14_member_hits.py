"""Round 14 (speed): ``placement._member_hits`` joins the file's trailing path parts once per slash count and must give
what the per-pattern loop gave."""

import random
import re
from types import SimpleNamespace

from firmbom.compose.passes.placement import _member_hits, _slash_counts


def _naive(index, parts, plugin_dir):
    hits = []
    for sig, comps in index:
        if plugin_dir:
            own = [rx for rx in sig.members if "/" in rx.pattern
                   and rx.fullmatch("/".join(parts[-(rx.pattern.count("/") + 1):]))]
            if own:
                hits.append((sig, comps, max(own, key=lambda rx: rx.pattern.count("/"))))
            continue
        own = [rx for rx in sig.members if rx.fullmatch("/".join(parts[-(rx.pattern.count("/") + 1):]))]
        if own:
            hits.append((sig, comps, max(own, key=lambda rx: rx.pattern.count("/"))))
    return hits


def _index(rng):
    names = ["libfoo\\.so(?:\\.\\d+)*", "foo", "bar", "mod_x\\.so", "lighttpd/mod_x\\.so", "security/pam_x\\.so",
             "pam_x\\.so", "usr/lib/foo/bin/col", "foo/bin/col", "col", "lib[a-z]+\\.so(?:\\.\\d+)*"]
    out = []
    for i in range(40):
        pats = rng.sample(names, rng.randint(1, 5))
        out.append((SimpleNamespace(name=f"s{i}", members=[re.compile(p) for p in pats]), [f"c{i}"] * (i % 3)))
    return out


def test_member_hits_equal_the_per_pattern_loop():
    rng = random.Random(4)
    index = _index(rng)
    paths = ["usr/lib/libfoo.so.1", "usr/lib/lighttpd/mod_x.so", "lib/security/pam_x.so", "bin/col", "usr/lib/foo/bin/col",
             "a/b/c/d/e/mod_x.so", "x", "usr/lib/libbar.so.1.2", "usr/lib/xfce4/panel/plugins/libfoo.so"]
    for path in paths:
        parts = path.split("/")
        for plugin_dir in (False, True):
            assert _member_hits(index, parts, plugin_dir) == _naive(index, parts, plugin_dir)
    assert any(_member_hits(index, p.split("/"), False) for p in paths)


def test_slash_counts_are_the_pattern_counts():
    for p in ("a", "a/b", "a/b/c\\.so", "\\/x"):
        assert _slash_counts(re.compile(p)) == p.count("/")
