"""Unit tests for corpus K truth mapping and scorer matching (no firmbom, no network)."""

from bench.corpora._k_debian import parse_dep5_files_star_licence, to_spdx
from bench.corpora.K import reformat
from bench.scorers.K import expr_ids, item_row, summarise


def test_expr_ids_strips_operators_and_exceptions():
    assert expr_ids("GPL-2.0-or-later WITH Classpath-exception-2.0 AND MIT") == {"GPL-2.0-or-later", "MIT"}
    assert expr_ids(["MIT", "Apache-2.0 OR BSD-3-Clause"]) == {"MIT", "Apache-2.0", "BSD-3-Clause"}
    assert expr_ids(None) == set()
    assert expr_ids("") == set()


def test_item_row_exact_and_counts():
    exact = item_row("spdx_text", "plain", ["MIT"], ["MIT"])
    assert exact["exact"] and exact["tp"] == 1 and exact["fp"] == 0 and exact["fn"] == 0
    wrong = item_row("debian_copyright", "debian", ["GPL-2.0-or-later", "MIT"], ["GPL-2.0-or-later", "ISC"])
    assert not wrong["exact"] and wrong["tp"] == 1 and wrong["fp"] == 1 and wrong["fn"] == 1


def test_summarise_spdx_accuracy_and_debian_pr():
    rows = [
        item_row("spdx_text", "plain", ["MIT"], ["MIT"]),
        item_row("spdx_text", "reformatted", ["ISC"], ["MIT"]),
        item_row("debian_copyright", "debian", ["MIT", "ISC"], ["MIT"]),
        item_row("debian_copyright", "debian", ["Zlib"], ["Zlib", "GPL-2.0-only"]),
    ]
    # the second Debian item also declares GPL-2.0-only in another Files: paragraph
    rows[2]["all"] = item_row("debian_copyright", "all", ["MIT", "ISC"], ["MIT"])
    rows[3]["all"] = item_row("debian_copyright", "all", ["Zlib", "GPL-2.0-only"], ["Zlib", "GPL-2.0-only"])
    m = summarise(rows)
    assert m["K.spdx_text_accuracy"] == 0.5
    # Files: * view: tp=2, fp=1, fn=1
    assert abs(m["K.precision_files_star"] - 2 / 3) < 1e-9
    assert abs(m["K.recall_files_star"] - 2 / 3) < 1e-9
    # all paragraphs (headline): tp=3, fp=0, fn=1
    assert m["K.precision"] == 1.0
    assert abs(m["K.recall"] - 3 / 4) < 1e-9
    assert 0 < m["_f1_all"] <= 1


def test_summarise_empty_debian_has_no_pr_keys():
    m = summarise([item_row("spdx_text", "plain", ["MIT"], [])])
    assert "K.precision" not in m and m["K.spdx_text_accuracy"] == 0.0


def test_to_spdx_mapping():
    assert to_spdx("GPL-2+") == ("GPL-2.0-or-later", ["GPL-2.0-or-later"])
    assert to_spdx("Artistic or GPL-1+") == ("Artistic-1.0 OR GPL-1.0-or-later",
                                             ["Artistic-1.0", "GPL-1.0-or-later"])
    assert to_spdx("GPL-2+ and MIT") == ("GPL-2.0-or-later AND MIT", ["GPL-2.0-or-later", "MIT"])
    assert to_spdx("Expat") == ("MIT", ["MIT"])
    assert to_spdx("GPL-2+ or MIT and ISC") is None      # mixed operators are not mapped
    assert to_spdx("public-domain") is None               # not a licence id we map
    assert to_spdx("GPL-2+ with OpenSSL exception") is None


DEP5 = """Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: example

Files: *
Copyright: 2001-2010 Someone
License: GPL-2+

Files: debian/*
Copyright: 2011 Packager
License: MIT
 with a continuation line
"""


def test_parse_dep5_star_paragraph():
    assert parse_dep5_files_star_licence(DEP5) == ("GPL-2+", "ok")


def test_parse_dep5_rejections():
    assert parse_dep5_files_star_licence("Copyright: nothing\n") == (None, "not-dep5")
    no_star = DEP5.replace("Files: *", "Files: src/*")
    assert parse_dep5_files_star_licence(no_star) == (None, "no-files-star")


def test_reformat_fills_placeholders_wraps_and_marks():
    raw = "Copyright <year> <copyright holders>\n\n" + " ".join(["word"] * 40)
    out = reformat(raw, "MIT")
    lines = out.splitlines()
    assert lines[0].startswith(("# ", " * ", "// ")) or lines[0].startswith("Copyright")
    assert "<year>" not in out and "<copyright holders>" not in out
    assert all(len(line) <= 72 + 3 for line in lines)
    assert "The Example Project Authors" in out


def test_all_stanza_ids_union_and_unmapped():
    from bench.scorers.K import all_stanza_ids
    head = "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\nUpstream-Name: acme\n\n"
    text = head + ("Files: *\nCopyright: Acme\nLicense: Expat\n\n"
                   "Files: debian/*\nCopyright: Acme\nLicense: GPL-2+\n\n"
                   "License: GPL-2+\n On Debian systems...\n")
    assert all_stanza_ids(text) == {"MIT", "GPL-2.0-or-later"}
    assert all_stanza_ids(head + "Files: *\nLicense: Expat\n\nFiles: x/*\nLicense: Acme-Custom\n") is None


def test_copyright_holder_name_is_the_scorers_own():
    import bench.scorers.K as k
    assert "firmbom" not in k.__dict__
    assert k.holder_name("Copyright (C) 1995-2024 Jean-loup Gailly <jloup@gzip.org>") == "jean-loup gailly"
    assert k.holder_name("2012-2020, gregor herrmann <gregoa@debian.org>") == "gregor herrmann"
    assert k.holder_name("Copyright (c) 2001 Free Software Foundation, Inc.") == "free software foundation, inc"
    assert k.holder_name("2009-2020, The Perl Foundation. See F<LICENSE>") == "the perl foundation"
    assert k.holder_name("2001 John Q. Public") == "john q. public"
    for none in ("none", "2014", "held by the contributors mentioned in debian/changelog", "Copyright holders", ""):
        assert k.holder_name(none) is None
    truth = k.copyright_truth_holders("Files: *\nCopyright: 2001 Acme Ltd.\n 2003 Foo Bar <f@b.org>\nLicense: MIT\n")
    assert truth == {"acme ltd", "foo bar"}
    assert k.copyright_holder_counts(truth, ["Copyright (c) 2001-2003 Acme Ltd", "Copyright (c) Other"]) == (1, 1, 1)
