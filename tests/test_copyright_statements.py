"""Copyright statements of a component: licence files, notices inside binaries, normalisation and merging
(analyze/licenses.py). Holder names are invented."""

from firmbom.analyze.licenses import (binary_copyright_statements, copyright_statements, merge_statements,
                                      normalise_statement)


def test_binary_banner_inside_a_string_is_read():
    strings = ["\x01junk", "deflate 1.2.13 Copyright 1995-2022 Jean-loup Gailly", "Copyright (c) 2010 Acme Labs Ltd"]
    assert binary_copyright_statements(strings) == ["Copyright (c) 1995-2022 Jean-loup Gailly",
                                                    "Copyright (c) 2010 Acme Labs Ltd"]


def test_templates_and_bare_words_are_not_statements():
    strings = ["Copyright [yyyy] [name of copyright owner]", "copyright notice", "Copyright (c) 2014 <year>",
               "the copyright holder", "(c) 2014 lowercase name"]
    assert binary_copyright_statements(strings) == []


def test_company_suffix_keeps_its_period_and_a_code_tail_is_cut():
    assert binary_copyright_statements(["Copyright 2001 Free Software Foundation, Inc."]) == \
        ["Copyright (c) 2001 Free Software Foundation, Inc."]
    assert binary_copyright_statements(["Copyright (C) 1994-2023 Lua.org, PUC-Rio $$LuaAuthors: R. Ierusalimschy $"]) \
        == ["Copyright (c) 1994-2023 Lua.org, PUC-Rio"]


def test_repeated_year_groups_and_addresses_are_not_part_of_the_holder():
    assert normalise_statement("Copyright (c) 1999-2009 1999-2001,2007-2009 Andreas Gruenbacher") == \
        ("Andreas Gruenbacher", "1999-2009", (1999, 2009, 1999, 2001, 2007, 2009))
    assert normalise_statement("Copyright (c) 2001 Dimitris Vyzovitis [vyzo@media.mit.edu]")[0] == \
        "Dimitris Vyzovitis"
    assert normalise_statement("Copyright (c) PD") is None  # a placeholder, not a holder


def test_mojibake_copyright_sign_is_read_as_the_symbol():
    # a UTF-8 "©" read as Latin-1 ("Â©") is the copyright symbol in notices shipped that way
    assert normalise_statement("Copyright Â© 2000-2008 Silicon Graphics, Inc.") == \
        ("Silicon Graphics, Inc.", "2000-2008", (2000, 2008))
    assert merge_statements(["Copyright Â© 2000-2008 Silicon Graphics, Inc."]) == \
        ["Copyright (c) 2000-2008 Silicon Graphics, Inc."]


def test_binary_holder_stops_at_a_control_byte():
    out = binary_copyright_statements(["Copyright 2001 Acme Systems\x00\x7fgarbage tail"])
    assert out == ["Copyright (c) 2001 Acme Systems"]


def test_same_holder_merges_with_the_union_of_years():
    statements = ["Copyright (c) 1995-2017 Jean-loup Gailly", "Copyright 2024 Jean-loup Gailly",
                  "Copyright (c) 2001 Acme Ltd"]
    assert merge_statements(statements) == ["Copyright (c) 1995-2024 Jean-loup Gailly", "Copyright (c) 2001 Acme Ltd"]


def test_licence_text_statement_is_normalised_and_order_is_stable():
    text = ("This file is part of zlib.\n"
            "  Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler\n"
            "Copyright [yyyy] [name of copyright owner]\n"
            "Copyright (c) 2001-2024 Foo Developers\n")
    stmts = copyright_statements(text)
    assert stmts == ["Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler", "Copyright (c) 2001-2024 Foo Developers"]
    assert merge_statements(stmts) == ["Copyright (c) 1995-2024 Jean-loup Gailly and Mark Adler",
                                       "Copyright (c) 2001-2024 Foo Developers"]
    # first-seen order: reversing the input reverses the output
    assert merge_statements(list(reversed(stmts))) == list(reversed(merge_statements(stmts)))


def test_normalise_reads_years_and_holder():
    assert normalise_statement("Copyright (C) 1995-2024, 2001 Jean-loup Gailly.") == \
        ("Jean-loup Gailly", "1995-2024", (1995, 2024, 2001))
    assert normalise_statement("Copyright 2001 Acme Ltd.")[0] == "Acme Ltd."  # a company suffix keeps its period
    assert normalise_statement("Copyright (c) 2001 <acme@example.invalid>") is None


def test_debian_copyright_field_continuation_lines_are_statements():
    text = "Files: *\nCopyright: 2001 Acme Foundation\n 2003 Foo Developers\n .\nLicense: GPL-2+\n"
    assert copyright_statements(text) == ["Copyright 2001 Acme Foundation", "Copyright 2003 Foo Developers"]


def test_debian_copyright_field_lines_count():
    text = "Files: *\nCopyright: 2001 Acme Foundation\nLicense: GPL-2+\n"
    assert copyright_statements(text) == ["Copyright 2001 Acme Foundation"]
    assert merge_statements(copyright_statements(text)) == ["Copyright (c) 2001 Acme Foundation"]
