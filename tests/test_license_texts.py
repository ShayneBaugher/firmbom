"""Licence-text titles and headers map to SPDX identifiers."""

import pytest

from firmbom.analyze.licenses import detect_licenses


@pytest.mark.parametrize("text, spdx", [
    ("Microsoft Public License (Ms-PL)\n\nThis license governs use", "MS-PL"),
    ("Microsoft Reciprocal License (Ms-RL)\nThis license governs", "MS-RL"),
    ("Attribution 4.0 International\n\nCreative Commons Attribution 4.0 International\nPublic License", "CC-BY-4.0"),
    ("Creative Commons Attribution-ShareAlike 4.0 International Public License", "CC-BY-SA-4.0"),
    ("Zope Public License (ZPL) Version 2.1\n\nA copyright notice", "ZPL-2.1"),
    ("W3C SOFTWARE NOTICE AND LICENSE\nhttp://www.w3.org", "W3C"),
    ("The Universal Permissive License (UPL), Version 1.0\n\nSubject to", "UPL-1.0"),
    ('Academic Free License ("AFL") v. 3.0\n\nThis Academic', "AFL-3.0"),
    ('Open Software License ("OSL") v. 3.0\n\nThis Open', "OSL-3.0"),
    ("Common Public License Version 1.0\n\nTHE ACCOMPANYING PROGRAM", "CPL-1.0"),
    ("This is version 2009-Jan-02 of the Info-ZIP license.", "Info-ZIP"),
    ("Mulan Permissive Software License，Version 2", "MulanPSL-2.0"),
    ("Licensed under Mulan PSL v2.", "MulanPSL-2.0"),
    ("GNU Free Documentation License\n  Version 1.3, 3 November 2008", "GFDL-1.3-only"),
    ("Original SSLeay License\n * This package is an SSL implementation written\n * by Eric Young", "SSLeay"),
    ("permission is granted to deal in this work without restriction", "MirOS"),
    ("Blue Oak Model License\n\nVersion 1.0.0", "BlueOak-1.0.0"),
    ('"THE BEER-WARE LICENSE" (Revision 42):', "Beerware"),
    ("Ruby is copyrighted free software by Yukihiro Matsumoto", "Ruby"),
    ("European Union Public Licence V. 1.1", "EUPL-1.1"),
    ("MOZILLA PUBLIC LICENSE\n Version 1.0", "MPL-1.0"),
    ("SIL OPEN FONT LICENSE Version 1.0", "OFL-1.0"),
    ("The LaTeX Project Public License\n LPPL Version 1.3c  2008-05-04", "LPPL-1.3c"),
    ("CeCILL FREE SOFTWARE LICENSE AGREEMENT\nVersion 2.1", "CECILL-2.1"),
    ("CeCILL-B FREE SOFTWARE LICENSE AGREEMENT\nVersion 1.0", "CECILL-B"),
    ("Permission to use, copy, modify, and distribute this software and its documentation for any purpose "
     "and without fee is hereby granted, provided that the above copyright notice appear in all copies and "
     "that both that copyright notice and this permission notice appear in supporting documentation", "HPND"),
    ("This software is provided 'as-is', without any express or implied warranty.\n"
     "Permission is granted to anyone to use this software for any purpose, including commercial\n"
     "applications, and to alter it and redistribute it freely", "Zlib"),
])
def test_licence_titles(text, spdx):
    assert spdx in detect_licenses(text)


def test_cc_by_sa_is_not_cc_by():
    found = detect_licenses("Creative Commons Attribution-ShareAlike 4.0 International Public License")
    assert "CC-BY-4.0" not in found


def test_gfdl_or_later():
    text = ("GNU Free Documentation License Version 1.2, November 2002\n"
            "Permission is granted to copy under the terms of the GNU Free Documentation License, Version 1.2 "
            "or any later version published by the Free Software Foundation")
    assert "GFDL-1.2-or-later" in detect_licenses(text)


def test_boost_is_not_mit():
    text = ("Boost Software License - Version 1.0 - August 17th, 2003\n\nPermission is hereby granted, free of "
            "charge, to any person or organization obtaining a copy of the software")
    assert detect_licenses(text) == ["BSL-1.0"]


def test_mit_wrapped_in_a_c_comment():
    text = (" * Permission is hereby granted, free of charge,\n * to any person obtaining a copy of this software\n"
            " * and associated documentation files")
    assert detect_licenses(text) == ["MIT"]


def test_spdx_ids_in_prose():
    found = detect_licenses("most library files use GPL-2.0+ OR Apache-2.0 dual license; other files GPL-2.0+")
    assert found == ["GPL-2.0-or-later", "Apache-2.0"]
    # a licence named in prose without a notice or a full text states no version choice: kept bare
    assert detect_licenses("licensed under LGPL-2.1 terms") == ["LGPL-2.1"]
    assert detect_licenses("see LGPL-2.1.txt for details") == []


def test_public_domain():
    assert detect_licenses("This library is public domain software, i.e. not copyrighted.") == \
        ["LicenseRef-public-domain"]
    assert detect_licenses("The author has placed this work in the public domain.") == ["LicenseRef-public-domain"]
    assert detect_licenses("This work is not in the public domain.") == []
    assert detect_licenses("This is free and unencumbered software released into the public domain.") == ["Unlicense"]