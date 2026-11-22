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
