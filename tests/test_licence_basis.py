"""GNU "or later" conclusions, bare identifiers and licence exceptions (analyze/licenses.py, output/licenses.py,
compliance.py). The GPL text is the SPDX GPL-2.0 licence text shipped with the tests; the rest is invented wording.
"""

from pathlib import Path

from firmbom.analyze.licenses import detect_licenses, licence_findings
from firmbom.audit.compliance import classify
from firmbom.core.licenses import combine, normalize

GPL2_TEXT = (Path(__file__).parent / "data" / "licenses" / "GPL-2.0.txt").read_text(encoding="utf-8")

HEADER_LATER = ("This program is free software; you can redistribute it and/or modify it under the terms of the GNU "
                "General Public License as published by the Free Software Foundation; either version 2 of the "
                "License, or (at your option) any later version.\n")
HEADER_ONLY = ("This program is free software; you can redistribute it and/or modify it under the terms of the GNU "
               "General Public License as published by the Free Software Foundation; version 2 of the License "
               "only, as published.\n")


def test_bare_spdx_tag_keeps_its_version_choice_open():
    # SPDX-License-Identifier: GPL-2.0 names no -only or -or-later: it is not rewritten, and the basis says so
    assert licence_findings("/* SPDX-License-Identifier: GPL-2.0 */\nint main(void) { return 0; }\n") == \
        [("GPL-2.0", "SPDX-License-Identifier tag")]


def test_bare_gnu_named_in_prose_stays_bare():
    assert detect_licenses("licensed under LGPL-2.1 terms") == ["LGPL-2.1"]


def test_plus_is_an_explicit_or_later():
    # a tag is reported as written; the output layer turns the deprecated "+" form into -or-later
    assert detect_licenses("/* SPDX-License-Identifier: GPL-2.0+ */") == ["GPL-2.0+"]
    assert normalize("GPL-2.0+")[0] == "GPL-2.0-or-later"
    assert detect_licenses("License: GPL-2+\n") == ["GPL-2.0-or-later"]
    assert detect_licenses("License: GPL-2\n") == ["GPL-2.0-only"]  # Debian's short name: version 2 only


def test_licensor_notice_decides_or_later_and_records_it():
    findings = dict(licence_findings(HEADER_LATER))
    assert findings == {"GPL-2.0-or-later": "licensor's notice: or any later version"}


def test_notice_naming_the_version_only_is_only():
    assert dict(licence_findings(HEADER_ONLY)) == {"GPL-2.0-only": "notice names version 2 of the licence and no "
                                                                   "later version"}


def test_gnu_general_notice_with_a_non_gpl_version_is_not_a_gpl_licence():
    # "GNU General Public License ... version 2.1" names no GPL version (LGPL-2.1's wording with "General")
    assert detect_licenses("the GNU General Public License as published by the Free Software Foundation, "
                           "version 2.1 of the License, applies to the library.\n") == []


def test_bare_declaration_is_settled_by_the_notice_of_its_family():
    # the tag says GPL-2.0 and the notice says "or any later version": the notice settles it, once
    assert detect_licenses("SPDX-License-Identifier: GPL-2.0\n" + HEADER_LATER) == ["GPL-2.0-or-later"]


def test_full_gpl2_text_is_only_and_says_why():
    found = licence_findings(GPL2_TEXT)
    assert found == [("GPL-2.0-only", "full licence text with no later-version notice")]


def test_gnu_title_with_or_later_notice_in_the_licensor_statement():
    text = "GNU GENERAL PUBLIC LICENSE Version 3, 29 June 2007\n" + HEADER_LATER.replace("version 2", "version 3")
    assert detect_licenses(text) == ["GPL-3.0-or-later"]


def test_gcc_runtime_exception_is_a_with_expression():
    text = ("GNU GENERAL PUBLIC LICENSE Version 3, 29 June 2007\n"
            + HEADER_LATER.replace("version 2", "version 3")
            + "\nAs a special exception, the GCC RUNTIME LIBRARY EXCEPTION, version 3.1 applies.\n")
    assert detect_licenses(text) == ["GPL-3.0-or-later WITH GCC-exception-3.1"]


def test_classpath_exception_is_a_with_expression():
    text = ("GNU GENERAL PUBLIC LICENSE Version 2, June 1991\n" + HEADER_LATER
            + "As a special exception, the copyright holders of this library give you permission to link this library "
              "with independent modules to produce an executable, regardless of the license terms of these "
              "independent modules.\n")
    assert detect_licenses(text) == ["GPL-2.0-or-later WITH Classpath-exception-2.0"]


def test_linux_syscall_note_is_a_with_expression():
    text = ("NOTE! This copyright does *not* cover user programs that use kernel services by normal system calls.\n"
            + HEADER_ONLY)
    assert detect_licenses(text) == ["GPL-2.0-only WITH Linux-syscall-note"]


def test_bison_exception_is_a_with_expression():
    text = ("GNU GENERAL PUBLIC LICENSE Version 2\n" + HEADER_LATER
            + "As a special exception, you may create a larger work that contains part or all of the Bison parser "
              "skeleton and distribute that work under terms of your choice.\n")
    assert detect_licenses(text) == ["GPL-2.0-or-later WITH Bison-exception-2.2"]


def test_exception_expressions_classify_by_their_obligations():
    # a runtime or linking exception keeps the component's own source obligation (weak copyleft), and only the
    # licence without an exception is strong copyleft
    assert classify("GPL-3.0-or-later WITH GCC-exception-3.1") == ("weak-copyleft", ["GPL-3.0-or-later WITH "
                                                                                     "GCC-exception-3.1"])
    assert classify("GPL-2.0-only WITH Classpath-exception-2.0")[0] == "weak-copyleft"
    assert classify("GPL-2.0-only WITH openvpn-openssl-exception")[0] == "weak-copyleft"
    assert classify("GPL-2.0-only")[0] == "strong-copyleft"
    assert classify("GPL-2.0")[0] == "strong-copyleft"  # the bare id is treated as the stricter reading


def test_normalize_keeps_the_bare_id_and_the_plus_form():
    assert normalize("GPL-2.0") == ("GPL-2.0", None)
    assert normalize("GPL-2.0+") == ("GPL-2.0-or-later", None)
    assert normalize("GPL-2") == ("GPL-2.0-only", None)  # distribution short name: version 2 only
    assert combine(["GPL-2.0+", "GPL-2.0"]) == ("GPL-2.0-or-later", {})
