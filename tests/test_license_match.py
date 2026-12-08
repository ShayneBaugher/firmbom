"""Full-text licence matching against the SPDX License List index (analyze/license_match.py).

The texts below are the SPDX wording of MIT, BSD-2-Clause and BSD-3-Clause, with invented holder names where a
copyright line stands. Tests run the real index shipped in ``data/license_index.json.xz``.
"""

import time

import pytest

from firmbom.analyze.license_match import family, match_licences
from firmbom.analyze.licenses import detect_licenses

MIT_BODY = (
    "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
    "of this software and associated documentation files (the \"Software\"), to deal\n"
    "in the Software without restriction, including without limitation the rights\n"
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n"
    "copies of the Software, and to permit persons to whom the Software is\n"
    "furnished to do so, subject to the following conditions:\n"
    "\n"
    "The above copyright notice and this permission notice shall be included in all\n"
    "copies or substantial portions of the Software.\n"
    "\n"
    "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n"
    "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n"
    "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n"
    "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n"
    "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n"
    "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\n"
    "SOFTWARE.\n"
)

BSD2_BODY = (
    "All rights reserved.\n"
    "\n"
    "Redistribution and use in source and binary forms, with or without\n"
    "modification, are permitted provided that the following conditions are met:\n"
    "\n"
    "1. Redistributions of source code must retain the above copyright notice, this\n"
    "   list of conditions and the following disclaimer.\n"
    "\n"
    "2. Redistributions in binary form must reproduce the above copyright notice,\n"
    "   this list of conditions and the following disclaimer in the documentation\n"
    "   and/or other materials provided with the distribution.\n"
    "\n"
    "THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS \"AS IS\"\n"
    "AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE\n"
    "IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE\n"
    "DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE\n"
    "FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL\n"
    "DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR\n"
    "SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER\n"
    "CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,\n"
    "OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE\n"
    "OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.\n"
)

BSD3_CLAUSE = (
    "3. Neither the name of the copyright holder nor the names of its\n"
    "   contributors may be used to endorse or promote products derived from\n"
    "   this software without specific prior written permission.\n"
    "\n"
)


def _bsd2(holder: str = "Acme Widgets Ltd") -> str:
    return f"Copyright (c) 2024, {holder}\n{BSD2_BODY}"


def _bsd3(holder: str = "Acme Widgets Ltd") -> str:
    body = BSD2_BODY.replace("THIS SOFTWARE IS PROVIDED", BSD3_CLAUSE + "THIS SOFTWARE IS PROVIDED", 1)
    return f"Copyright (c) 2024, {holder}\n{body}"


def _mit(holder: str = "Acme Widgets Ltd") -> str:
    return f"MIT License\n\nCopyright (c) 2024 {holder}\n\n{MIT_BODY}"


def _comment(text: str, leader: str = " * ", width: int = 60) -> str:
    """Rewrap a licence text at ``width`` columns behind a comment leader, as a C source header would have it."""
    import textwrap
    lines = []
    for para in text.split("\n\n"):
        body = " ".join(para.split())
        lines.extend(textwrap.wrap(body, width=width) or [""])
        lines.append("")
    return "\n".join((leader + ln).rstrip() for ln in lines).rstrip() + "\n"


def test_exact_mit_text_with_invented_holder():
    assert match_licences(_mit()) == ["MIT"]
    assert detect_licenses(_mit("Zanzibar Tooling Co")) == ["MIT"]


def test_exact_bsd2_text():
    assert match_licences(_bsd2()) == ["BSD-2-Clause"]


def test_exact_bsd3_text_is_not_bsd2():
    # BSD-2-Clause is wholly inside BSD-3-Clause: the clause BSD-3 adds is what the text is about.
    assert match_licences(_bsd3()) == ["BSD-3-Clause"]


def test_bsd2_text_is_not_bsd3():
    assert "BSD-3-Clause" not in match_licences(_bsd2("Quux Holdings"))


def test_mit_is_not_bsd():
    found = match_licences(_mit())
    assert "BSD-2-Clause" not in found and "BSD-3-Clause" not in found


def test_rewrapped_text_with_comment_leaders():
    text = "/*\n" + _comment(_mit(), leader=" * ", width=52) + " */\n"
    assert match_licences(text) == ["MIT"]
    text = _comment(_bsd3(), leader="# ", width=44)
    assert match_licences(text) == ["BSD-3-Clause"]


def test_debian_copyright_with_two_licences():
    copyright_file = (
        "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n"
        "Upstream-Name: widget\n"
        "\n"
        "Files: *\n"
        "Copyright: 2024 Acme Widgets Ltd\n"
        "License: BSD-3-Clause\n"
        + "".join((" " + ln if ln else " .") + "\n" for ln in _bsd3().splitlines()[1:]) +
        "\n"
        "Files: contrib/*\n"
        "Copyright: 2019 Zanzibar Tooling Co\n"
        "License: MIT\n"
        + "".join((" " + ln if ln else " .") + "\n" for ln in _mit().splitlines()[4:]) +
        "\n"
    )
    found = match_licences(copyright_file)
    assert set(found) == {"BSD-3-Clause", "MIT"}
    assert set(detect_licenses(copyright_file)) >= {"BSD-3-Clause", "MIT"}


def test_prose_naming_a_licence_is_not_a_licence():
    text = ("This project is released under the MIT License, with some files under the three-clause BSD "
            "terms. See the LICENSE file in the top directory for the full terms, which are not repeated "
            "here, and ask the maintainers if anything is unclear about how the code may be reused.")
    assert match_licences(text) == []
    assert detect_licenses(text) == []


def test_short_or_unrelated_text_matches_nothing():
    assert match_licences("") == []
    assert match_licences("int main(void) { return 0; }\n") == []


def test_partial_licence_is_not_reported():
    # Half of the MIT text is not the licence: the cover requirement rejects it.
    half = _mit().split("The above copyright notice")[0]
    assert "MIT" not in match_licences(half)


def test_gpl_family_key():
    assert family("GPL-2.0-only") == family("GPL-2.0-or-later") == "GPL-2.0"
    assert family("GFDL-1.2-invariants-only") == "GFDL-1.2"
    assert family("MIT-0") == "MIT-0"


def test_gpl_notice_decides_only_or_later():
    header = ("GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991\n\n"
              "This program is free software; you can redistribute it and/or modify it under the terms of the GNU "
              "General Public License as published by the Free Software Foundation; either version 2 of the License, ")
    assert detect_licenses(header + "or (at your option) any later version.") == ["GPL-2.0-or-later"]
    assert detect_licenses(header + "version 2 of the License only.") == ["GPL-2.0-only"]


def test_debian_short_licence_names():
    assert detect_licenses("License: GPL-2+\n\nLicense: Expat\n") == ["GPL-2.0-or-later", "MIT"]
    assert detect_licenses("License: GPL-2\n") == ["GPL-2.0-only"]
    assert detect_licenses("License: LGPL-2.1+ or Artistic\n") == ["LGPL-2.1-or-later", "Artistic-1.0"]
    assert detect_licenses("License: BSD-3-clause\n") == ["BSD-3-Clause"]


def test_affero_is_not_the_deprecated_id():
    text = "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007\n\nThe licence text.\n"
    assert detect_licenses(text) == ["AGPL-3.0-only"]


def test_large_text_is_fast():
    big = _mit() * 2000  # about 1.5 MB
    t0 = time.perf_counter()
    assert match_licences(big) == ["MIT"]
    assert time.perf_counter() - t0 < 5.0


@pytest.mark.parametrize("text", [_mit(), _bsd2(), _bsd3()])
def test_matching_is_deterministic(text):
    assert match_licences(text) == match_licences(text)
