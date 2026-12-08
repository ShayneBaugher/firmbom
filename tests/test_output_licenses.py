"""Licence strings to SPDX expressions in the SBOM writers."""

from __future__ import annotations

from firmbom.model import Component, Evidence
from firmbom.output.cyclonedx import _licenses
from firmbom.output.licenses import combine, is_expression, normalize
from firmbom.output.spdx import to_spdx


def test_is_expression():
    assert is_expression("MIT")
    assert is_expression("MIT OR Apache-2.0")
    assert is_expression("(MIT OR Apache-2.0) AND BSD-3-Clause")
    assert is_expression("GPL-2.0-only WITH Linux-syscall-note")
    assert is_expression("GPL-3.0-or-later WITH GCC-exception-3.1")
    assert is_expression("LicenseRef-proprietary")
    assert not is_expression("Apache 2.0")
    assert not is_expression("MIT OR")
    assert not is_expression("(MIT")
    assert not is_expression("MIT WITH Apache-2.0")  # not an exception
    assert not is_expression("GPLv2")


def test_normalize_and_combine():
    assert normalize("Apache 2.0") == ("Apache-2.0", None)
    assert normalize("MIT License") == ("MIT", None)
    assert normalize("Proprietary") == ("LicenseRef-proprietary", "Proprietary")
    assert normalize("GPLv2") == ("GPL-2.0-only", None)  # Yocto SPDXLICENSEMAP / Fedora legacy mapping
    assert normalize("LicenseRef-OpenDDS") == ("LicenseRef-OpenDDS", None)
    expr, refs = combine(["GPL-2.0-only", "MIT OR Apache-2.0", "Custom EULA v3", "GPL-2.0-only"])
    assert expr == "GPL-2.0-only AND (MIT OR Apache-2.0) AND LicenseRef-Custom-EULA-v3"
    assert refs == {"LicenseRef-Custom-EULA-v3": "Custom EULA v3"}


def test_deprecated_ids_collapse():
    # "+" is an explicit or-later; a bare GNU id names no version choice and is kept as it was written
    assert normalize("GPL-2.0+ WITH Linux-syscall-note") == ("GPL-2.0-or-later WITH Linux-syscall-note", None)
    assert normalize("GPL-2.0") == ("GPL-2.0", None)
    assert normalize("LGPL-2.1") == ("LGPL-2.1", None)
    # the same family settled elsewhere in the component decides it: no second, bare, licence
    assert combine(["GPL-2.0", "GPL-2.0-only"]) == ("GPL-2.0-only", {})
    assert combine(["GPL-2.0"]) == ("GPL-2.0", {})


def test_cyclonedx_declares_incomplete_composition():
    from firmbom.output.cyclonedx import to_cyclonedx
    root = Component(bom_ref="root", name="fw.bin", version=None, type="firmware", origin="unknown")
    doc = to_cyclonedx([], root, {}, {})
    assert doc["compositions"] == [{"aggregate": "incomplete", "assemblies": ["root"]}]


def test_copyright_statements():
    from firmbom.analyze.licenses import copyright_statements
    text = (" * Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler\n"
            "   Copyright [yyyy] [name of copyright owner]\n"
            " the above copyright notice and this permission notice appear\n"
            "Copyright: 2001-2023 Debian Foo Team\nCopyright: none\n"
            "   (c) 2010 Some Body\n"
            "Copyright (C) <year>  <name of author>\n"
            " * Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler\n")
    assert copyright_statements(text) == [
        "Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler",
        "Copyright 2001-2023 Debian Foo Team",
        "(c) 2010 Some Body",
    ]


def test_cyclonedx_licenses():
    assert _licenses(["MIT", "BSD-3-Clause"]) == [{"license": {"id": "MIT"}}, {"license": {"id": "BSD-3-Clause"}}]
    assert _licenses(["MIT", "Vendor terms"]) == [{"license": {"id": "MIT"}}, {"license": {"name": "Vendor terms"}}]
    # an expression cannot sit beside other entries: everything becomes one expression, nothing is dropped
    assert _licenses(["MIT OR Apache-2.0", "Zlib"]) == [{"expression": "(MIT OR Apache-2.0) AND Zlib"}]
    assert _licenses(["LicenseRef-proprietary"]) == [{"expression": "LicenseRef-proprietary"}]
    assert _licenses(["MIT"], "declared") == [{"license": {"id": "MIT", "acknowledgement": "declared"}}]
    assert _licenses(["MIT OR Apache-2.0"], "concluded") == [{"expression": "MIT OR Apache-2.0", "acknowledgement": "concluded"}]


def test_spdx_declares_license_refs():
    comps = [
        Component(bom_ref="a", name="a", version="1", type="library", origin="open-source",
                  licenses=["MIT OR Apache-2.0"], evidence=[Evidence("package-db:dpkg", "status", "/var/lib/dpkg")]),
        Component(bom_ref="b", name="b", version="1", type="library", origin="proprietary",
                  licenses=["LicenseRef-proprietary"]),
        Component(bom_ref="c", name="c", version="1", type="library", origin="unknown", licenses=["Vendor EULA"]),
    ]
    root = Component(bom_ref="root", name="fw.bin", version=None, type="firmware", origin="unknown")
    doc = to_spdx(comps, root, {}, "fw.bin")
    by = {p["name"]: p for p in doc["packages"]}
    # package metadata states a licence (declared); one inferred from the identity is concluded
    assert by["a"]["licenseDeclared"] == "MIT OR Apache-2.0" and by["a"]["licenseConcluded"] == "NOASSERTION"
    assert by["b"]["licenseConcluded"] == "LicenseRef-proprietary" and by["b"]["licenseDeclared"] == "NOASSERTION"
    assert by["c"]["licenseConcluded"] == "LicenseRef-Vendor-EULA"
    declared = {x["licenseId"]: x["extractedText"] for x in doc["hasExtractedLicensingInfos"]}
    assert declared == {"LicenseRef-Vendor-EULA": "Vendor EULA", "LicenseRef-proprietary": "proprietary"}


def test_distro_short_names_and_compound_fields():
    cases = {
        "GPL2": "GPL-2.0-only", "GPLv2+": "GPL-2.0-or-later", "LGPLv2.1+": "LGPL-2.1-or-later", "GPL-2": "GPL-2.0-only",
        "AGPLv3": "AGPL-3.0-only", "PerlArtistic": "Artistic-1.0-Perl", "FDL1.3": "GFDL-1.3-only", "mit": "MIT",
        "GPLv2 & LGPLv2.1 | MIT": "GPL-2.0-only AND LGPL-2.1-only OR MIT",
        "GPL-2.0-only & (LGPL-2.1-or-later | MIT)": "GPL-2.0-only AND (LGPL-2.1-or-later OR MIT)",
        "Apache License, Version 2.0 and MIT": "Apache-2.0 AND MIT", "GPL+ or Artistic": "GPL-1.0-or-later OR Artistic-1.0",
        "GPL-2.0-with-GCC-exception": "GPL-2.0-or-later WITH GCC-exception-2.0",
    }
    for text, want in cases.items():
        assert normalize(text) == (want, None), text
    assert normalize("GPLv2 with exceptions") == ("LicenseRef-GPLv2-with-exceptions", "GPLv2 with exceptions")
    assert normalize("GPL") == ("LicenseRef-GPL", "GPL")


def test_custom_licence_names_inside_expressions_are_declared():
    assert normalize("GPL version 2 or any later version") == ("GPL-2.0-or-later", None)
    assert normalize("GPLv2 or later") == ("GPL-2.0-or-later", None)
    assert normalize("EPL-2.0 | EDL-1.0") == ("EPL-2.0 OR LicenseRef-EDL-1.0", None)
    assert normalize("GPLv2 or later and some words") [0].startswith("LicenseRef-")  # plain words are not licence ids
    expr, refs = combine(["PD & BSD-3-Clause", "Firmware-cypress-rpidistro"])
    assert expr == "(LicenseRef-public-domain AND BSD-3-Clause) AND LicenseRef-Firmware-cypress-rpidistro"
    assert refs == {"LicenseRef-public-domain": "public-domain",
                    "LicenseRef-Firmware-cypress-rpidistro": "Firmware-cypress-rpidistro"}
    assert is_expression(expr)
