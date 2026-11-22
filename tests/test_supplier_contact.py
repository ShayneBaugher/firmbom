"""Package author strings become a supplier name plus contact details."""

from __future__ import annotations

import json
from pathlib import Path

from firmbom.compose.compose import split_contact
from firmbom.output.cyclonedx import component_json
from firmbom.scan import scan

from test_build_paths import _tar


def test_split_contact():
    assert split_contact("Ada Acme <ada@acme.example> (https://acme.example/ada)") == \
        ("Ada Acme", "ada@acme.example", "https://acme.example/ada")
    assert split_contact("The Acme Team (https://acme.example/team)") == ("The Acme Team", None,
                                                                         "https://acme.example/team")
    assert split_contact("Acme GmbH") == ("Acme GmbH", None, None)
    assert split_contact("ada@acme.example") == ("ada@acme.example", "ada@acme.example", None)


def test_npm_author_in_outputs(tmp_path: Path):
    pkg = {"name": "acme-left-pad", "version": "1.2.3", "license": "MIT",
           "author": "Ada Acme <ada@acme.example> (https://acme.example/ada)"}
    img = tmp_path / "rootfs.tar"
    _tar(img, {"/usr/lib/node_modules/acme-left-pad/package.json": json.dumps(pkg).encode()})
    r = scan(img, tmp_path / "w", isolate=False)
    c = next(c for c in r.components if c.name == "acme-left-pad")
    assert c.supplier == "Ada Acme"
    cdx = component_json(c)["supplier"]
    assert cdx == {"name": "Ada Acme", "url": ["https://acme.example/ada"], "contact": [{"email": "ada@acme.example"}]}