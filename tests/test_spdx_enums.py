"""SPDX 2.3 enumerations the writer emits stay within the schema's allowed values."""

from __future__ import annotations

from firmbom.model import Component
from firmbom.output import spdx

# spdx-2.3 schema: packages[].primaryPackagePurpose
PURPOSES = {"OTHER", "INSTALL", "ARCHIVE", "FIRMWARE", "APPLICATION", "FRAMEWORK", "LIBRARY", "CONTAINER", "SOURCE",
            "DEVICE", "OPERATING_SYSTEM", "FILE"}
TYPES = ("application", "library", "framework", "operating-system", "firmware", "device", "file", "container",
         "device-driver", "data", "cryptographic-asset", "platform", "machine-learning-model")


def test_primary_package_purposes_are_schema_values():
    for t in TYPES:
        c = Component(bom_ref=f"ref-{t}", name="x", version="1", type=t, origin="unknown")
        assert spdx._pkg(c, "SPDXRef-x", {})["primaryPackagePurpose"] in PURPOSES, t
