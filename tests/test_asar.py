"""Electron app.asar archives are unpacked, so their node_modules are found."""

from __future__ import annotations

import json
import struct
from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar


def build_asar(files: dict[str, bytes]) -> bytes:
    tree: dict = {"files": {}}
    data = b""
    for path, content in files.items():
        node = tree
        parts = path.split("/")
        for d in parts[:-1]:
            node = node["files"].setdefault(d, {"files": {}})
        node["files"][parts[-1]] = {"size": len(content), "offset": str(len(data))}
        data += content
    js = json.dumps(tree).encode()
    js_padded = js + b"\0" * (-len(js) % 4)
    pickle = struct.pack("<II", len(js_padded) + 4, len(js)) + js_padded
    return struct.pack("<II", 4, len(pickle)) + pickle + data


def test_asar_node_modules(tmp_path: Path):
    asar = build_asar({
        "package.json": json.dumps({"name": "dash", "version": "3.1.0"}).encode(),
        "node_modules/lodash/package.json": json.dumps({"name": "lodash", "version": "4.17.21", "license": "MIT"}).encode(),
        "node_modules/lodash/lodash.js": b"/* lodash */ module.exports = {};\n",
    })
    img = tmp_path / "hu.tar"
    _tar(img, {"/opt/dash/resources/app.asar": asar})
    comps = {(c.name, c.version) for c in scan(img, tmp_path / "w", isolate=False).components}
    assert ("lodash", "4.17.21") in comps
