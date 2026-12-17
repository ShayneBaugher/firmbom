"""React Native apps: the Hermes bytecode format of the JavaScript bundle.

``assets/index.android.bundle`` (Android) and ``main.jsbundle`` (iOS) are either plain Metro JavaScript or, when
the app is built with Hermes, Hermes bytecode: a file that starts with the magic ``0x1F1903C103BC1FC6`` followed
by the bytecode format version (a 32-bit integer; each Hermes release that changes the format raises it). The
version says which Hermes runtimes can run the bundle, not which release built it, so the component is the
Hermes engine without a release, carrying ``firmbom:hermes_bytecode_version``. A plain JavaScript bundle names no
engine here (the native ``libhermes`` / ``libjsc`` libraries do, through the usual library detection).

The npm packages of a release bundle are not recoverable: Metro numbers its modules and drops package paths.
"""

from __future__ import annotations

import re
import struct

from ...model import ORIGIN_OSS, Candidate, Evidence
from ._util import item

BUNDLE = re.compile(r"(?:/assets/index\.android\.bundle|/main\.jsbundle|/index\.ios\.jsbundle)$")
HERMES_MAGIC = struct.pack("<Q", 0x1F1903C103BC1FC6)
MAX_BUNDLE = 256 << 20


def detect_react_native(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for node in view.leaf_files():
        with item(facts, node.path):
            if not BUNDLE.search(node.path) or not 16 <= (node.size or 0) <= MAX_BUNDLE:
                continue
            try:
                head = view.read(node, 16)
            except OSError:
                continue
            if head[:8] != HERMES_MAGIC:
                continue
            version = struct.unpack_from("<I", head, 8)[0]
            if not 1 <= version <= 10000:
                continue
            out.append(Candidate(
                name="hermes", version=None, type="library", supplier="Meta Platforms, Inc.", origin=ORIGIN_OSS,
                licenses=["MIT"], purl_type="generic", files=[node.path], owns_files=False, group_key="hermes:bytecode",
                properties={"firmbom:hermes_bytecode_version": str(version), "firmbom:embedded": "true"},
                evidence=[Evidence("react-native:hermes-bytecode", f"Hermes bytecode bundle, format version {version}",
                                   node.path, f"magic 1f1903c103bc1fc6, bytecode version {version}", 0.9)]))
    return out


DETECTORS = [detect_react_native]
