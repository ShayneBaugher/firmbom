"""Flutter apps: the Dart packages in the AOT snapshot, the Dart SDK and the Flutter engine.

* ``lib/<abi>/libapp.so`` (Android) and ``Frameworks/App.framework/App`` (iOS) hold the compiled Dart program.
  It keeps the URI of every library it was built from (``package:path_provider/src/...``): each package name
  that is not part of the Flutter SDK and not the app's own (``package:<app>/main.dart``) is a pub.dev
  dependency. The snapshot carries no release numbers, so the components have no version (the app's
  pubspec.lock is not in the package).
* ``libflutter.so`` / ``Flutter.framework/Flutter`` is the engine. It prints the Dart SDK it embeds
  ("3.13.7 (stable) (Thu ...) on \\"android_x64\\""), which names the Dart release; the Flutter release itself
  is not stated, only the engine revision.
"""

from __future__ import annotations

import mmap
import re

from ...model import ORIGIN_OSS, ORIGIN_UNKNOWN, Candidate, Evidence
from ._util import item

MAX_FILE = 256 << 20
APP_SNAPSHOT = re.compile(r"(?:/lib/[^/]+/libapp\.so|/App\.framework/App)$")
ENGINE = re.compile(r"(?:/lib/[^/]+/libflutter\.so|/Flutter\.framework/Flutter)$")
_PACKAGE = re.compile(rb"package:([a-z][a-z0-9_]{0,63})/")
_MAIN = re.compile(rb"package:([a-z][a-z0-9_]{0,63})/main\.dart")
_DART = re.compile(rb"(\d{1,2}\.\d{1,3}\.\d{1,3}(?:-[0-9A-Za-z.]{1,20})?) \((?:stable|beta|dev|main|master)\) \(")
_HASH = re.compile(rb"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])")
# packages that ship inside the Flutter SDK itself (not pub.dev dependencies)
SDK_PACKAGES = frozenset({"flutter", "flutter_localizations", "flutter_test", "flutter_driver", "flutter_web_plugins",
                          "integration_test", "sky_engine", "dart", "ui"})
MAX_PACKAGES = 2000


def _scan(view, node):
    try:
        with open(view.blob_path(node), "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            if APP_SNAPSHOT.search(node.path):
                names = {m.group(1) for m in _PACKAGE.finditer(mm)}
                own = {m.group(1) for m in _MAIN.finditer(mm)}
                return "app", sorted(n.decode() for n in names - own if n.decode() not in SDK_PACKAGES)[:MAX_PACKAGES]
            dart = _DART.search(mm)
            return "engine", dart.group(1).decode() if dart else None
    except (OSError, ValueError):
        return None, None


def detect_flutter(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for node in view.leaf_files():
        with item(facts, node.path):
            size = node.size or 0
            if size < 4096 or size > MAX_FILE:
                continue
            is_app, is_engine = bool(APP_SNAPSHOT.search(node.path)), bool(ENGINE.search(node.path))
            if not (is_app or is_engine):
                continue
            kind, found = _scan(view, node)
            if kind == "app" and found:
                for name in found:
                    out.append(Candidate(
                        name=name, version=None, type="library", origin=ORIGIN_UNKNOWN, purl_type="pub",
                        files=[node.path], owns_files=False, group_key=f"pub:{name}",
                        properties={"firmbom:embedded": "true", "firmbom:ecosystem": "pub"},
                        evidence=[Evidence("flutter:dart-package-uri", "Dart library URI in the AOT snapshot",
                                           node.path, f"package:{name}/", 0.8)]))
            elif kind == "engine":
                out.append(Candidate(
                    name="flutter-engine", version=None, type="framework", supplier="Google LLC", origin=ORIGIN_OSS,
                    licenses=["BSD-3-Clause"], purl_type="generic", files=[node.path], owns_files=False,
                    group_key="flutter:engine", properties={"firmbom:embedded": "true"},
                    evidence=[Evidence("flutter:engine-binary", "the Flutter engine library", node.path,
                                       node.path.rsplit("/", 1)[-1], 0.9)]))
                if found:
                    out.append(Candidate(
                        name="dart-sdk", version=found, type="framework", supplier="Google LLC", origin=ORIGIN_OSS,
                        licenses=["BSD-3-Clause"], purl_type="generic", files=[node.path], owns_files=False,
                        group_key="dart:sdk", properties={"firmbom:embedded": "true"},
                        evidence=[Evidence("flutter:dart-version", "Dart SDK version printed by the engine", node.path,
                                           f"{found} (stable)", 0.9)]))
    return out


DETECTORS = [detect_flutter]
