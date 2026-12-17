"""Python packages frozen into PyInstaller executables (modules unpacked from the PYZ archive).

Modules are grouped by top-level import name; the standard library and PyInstaller's own modules are
skipped. The distribution name comes from a table of import names that differ from their PyPI project
(yaml -> PyYAML); the version from a dedicated version module (``__version__``, ``version``,
``_version``, ``__about__``) or the package ``__init__`` when it holds exactly one version-like string
constant.
"""

from __future__ import annotations

import re
import sys

from ...model import Candidate, Evidence
from ._util import item

_PYZ_MEMBER = re.compile(r"^(?P<app>.*?)/[^/]*\.pyz_extracted/(?P<mod>.+)\.pyc$")
_VERSION_MODULES = ("__version__", "version", "_version", "__about__", "__init__")
_VERSION = re.compile(rb"^\d+\.\d+(?:\.\d+){0,2}(?:(?:a|b|rc|\.post|\.dev)\d+)?$")
STDLIB = frozenset(getattr(sys, "stdlib_module_names", ())) | {"__main__", "_frozen_importlib",
                                                                "_frozen_importlib_external"}
PYINSTALLER_INTERNAL = re.compile(r"^(?:pyimod\d+|_pyi\w*|pyi_\w+|PyInstaller|pyiboot\d+)")
DIST_NAMES = {
    "yaml": "PyYAML", "serial": "pyserial", "paho": "paho-mqtt", "Crypto": "pycryptodome", "Cryptodome": "pycryptodomex",
    "dateutil": "python-dateutil", "jwt": "PyJWT", "OpenSSL": "pyOpenSSL", "attr": "attrs", "bs4": "beautifulsoup4",
    "cv2": "opencv-python", "PIL": "Pillow", "sklearn": "scikit-learn", "usb": "pyusb", "can": "python-can",
    "zmq": "pyzmq", "gi": "PyGObject", "dbus": "dbus-python", "_cffi_backend": "cffi", "nacl": "PyNaCl",
    "magic": "python-magic", "socks": "PySocks", "jose": "python-jose", "dotenv": "python-dotenv",
    "multipart": "python-multipart", "google.protobuf": "protobuf", "pkg_resources": "setuptools",
    "websocket": "websocket-client", "smbus2": "smbus2", "RPi": "RPi.GPIO", "Xlib": "python-xlib",
    "win32api": "pywin32", "pythoncom": "pywin32", "pywintypes": "pywin32", "markupsafe": "MarkupSafe",
    "jinja2": "Jinja2", "flask": "Flask", "werkzeug": "Werkzeug", "sqlalchemy": "SQLAlchemy", "Levenshtein": "python-Levenshtein",
    "telegram": "python-telegram-bot", "docx": "python-docx", "pptx": "python-pptx", "snap7": "python-snap7",
    "pymodbus": "pymodbus", "opcua": "opcua", "asyncua": "asyncua", "bluetooth": "PyBluez", "pexpect": "pexpect",
}


def _short_strings(code: bytes) -> list[bytes]:
    """Short ASCII string constants of a marshalled code object (types z/Z, a/A/u/t with a 4-byte length)."""
    out: list[bytes] = []
    i = 0
    n = len(code)
    while i < n:
        t = code[i] & 0x7F
        if t in (0x7A, 0x5A) and i + 1 < n:  # 'z' 'Z'
            ln = code[i + 1]
            out.append(code[i + 2:i + 2 + ln])
            i += 2 + ln if 0 < ln < 40 else 1
        elif t in (0x61, 0x41, 0x75, 0x74) and i + 5 <= n:  # 'a' 'A' 'u' 't'
            ln = int.from_bytes(code[i + 1:i + 5], "little")
            if 0 < ln < 40:
                out.append(code[i + 5:i + 5 + ln])
                i += 5 + ln
            else:
                i += 1
        else:
            i += 1
    return out


def module_version(code: bytes) -> str | None:
    vs = {s for s in _short_strings(code) if _VERSION.match(s)}
    return vs.pop().decode() if len(vs) == 1 else None


def detect_frozen_python(view, facts) -> list[Candidate]:
    groups: dict[tuple[str, str], dict[str, object]] = {}
    for n in view.leaf_files():
        with item(facts, n.path):
            m = _PYZ_MEMBER.match(n.path) if n.path.endswith(".pyc") else None  # (cheap test first)
            if not m:
                continue
            parts = m.group("mod").split("/")
            top = parts[0]
            if top in STDLIB or PYINSTALLER_INTERNAL.match(top):
                continue
            key = ".".join(parts[:2]) if f"{top}.{parts[1] if len(parts) > 1 else ''}" in DIST_NAMES else top
            g = groups.setdefault((m.group("app"), key), {"files": [], "version": {}})
            g["files"].append(n.path)  # type: ignore[union-attr]
            if len(parts) == 2 and parts[1] in _VERSION_MODULES:
                g["version"][parts[1]] = n  # type: ignore[index]
            elif len(parts) == 1:  # a single-file module: its own constants
                g["version"]["__init__"] = n  # type: ignore[index]
    out: list[Candidate] = []
    for (app, key), g in sorted(groups.items()):
        version = None
        for vm in _VERSION_MODULES:
            node = g["version"].get(vm)  # type: ignore[union-attr]
            if node is not None:
                with item(facts, node.path):
                    version = module_version(view.read(node, 1 << 20))
                if version:
                    break
        name = DIST_NAMES.get(key, key)
        files = sorted(g["files"])  # type: ignore[arg-type]
        # a known third-party distribution, or a versioned package; anything else may be the app's own code
        public = key in DIST_NAMES or version is not None
        out.append(Candidate(
            name=name, version=version, type="library", supplier=None, origin="open-source" if public else "unknown",
            licenses=[], purl_type="pypi" if public else "generic", files=files, owns_files=True,
            group_key=f"frozen-py:{app}:{name}",
            evidence=[Evidence("frozen:pyinstaller", f"{len(files)} module(s) of '{key}' frozen into {app}",
                               files[0], key, 0.75)],
            properties={"firmbom:bundled_in": app, "firmbom:import_name": key}))
    return out


DETECTORS = [detect_frozen_python]
