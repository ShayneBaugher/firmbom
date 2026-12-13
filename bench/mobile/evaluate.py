"""Score firmbom scans of the mobile-app bench (Android APKs, iOS IPAs) against the hand-assessed truth.

    python bench/mobile/evaluate.py SCANS_DIR [--truth bench/mobile/truth] [-v] [--strict]

This reuses bench/closed-source/evaluate.py unchanged (recall, version-exact, false identities, vendor-file
coverage; same truth row properties: ``truth:class``, ``truth:files``, ``truth:detectable``,
``truth:version_detectable``, ``truth:aliases``, ``truth:version_alternatives``). Only the default truth
directory differs. SCANS_DIR holds one firmbom output directory per app (``<app>/sbom.cdx.json``).

In this bench the *application itself* is the ``vendor`` row of each truth file (its package or bundle id, as
the primary component), so ``vendor`` coverage here is "the app's own files are listed by some component".
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_SRC = HERE.parent / "closed-source" / "evaluate.py"


def _load():
    spec = importlib.util.spec_from_file_location("_closed_source_evaluate", _SRC)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def main(argv=None) -> int:
    mod = _load()
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--truth" not in argv:
        argv += ["--truth", str(HERE / "truth")]
    return mod.main(argv)


if __name__ == "__main__":
    sys.exit(main())
