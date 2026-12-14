"""firmbom dev: replay the labeler on saved sightings, and compare two detection outputs (docs/ARCHITECTURE.md)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def _cmd_dev_compose(a: argparse.Namespace) -> int:
    from . import main

    return main(["scan", a.image, "-o", a.output, "--replay-candidates", a.candidates])


def _cmd_dev_diff_candidates(a: argparse.Namespace) -> int:
    from ..output.candidates import diff_candidates, read_candidates

    d = diff_candidates(read_candidates(Path(a.old)), read_candidates(Path(a.new)))
    if a.json:
        print(json.dumps(d, indent=1))
    else:
        for key, label in (("removed", "-"), ("added", "+")):
            for name, version in d[key]:
                print(f"{label} {name} {version or ''}".rstrip())
        for name, version, before, after in d["files_changed"]:
            print(f"~ {name} {version or ''}: {before} -> {after} files")
        if not any(d.values()):
            print("same sightings")
    return 1 if any(d.values()) else 0
